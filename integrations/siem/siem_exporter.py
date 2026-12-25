#!/usr/bin/env python3
"""
Ghost IT — V2: SIEM Export Daemon
Polls the Ghost IT pipeline for new alerts and forwards them to a
configured SIEM endpoint via syslog (UDP/TCP), formatted as CEF.
This is the real, running bridge between Ghost IT's own detection
pipeline and a customer's existing SIEM infrastructure -- the actual
feature customers ask for when evaluating a new EDR product.
"""
import sys
import os
import time
import socket
import ssl
import logging
import argparse
import urllib.request
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cef_formatter import to_cef
from leef_formatter import to_leef
from splunk_cim_formatter import to_splunk_cim
import urllib.request as _urlreq

log = logging.getLogger("siem_exporter")
logging.basicConfig(level=logging.INFO,
    format="%(asctime)s [siem_export] %(levelname)s %(message)s")

class SIEMExporter:
    def __init__(self, pipeline_api: str, siem_host: str, siem_port: int,
                 protocol: str = "udp", poll_interval: int = 15,
                 format: str = "cef", splunk_hec_url: str = "",
                 splunk_hec_token: str = "", state_file: str = "",
                 ca_file: str = "", client_cert: str = "", client_key: str = ""):
        self.pipeline_api = pipeline_api
        self.siem_host = siem_host
        self.siem_port = siem_port
        self.protocol = protocol
        self.poll_interval = poll_interval
        self.format = format
        self.splunk_hec_url = splunk_hec_url
        self.splunk_hec_token = splunk_hec_token
        self.ca_file, self.client_cert, self.client_key = ca_file, client_cert, client_key
        self._max_seen_id = 0
        # Persist the high-water mark so a restart does not re-export everything
        self.state_file = state_file
        self._load_state()

    def _load_state(self):
        if not self.state_file:
            return
        try:
            with open(self.state_file) as f:
                self._max_seen_id = int(json.load(f).get("max_seen_id", 0))
        except (OSError, ValueError):
            pass

    def _save_state(self):
        if not self.state_file:
            return
        try:
            tmp = self.state_file + ".tmp"
            with open(tmp, "w") as f:
                json.dump({"max_seen_id": self._max_seen_id}, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.state_file)
        except OSError as e:
            log.error(f"Could not save exporter state: {e}")

    def _fetch_new_alerts(self) -> list[dict]:
        try:
            url = f"{self.pipeline_api}/alerts?limit=100"
            headers = {}
            secret = os.environ.get("GHOST_INTERNAL_SECRET", "")
            if secret:
                headers["X-Internal-Auth"] = secret
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=10) as r:
                data = json.loads(r.read())
            alerts = data.get("alerts", [])
            # Oldest first. The high-water mark is NOT moved here: it moves only after each alert has been delivered (see run()).
            return sorted((a for a in alerts if a.get("id", 0) > self._max_seen_id), key=lambda a: a.get("id", 0))
        except Exception as e:
            log.error(f"Pipeline fetch error: {e}")
            return []

    def _send_to_siem(self, line: str) -> bool:
        """True when the line was handed to the SIEM. TCP is confirmed by the connection; UDP can only confirm the local send."""
        try:
            if self.protocol == "udp":
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.sendto(line.encode(), (self.siem_host, self.siem_port))
                s.close()
            elif self.protocol == "tls":
                # Encrypted and the SIEM is authenticated: the certificate must verify against ca_file (or the system store)
                # and match siem_host. A client certificate is presented when one is configured (mutual TLS).
                ctx = ssl.create_default_context(cafile=self.ca_file or None)
                if self.client_cert:
                    ctx.load_cert_chain(self.client_cert, self.client_key or None)
                with socket.create_connection((self.siem_host, self.siem_port), timeout=5) as raw:
                    with ctx.wrap_socket(raw, server_hostname=self.siem_host) as s:
                        s.sendall((line + "\n").encode())
            else:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(5)
                s.connect((self.siem_host, self.siem_port))
                s.sendall((line + "\n").encode())
                s.close()
            return True
        except Exception as e:
            log.error(f"SIEM send error: {e}")
            return False

    def _send_to_splunk_hec(self, alert: dict) -> bool:
        # Splunk uses HTTP Event Collector (HEC), not raw syslog like
        # CEF/LEEF -- a JSON POST to a Splunk-provided HEC token URL,
        # not a socket send.
        try:
            payload = json.dumps(to_splunk_cim(alert)).encode()
            req = _urlreq.Request(
                self.splunk_hec_url,
                data=payload,
                headers={
                    "Authorization": f"Splunk {self.splunk_hec_token}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with _urlreq.urlopen(req, timeout=5) as r:
                r.read()
            return True
        except Exception as e:
            log.error(f"Splunk HEC send error: {e}")
            return False

    def _deliver(self, alert: dict) -> bool:
        if self.format == "splunk":
            return self._send_to_splunk_hec(alert)
        line = to_leef(alert) if self.format == "leef" else to_cef(alert)
        return self._send_to_siem(line)

    def export_once(self) -> int:
        """Deliver the new alerts oldest first. The high-water mark moves (and is saved) only after an alert was delivered, and the first
        failure stops the batch, so an outage delays alerts and never skips them. Returns how many were delivered."""
        sent = 0
        for alert in self._fetch_new_alerts():
            if not self._deliver(alert):
                log.error(f"SIEM delivery failed at alert id={alert.get('id')}: will retry from there on the next poll")
                break
            self._max_seen_id = max(self._max_seen_id, alert.get("id", 0))
            self._save_state()
            sent += 1
            log.info(f"Exported ({self.format}): alert id={alert.get('id')}")
        return sent

    def run(self):
        log.info(f"SIEM exporter running -- forwarding to {self.siem_host}:{self.siem_port} "
                  f"({self.protocol.upper()}), poll={self.poll_interval}s")
        while True:
            self._beat()
            self.export_once()
            self._beat()
            time.sleep(self.poll_interval)

    @staticmethod
    def _beat():
        """WI-PL-04: heartbeat file for the container healthcheck; never raises."""
        try:
            with open(os.environ.get("GHOST_ALIVE_FILE", "/tmp/ghost_siem.alive"), "w") as fh:
                fh.write(str(time.time()))
        except OSError:
            pass

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pipeline-api", default=os.environ.get("GHOST_PIPELINE_API", "http://127.0.0.1:8000"))
    ap.add_argument("--siem-host", default="")
    ap.add_argument("--siem-port", type=int, default=514)
    ap.add_argument("--protocol", choices=["udp", "tcp", "tls"], default="udp",
                    help="udp and tcp are plain text and unauthenticated; use tls (with --ca-file) across any network you do not control")
    ap.add_argument("--ca-file", default=os.environ.get("GHOST_SIEM_CA", ""))
    ap.add_argument("--client-cert", default=os.environ.get("GHOST_SIEM_CLIENT_CERT", ""))
    ap.add_argument("--client-key", default=os.environ.get("GHOST_SIEM_CLIENT_KEY", ""))
    ap.add_argument("--poll-interval", type=int, default=15)
    ap.add_argument("--format", choices=["cef", "leef", "splunk"], default="cef")
    ap.add_argument("--splunk-hec-url", default="")
    ap.add_argument("--splunk-hec-token", default="")
    ap.add_argument("--state-file", default=os.environ.get("GHOST_SIEM_STATE", ""),
                    help="optional file to persist the last exported alert id across restarts")
    args = ap.parse_args()
    if args.format != "splunk" and not args.siem_host:
        ap.error("--siem-host is required unless --format splunk")
    if args.format == "splunk" and not (args.splunk_hec_url and args.splunk_hec_token):
        ap.error("--splunk-hec-url and --splunk-hec-token are required with --format splunk")

    exporter = SIEMExporter(
        pipeline_api=args.pipeline_api,
        siem_host=args.siem_host,
        siem_port=args.siem_port,
        protocol=args.protocol,
        poll_interval=args.poll_interval,
        format=args.format,
        splunk_hec_url=args.splunk_hec_url,
        splunk_hec_token=args.splunk_hec_token,
        state_file=args.state_file,
        ca_file=args.ca_file, client_cert=args.client_cert, client_key=args.client_key,
    )
    if args.protocol != "tls" and args.format != "splunk":
        log.warning("syslog %s is plain text and unauthenticated: alerts can be read or forged on the path; use --protocol tls", args.protocol)
    exporter.run()

if __name__ == "__main__":
    main()
