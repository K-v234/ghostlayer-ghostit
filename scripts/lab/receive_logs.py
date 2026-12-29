#!/usr/bin/env python3
"""One-purpose log receiver for the lab (run on the VM): accepts HTTP PUT of a few named files from the Windows PC and stores them in one folder.
  python3 scripts/lab/receive_logs.py --dest ~/ghostlab_dev --bind 192.168.154.130 --port 8098
Only the names in --names are accepted (default: capture.jsonl, resources.jsonl, skipped.txt); anything else gets 403; the name is reduced to its last path part.
It exits when every name in --until has arrived (default: capture.jsonl and resources.jsonl) or after --timeout seconds. Nothing is read or sent back except 200/403/413."""
import argparse
import http.server
import os
import threading
import time

MAX_BYTES = 200 * 1024 * 1024
DEFAULT_NAMES = ("capture.jsonl", "resources.jsonl", "skipped.txt")


def make_server(dest, names=DEFAULT_NAMES, bind="127.0.0.1", port=0):
    os.makedirs(dest, exist_ok=True)
    ok, got = set(names), set()

    class H(http.server.BaseHTTPRequestHandler):
        def do_PUT(self):
            n = os.path.basename(self.path)
            try:
                size = int(self.headers.get("Content-Length", 0))
            except ValueError:
                size = -1
            if n not in ok:
                self.send_response(403)
            elif size < 0 or size > MAX_BYTES:
                self.send_response(413)
            else:
                data = self.rfile.read(size)
                with open(os.path.join(dest, n), "wb") as f:
                    f.write(data)
                got.add(n)
                print("got", n, len(data), flush=True)
                self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    return http.server.HTTPServer((bind, port), H), got


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--dest", required=True)
    p.add_argument("--bind", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8098)
    p.add_argument("--names", default=",".join(DEFAULT_NAMES))
    p.add_argument("--until", default="capture.jsonl,resources.jsonl")
    p.add_argument("--timeout", type=int, default=900)
    a = p.parse_args(argv)
    srv, got = make_server(os.path.expanduser(a.dest), [x for x in a.names.split(",") if x], a.bind, a.port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    need = {x for x in a.until.split(",") if x}
    print("listening on %s:%d for %s" % (a.bind, srv.server_address[1], sorted(a.names.split(","))), flush=True)
    t = time.time()
    while time.time() - t < a.timeout and not need <= got:
        time.sleep(0.5)
    srv.shutdown()
    print("done" if need <= got else "timed out", "- received:", sorted(got))
    return 0 if need <= got else 1


if __name__ == "__main__":
    raise SystemExit(main())
