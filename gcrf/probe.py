"""External witness for network isolation: a TCP connection from the control plane to a service that the endpoint is known
to expose. It is independent of the agent: the agent cannot make a connect attempt time out by claiming that it did.
Configuration: GCRF_ISOLATION_PROBE = {"<tenant>/<endpoint>": "host:port", ...}
Meaning of the answers:
  ready()    the service answers now, so a later failure is evidence (without it the witness is not available)
  blocked()  True only when the attempt TIMES OUT (a dropped packet). A refused connection means the host still answers, and an
             unrelated error (no route, name failure) proves nothing: both are not 'blocked'."""
import json
import os
import socket


class TcpProbe:
    def __init__(self, targets, timeout_s=3.0):
        self.targets, self.timeout_s = dict(targets), timeout_s

    @classmethod
    def from_env(cls):
        raw = os.environ.get("GCRF_ISOLATION_PROBE", "")
        return cls(json.loads(raw)) if raw.strip() else None

    def _target(self, tenant, endpoint):
        t = self.targets.get("%s/%s" % (tenant, endpoint))
        if not t:
            return None
        host, _, port = t.rpartition(":")
        return host, int(port)

    def _try(self, tenant, endpoint):
        """'open' | 'timeout' | 'refused' | 'error' | 'unconfigured'"""
        tgt = self._target(tenant, endpoint)
        if tgt is None:
            return "unconfigured"
        try:
            with socket.create_connection(tgt, timeout=self.timeout_s):
                return "open"
        except socket.timeout:
            return "timeout"
        except ConnectionRefusedError:
            return "refused"
        except OSError:
            return "error"

    def ready(self, tenant, endpoint):
        return self._try(tenant, endpoint) == "open"

    def blocked(self, tenant, endpoint):
        r = self._try(tenant, endpoint)
        if r == "timeout":
            return True
        if r in ("open", "refused"):
            return False
        return None
