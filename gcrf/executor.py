"""Command executor: how GCRF acts on an endpoint. It signs a command with the command key, queues it through the
control plane's command store (so tenant policy, audit and idempotency apply exactly as for an operator), and waits
for the agent's reported outcome. It never talks to an agent directly and never bypasses policy.
A command that is not finished in time is cancelled, so a late agent cannot act after GCRF gave up."""
import logging
import os
import time

import ghostit_db as G
from control import commands

log = logging.getLogger("gcrf.executor")


class ChannelError(Exception):
    """The command could not be delivered or did not finish in time (nothing is known about its effect)."""


class ActionFailed(Exception):
    def __init__(self, status, result):
        super().__init__("agent reported %s: %s" % (status, result))
        self.status, self.result = status, result


class CommandChannel:
    def __init__(self, signer, actor="gcrf", poll_s=1.0, connect=None):
        self.signer, self.actor, self.poll_s = signer, actor, poll_s
        self._connect = connect or G.connect

    @classmethod
    def from_env(cls):
        path = os.environ.get("GCRF_COMMAND_KEY_FILE", "")
        # isfile, not exists: after a reboot Docker may have created a DIRECTORY where the key file will later appear
        if not path or not os.path.isfile(path):
            return None                                   # no key: GCRF can observe and diagnose but never act
        with open(path) as f:
            priv = f.read().strip()
        if not priv:
            return None
        pq = None
        pq_path = os.environ.get("GCRF_COMMAND_MLDSA_KEY_FILE", "")
        if pq_path:                                       # hybrid requested: without its key GCRF must not act at all
            if not os.path.isfile(pq_path):
                return None
            with open(pq_path) as f:
                pq = f.read().strip()
            if not pq:
                return None
        return cls(commands.Signer(os.environ.get("GCRF_COMMAND_SIGNER", "ghost-command-key-2"), priv, pq))

    def send(self, tenant, endpoint, action, parameters=None, key=None, wait_s=30, ttl_s=None, verification=None):
        """Result dict of a command that the agent completed successfully. Raises ActionFailed / ChannelError."""
        ttl = ttl_s or max(commands.MIN_TTL_S, int(wait_s) + 15)
        try:
            with self._connect() as c:
                cid = commands.enqueue(c, self.signer, tenant, endpoint, action, parameters or {}, actor=self.actor,
                                       ttl_seconds=ttl, idempotency_key=key, verification=verification)
        except commands.CommandError as e:
            raise ChannelError(str(e))
        end = time.monotonic() + wait_s
        while True:
            with self._connect() as c:
                row = c.execute("SELECT status, result FROM commands WHERE command_id = %s", (cid,)).fetchone()
            if row["status"] == "done":
                return row["result"] or {}
            if row["status"] in ("failed", "rejected"):
                raise ActionFailed(row["status"], row["result"])
            if row["status"] in ("expired", "cancelled"):
                raise ChannelError("command %s" % row["status"])
            if time.monotonic() >= end:
                with self._connect() as c:
                    commands.cancel(c, tenant, endpoint, cid, self.actor)
                raise ChannelError("no result within %ss (command cancelled)" % wait_s)
            time.sleep(self.poll_s)
