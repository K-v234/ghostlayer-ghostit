"""Platform adapters. Slice 1 ships the pipeline consumer-lag adapter (observation is real, read-only against
Redpanda). Executing its actions needs a command executor (GCRF slice 2, over the gateway command channel);
until one is registered a real-mode run fails closed: nothing is changed and the attempt is rolled back."""
import logging
import os

from .engine import Adapter, Diagnosis, Witness
from .registry import REGISTRY
from .criticality import lookup as _criticality

log = logging.getLogger("gcrf.adapters")


def _kafka_sasl():
    """Optional SASL/SCRAM client settings: GHOST_KAFKA_SASL_USER + GHOST_KAFKA_SASL_PASS_FILE (password read from the file).
    Empty when unset, so behaviour is unchanged until credentials are configured."""
    user = os.environ.get("GHOST_KAFKA_SASL_USER")
    if not user:
        return {}
    with open(os.environ["GHOST_KAFKA_SASL_PASS_FILE"]) as fh:
        pw = fh.read().strip()
    ca = os.environ.get("GHOST_KAFKA_CA_FILE")
    conf = {"security.protocol": "SASL_SSL" if ca else "SASL_PLAINTEXT", "sasl.mechanism": "SCRAM-SHA-256",
            "sasl.username": user, "sasl.password": pw}
    if ca:
        conf["ssl.ca.location"] = ca
    return conf


class ProbeError(Exception):
    pass


class ActionNotExecutable(Exception):
    pass


class RedpandaProbe:
    """Read-only: consumer-group offsets and membership through the admin API, watermarks through a throwaway
    consumer that never subscribes (so it cannot trigger a rebalance of the monitored group)."""

    def __init__(self, brokers=None):
        self.brokers = brokers or os.environ.get("GHOST_BROKERS", "redpanda:9092")
        self._admin = self._probe = None

    def _clients(self):
        if self._admin is None:
            from confluent_kafka import Consumer
            from confluent_kafka.admin import AdminClient
            self._admin = AdminClient({**_kafka_sasl(), "bootstrap.servers": self.brokers, "socket.timeout.ms": 5000})
            self._probe = Consumer({**_kafka_sasl(), "bootstrap.servers": self.brokers, "group.id": "gcrf-probe-readonly",
                                    "enable.auto.commit": False, "session.timeout.ms": 6000})
        return self._admin, self._probe

    def read(self, group, topic):
        """{"lag": int, "committed": {partition: offset}, "members": int}"""
        try:
            from confluent_kafka import TopicPartition
            try:
                from confluent_kafka import ConsumerGroupTopicPartitions
            except ImportError:
                from confluent_kafka.admin import ConsumerGroupTopicPartitions
            admin, probe = self._clients()
            meta = admin.list_topics(topic, timeout=5).topics.get(topic)
            if meta is None or meta.error is not None:
                raise ProbeError("topic %s not available" % topic)
            parts = sorted(meta.partitions)
            res = admin.list_consumer_group_offsets([ConsumerGroupTopicPartitions(
                group, [TopicPartition(topic, p) for p in parts])])[group].result(timeout=8)
            committed = {tp.partition: tp.offset for tp in res.topic_partitions}
            lag = 0
            for p in parts:
                lo, hi = probe.get_watermark_offsets(TopicPartition(topic, p), timeout=5)
                off = committed.get(p, -1)
                lag += max(0, hi - (off if off >= 0 else lo))
            desc = admin.describe_consumer_groups([group])[group].result(timeout=8)
            return {"lag": lag, "committed": {int(k): int(v) for k, v in committed.items()}, "members": len(desc.members)}
        except ProbeError:
            raise
        except Exception as e:
            raise ProbeError(str(e))


class ConsumerLagAdapter(Adapter):
    """Resource: the consumer group of one topic. Divergence = lag above the threshold for `sustain`
    consecutive observations (a brief burst is not a failure)."""
    component = "pipeline_consumer"

    def __init__(self, probe, group, topic, critical_group=None, critical_topic=None,
                 lag_threshold=None, sustain=3):
        self.probe, self.group, self.topic = probe, group, topic
        self.critical_group, self.critical_topic = critical_group, critical_topic
        self.lag_threshold = int(os.environ.get("GCRF_LAG_THRESHOLD", 5000)) if lag_threshold is None else lag_threshold
        self.sustain = sustain
        self._over = 0
        self._prev_committed = None

    def supported_actions(self):
        # WI-GC-02: these three have no executor yet (see registry.PLANNED). The registry advertises only complete actions, so none.
        return REGISTRY.advertised(self.component, {"restart_consumer", "pause_deep_lane", "replay_from_committed"})

    def scope_matches(self, scope, resource):
        topics = scope.get("topics")
        return not topics or self.topic in topics

    def observe(self, resource):
        try:
            r = self.probe.read(self.group, self.topic)
        except ProbeError as e:
            self._over = 0
            return {"diverged": False, "probe_error": str(e)}
        stalled = self._prev_committed is not None and r["committed"] == self._prev_committed and r["lag"] > 0
        self._prev_committed = r["committed"]
        self._over = self._over + 1 if r["lag"] > self.lag_threshold else 0
        return {"diverged": self._over >= self.sustain, "lag": r["lag"], "members": r["members"], "stalled": stalled,
                "threshold": self.lag_threshold, "committed": r["committed"]}

    def diagnose(self, resource, obs):
        sig = {"consumer_lag_high"}
        if obs.get("stalled"):
            sig.add("consumer_stalled")
        if obs.get("members", 1) == 0:
            sig.add("consumer_group_empty")
        return Diagnosis("benign_failure", sig, 0.8 if "consumer_stalled" in sig else 0.5, {"lag": obs.get("lag")})

    def impact(self, resource):
        return _criticality(resource)         # operator catalog (gcrf/criticality.py); unknown means a human decides

    def precondition(self, name, resource, obs, diag):
        if name == "broker_reachable":
            return "probe_error" not in obs
        if name == "critical_lane_unaffected":
            if not (self.critical_group and self.critical_topic):
                return True
            try:
                return self.probe.read(self.critical_group, self.critical_topic)["lag"] <= self.lag_threshold
            except ProbeError:
                return False
        return False

    def checkpoint(self, resource):
        return {"committed": self._prev_committed or {}}

    def run_action(self, action, ctx, index):
        raise ActionNotExecutable("no executor is registered for %r (arrives with the command channel); nothing was changed"
                                  % action["type"])

    def witness(self, name, ctx):
        r = self.probe.read(self.group, self.topic)
        if name == "lag_below_threshold":
            return Witness(name, r["lag"] <= self.lag_threshold, "control_plane", {"lag": r["lag"]})
        if name == "no_offset_gap":
            before = {int(k): v for k, v in ctx.checkpoint.get("committed", {}).items()}
            ok = all(r["committed"].get(p, -1) >= off for p, off in before.items())
            return Witness(name, ok, "control_plane", {"committed": r["committed"]})
        if name == "consumer_group_active":
            return Witness(name, r["members"] > 0, "functional", {"members": r["members"]})
        return Witness(name, False, "control_plane", {"error": "unknown witness"})

    def rollback(self, ctx):
        return True            # the control plane mutated nothing, so there is nothing to undo
