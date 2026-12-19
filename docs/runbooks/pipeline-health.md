# Pipeline health (agent, gateway, Redpanda, detection)

Path of an event: agent, gateway (mTLS, Rust), Redpanda, detection and the side stores, ClickHouse. Check from the front: is the agent active, does the gateway accept connections, is Redpanda up, are the consumers keeping up.

General first steps: `docker ps | wc -l` (22), `docker logs --tail 50 ghostit-gateway`, `docker logs --tail 50 ghostit-redpanda`, `docker logs --tail 50 ghostit-detection`, and the Prometheus targets page (127.0.0.1:9090/targets): seven targets should be up.

## Metrics target down (`ghostit-target-down`) and Detection metrics target is down (`ghostit-detection-down`)
Prometheus cannot scrape a service. The target name in the alert says which. Check the container is running and healthy (containers.md), then `docker logs --tail 50 <container>`. A target can be down while the service works if its metrics port changed; compare with `observability/prometheus.yml`.

## Alert topic consumer is behind (`ghostit-lag-alerts`) and Event topic consumer far behind (`ghostit-lag-events`)
A consumer reads slower than events arrive, or stopped. Alerts lag is critical: alerts reach the dashboard late. Check the consumer's logs (alert-enricher, detection, storage-lane, archive writers), CPU (`docker stats --no-stream`), disk space (storage-and-disk.md). A restart of the one lagging container is usually enough; the consumer resumes from its committed position. Do not delete topics or reset offsets without a decision.

## Required consumer group has no members (`ghostit-group-no-members`)
A required consumer is not connected: its container is down, crashed, or cannot authenticate to Redpanda. Find the container from the group name in the alert, then see containers.md and read its logs for Kafka authentication or TLS errors (certificates: certificates.md).

## Redpanda partitions unavailable (`ghostit-unavailable-partitions`)
Redpanda cannot serve some partitions. `docker logs --tail 100 ghostit-redpanda`; check its disk (`df -h`, storage-and-disk.md) and that the container is healthy. Restart `ghostit-redpanda` only as a last resort and expect a short gap in events; agents buffer in their outbox and resend.

## Detection shed events from the topic (`ghostit-detection-shed`)
Detection deliberately dropped events because it was overloaded. Check CPU and memory (`docker stats --no-stream`), detection logs, and whether a burst of events came from one endpoint. Shedding is a protection, not a crash; the fix is capacity or reducing noisy sources.

## Consumer group stopped consuming (`ghostit-consumer-stuck`)
A consumer group's committed offset has not moved for 5 minutes while its topic keeps receiving messages: the consumer is hung or frozen, even if its container shows as running. The labels `redpanda_group` and `redpanda_topic` say which. Check `docker ps -a` for a paused container (`docker unpause <name>`), then `docker logs --tail 100 <container>`; if the process is alive but silent, restart that one container. It resumes from its committed position; a backlog is processed after the restart. The rule stays quiet when a topic has no new messages.
