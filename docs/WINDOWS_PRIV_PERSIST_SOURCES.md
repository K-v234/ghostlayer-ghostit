# Windows privilege, injection and persistence sources (M6)

Status: features built and tested offline; agent emission NOT built; nothing deployed.

## What a code audit found (29 Dec 2026, main 7b3a0a8)

The Windows agent defines nine event types beyond files and network (`windows-agent/src/event_serializer.cpp`), but only some are ever produced:

| Type | Produced by the agent code? | Shown in a lab capture? |
|---|---|---|
| thread_inject, memory_exec | yes, from the Threat-Intelligence ETW provider (`etw_provider.cpp`) | not yet (the audit tool below answers this from the pilot and dev captures) |
| token_elevate, service_install, scheduled_task | NO: the type constants and serializer names exist, nothing creates the event | no |

So persistence and token-elevation features cannot be fed today, whatever the Python side does. The agent work (Service Control Manager and Task Scheduler ETW or Security log subscriptions, token privilege events) needs a Windows build and a deploy, which waits until the baseline and both captures are finished (data-integrity rule). It is not done and not claimed.

## What was built

- `detection/behavioral/features_v2.py`: `WindowV6` adds `inject_ct`, `persistence_ct`, `token_elevate_ct` (schema `ghost.behaviour.v6`). `PLATFORM_SOURCES_V6` is empty on purpose, so all three are unobserved (not 0.0) on every platform and no score can move. A source is added only after the audit shows its events delivered. v5 values are proven unchanged.
- `model_pipeline/gie/win_source_audit.py`: reads an exported capture and reports, per agent-defined type, events delivered or NOT DELIVERED (never "zero activity"), and which v6 sources may be added.
- Not done: registering v6 in `feature_record.py` (the strict importer) and `capture.py`, which should happen together with the first measured feature, not before.

## Lab step (after the baseline and dev capture)

    python3 -m model_pipeline.gie.win_source_audit --host win-test-01 --events ~/ghostlab_dev/events.jsonl
