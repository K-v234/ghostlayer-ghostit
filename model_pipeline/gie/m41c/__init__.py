"""M4.1c candidate code (offline, isolated).

Nothing in this package is imported by the live detection path (detection/, detectors/, lanes/, pipeline/, agent/), and nothing here changes a live rule, threshold, model, baseline or
agent. It measures, on existing Linux captures, whether refinements of R014 and T1547 would remove benign hits and what they would lose. A candidate that removes noise has shown less
noise, not better detection; nothing here is a detector and nothing is enabled."""
