# Validation harnesses (run on the lab VM)

Labelled-workload checks used to validate detection on a live agent. They are lab tools, not product code.

- ransom_validate_d.sh: ransomware workloads, alerts attributed by pid (the older time-window version mis-attributed late alerts).
- conn_test.sh: connect-based rules (R003) with a control.
- exfil_live.sh: C20 sensitive-file access, benign and adversarial runs.
- scan_cmp.sh: scan.py with coalescing 0 ms vs 1000 ms.
- load_test.sh / load_trace.sh: flood load test and lag trace.
- make_workloads.sh / start_agent3.sh: generate /tmp/snn_adv workloads; start the debug agent.

Assumptions: scripts call each other and write results under $HOME/tr (helper scripts expected there), need sudo (typed at the prompt), Docker containers named ghostlayer-ghostit-*, and a running or startable agent. Read each script before running it.
