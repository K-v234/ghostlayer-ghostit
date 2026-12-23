# eBPF argv and cgroup capture at execve: design (not implemented)

Status (23 Dec 2026): the kernel side LOADED on the lab VM (kernel 7.0.0-48): the first version was rejected by the verifier (moving write offset), the fixed-slot rewrite (8 arguments x 64 bytes) was accepted and attached (execve and execveat, ring buffer present). Captured content has NOT been read yet (no userland reader), exec-rate/CPU test and an older kernel are NOT done. Earlier status: WRITTEN AND COMPILED but not loaded or verified: `agent/ebpf/src/exec_detail.bpf.c` (separate object, `make exec_detail`, not part of `make all`; it does not touch `ghost_agent.bpf.o`, `struct ghost_event` or the existing EXEC events). The userland reader, the redaction and the join to EXEC events are NOT written. Until the test plan below has passed on the VM this is not telemetry and must not be described as such. Original assessment: deliberately not built. The change touches the kernel probe and the 128-byte `ghost_event` wire struct that the live Rust agent reads
(`agent/ebpf/src/ghost_agent.h`, `agent/rust/src/events.rs`). It cannot be loaded, run through the kernel verifier or tested in the build sandbox
(no libbpf headers, no privileged kernel), and a bad probe change stops all Linux telemetry. It must be built and tested on the VM first.

## Why it is wanted
`events.rs` already re-reads the caller's command line from /proc for a moment-late result; a short-lived process is gone by then, and a process in the
middle of execve shows an empty command line. Capturing argv and the cgroup at the exec itself removes that race, and gives the automation list
(C10 false-positive control) a reliable caller identity.

## Design
- Do NOT grow `struct ghost_event` (it is shared by every event type). Add a separate `exec_detail_event` with its own ring buffer, as is already done for
  `tls_hello_event`: `{ts, pid, tgid, uid, cgroup_id (bpf_get_current_cgroup_id), argc, argv_len, argv[512]}` where argv is the NUL-joined first arguments, cut at 512 bytes with a `truncated` flag.
- In `sys_enter_execve` / `execveat`, read `args[1]` (the `argv` pointer array) with a bounded loop (at most 16 arguments, `bpf_probe_read_user` each pointer and string). Keep the existing EXEC event unchanged so old agents and the reader keep working.
- Userland: a new reader joins the detail event to the EXEC event by (pid, timestamp window) and adds `argv` and `cgroup_id` attributes; cgroup_id is resolved to a path once and cached.
- Privacy: argv can contain secrets. Redact values after `--password`, `-p`, `token=`, `secret=`, `key=` and anything long with high entropy before it leaves the host; cap at 512 bytes.
- Failure mode: if the new program fails to load, the agent logs it and continues without it (the old EXEC path is untouched).

## Test plan (on the VM, never first on a customer host)
1. Build with `make` in agent/ebpf; load with bpftool; confirm the verifier accepts it on the VM's kernel and on one older LTS kernel.
2. Run `bash -c 'sleep 1 --test a b c'` and check the detail event matches; run 5000 execs/s and confirm no ring overflow and CPU below 2%.
3. Confirm the old EXEC events and every detector test still pass.
