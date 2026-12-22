# Windows account in events

The Windows collector used to send `"uid": 0` for every event, so the detectors could not tell a service from a person (C10 skips such events: see `uid_known`).
Since this change the collector looks up the account of each process once (`windows-agent/src/account_cache.cpp`) and sends:

| Field | Meaning |
|---|---|
| `user` | `DOMAIN\name` (or the SID text when the name cannot be resolved) |
| `uid` | `18` SYSTEM, `19` LOCAL SERVICE, `20` NETWORK SERVICE, `80` NT SERVICE\*, `90` Window Manager, `96` font driver / UMFD. Every other account, the built-in Administrator included, is `100000 + RID`. |

A person is never given a number under 1000, so C10 ("a service account started a shell") cannot fire for someone who logged in as Administrator.
When the lookup fails (process already ended, protected process) nothing is invented: `uid` stays 0 and the sidecar marks the event `uid_known=false`, which C10 skips as before.

## What you will see after the swap
- C10 can now fire on Windows when a **service account** starts `cmd.exe` or `powershell.exe` (for example SYSTEM running a script from a scheduled task or a management tool). That is the rule's real signal. On a normal PC a few such events are expected: give a verdict on each and let the suppression process handle the harmless ones.
- C14 (explorer.exe starting powershell) is unchanged.
- Each lookup is cached for 2 minutes (30 seconds after a failure), process-start events always look again, and the table holds at most 4096 processes.

## Deploy
1. Build on the VM (`cmake` with `windows-agent/cmake/mingw-w64.cmake`, as in the watch-extra runbook) and compare the SHA256 on the PC with the VM's output.
2. Swap with `scripts/windows/update_agent.ps1 -Name GhostITAgent -NewExe ... -ExpectedSha256 <hash>`.
3. Check: `select comm, uid, user, count() from ghost_events where machine_id='win-test-01' ... group by comm, uid, user` shows real accounts, and no `uid=0` rows except short-lived or protected processes.

Tests: `g++ -std=c++17 -I windows-agent/src windows-agent/tests/test_account_cache.cpp windows-agent/src/account_cache.cpp -o /tmp/t && /tmp/t`, and `detectors/test_identity_exec_target.py`. The Windows lookup itself (`OpenProcessToken`, `LookupAccountSid`) compiles with mingw but has not been run on Windows.
