# Signed releases for endpoint programs

Until now a new Windows program was trusted because someone compared a hash by eye. A signed release replaces that with a check the machine does itself:
a **manifest** lists the SHA-256 of every file in a release, and the manifest carries a hybrid signature (Ed25519 + ML-DSA-65, the same format as the command trust files).
The endpoint installs a file only if the manifest signature is valid, the manifest has not expired, its **serial** is not lower than the installed one (no rollback to an old,
validly signed release), and the file's hash is the listed one.

This is **not** Authenticode code signing. Windows itself (SmartScreen, Defender, Group Policy) does not look at it. A code-signing certificate from a public CA is still needed for customers; this chain protects the update path of machines that already run Ghost IT.

## One-time setup (on a machine that is NOT the platform VM)
```
python3 scripts/release/sign_release.py keygen --key-out release.key --anchor-out release-anchor.json
```
- `release.key` is the secret: owner-only file. Keep it sealed like the command keys, and use a **different** key from the command-signing key. Never copy it to an endpoint or into the repository.
- `release-anchor.json` is public. Put it on each endpoint as `C:\ProgramData\GhostIT\release-anchor.json` (make the folder admin-only as for the other files there).

## Each release
1. Build the programs (the VM build, as before) and note their hashes.
2. `python3 scripts/release/sign_release.py sign --key release.key --serial N --version X.Y.Z --out-dir rel --days 365 GhostITAgent.exe ghostit-winsidecar.exe` (N is one higher than the last release; the tool never reuses an output file).
3. `sign_release.py show --manifest rel/release-manifest.json` and compare the hashes with the build machine's `sha256sum`.
4. Copy the files plus `release-manifest.json` and `release-manifest.sig.json` to the endpoint (the existing `python3 -m http.server` way works).
5. On the endpoint (elevated):
   `powershell -ExecutionPolicy Bypass -File $HOME\ghost_new\update_agent.ps1 -NewExe $HOME\ghost_new\ghostit-winsidecar.exe -Manifest $HOME\ghost_new\release-manifest.json -Bundle $HOME\ghost_new\release-manifest.sig.json -Name ghostit-winsidecar`
   The script prints `signed release verified: OK serial=... version=... files=1`, swaps the program, waits 30 s, rolls back if it is not running, and then records the serial in `C:\ProgramData\GhostIT\release_serial.txt`.

Once `release-anchor.json` exists on a machine, the script refuses an update without a signed manifest unless you add `-AllowUnsigned`.

## What needs a first-time step on each endpoint
- `ghostit-pki.exe` must be in `C:\ProgramData\GhostIT\bin` (it already is on a machine set up for certificate renewal). Build it on the VM with `cargo build --release --target x86_64-pc-windows-gnu --features pki --bin ghostit-pki` in `agent/control`.
- The anchor file above.

## What is proven and what is not
- Proven by tests: the Python signer and the Rust verifier agree (`agent/control` `cargo test --lib release`); a changed file, an unlisted file, an edited manifest, a different signer, a downgrade to Ed25519 only, an expired manifest and an older serial are all refused. The command line tool was run on Linux against a real signed release, with the tampered-file and rollback cases refused.
- Not yet proven: the PowerShell part (`update_agent.ps1 -Manifest`) has not been run on Windows, and the Windows build of `ghostit-pki` with this subcommand has not been made. Do the first signed update on the lab PC, with the previous binary kept as `.exe.prev`, before relying on it.
- Not covered: the installer (first-time installation of a new endpoint) and enrolment. They still follow the manual steps used for `win-test-01`; an installer script should be written and tested on a clean Windows machine, not blind.
