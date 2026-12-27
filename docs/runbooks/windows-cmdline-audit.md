# Windows command-line auditing (needed for exact command lines)

Why: the Windows agent reads a program's command line from its memory. Programs that exit in milliseconds (vssadmin, many LOLBins) are gone before that read, so their command line stays empty. Security event 4688 carries it, and the agent uses it (LC-05, PR #188), but only when process-creation auditing and "include command line" are both on. Without them the agent still works; those short programs just have no arguments (the lab measured vssadmin 0 of 5 without, 5 of 5 with).

How: `scripts/windows/cmdline_audit.ps1` in an elevated PowerShell. No switch = report only. `-Enable` turns on what is off and leaves anything already on untouched. `-Undo` turns off only what a previous `-Enable` of this script turned on (marker in HKLM\SOFTWARE\GhostLayer\GhostIT), so a customer's own auditing is never switched off by us.

Check before enabling for a customer: (1) command lines can hold passwords and tokens (the agent cuts arguments at 55 bytes; secret redaction on Windows is not verified); get the customer's privacy position; (2) event 4688 adds volume: check Security log size and retention (this script changes neither); (3) the status check reads English wording from auditpol, so on a non-English Windows it can report "off" wrongly: check by hand there; (4) a domain Group Policy that sets the same values wins over a local change.

Status: written 27 Dec, NOT yet run. Needs a parse check and a report-only run on the Windows lab PC (it already has both settings on, set by hand on 26 Dec, so it should report ON/ON and "Set by Ghost IT earlier: no"). Not part of any installer yet; the Windows agent has no installer in this repository.
