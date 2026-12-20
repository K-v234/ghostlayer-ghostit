# Privacy notice for monitored devices (DRAFT template)

**Status: draft for legal review. Not legal advice. Not a compliance claim.** Text in [square brackets] must be filled in or confirmed before use.
The customer organisation uses this as the starting point for the notice it gives to the people whose devices run the Ghost IT agent.

## Who is responsible
[Customer organisation, address] decides why and how the monitoring is done (the data fiduciary under the Digital Personal Data Protection Act, 2023).
Ghost Layer Technologies, Chennai, processes the data on the customer's instructions (the data processor). See the data processing terms.

## What the agent records
From each monitored Linux device: programs that start and stop (program path and command-line arguments), file activity on watched paths (file paths),
network connections (destination address and port), user and group ids, device name and identifier, and timestamps.
File paths, command-line arguments and addresses can contain personal data (for example a user name in a path). The product flags likely personal data in file paths with a simple
pattern check; this is a heuristic, not a guarantee.
[CONFIRM before publishing any "does not collect" statement: file contents, keystrokes, screen, e-mail, browsing history. Check the agent code first; none is listed here as not collected.]

## Why
To detect and respond to security threats on the device, to keep a record of what happened, and to prove that a response was approved and carried out.

## Legal ground
[Decide with counsel: legitimate use for security, employment purposes, or consent. Record the choice.]

## Who can see it
[Customer's] authorised administrators and approvers. Ghost Layer staff see customer data only when the customer asks for support [CONFIRM and describe the access process].
Isolating a device needs two named people: one who requests and a different one who approves; each action is recorded.

## Where it is kept and for how long
Stored in [deployment location, country]. Raw events 90 days, alerts 365 days; response and incident records 365 days by default; the login and administrator audit log is kept until
a deliberate, audited removal; data-protection records (consent, erasure, breach) are kept. Details: docs/DATA_RETENTION.md. [Confirm the periods the customer wants.]

## Your rights
To ask what is held about you, to have it corrected, and to have it erased where the law allows. Requests go to [contact]. The platform has an erasure procedure for a tenant or a person's records
across the event store, the archive and the databases; it was tested on test tenants only. [State the response time agreed with counsel.]
Complaints: [grievance officer name and contact]. [Data Protection Board route, as advised.]

## Security
Devices and servers authenticate with certificates; traffic is encrypted; each customer's data is separated by tenant; administrator actions are logged and the log cannot be edited.
These were tested on Ghost Layer's own deployment; there has been no independent audit yet. [Do not add certification claims until they exist.]

## Changes
[Date, version, how people are told.]
