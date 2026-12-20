# Data processing terms (DRAFT)

**Status: draft for legal review. Not legal advice.** [Square brackets] are open points. Based on what the platform does today; nothing here promises more than has been tested.

## 1. Parties and roles
Customer: [name, address], data fiduciary. Ghost Layer Technologies: [registered entity, address], data processor. The processor acts only on the customer's documented instructions.

## 2. What is processed
Security telemetry from the customer's monitored devices: program starts and stops with paths and command-line arguments, file activity paths, network destination addresses and ports,
user and group ids, device identifiers, timestamps; alerts, incidents, response proposals, approvals and outcomes; administrator accounts and their audit log.
Data subjects: the customer's employees and other users of monitored devices; the customer's administrators. [Confirm no children's data is expected.]

## 3. Purpose and duration
Security monitoring, detection, response and record-keeping for the customer. For the term of the service plus [period].

## 4. Retention and return
Defaults are in docs/DATA_RETENTION.md (events 90 days, alerts 365 days, most records 365 days; audit and data-protection records kept). The customer can ask for erasure of its tenant data;
the erasure procedure covers the event store, the archive, the object store and the database records it lists. [Define: export format at the end of the term, deletion deadline, treatment of backups (only PostgreSQL is backed up, every 6 hours, 7 days kept on the same machine; nothing else is backed up and there is no automatic off-host copy).]

## 5. Security measures (as tested on Ghost Layer's own deployment)
Mutual-TLS with certificate-based identity for devices and the control channel; encrypted message bus with per-service accounts and access rules; tenant separation tested with two tenants;
signed, replay-protected response commands; two-person approval before a device is isolated; append-only audit log; the deception (decoy) services cannot write to the shared alert topic directly;
images scanned for known vulnerabilities (our own images clean on 20 Dec 2026; some upstream images have open findings, see the tracker).
Not yet in place: independent penetration test, independent audit or certification, automatic off-host backups, a backup of the event store, archive and object store (PostgreSQL backups with a tested restore do exist), a second production-like environment. [Say so in the contract or remove the clause.]

## 6. Sub-processors and location
[List any hosting or other providers; today the platform runs on the operator's own infrastructure. Data location: [country].] The processor tells the customer before adding a sub-processor.

## 7. Personal data breach
The platform keeps breach records. [Notice period to the customer and to the Board, as advised by counsel.] The processor helps the customer meet its own duties.

## 8. Requests from data subjects
The processor passes requests to the customer within [period] and helps with access, correction and erasure.

## 9. Audit
The customer may review the audit log of its tenant and [audit rights, frequency, notice].

## 10. Staff
Staff with access are bound by confidentiality. [Describe access control and logging of staff access to customer data; confirm what exists.]
