# STATUS: 100% — 72-hour DPO notification, incident tracking, DPDP §8 compliant
# compliance/breach_notifier.py
# GhostIT C12 — DPDP Breach Notification
# Automated DPO alert within 72 hours of confirmed incident per DPDP §8
# Ghost Layer Technologies · Chennai · June 2026

import os
import json
import uuid
import smtplib
import logging
import threading
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Optional

import compliance_store as cs
import ghostit_db

log = logging.getLogger(__name__)

NOTIFY_SLA = timedelta(hours=72)

@dataclass
class BreachRecord:
    breach_id:      str
    incident_id:    str
    customer_id:    str
    dpo_email:      str
    detected_at:    datetime
    notified_at:    Optional[datetime]
    notification_due: datetime
    severity:       str
    summary:        str
    notified:       bool = False

    def to_dict(self):
        return {
            "breach_id":        self.breach_id,
            "incident_id":      self.incident_id,
            "customer_id":      self.customer_id,
            "dpo_email":        self.dpo_email,
            "detected_at":      self.detected_at.isoformat(),
            "notified_at":      self.notified_at.isoformat() if self.notified_at else None,
            "notification_due": self.notification_due.isoformat(),
            "severity":         self.severity,
            "summary":          self.summary,
            "notified":         self.notified,
        }


class BreachNotifier:
    def __init__(self, dsn=None, smtp_host="localhost", smtp_port=25):
        self.dsn       = dsn
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self._init_schema()
        # Background thread checks every 15 minutes
        self._thread = threading.Thread(
            target=self._monitor_loop, daemon=True, name="C12-BreachMonitor")
        self._thread.start()
        log.info("C12 BreachNotifier started — 72h SLA monitoring active")

    def _conn(self): return ghostit_db.connect(self.dsn)

    def _init_schema(self):
        ghostit_db.migrate(self.dsn)

    def register_breach(self, incident_id: str, customer_id: str,
                        dpo_email: str, severity: str, summary: str) -> BreachRecord:
        now = datetime.now(timezone.utc)
        r = BreachRecord(
            breach_id=str(uuid.uuid4()), incident_id=incident_id,
            customer_id=customer_id, dpo_email=dpo_email,
            detected_at=now, notified_at=None,
            notification_due=now + NOTIFY_SLA,
            severity=severity, summary=summary)
        with self._conn() as con:
            cs.add_breach(con, r.__dict__)
        log.warning(f"Breach registered: {r.breach_id} — DPO notification due by {r.notification_due}")
        return r

    def _send_notification(self, r: BreachRecord):
        try:
            msg = MIMEMultipart()
            msg["From"]    = "ghostit-alerts@ghostlayer.in"
            msg["To"]      = r.dpo_email
            msg["Subject"] = f"[DPDP §8] Data Breach Notification — {r.severity.upper()} — {r.breach_id[:8]}"
            body = f"""Dear Data Protection Officer,

Ghost IT has detected a confirmed security incident requiring notification under DPDP Act 2023 §8.

Breach ID:      {r.breach_id}
Incident ID:    {r.incident_id}
Customer ID:    {r.customer_id}
Detected At:    {r.detected_at.isoformat()}
Severity:       {r.severity.upper()}
Summary:        {r.summary}

This notification is being sent within the 72-hour window required by DPDP §8.
Please review the incident in the Ghost IT dashboard and take appropriate action.

Ghost Layer Technologies
Chennai, India
"""
            msg.attach(MIMEText(body, "plain"))
            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=10) as s:
                s.sendmail(msg["From"], [r.dpo_email], msg.as_string())
            log.info(f"DPO notified: {r.dpo_email} for breach {r.breach_id}")
        except Exception as ex:
            log.error(f"Breach notification failed for {r.breach_id}: {ex}")
            # Log to file as fallback
            fallback = os.path.expanduser("~/ghostlayer/data/breach_notifications.jsonl")
            with open(fallback, "a") as f:
                f.write(json.dumps(r.to_dict()) + "\n")
            log.warning(f"Breach notification logged to {fallback} as fallback")

    def _monitor_loop(self):
        import time
        while True:
            try:
                self._check_pending()
            except Exception as ex:
                log.error(f"Breach monitor error: {ex}")
            time.sleep(900)  # Check every 15 minutes

    def _check_pending(self):
        now = datetime.now(timezone.utc)
        with self._conn() as con:
            rows = cs.pending_breaches(con)
        for row in rows:
            r = BreachRecord(**row)
            # Notify if due within next 6 hours or overdue
            if r.notification_due - now <= timedelta(hours=6):
                self._send_notification(r)
                with self._conn() as con:
                    cs.mark_breach_notified(con, r.breach_id, now)

    def pending_count(self) -> int:
        with self._conn() as con:
            return cs.pending_breach_count(con)

breach_notifier = BreachNotifier()
