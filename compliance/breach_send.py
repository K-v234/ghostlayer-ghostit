# compliance/breach_send.py
# One pass: email every pending breach record to its DPO, if GHOST_BREACH_SEND=1. Run it from a timer (scripts/systemd/ghostit-breach-send.*)
# or by hand:  python -m compliance.breach_send
# With the switch off it only reports how many are waiting, so the pending list stays visible without anything leaving the platform.
# A failed delivery leaves the record pending and is retried on the next pass; a copy goes to the fallback file (breach_notifier.py).
import logging
import os
import sys

log = logging.getLogger(__name__)


def main(env=None, notifier_factory=None):
    env = os.environ if env is None else env
    if notifier_factory is None:
        from compliance.breach_notifier import BreachNotifier

        def notifier_factory():
            return BreachNotifier(monitor=False)
    n = notifier_factory()
    waiting = n.pending_count()
    if str(env.get("GHOST_BREACH_SEND", "0")).strip() != "1":
        print("breach sending is OFF (GHOST_BREACH_SEND is not 1); %d pending, nothing sent" % waiting)
        return 0
    n._check_pending()
    left = n.pending_count()
    print("breach sending: %d were pending, %d still pending" % (waiting, left))
    return 1 if left else 0   # non-zero leaves the systemd unit "failed" so it shows up in monitoring


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    sys.exit(main())
