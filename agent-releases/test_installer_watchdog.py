"""install.sh carries a copy of agent_watchdog.py (AG-05). They must not drift; and the install snippet must produce a unit and the script.
python3 agent-releases/test_installer_watchdog.py   (from the repo root)"""
import os, re, subprocess, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
inst = open(os.path.join(ROOT, "agent-releases", "install.sh")).read()
m = re.search(r"<<'WATCHDOG_EOF'\n(.*?)WATCHDOG_EOF\n", inst, re.S)
assert m, "watchdog block not found in install.sh"
assert m.group(1) == open(os.path.join(ROOT, "agent_watchdog.py")).read(), \
    "install.sh's copy of agent_watchdog.py differs from the file; copy the file between the WATCHDOG_EOF markers"

# run just the install snippet in staging mode
start = inst.index("# AG-05: independent self-watch.")
end = inst.index("\nif [ -n \"$R\" ]; then\n  log \"staging install finished")
snippet = inst[start:end]
d = tempfile.mkdtemp()
script = f'''set -euo pipefail
R={d}; APP=/opt/ghostit; WATCH_UNIT=/etc/systemd/system/ghostit-agent-watch.service
log() {{ echo "==> $*"; }}; warn() {{ echo "WARN $*" >&2; }}
mkdir -p "$R$APP" "$R/etc/systemd/system"
export GHOSTIT_TELEGRAM_BOT_TOKEN=tok GHOSTIT_TELEGRAM_CHAT_ID=42
{snippet}
'''
r = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
assert r.returncode == 0, r.stderr
unit = open(d + "/etc/systemd/system/ghostit-agent-watch.service").read()
assert "ExecStart=/usr/bin/env python3 /opt/ghostit/agent_watchdog.py" in unit, unit
assert "Environment=GHOSTIT_TELEGRAM_CHAT_ID=42" in unit and "After=ghostit-agent.service" in unit and "Restart=always" in unit
assert "Environment=PYTHONUNBUFFERED=1" in unit
assert oct(os.stat(d + "/etc/systemd/system/ghostit-agent-watch.service").st_mode)[-3:] == "600"
assert open(d + "/opt/ghostit/agent_watchdog.py").read() == open(os.path.join(ROOT, "agent_watchdog.py")).read()
subprocess.run(["python3", "-m", "py_compile", d + "/opt/ghostit/agent_watchdog.py"], check=True)
print("ALL PASSED")
