import logging
import os
import runpy
import sys
import threading
import time
import traceback
from logging.handlers import RotatingFileHandler
from pathlib import Path

BASE = Path("/home/container")

# Make pip --prefix .local packages importable inside template servers.
for sp in sorted(BASE.glob(".local/lib/python*/site-packages")):
    if str(sp) not in sys.path:
        sys.path.insert(0, str(sp))

os.environ["MAX_WORKERS"] = "480"   # pids.max 512, keep ~28 spare threads
os.environ.setdefault("FAST_MODE", "1")
os.environ.setdefault("TOP_SHOW", "5")

BOOT_LOG = BASE / "boot.log"
BOT_LOG = BASE / "bot.log"

try:
    handler = RotatingFileHandler(BOT_LOG, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.addHandler(handler)
except Exception:
    pass


def log(msg):
    try:
        with BOOT_LOG.open("a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except Exception:
        pass


def heartbeat():
    while True:
        try:
            (BASE / "heartbeat.txt").write_text(str(int(time.time())), encoding="utf-8")
        except Exception:
            pass
        time.sleep(20)


log("launcher start python=%s" % sys.version.split()[0])
threading.Thread(target=heartbeat, daemon=True).start()

sys.argv = ["proxy_hub.py", "--bot"]
try:
    runpy.run_path(str(BASE / "proxy_hub.py"), run_name="__main__")
except SystemExit as e:
    log("SystemExit: %r" % (e.code,))
    raise
except BaseException:
    log("CRASH:\n" + traceback.format_exc())
    raise
