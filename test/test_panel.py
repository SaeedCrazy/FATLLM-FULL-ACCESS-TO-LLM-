"""The web panel in a real browser (Playwright + Chromium): every screen at 390px in both themes, on a
computer and with a read-only key. Skipped where Playwright is not installed.

    python3 -m unittest test.test_panel -v          (SHOTS=/some/folder keeps screenshots)
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_robust as robust  # noqa: E402
from test_agent import AGENT, TOKEN, wait_until  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def has_browser():
    try:
        return subprocess.run(["node", "-e", "require('playwright')"], stderr=subprocess.DEVNULL).returncode == 0
    except OSError:
        return False


@unittest.skipUnless(has_browser(), "needs node and Playwright")
class PanelTest(unittest.TestCase):
    setUp, tearDown = robust.NodeTroubleTest.setUp, robust.NodeTroubleTest.tearDown
    start, start_hub, join = (getattr(robust.NodeTroubleTest, n) for n in ("start", "start_hub", "join"))

    def add_node(self, name, version=None):
        self.join(name)
        app = os.path.join(self.tmp, "app-" + name)
        os.makedirs(app)
        with open(AGENT, encoding="utf-8") as f:
            text = f.read()
        if version:
            text = re.sub(r"(?m)^VERSION = .*$", 'VERSION = "%s"' % version, text)
        with open(os.path.join(app, "agent.py"), "w", encoding="utf-8") as f:
            f.write(text)
        self.start(dict(self.node_env, FATLLM_NAME=name, FATLLM_STATE_DIR=os.path.join(self.tmp, "state-" + name),
                        FATLLM_CONF=os.path.join(app, "conf"), FATLLM_LOG_DIR=os.path.join(self.tmp, "log-" + name),
                        _AGENT=os.path.join(app, "agent.py")))

    def test_the_whole_panel(self):
        fake = os.path.join(self.tmp, "bin")
        os.makedirs(fake)
        files = tempfile.mkdtemp()          # not next to the keys: a read-only key may not look there
        self.addCleanup(shutil.rmtree, files, ignore_errors=True)
        with open(os.path.join(fake, "fatllm"), "w") as f:      # stands in for the owner's command
            f.write("#!/bin/bash\necho \"pretend $1\"; sleep 2; echo done\n")
        os.chmod(os.path.join(fake, "fatllm"), 0o755)
        self.start_hub(PATH=fake + ":" + os.environ["PATH"], FATLLM_RAW="file:///nowhere", FATLLM_NAME="main")
        self.add_node("iran")
        self.add_node("old-one", "2.0.0")
        self.c.json("/admin/servers", {"name": "waiting"})

        def online():
            _, r = self.c.json("/servers?json=1", method="GET")
            return sum(bool(s["online"]) for s in r["servers"]) == 3
        self.assertTrue(wait_until(online, 20))
        _, r = self.c.json("/admin/keys", {"name": "looker", "ro": True})
        env = dict(os.environ, KEY=self.c.base, DIR=files, NO_PROXY="127.0.0.1",
                   ROKEY=self.c.base.replace(TOKEN, r["key"].rsplit("/", 1)[1]))
        p = subprocess.run(["node", os.path.join(HERE, "panel_check.js")], env=env, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=160)
        self.assertEqual(p.returncode, 0, "\n" + p.stdout.decode())


if __name__ == "__main__":
    unittest.main()
