"""Runs the real install.sh, with every system path moved into a temporary folder and a stand-in
systemctl that starts the units as plain background processes. Catches what the agent tests
cannot see: a fresh server (no settings file yet), a re-run, and an upgrade from version 1.

    python3 -m unittest discover -s test -v
"""
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import unittest
import urllib.request
import ssl

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FAKE_SYSTEMCTL = r'''#!/bin/bash
# stand-in for systemctl: runs ExecStart of a unit in the background, tracks it by pid file
RUN="@RUN@"; UNITS="@UNITS@"
q=0; now=0; args=()
for a in "$@"; do case "$a" in --quiet|-q) q=1 ;; --now) now=1 ;; --no-pager) ;; *) args+=("$a") ;; esac; done
cmd="${args[0]:-}"; units=("${args[@]:1}")
alive() { [ -f "$RUN/$1.pid" ] && kill -0 "$(cat "$RUN/$1.pid")" 2>/dev/null; }
start() { local f="$UNITS/$1.service"; [ -f "$f" ] || return 1; alive "$1" && return 0
  local envf exe; envf="$(sed -n 's/^EnvironmentFile=//p' "$f")"; exe="$(sed -n 's/^ExecStart=//p' "$f")"
  ( if [ -n "$envf" ]; then set -a; . "$envf"; set +a; fi; exec $exe ) >>"$RUN/$1.log" 2>&1 9>&- & echo $! > "$RUN/$1.pid"; }
stop() { if alive "$1"; then kill "$(cat "$RUN/$1.pid")"; sleep 0.3; fi; rm -f "$RUN/$1.pid"; }
case "$cmd" in
  is-active) for u in "${units[@]}"; do if alive "${u%.service}"; then [ $q = 1 ] || echo active; else [ $q = 1 ] || echo inactive; exit 3; fi; done ;;
  start) for u in "${units[@]}"; do start "${u%.service}"; done ;;
  restart) for u in "${units[@]}"; do stop "${u%.service}"; start "${u%.service}" || exit 5; done ;;
  stop) for u in "${units[@]}"; do stop "${u%.service}"; done ;;
  enable) if [ $now = 1 ]; then for u in "${units[@]}"; do start "${u%.service}"; done; fi ;;
  disable) if [ $now = 1 ]; then for u in "${units[@]}"; do stop "${u%.service}"; done; fi ;;
esac
exit 0
'''


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@unittest.skipUnless(shutil.which("openssl") and shutil.which("curl"), "needs openssl and curl")
class InstallTest(unittest.TestCase):
    def setUp(self):
        self.sb = tempfile.mkdtemp()
        for d in ("bin", "run", "etc/systemd/system", "usr/local/bin", "usr/bin", "systemd-run"):
            os.makedirs(os.path.join(self.sb, d))
        with open(os.path.join(ROOT, "install.sh")) as f:
            script = f.read()
        sb = self.sb
        for path in ("/opt/fatllm", "/etc/fatllm", "/var/lib/fatllm", "/var/log/fatllm", "/etc/systemd/system",
                     "/usr/local/bin/fatllm", "/usr/bin/fatllm", "/etc/caddy"):
            script = script.replace(path, sb + path)
        script = script.replace("/run/systemd/system", sb + "/systemd-run")
        # this machine stands in for the server: its "public" address is 127.0.0.1, and it is root
        for real, here in (('IP="$(public_ip || true)"', 'IP="${IP_ARG:-127.0.0.1}"'),
                           ('{ [ -z "$IP" ] || is_private "$IP"; }; then', '[ -z "$IP" ]; then'),
                           ('if [ "$(id -u)" != 0 ]; then', "if false; then")):
            self.assertIn(real, script)
            script = script.replace(real, here)
        line = "\n%s/usr/local/bin/fatllm key\n" % sb
        self.assertIn(line, script)
        script = script.replace(line, '\nFATLLM_CONF="$CONF" FATLLM_APP="$APP"' + " " + line[1:])
        left = re.findall(r"(?<!%s)(?:/opt/fatllm|/etc/fatllm|/var/lib/fatllm|/var/log/fatllm|/etc/systemd/system|"
                          r"/usr/local/bin/fatllm|/usr/bin/fatllm|/run/systemd/system|/etc/caddy)" % re.escape(sb), script)
        self.assertEqual(left, [], "the installer copy still names a system path")
        self.installer = os.path.join(sb, "install.sh")
        with open(self.installer, "w") as f:
            f.write(script)
        fake = os.path.join(sb, "bin", "systemctl")
        with open(fake, "w") as f:
            f.write(FAKE_SYSTEMCTL.replace("@RUN@", sb + "/run").replace("@UNITS@", sb + "/etc/systemd/system"))
        os.chmod(fake, 0o755)
        with open(os.path.join(sb, "bin", "journalctl"), "w") as f:
            f.write("#!/bin/sh\ntail -n 20 %s/run/fatllm.log\n" % sb)
        os.chmod(os.path.join(sb, "bin", "journalctl"), 0o755)
        self.env = dict(os.environ, PATH=sb + "/bin:" + os.environ["PATH"], FATLLM_RAW="file://" + ROOT,
                        NO_PROXY="127.0.0.1,localhost", no_proxy="127.0.0.1,localhost", TERM="dumb",
                        FATLLM_LOCK=sb + "/lock")
        self.conf = os.path.join(sb, "etc/fatllm/fatllm.env")

    def tearDown(self):
        subprocess.run([os.path.join(self.sb, "bin", "systemctl"), "stop", "fatllm", "fatllm-caddy"], env=self.env)
        shutil.rmtree(self.sb, ignore_errors=True)

    def install(self, *args):
        p = subprocess.run(["bash", self.installer] + list(args), env=self.env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=240)
        return p.returncode, p.stdout.decode()

    def key_works(self, url):
        ctx = ssl._create_unverified_context()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
        try:
            with opener.open(url + "/info", timeout=10) as r:
                return r.status == 200 and "hostname" in json.loads(r.read())
        except Exception:
            return False

    def key_line(self, out):
        m = re.search(r"FATLLM key: (https://\S+/fat_[A-Za-z0-9_-]+)", out)
        self.assertTrue(m, out)
        return m.group(1)

    def test_fresh_then_rerun(self):
        port = free_port()
        rc, out = self.install("--port", str(port))
        self.assertEqual(rc, 0, out)
        self.assertIn("New key made", out)
        key = self.key_line(out)
        self.assertTrue(key.startswith("https://127.0.0.1:%d/" % port))
        self.assertTrue(self.key_works(key))
        self.assertEqual(oct(os.stat(self.conf).st_mode & 0o777), "0o600")
        rc, out = self.install()                      # running it again is an update
        self.assertEqual(rc, 0, out)
        self.assertIn("Keys kept", out)
        self.assertIn("Kept the certificate", out)
        self.assertEqual(self.key_line(out), key)
        self.assertTrue(self.key_works(key))

    def cli(self, *args, **kw):
        p = subprocess.run([self.sb + "/usr/local/bin/fatllm"] + list(args), env=dict(
            self.env, FATLLM_CONF=self.conf, FATLLM_APP=self.sb + "/opt/fatllm", FATLLM_RAW="file:///nowhere"),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120, **kw)
        return p.returncode, p.stdout.decode()

    def settings(self):
        with open(self.conf) as f:
            return dict(ln.rstrip("\n").split("=", 1) for ln in f if "=" in ln and not ln.startswith("#"))

    def test_a_version_that_does_not_start_is_undone(self):
        rc, out = self.install("--port", str(free_port()))
        self.assertEqual(rc, 0, out)
        key, before = self.key_line(out), self.settings()
        # the next version passes every check before it is installed, and then does not start
        bad = os.path.join(self.sb, "bad")
        shutil.copytree(ROOT, bad, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        path = os.path.join(bad, "server", "agent.py")
        with open(path) as f:
            text = f.read()
        with open(path, "w") as f:
            f.write(re.sub(r'(?m)^VERSION = .*$', 'VERSION = "9.9.9"', text).replace(
                "def hub_main():\n", "def hub_main():\n    sys.exit('a bug')\n"))
        with open(self.installer) as f:
            quick = f.read().replace("seq 1 30", "seq 1 4")
        with open(self.installer, "w") as f:
            f.write(quick)
        self.env["FATLLM_RAW"] = "file://" + bad
        rc, out = self.install()
        self.assertNotEqual(rc, 0)
        self.assertIn("Going back to version", out)
        self.assertIn("a bug", out)                 # its last words
        self.assertTrue(self.key_works(key))
        self.assertEqual(self.settings(), before)
        self.assertNotIn("9.9.9", self.cli("version")[1])
        # and one that does not even run is refused before anything changes
        with open(path, "w") as f:
            f.write("raise SystemExit('broken')\n")
        rc, out = self.install()
        self.assertNotEqual(rc, 0)
        self.assertIn("does not run here", out)
        self.assertTrue(self.key_works(key))

    def test_port_in_the_firewall_follows_the_hub(self):
        fake, rules = os.path.join(self.sb, "bin", "ufw"), os.path.join(self.sb, "ufw.rules")
        with open(fake, "w") as f:
            f.write("""#!/bin/bash
touch %s
case "$1" in status) echo "Status: active"; echo; cat %s ;;
allow) echo "$2  ALLOW  Anywhere" >> %s ;; delete) sed -i "\\#^$3 #d" %s ;; esac
""" % ((rules,) * 4))
        os.chmod(fake, 0o755)
        with open(rules, "w") as f:
            f.write("22/tcp  ALLOW  Anywhere\n")
        a, b = free_port(), free_port()
        rc, out = self.install("--port", str(a))
        self.assertEqual(rc, 0, out)
        self.assertIn("Firewall (ufw): port %d open" % a, out)
        rc, out = self.install("--port", str(b))
        self.assertEqual(rc, 0, out)
        with open(rules) as f:
            self.assertEqual(f.read(), "22/tcp  ALLOW  Anywhere\n%d/tcp  ALLOW  Anywhere\n" % b)
        self.assertEqual(self.settings()["FATLLM_OPEN_PORTS"], str(b))

    def test_settings_change_without_a_download(self):
        rc, out = self.install("--port", str(free_port()))
        self.assertEqual(rc, 0, out)
        key = self.key_line(out)
        port = free_port()
        rc, out = self.cli("port", str(port))           # FATLLM_RAW leads nowhere here
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.settings()["FATLLM_PORT"], str(port))
        self.assertTrue(self.key_works(re.sub(r":\d+/", ":%d/" % port, key)))
        rc, out = self.cli("update")
        self.assertNotEqual(rc, 0)
        self.assertIn("download failed", out)
        self.assertTrue(self.key_works(re.sub(r":\d+/", ":%d/" % port, key)))

    def test_what_the_owner_chose_is_kept(self):
        rc, out = self.install("--port", str(free_port()), "--ip", "127.0.0.1")
        self.assertEqual(rc, 0, out)
        first = self.settings()
        rc, out = self.install("--port", "random")
        self.assertEqual(rc, 0, out)
        now = self.settings()
        self.assertEqual(now["FATLLM_IP"], "127.0.0.1")
        self.assertNotIn(now["FATLLM_PORT"], (first["FATLLM_PORT"], "9001"))
        rc, out = self.install("--port", "random")               # again: another one again
        self.assertEqual(rc, 0, out)
        self.assertNotEqual(self.settings()["FATLLM_PORT"], now["FATLLM_PORT"])
        rc, out = self.install("--ip", "127.0.0.2")              # a new address wins over the old one
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.settings()["FATLLM_HOST"], "127.0.0.2")
        rc, out = self.install("--ip", "auto")
        self.assertEqual(rc, 0, out)
        self.assertEqual((self.settings()["FATLLM_IP"], self.settings()["FATLLM_HOST"]), ("", "127.0.0.1"))

    def test_a_domain_that_does_not_work_leaves_a_working_hub(self):
        fake = os.path.join(self.sb, "bin", "caddy")              # starts, but never gets a certificate
        with open(fake, "w") as f:
            f.write("#!/bin/sh\ncase \"$1\" in run) exec sleep 60 ;; esac\nexit 0\n")
        os.chmod(fake, 0o755)
        self.env["FATLLM_CERT_TRIES"] = "1"
        port = str(free_port())
        rc, out = self.install("--port", port, "--domain", "ai.example.test")
        self.assertEqual(rc, 0, out)
        self.assertIn("The certificate for ai.example.test did not work", out)
        self.assertEqual(self.settings()["FATLLM_MODE"], "direct")
        self.assertTrue(self.key_works(self.key_line(out)))
        # a hub that has a working certificate stays exactly as it is
        with open(self.conf) as f:
            text = f.read()
        with open(self.conf, "w") as f:
            f.write(text.replace("FATLLM_MODE=direct", "FATLLM_MODE=cert"))
        before = self.settings()
        rc, out = self.install("--domain", "other.example.test")
        self.assertNotEqual(rc, 0)
        self.assertIn("the old address stays", out)
        self.assertEqual(self.settings(), before)
        self.assertTrue(self.key_works("https://127.0.0.1:%s/%s" % (port, self.key_line(self.cli("key")[1]).rsplit("/", 1)[1])))

    def test_nothing_to_download_and_no_curl(self):
        self.env["FATLLM_RAW"] = "file:///nowhere"
        rc, out = self.install()
        self.assertNotEqual(rc, 0)
        self.assertIn("download failed", out)
        self.assertFalse(os.path.exists(self.conf))
        # a server without curl: the package manager is asked before the first download
        tools = os.path.join(self.sb, "tools")
        os.makedirs(tools)
        for d in ("/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"):
            for name in os.listdir(d) if os.path.isdir(d) else ():
                if name != "curl" and not os.path.lexists(os.path.join(tools, name)):
                    os.symlink(os.path.join(d, name), os.path.join(tools, name))
        apt = os.path.join(self.sb, "bin", "apt-get")
        with open(apt, "w") as f:
            f.write("#!/bin/bash\necho \"$*\" >> %s/apt.log\n[ \"$1\" != install ] || ln -sf %s %s/curl\n"
                    % (self.sb, shutil.which("curl"), tools))
        os.chmod(apt, 0o755)
        self.env.update(PATH=self.sb + "/bin:" + tools, FATLLM_RAW="file://" + ROOT)
        rc, out = self.install("--port", str(free_port()))
        self.assertEqual(rc, 0, out)
        self.assertIn("Installed: curl", out)
        self.assertTrue(self.key_works(self.key_line(out)))

    def test_backup_and_restore(self):
        rc, out = self.install("--port", str(free_port()))
        self.assertEqual(rc, 0, out)
        key = self.key_line(out)
        saved = os.path.join(self.sb, "b.tar.gz")
        rc, out = self.cli("backup", saved)
        self.assertEqual(rc, 0, out)
        self.assertEqual(oct(os.stat(saved).st_mode & 0o777), "0o600")
        self.assertEqual(self.cli("rotate")[0], 0)
        self.assertFalse(self.key_works(key))
        os.makedirs(self.sb + "/root")
        script = self.sb + "/usr/local/bin/fatllm"          # it saves the present state in /root first
        with open(script) as f:
            text = f.read()
        with open(script, "w") as f:
            f.write(text.replace("/root/fatllm-backup", self.sb + "/root/fatllm-backup"))
        rc, out = self.cli("restore", saved, "-y")
        self.assertEqual(rc, 0, out)
        self.assertTrue(self.key_works(key))
        self.assertEqual(len(os.listdir(self.sb + "/root")), 1)
        with open(saved, "w") as f:
            f.write("not a backup")
        rc, out = self.cli("restore", saved, "-y")
        self.assertNotEqual(rc, 0)
        self.assertIn("not a FATLLM backup", out)
        self.assertTrue(self.key_works(key))

    def test_doctor(self):
        rc, out = self.install("--port", str(free_port()))
        self.assertEqual(rc, 0, out)
        rc, out = self.cli("doctor")
        self.assertIn("CHECK-UP", out)
        self.assertIn("answers on port", out)
        self.assertRegex(out, r"certificate +valid for 36\d\d more days")
        subprocess.run([self.sb + "/bin/systemctl", "stop", "fatllm"], env=self.env)      # it crashed
        rc, out = self.cli("doctor")
        self.assertIn("had stopped; started again", out)

    def test_options(self):
        rc, out = self.install("--help")
        self.assertEqual(rc, 0)
        self.assertIn("--no-name", out)
        self.assertNotIn("set -euo", out)
        for args, why in ((["--port"], "needs a value"), (["--port", "70000"], "1-65535"), (["--ip", "x"], "IPv4"),
                          (["--domain", "a b"], "needs a name"), (["--nonsense"], "unknown option")):
            rc, out = self.install(*args)
            self.assertNotEqual(rc, 0)
            self.assertIn(why, out)

    def hamrah_caddy(self, validate_rc=0):
        """An existing Caddy laid out like Hamrah's: its Caddyfile imports a folder of site files."""
        cdir = os.path.join(self.sb, "etc", "caddy")
        os.makedirs(os.path.join(cdir, "hamrah.d"))
        with open(os.path.join(cdir, "Caddyfile"), "w") as f:
            f.write("# Hamrah: written by `hamrah apply`\nimport %s/hamrah.d/*.caddy\nexample.test {\n\trespond hi\n}\n" % cdir)
        fake = os.path.join(self.sb, "bin", "caddy")   # validate / reload / version, nothing else
        with open(fake, "w") as f:
            f.write("#!/bin/sh\ncase \"$1\" in validate) exit %d ;; esac\nexit 0\n" % validate_rc)
        os.chmod(fake, 0o755)
        self.env.update(FATLLM_CADDY=fake, FATLLM_NAME_TEST="1", FATLLM_NAME_WAIT="1")
        return os.path.join(cdir, "hamrah.d", "fatllm.caddy")

    def hamrah_refuses(self):
        with open(self.env["FATLLM_CADDY"], "w") as f:
            f.write("#!/bin/sh\n[ \"$1\" != validate ] || { echo no good; exit 1; }\n")

    def test_by_name_through_an_existing_caddy(self):
        site = self.hamrah_caddy()
        port = free_port()
        rc, out = self.install("--port", str(port))
        self.assertEqual(rc, 0, out)
        with open(site) as f:
            text = f.read()
        self.assertTrue(text.startswith("# FATLLM: written by install.sh"))
        self.assertIn("fat.127-0-0-1.sslip.io {", text)
        self.assertIn("reverse_proxy https://127.0.0.1:%d {" % port, text)
        self.assertEqual(self.settings()["FATLLM_OPEN_PORTS"], "%d,443" % port)
        with open(self.conf) as f:
            self.assertIn("FATLLM_NAME_URL=https://fat.127-0-0-1.sslip.io", f.read())
        self.assertRegex(out, r"FATLLM key: https://fat\.127-0-0-1\.sslip\.io/fat_")   # the agent key is by name
        self.assertIn("FROM IRAN", out)                                                    # the plain one still shown
        self.assertTrue(self.key_works("https://127.0.0.1:%d/%s" % (port, self.key_line(out).rsplit("/", 1)[1])))
        # again, with a Caddyfile that imports every file of the folder, and with a site Caddy refuses
        cfile = os.path.join(self.sb, "etc", "caddy", "Caddyfile")
        with open(cfile) as f:
            text = f.read().replace("hamrah.d/*.caddy", "hamrah.d/*")
        with open(cfile, "w") as f:
            f.write(text)
        with open(self.env["FATLLM_CADDY"], "w") as f:       # refuses a folder with anything else in it
            f.write("#!/bin/sh\n[ \"$1\" != validate ] || [ \"$(ls %s)\" = fatllm.caddy ]\n" % os.path.dirname(site))
        rc, out = self.install()
        self.assertEqual(rc, 0, out)
        self.assertNotIn("refused", out)
        self.assertEqual(self.settings()["FATLLM_NAME_URL"], "https://fat.127-0-0-1.sslip.io")
        self.hamrah_refuses()
        with open(site) as f:
            text = f.read()
        rc, out = self.install()
        self.assertIn("Caddy refused the by-name site", out)
        self.assertEqual(self.settings()["FATLLM_NAME_URL"], "https://fat.127-0-0-1.sslip.io")
        self.assertEqual(self.settings()["FATLLM_OPEN_PORTS"], "%d,443" % port)
        with open(site) as f:
            self.assertEqual(f.read(), text)
        rc, out = self.install("--no-name")                     # and it goes away cleanly
        self.assertEqual(rc, 0, out)
        self.assertFalse(os.path.exists(site))
        with open(self.conf) as f:
            conf = f.read()
        self.assertIn("FATLLM_NAME_URL=\n", conf)
        self.assertIn("FATLLM_BYNAME=off", conf)

    def test_by_name_refused_by_caddy_changes_nothing(self):
        site = self.hamrah_caddy(validate_rc=1)
        rc, out = self.install("--port", str(free_port()))
        self.assertEqual(rc, 0, out)                            # the install itself still succeeds
        self.assertFalse(os.path.exists(site))
        self.assertIn("Caddy refused the by-name site", out)
        with open(self.conf) as f:
            self.assertIn("FATLLM_NAME_URL=\n", f.read())

    def test_upgrade_from_version_1(self):
        port = free_port()
        token = "fat_" + secrets.token_urlsafe(32)
        os.makedirs(os.path.dirname(self.conf))
        with open(self.conf, "w") as f:
            f.write("FATLLM_TOKEN=%s\nFATLLM_EXPIRES=0\nFATLLM_MODE=direct\nFATLLM_HOST=127.0.0.1\nFATLLM_PORT=%d\n"
                    "FATLLM_PUBLIC_URL=https://127.0.0.1:%d\nFATLLM_LOCAL_PORT=%d\n" % (token, port, port, port))
        rc, out = self.install()
        self.assertEqual(rc, 0, out)
        self.assertIn("version 1 key is kept", out)
        self.assertTrue(self.key_works("https://127.0.0.1:%d/%s" % (port, token)))
        with open(self.conf) as f:
            self.assertNotIn("FATLLM_TOKEN", f.read())   # the key lives in keys.json now


if __name__ == "__main__":
    unittest.main()
