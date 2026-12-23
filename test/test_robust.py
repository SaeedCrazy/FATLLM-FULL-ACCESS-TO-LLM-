"""What happens when things go wrong: restarts, lost connections, blocked addresses, broken files,
read-only keys that try more, uploads that stop half way, updates that do not work.

    python3 -m unittest test.test_robust -v
"""
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_agent import AGENT, SRV, TOKEN, VERSION, Client, free_port, make_cert, start_agent, wait_until, write_keys  # noqa: E402

quote = urllib.request.quote


def load_agent(name, **env):
    """The agent as a module, with these settings."""
    old = {k: os.environ.get(k) for k in env}
    os.environ.update(env)
    try:
        spec = importlib.util.spec_from_file_location(name, AGENT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


class HubCase(unittest.TestCase):
    extra = {}

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.port = free_port()
        cls.conf = os.path.join(cls.tmp, "etc")
        os.makedirs(cls.conf)
        cls.keys = os.path.join(cls.conf, "keys.json")
        cls.files = os.path.join(cls.tmp, "files")
        os.makedirs(cls.files)
        write_keys(cls.keys)
        cls.env = dict(os.environ, FATLLM_ROLE="hub", FATLLM_LOCAL_PORT=str(cls.port), FATLLM_KEYS=cls.keys,
                       FATLLM_CONF=os.path.join(cls.conf, "fatllm.env"), FATLLM_LISTEN="127.0.0.1",
                       FATLLM_STATE_DIR=os.path.join(cls.tmp, "state"), FATLLM_LOG_DIR=os.path.join(cls.tmp, "log"),
                       FATLLM_CLIENT=SRV, **cls.extra)
        cls.proc = start_agent(dict(cls.env))
        cls.c = Client("http://127.0.0.1:%d/%s" % (cls.port, TOKEN))
        assert wait_until(lambda: cls.c.call("/info")[0] == 200)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(5)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def restart(self, hard=False):
        self.proc.send_signal(signal.SIGKILL if hard else signal.SIGTERM)
        self.proc.wait(5)
        type(self).proc = start_agent(dict(self.env))
        self.assertTrue(wait_until(lambda: self.c.call("/info")[0] == 200))

    def run_cmd(self, cmd, query=""):
        code, h, body = self.c.call("/run?" + query, cmd.encode(), "POST")
        return code, h, body.decode("utf-8", "replace")

    def job(self, jid, query=""):
        return json.loads(self.c.call("/job/%s?json=1&%s" % (jid, query))[2])


class ReadOnlyKeyTest(HubCase):
    def setUp(self):
        _, r = self.c.json("/admin/keys", {"name": "looker", "ro": True})
        self.ro = Client(self.c.base.rsplit("/", 1)[0] + "/" + r["key"].rsplit("/", 1)[1])

    def tearDown(self):
        self.c.json("/admin/keys/remove", {"name": "looker"})

    def test_a_server_with_an_older_agent_is_not_asked(self):
        """It would not hide the keys in what it answers."""
        a = load_agent("fatllm_agent_old_node", FATLLM_KEYS=self.keys)
        a.STORE.node = lambda name: {"name": name}
        asked = []
        lk = a.link_for("iran")

        class Answered(list):
            def append(self, item):
                asked.append(item["op"])
                ev, box = lk.pending.pop(item["rid"])
                box.update(ok=True, data={})
                ev.set()
        lk.queue = Answered()
        lk.last_seen = time.time()
        for version, ok in (("2.0.0", False), ("2.1.0", False), (None, False), ("2.2.0", True), ("3.0", True)):
            lk.info = {"version": version}
            for op in ("job", "jobs", "read"):
                del asked[:]
                try:
                    a.call("iran", op, {"id": "aabbccdd", "path": "/x"}, {"ro": True})
                except a.OpError as e:
                    self.assertEqual(e.code, 403)
                self.assertEqual(bool(asked), ok, (version, op))
                a.call("iran", op, {"id": "aabbccdd", "path": "/x"}, {})     # the full key may
                self.assertEqual(asked[-1:], [op])

    def test_it_never_sees_what_would_make_it_a_full_key(self):
        link = os.path.join(self.files, "innocent.txt")
        os.symlink(self.keys, link)
        for path in (self.keys, self.keys + ".bak", "/" + self.keys, self.conf + "/../etc/keys.json", link,
                     os.path.join(self.tmp, "state", "cli.token"), "/proc/%d/environ" % self.proc.pid,
                     "/proc/self/root" + self.keys, "/proc/%d/cwd" % self.proc.pid, "/dev/null", "/etc/shadow",
                     "/root/.ssh/id_ed25519", "/etc/fatllm/fatllm.env", "/etc/fatllm.bak-1/keys.json", self.conf):
            code, _, body = self.ro.call("/file?path=" + quote(path))
            self.assertEqual(code, 403, (path, body[:80]))
            _, _, body = self.ro.mcp("tools/call", {"name": "read_file", "arguments": {"path": path}})
            self.assertTrue(json.loads(body)["result"]["isError"], path)
            self.assertNotIn(TOKEN.encode(), body)

    def test_keys_in_what_it_may_read_are_starred_out(self):
        stars = "fat_" + "*" * (len(TOKEN) - 4)
        _, h, _ = self.run_cmd("echo before %s after" % TOKEN)
        jid = h["X-Job"]
        note = os.path.join(self.files, "notes.txt")
        with open(note, "w") as f:
            f.write("x" * 100 + TOKEN + "\nend\n")
        for path in ("/job/" + jid, "/job/%s?json=1" % jid, "/job/%s?raw=1" % jid, "/jobs", "/audit?json=1",
                     "/file?path=" + quote(note)):
            code, _, body = self.ro.call(path)
            self.assertEqual(code, 200, path)
            self.assertNotIn(TOKEN.encode(), body, path)
            self.assertIn(stars.encode(), body, path)
        # not even in pieces that begin in the middle of it
        whole = self.ro.call("/file?path=" + quote(note))[2]
        for at in range(100, 100 + len(TOKEN), 7):
            code, _, body = self.ro.call("/file?path=" + quote(note), headers={"Range": "bytes=%d-" % at})
            self.assertEqual((code, body), (206, whole[at:]))
        for name, args in (("job_status", {"job_id": jid}), ("read_file", {"path": note})):
            _, _, body = self.ro.mcp("tools/call", {"name": name, "arguments": args})
            self.assertNotIn(TOKEN.encode(), body)
            self.assertIn(stars.encode(), body)
        self.assertIn(TOKEN.encode(), self.c.call("/job/" + jid)[2])            # the full key sees it all

    def test_a_linked_settings_folder_stays_closed(self):
        real = os.path.join(self.tmp, "real")
        os.makedirs(real)
        with open(os.path.join(real, "keys.json"), "w") as f:
            f.write("{}")
        link = os.path.join(self.tmp, "linked")
        os.symlink(real, link)
        a = load_agent("fatllm_agent_ro", FATLLM_KEYS=os.path.join(link, "keys.json"),
                       FATLLM_CONF=os.path.join(link, "fatllm.env"), FATLLM_STATE_DIR=os.path.join(self.tmp, "s2"))
        for path in (os.path.join(real, "keys.json"), os.path.join(link, "keys.json")):
            with self.assertRaises(a.OpError):
                a.call(None, "read", {"path": path}, {"ro": True})

    def test_it_still_looks_at_the_rest(self):
        plain = os.path.join(self.files, "plain.txt")
        with open(plain, "w") as f:
            f.write("hello")
        self.assertEqual(self.ro.call("/file?path=" + quote(plain))[2], b"hello")
        self.assertEqual(self.ro.call("/file?path=/etc")[0], 200)
        self.assertTrue(json.loads(self.ro.call("/stats")[2])["ro"])
        self.assertFalse(json.loads(self.c.call("/stats")[2])["ro"])

    def test_it_cannot_stop_or_start_anything(self):
        _, h, _ = self.run_cmd("sleep 20", "wait=0")
        jid = h["X-Job"]
        _, _, body = self.ro.mcp("tools/call", {"name": "job_status", "arguments": {
            "job_id": jid, "kill": True, "wait_seconds": 0}})
        self.assertIn(b"read-only", body)
        self.assertEqual(self.ro.call("/job/%s/kill" % jid, b"", "POST")[0], 403)
        self.assertFalse(self.job(jid, "wait=0")["done"])
        self.assertEqual(self.ro.call("/run", b"true", "POST")[0], 403)
        self.assertEqual(self.ro.call("/file?path=" + quote(self.files + "/x"), b"x", "PUT")[0], 403)
        self.c.call("/job/%s/kill" % jid, b"", "POST")


class CommandTest(HubCase):
    def test_a_command_longer_than_an_argument_may_be(self):
        cmd = "x='%s'\necho ${#x}; exit 6" % ("y" * 400000)
        code, h, body = self.run_cmd(cmd)
        self.assertEqual((code, h["X-Exit-Code"]), (200, "6"), body[:200])
        self.assertIn("400000", body)

    def test_it_feels_like_bash_c(self):
        for cmd, want, code in (
                ("nosuchcommand_x", "bash: line 1: nosuchcommand_x: command not found", "127"),
                ("echo \"$0 $# [$*]\"", "bash 0 []", "0"),
                ("#!/bin/bash\ncat <<EOF\nin a heredoc\nEOF", "in a heredoc", "0"),
                ("set -euo pipefail\nfalse\necho no", "", "1"),
                ("echo \"$HOME\"; printf 'سلام'", "سلام", "0"),
                ("trap 'echo bye' EXIT; exit 9", "bye", "9"),
                ("kill -9 $$", "", "137"),
                ("cat; echo end", "end", "0")):
            _, h, body = self.run_cmd(cmd)
            self.assertIn(want, body)
            self.assertEqual(h["X-Exit-Code"], code, (cmd, body))
        _, h, body = self.run_cmd("if true; then")
        self.assertNotEqual(h["X-Exit-Code"], "0")
        self.assertIn("syntax error", body)

    def test_pkill_does_not_hit_its_own_command(self):
        # with bash -c the text of the command is in `ps`, so `pkill -f NAME` ended the command itself
        _, h, body = self.run_cmd("pkill -f fatllm-no-such-thing-%d; echo survived" % os.getpid())
        self.assertIn("survived", body)

    def test_same_id_at_once_runs_once(self):
        f = os.path.join(self.files, "once")
        got = []
        ts = [threading.Thread(target=lambda: got.append(self.run_cmd(
            "echo x >> %s; sleep 0.3; exit 3" % f, "id=ab12cd34ef")[1].get("X-Exit-Code"))) for _ in range(25)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        with open(f) as fh:
            self.assertEqual(fh.read(), "x\n")
        self.assertEqual(got, ["3"] * 25)

    def test_an_id_belongs_to_one_command(self):
        jid = "0f1e2d3c4b"
        self.assertEqual(self.run_cmd("echo first", "id=" + jid)[0], 200)
        self.assertIn("first", self.run_cmd("echo first", "id=" + jid)[2])
        code, _, body = self.run_cmd("echo second", "id=" + jid)
        self.assertEqual(code, 409, body)
        self.assertIn("another command", body)

    def test_bytes_that_are_not_text(self):
        code, _, body = self.c.call("/run", b"printf '\xff\xfe' | od -An -tx1", "POST")
        self.assertIn(b"ff fe", body)
        # half an emoji, as a careless JSON writer sends it: an answer, and everything goes on working
        code, _, body = self.c.call("/run", b'{"cmd": "echo \\ud83d ok"}', "POST", {"Content-Type": "application/json"})
        self.assertEqual(code, 200, body)
        self.assertIn("ok", json.loads(body)["output"])
        for path in ("/jobs", "/jobs?json=1", "/audit?json=1", "/audit"):
            self.assertEqual(self.c.call(path)[0], 200, path)
        self.assertTrue(json.loads(self.c.call("/jobs?json=1")[2])["jobs"])
        _, _, body = self.c.mcp("tools/call", {"name": "run_command", "arguments": {"command": "printf 'a\\377b'"}})
        self.assertFalse(json.loads(body)["result"].get("isError"), body)

    def test_the_time_limit_ends_with_its_command(self):
        a = load_agent("fatllm_agent_timer", FATLLM_STATE_DIR=os.path.join(self.tmp, "timer"))
        a.ensure_dirs(a.STATE_DIR, a.JOBS_DIR, a.LOG_DIR)
        job = a.Job("true", "/", None, "x")
        job.start(None, 3600)
        self.assertTrue(job.done.wait(10))
        self.assertTrue(wait_until(job.timer.finished.is_set, 5))
        self.assertFalse(job.killed)

    def test_kill_reaches_what_ignores_a_polite_request(self):
        f = os.path.join(self.files, "stubborn")
        _, h, _ = self.run_cmd("(trap '' TERM; while :; do date +%%s%%N > %s; sleep 0.1; done) & wait" % f, "wait=1")
        self.assertIn("killed", self.c.call("/job/%s/kill" % h["X-Job"], b"", "POST")[2].decode())
        time.sleep(0.5)
        with open(f) as fh:
            a = fh.read()
        time.sleep(0.5)
        with open(f) as fh:
            self.assertEqual(fh.read(), a)          # it no longer writes

    def test_a_failed_start_leaves_nothing_behind(self):
        gone = os.path.join(self.files, "gone")
        self.assertEqual(self.run_cmd("true", "id=feedfeed01&cwd=" + quote(gone))[0], 400)
        os.makedirs(gone)
        _, h, _ = self.run_cmd("exit 4", "id=feedfeed01&cwd=" + quote(gone))
        self.assertEqual(h["X-Exit-Code"], "4")     # the same id works once the reason is gone

    def test_unfinished_character_waits_for_its_rest(self):
        _, h, _ = self.run_cmd("printf 'a\\xd8'; sleep 1.5; printf '\\xa7b'", "wait=0")
        time.sleep(0.6)
        first = self.job(h["X-Job"], "wait=0")
        self.assertEqual(first["output"], "a")
        second = self.job(h["X-Job"], "wait=5&offset=%d" % first["next_offset"])
        self.assertEqual(second["output"], b"\xd8\xa7b".decode())


class RestartTest(HubCase):
    """The agent restarts (an update, a crash) while commands run."""

    def test_running_command_keeps_its_exit_code(self):
        for hard in (False, True):
            _, h, _ = self.run_cmd("echo before; sleep 2; echo after; exit 7", "wait=0")
            self.restart(hard)
            r = self.job(h["X-Job"], "wait=10")
            self.assertEqual((r["done"], r["exit_code"]), (True, 7))
            self.assertEqual(r["output"], "before\nafter\n")
            self.assertIn("sleep 2", r["command"])

    def test_same_id_after_a_restart_does_not_run_again(self):
        f = os.path.join(self.files, "count")
        cmd = "echo x >> %s; sleep 1.5; exit 5" % f
        self.run_cmd(cmd, "id=0011223344&wait=0")
        self.restart()
        _, h, _ = self.run_cmd(cmd, "id=0011223344&wait=10")
        self.assertEqual(h["X-Exit-Code"], "5")
        with open(f) as fh:
            self.assertEqual(fh.read(), "x\n")

    def test_kill_and_time_limit_survive_a_restart(self):
        _, a, _ = self.run_cmd("sleep 60", "wait=0")
        _, b, _ = self.run_cmd("sleep 60", "wait=0&timeout=3")
        self.restart()
        r = json.loads(self.c.call("/job/%s/kill?json=1" % a["X-Job"], b"", "POST")[2])
        self.assertTrue(r["killed"])
        self.assertTrue(r["done"])
        r = self.job(b["X-Job"], "wait=12")
        self.assertTrue(r["killed"] and r["done"], r)
        jobs = json.loads(self.c.call("/jobs?json=1")[2])["jobs"]
        self.assertTrue({a["X-Job"], b["X-Job"]} <= {j["id"] for j in jobs})

    def test_a_command_the_server_lost_says_so(self):
        _, h, _ = self.run_cmd("echo part; sleep 60", "wait=0")
        time.sleep(0.3)
        self.proc.send_signal(signal.SIGKILL)
        with open(os.path.join(self.tmp, "state", "jobs", h["X-Job"] + ".json")) as f:
            os.killpg(json.load(f)["pid"], signal.SIGKILL)     # like a reboot: nobody writes an exit code
        self.restart()
        r = self.job(h["X-Job"], "wait=1")
        self.assertIsNone(r["done"])
        self.assertEqual(r["output"], "part\n")
        self.assertIn("no exit code", r["note"])


@unittest.skipUnless(os.geteuid() == 0 and shutil.which("mount"), "needs root")
class FullDiskTest(unittest.TestCase):
    def test_commands_still_run_when_the_disk_is_full(self):
        """How else would one make room on it? The state folder is a tiny disk that is full to the last byte."""
        tmp = tempfile.mkdtemp()
        state, ram, port = os.path.join(tmp, "state"), os.path.join(tmp, "ram"), free_port()
        os.makedirs(state)
        if subprocess.call(["mount", "-t", "tmpfs", "-o", "size=6m", "tmpfs", state], stderr=subprocess.DEVNULL):
            shutil.rmtree(tmp)
            self.skipTest("cannot mount here")
        proc = None
        try:
            keys = os.path.join(tmp, "keys.json")
            write_keys(keys)
            env = dict(os.environ, FATLLM_ROLE="hub", FATLLM_LOCAL_PORT=str(port), FATLLM_KEYS=keys,
                       FATLLM_LISTEN="127.0.0.1", FATLLM_STATE_DIR=state, FATLLM_LOG_DIR=os.path.join(state, "log"),
                       FATLLM_RAM_JOBS=ram)
            proc = start_agent(env)
            c = Client("http://127.0.0.1:%d/%s" % (port, TOKEN))
            self.assertTrue(wait_until(lambda: c.call("/info")[0] == 200))
            with open(os.path.join(state, "big"), "wb", 0) as f:
                try:
                    while f.write(b"x" * 1000):
                        pass
                except OSError:
                    pass
            code, h, body = c.call("/run?json=1", b"echo it runs; cat; exit 4", "POST")
            r = json.loads(body)
            self.assertEqual((code, r["exit_code"], r["output"]), (200, 4, "it runs\n"), r)
            self.assertIn("disk", r["note"])
            for _ in range(5):                      # a lot of output does not take all the memory
                r = json.loads(c.call("/run?json=1&wait=30", b"yes a line | head -c 40000000", "POST")[2])
                self.assertIn("only the first", r["note"])
                self.assertLess(sum(os.path.getsize(os.path.join(ram, n)) for n in os.listdir(ram)), 70 << 20)
            r = json.loads(c.call("/run?json=1", b"echo next", "POST")[2])
            self.assertEqual((r["exit_code"], r["output"]), (0, "next\n"))
            slow = json.loads(c.call("/run?json=1&wait=0", b"sleep 4; echo late; exit 5", "POST")[2])["job"]
            proc.terminate()
            proc.wait(5)
            proc = start_agent(env)                 # it even survives a restart of the agent
            self.assertTrue(wait_until(lambda: c.call("/info")[0] == 200))
            r = json.loads(c.call("/job/%s?json=1&wait=20" % slow)[2])
            self.assertEqual((r["exit_code"], r["output"]), (5, "late\n"), r)
            self.assertEqual(c.call("/run", ("rm %s/big" % state).encode(), "POST")[0], 200)
            r = json.loads(c.call("/run?json=1", b"echo normal", "POST")[2])
            self.assertFalse(r.get("note"))
            self.assertTrue(os.path.exists(os.path.join(state, "jobs", r["job"] + ".log")))
        finally:
            if proc:
                proc.terminate()
                proc.wait(5)
            subprocess.call(["umount", "-l", state])
            shutil.rmtree(tmp, ignore_errors=True)


class DiskTest(HubCase):
    extra = {"FATLLM_MAX_LOG": "3000000"}

    def test_endless_output_is_stopped(self):
        _, h, body = self.run_cmd("while :; do echo yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy; done", "wait=40")
        self.assertIn("printed more than", body)
        self.assertIn("killed", body)


class FileTest(HubCase):
    def get(self, path, **kw):
        return self.c.call("/file?path=" + quote(path), **kw)

    def test_files_that_say_they_are_empty(self):
        with open("/proc/version", "rb") as f:
            self.assertEqual(self.get("/proc/version")[2], f.read())
        _, _, body = self.c.mcp("tools/call", {"name": "read_file", "arguments": {"path": "/proc/version"}})
        self.assertIn(b"Linux", body)
        empty = os.path.join(self.files, "empty")
        open(empty, "w").close()
        self.assertEqual(self.get(empty)[::2], (200, b""))

    def test_pipes_and_devices_do_not_hang(self):
        fifo = os.path.join(self.files, "fifo")
        os.mkfifo(fifo)
        for path in (fifo, "/dev/zero"):
            t = time.time()
            self.assertEqual(self.get(path, timeout=10)[0], 400)
            self.assertLess(time.time() - t, 5)

    def test_a_device_or_pipe_is_never_replaced_by_a_file(self):
        fifo = os.path.join(self.files, "pipe2")
        os.mkfifo(fifo)
        code, _, body = self.c.call("/file?path=" + quote(fifo), b"data", "PUT")
        self.assertEqual(code, 400)
        self.assertIn(b"not a file", body)
        self.assertTrue(stat.S_ISFIFO(os.stat(fifo).st_mode))
        a = load_agent("fatllm_agent_dev", FATLLM_STATE_DIR=os.path.join(self.tmp, "dev"))
        for op, args in (("write", {"data": "eA==", "append": True, "upload": "abcdef0123"}),
                         ("write", {"data": "eA=="}), ("commit", {"upload": "abcdef0123", "size": 1})):
            with self.assertRaises(a.OpError):
                a.call(None, op, dict(args, path=fifo), {})
        self.assertTrue(stat.S_ISFIFO(os.stat(fifo).st_mode))
        self.assertFalse([n for n in os.listdir(self.files) if n.startswith(".fatllm")])

    @unittest.skipUnless(os.geteuid() == 0, "needs root")
    def test_owner_and_special_bits_stay(self):
        path = os.path.join(self.files, "tool")
        with open(path, "w") as f:
            f.write("old")
        os.chown(path, 1234, 1234)
        os.chmod(path, 0o4755)
        self.assertEqual(self.c.call("/file?path=" + quote(path), b"new", "PUT")[0], 200)
        st = os.stat(path)
        self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o7777), (1234, 1234, 0o4755))

    def test_names_that_are_not_utf8(self):
        name = b"caf\xe9.txt"
        with open(os.path.join(self.files.encode(), name), "wb") as f:
            f.write(b"old name")
        url = "/file?path=" + quote(self.files) + "/caf%E9.txt"
        self.assertEqual(self.c.call(url)[::2], (200, b"old name"))
        self.assertEqual(self.c.call(url, b"changed", "PUT")[0], 200)
        with open(os.path.join(self.files.encode(), name), "rb") as f:
            self.assertEqual(f.read(), b"changed")
        code, _, body = self.c.call("/file?json=1&path=" + quote(self.files))
        self.assertIn("caf\udce9.txt", [e["name"] for e in json.loads(body)["entries"]])
        self.assertEqual(self.c.call("/file?path=" + quote(self.files))[0], 200)
        self.assertIn(b"caf", self.c.call("/run", ("ls " + self.files).encode(), "POST")[2])

    def test_a_file_replaced_during_the_download_is_not_mixed(self):
        path = os.path.join(self.files, "swap.bin")
        size = 40 << 20
        for name, c in ((path, b"A"), (path + ".new", b"B")):
            with open(name, "wb") as f:
                f.write(c * size)
        s = socket.create_connection(("127.0.0.1", self.port), 20)
        s.sendall(("GET /%s/file?path=%s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n" % (
            TOKEN, quote(path))).encode())
        data = s.recv(65536)
        os.replace(path + ".new", path)
        while True:
            d = s.recv(1 << 20)
            if not d:
                break
            data += d
        s.close()
        body = data.split(b"\r\n\r\n", 1)[1]
        self.assertNotIn(b"B", body)
        self.assertLess(len(body), size)            # cut: the client sees that and asks again

    def test_half_uploads_of_a_killed_agent_are_removed(self):
        path = os.path.join(self.files, "never.bin")
        s = socket.create_connection(("127.0.0.1", self.port), 20)
        s.sendall(("PUT /%s/file?path=%s HTTP/1.1\r\nHost: x\r\nContent-Length: 50000000\r\n\r\n" % (
            TOKEN, quote(path))).encode() + b"x" * 300000)

        def halves():
            return [n for n in os.listdir(self.files) if n.startswith(".fatllm-")]
        self.assertTrue(wait_until(halves, 10))
        self.restart(hard=True)
        s.close()
        self.assertTrue(wait_until(lambda: not halves(), 10), halves())

    def test_clear_answers_to_impossible_uploads(self):
        for path in (self.files, "/proc/version/x", "/proc/nope"):
            code, _, body = self.c.call("/file?path=" + quote(path), b"data", "PUT")
            self.assertIn(code, (400, 403, 404), body)
            self.assertIn(b"cannot write", body)
        self.assertFalse([n for n in os.listdir(self.files) if n.startswith(".fatllm")])

    def test_broken_requests_get_an_answer(self):
        def raw(text):
            s = socket.create_connection(("127.0.0.1", self.port), 10)
            s.sendall(text.replace("KEY", TOKEN).encode())
            s.shutdown(socket.SHUT_WR)
            data = b""
            while True:
                d = s.recv(4096)
                if not d:
                    s.close()
                    return data
                data += d
        for text in ("POST /KEY/run HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n",
                     "POST /KEY/run HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
                     "POST /KEY/run HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nabc\r\n0\r\n\r\n",
                     "POST /KEY/run HTTP/1.1\r\nHost: x\r\nContent-Length: -5\r\n\r\n",
                     "POST /KEY/run HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\n\r\nshort"):
            self.assertIn(b" 400 ", raw(text).split(b"\r\n")[0])


class ConnectionTest(unittest.TestCase):
    def test_one_client_cannot_take_every_connection(self):
        a = load_agent("fatllm_agent_conn")
        srv = a.Server.__new__(a.Server)
        srv.clients = {}
        for _ in range(a.MAX_FROM_ONE):
            self.assertTrue(srv.enter("198.51.100.7"))
        self.assertFalse(srv.enter("198.51.100.7"))
        self.assertTrue(srv.enter("203.0.113.9"))
        srv.leave("198.51.100.7")
        self.assertTrue(srv.enter("198.51.100.7"))
        for ip, n in list(srv.clients.items()):
            for _ in range(n):
                srv.leave(ip)
        self.assertEqual(srv.clients, {})

    def test_start_does_not_ask_dns(self):
        a = load_agent("fatllm_agent_bind")
        old, asked = socket.getfqdn, []
        socket.getfqdn = lambda *x: asked.append(x) or "x"
        try:
            srv = a.Server(("127.0.0.1", 0), a.Handler)
            self.assertEqual(srv.server_port, srv.server_address[1])
            srv.server_close()
        finally:
            socket.getfqdn = old
        self.assertEqual(asked, [])


class KeysFileTest(HubCase):
    def test_a_damaged_or_deleted_keys_file_comes_back(self):
        self.c.json("/admin/keys", {"name": "second"})
        with open(self.keys, "w") as f:
            f.write("{ half a fi")
        self.assertEqual(self.c.call("/info")[0], 200)          # the key still works
        os.unlink(self.keys)
        self.assertEqual(self.c.call("/info")[0], 200)
        _, r = self.c.json("/admin/keys", method="GET")
        self.assertEqual([k["name"] for k in r["keys"]], ["main", "second"])
        with open(self.keys) as f:
            self.assertEqual(len(json.load(f)["keys"]), 2)
        self.assertEqual(oct(os.stat(self.keys + ".bak").st_mode & 0o777), "0o600")

    def test_an_old_key_never_comes_back(self):
        _, r = self.c.json("/admin/keys", {"name": "leaked"})
        old = r["key"].rsplit("/", 1)[1]
        self.c.json("/admin/rotate", {"name": "leaked"})
        os.unlink(self.keys)
        self.assertEqual(self.c.call("/info", base="http://127.0.0.1:%d/%s" % (self.port, old))[0], 404)
        self.assertEqual(self.c.call("/info")[0], 200)


# ================================================================================ the srv client

class CutProxy(object):
    """Passes TCP on, but cuts every connection after `limit` bytes of answer."""

    def __init__(self, target, limit):
        self.target, self.limit, self.count = target, limit, 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            self.count += 1
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        up = socket.create_connection(("127.0.0.1", self.target))
        threading.Thread(target=TlsFront.pipe, args=(c, up), daemon=True).start()
        left = self.limit
        try:
            while left > 0:
                d = up.recv(min(65536, left))
                if not d:
                    break
                c.sendall(d)
                left -= len(d)
        except OSError:
            pass
        for s in (c, up):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()


@unittest.skipUnless(shutil.which("curl"), "needs curl")
class SrvTest(HubCase):
    def srv(self, *args, **kw):
        home = kw.pop("home", self.files)
        env = dict(os.environ, HOME=home, NO_PROXY="*", no_proxy="*", FATLLM_KEY=kw.pop("key", self.c.base))
        env.update(kw.pop("env", {}))
        if env["FATLLM_KEY"] is None:
            del env["FATLLM_KEY"]
        p = subprocess.run([SRV] + list(args), env=env, input=kw.pop("stdin", b""), stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=60, cwd=self.files)
        return p.returncode, p.stdout, p.stderr.decode()

    def test_options_belong_to_the_command_once_it_begins(self):
        rc, out, _ = self.srv("ls", "-a", "/proc/self")         # -a is ls's, not --all
        self.assertEqual(rc, 0)
        self.assertNotIn(b"=====", out)
        self.assertIn(b"cmdline", out)
        rc, out, _ = self.srv("echo", "--on", "x", "-s", "-f")
        self.assertIn(b"--on x -s -f", out)
        rc, out, _ = self.srv("--", "servers() { echo mine; }; servers")
        self.assertIn(b"mine", out)
        rc, out, _ = self.srv("--on", "main", "echo", "there")
        self.assertIn(b"there", out)
        rc, out, _ = self.srv("info", "--on", "main")
        self.assertIn(b"hostname", out)

    def test_exit_codes(self):
        self.assertEqual(self.srv("exit 9")[0], 9)
        self.assertEqual(self.srv("-", stdin=b"echo hi\nexit 4\n")[0], 4)
        rc, out, _ = self.srv("echo slow; sleep 3; exit 6", env={"SRV_WAIT": "1"})
        self.assertEqual(rc, 75)                                # still running
        jid = re.search(rb"job ([0-9a-f]{8,32})", out).group(1).decode()
        self.assertEqual(self.srv("job", jid, "1")[0], 75)
        rc, out, _ = self.srv("job", jid, "20")
        self.assertEqual(rc, 6)
        self.assertIn(b"slow", out)
        self.assertEqual(self.srv("job", "feedfeed99")[0], 2)
        self.assertEqual(self.srv("kill", "feedfeed99")[0], 2)
        rc, out, err = self.srv("get", "/no/such/file", os.path.join(self.files, "x1"))
        self.assertEqual((rc, out), (2, b""))
        self.assertIn("no such", err.lower())
        self.assertFalse([n for n in os.listdir(self.files) if n.startswith("x1")])
        self.assertEqual(self.srv("put", os.path.join(self.files, "missing"), "/tmp/x")[0], 2)
        self.assertEqual(self.srv("--on", "nowhere", "true")[0], 2)
        rc, _, err = self.srv("true", key=self.c.base[:-3] + "zzz")
        self.assertEqual(rc, 2)

    def test_get_and_put_like_scp(self):
        src, box = os.path.join(self.files, "a b.txt"), os.path.join(self.files, "box")
        os.makedirs(box)
        with open(src, "w") as f:
            f.write("one\n")
        self.assertEqual(self.srv("get", src, "-")[:2], (0, b"one\n"))          # to the screen
        self.assertEqual(self.srv("get", src)[:2], (0, b"one\n"))
        self.assertEqual(self.srv("get", src, box)[0], 0)                       # into a folder
        with open(os.path.join(box, "a b.txt")) as f:
            self.assertEqual(f.read(), "one\n")
        os.unlink(os.path.join(box, "a b.txt"))
        self.assertEqual(self.srv("put", src, box + "/")[0], 0)
        self.assertEqual(os.listdir(box), ["a b.txt"])
        shutil.rmtree(box)
        os.unlink(src)

    def test_follow_shows_output_as_it_comes(self):
        t = time.time()
        rc, out, _ = self.srv("--follow", "for i in 1 2 3; do echo line $i; sleep 1; done; printf 'سلام'; exit 3")
        self.assertEqual(rc, 3)
        self.assertEqual(out.decode(), "line 1\nline 2\nline 3\nسلام\n[exit 3]\n")
        self.assertLess(time.time() - t, 12)
        self.assertEqual(self.srv("-f", "echo quick")[1], b"quick\n[exit 0]\n")

    def test_download_goes_on_after_the_connection_drops(self):
        src, dst = os.path.join(self.files, "big.bin"), os.path.join(self.files, "big.copy")
        data = os.urandom(5 << 20)
        with open(src, "wb") as f:
            f.write(data)
        cut = CutProxy(self.port, 2 << 20)
        rc, out, err = self.srv("get", src, dst, key="http://127.0.0.1:%d/%s" % (cut.port, TOKEN))
        self.assertEqual(rc, 0, err)
        with open(dst, "rb") as f:
            self.assertTrue(f.read() == data)
        self.assertGreaterEqual(cut.count, 3)
        self.assertIn("connection dropped", err)
        cut.sock.close()
        rc, out, _ = self.srv("get", src)                       # to stdout, byte for byte
        self.assertTrue(out == data)
        empty = os.path.join(self.files, "nothing")
        open(empty, "w").close()
        self.assertEqual(self.srv("get", empty, dst)[0], 0)
        self.assertEqual(os.path.getsize(dst), 0)

    def test_a_changed_file_is_not_glued_to_its_old_half(self):
        path = os.path.join(self.files, "changing")
        with open(path, "wb") as f:
            f.write(b"a" * 1000)
        _, h, _ = self.c.call("/file?path=" + quote(path))
        code, h2, body = self.c.call("/file?path=" + quote(path), headers={
            "Range": "bytes=400-", "If-Range": h["ETag"]})
        self.assertEqual((code, len(body), h2["Content-Range"]), (206, 600, "bytes 400-999/1000"))
        with open(path, "wb") as f:
            f.write(b"b" * 1001)
        code, _, body = self.c.call("/file?path=" + quote(path), headers={
            "Range": "bytes=400-", "If-Range": h["ETag"]})
        self.assertEqual((code, body), (200, b"b" * 1001))

    def test_hub_with_its_own_certificate_and_the_other_address(self):
        """A hub at a bare IP: srv pins its certificate. When that address is out of reach (as in the
        cloud), srv finds the hub's by-name address itself and remembers it."""
        tmp = tempfile.mkdtemp()
        try:
            crt, key = make_cert(tmp)
            front = TlsFront(crt, key, self.port, tls_up=False)
            home = os.path.join(tmp, "home")
            os.makedirs(home)
            line = "FATLLM key: https://127.0.0.1:%d/%s" % (front.port, TOKEN)
            rc, out, err = self.srv("key", line, home=home, key=None)
            self.assertEqual(rc, 0, err)
            self.assertIn(b"certificate pinned", out)
            self.assertIn(b"main", self.srv("servers", home=home, key=None)[1])
            # the hub shows another certificate now: refused, not silently accepted
            other = os.path.join(tmp, "other")
            os.makedirs(other)
            front2 = TlsFront(*make_cert(other), target_port=self.port, tls_up=False)
            rc, _, err = self.srv("servers", home=home, key="https://127.0.0.1:%d/%s" % (front2.port, TOKEN),
                                  env={"SRV_TRIES": "0"})
            self.assertEqual(rc, 2)
            self.assertIn("another certificate", err)

            # an address this place cannot reach, and the by-name one that works
            home2 = os.path.join(tmp, "home2")
            os.makedirs(home2)
            named = os.path.join(tmp, "named")
            os.makedirs(named)
            crt3, key3 = make_cert(named, "fat.10-9-8-7.sslip.io")
            front3 = TlsFront(crt3, key3, self.port, tls_up=False)
            with open(os.path.join(home2, ".curlrc"), "w") as f:
                f.write('connect-to = "10.9.8.7:9001:127.0.0.1:%d"\nconnect-to = "fat.10-9-8-7.sslip.io:443:127.0.0.1:%d"\n'
                        % (free_port(), front3.port))
            env = {"CURL_CA_BUNDLE": crt3}
            k = "https://10.9.8.7:9001/" + TOKEN
            rc, out, err = self.srv("echo reached; exit 5", home=home2, key=k, env=env)
            self.assertEqual(rc, 5, err)
            self.assertIn(b"reached", out)
            self.assertIn("using https://fat.10-9-8-7.sslip.io", err)
            rc, out, err = self.srv("exit 7", home=home2, key=k, env=env)
            self.assertEqual((rc, err), (7, ""))                # remembered: no second search
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_it_finds_its_way_back(self):
        """The by-name address was in use; now only the one in the key answers (and the other way round).
        The hub also tells its other address itself, whatever port or name that has."""
        tmp = tempfile.mkdtemp()
        proc = None
        try:
            crt, key = make_cert(tmp, "10.9.8.7")
            named = os.path.join(tmp, "named")
            os.makedirs(named)
            crt2, key2 = make_cert(named, "my.example.org")
            port = free_port()
            by_ip = TlsFront(crt, key, port, tls_up=False)
            by_name = TlsFront(crt2, key2, port, tls_up=False)
            plain = "https://10.9.8.7:9555"
            keys = os.path.join(tmp, "keys.json")
            write_keys(keys)
            proc = start_agent(dict(os.environ, FATLLM_ROLE="hub", FATLLM_LOCAL_PORT=str(port), FATLLM_KEYS=keys,
                                    FATLLM_LISTEN="127.0.0.1", FATLLM_STATE_DIR=os.path.join(tmp, "state"),
                                    FATLLM_LOG_DIR=os.path.join(tmp, "log"), FATLLM_MODE="direct",
                                    FATLLM_PUBLIC_URL=plain, FATLLM_NAME_URL="https://my.example.org"))
            c = Client("http://127.0.0.1:%d/%s" % (port, TOKEN))
            self.assertTrue(wait_until(lambda: c.call("/info")[0] == 200))
            self.assertEqual(c.call("/info")[1].get("X-Fatllm-Also"), "https://my.example.org")
            home = os.path.join(tmp, "home")
            os.makedirs(home)
            both = os.path.join(tmp, "ca.pem")
            with open(both, "w") as f:
                for x in (crt, crt2):
                    with open(x) as g:
                        f.write(g.read())

            def ways(ip_works, name_works):
                with open(os.path.join(home, ".curlrc"), "w") as f:
                    f.write('connect-to = "10.9.8.7:9555:127.0.0.1:%d"\nconnect-to = "my.example.org:443:127.0.0.1:%d"\n' % (
                        by_ip.port if ip_works else free_port(), by_name.port if name_works else free_port()))
            env = {"CURL_CA_BUNDLE": both, "SRV_TRIES": "1"}
            k = plain + "/" + TOKEN
            ways(True, True)
            rc, _, err = self.srv("key", k, home=home, key=None, env=env)
            self.assertEqual(rc, 0, err)
            ways(False, True)
            rc, out, err = self.srv("exit 5", home=home, key=None, env=env)
            self.assertEqual(rc, 5, err)
            self.assertIn("using https://my.example.org", err)
            with open(os.path.join(home, ".fatllm-key")) as f:
                self.assertEqual(f.read().strip(), k)                   # the key stays as it was given
            self.assertEqual(self.srv("exit 6", home=home, key=None, env=env)[::2], (6, ""))
            # a line that drops again and again, but moves forward: no reason to change the address
            big = os.path.join(tmp, "big")
            with open(big, "wb") as f:
                f.write(os.urandom(3 << 20))
            ways(True, True)
            cut = CutProxy(by_name.port, 1 << 20)
            with open(os.path.join(home, ".curlrc"), "a") as f:
                f.write('connect-to = "my.example.org:443:127.0.0.1:%d"\n' % cut.port)
            with open(os.path.join(home, ".curlrc")) as f:
                lines = f.read().splitlines()
            with open(os.path.join(home, ".curlrc"), "w") as f:
                f.write("\n".join([lines[0], lines[2]]) + "\n")
            rc, _, err = self.srv("get", big, os.path.join(tmp, "copy"), home=home, key=None, env=env)
            self.assertEqual(rc, 0, err)
            self.assertIn("connection dropped", err)
            self.assertNotIn("out of reach", err)
            cut.sock.close()
            ways(True, False)
            rc, out, err = self.srv("exit 7", home=home, key=None, env=env)
            self.assertEqual(rc, 7, err)
            self.assertIn("using " + plain, err)
            self.assertFalse(os.path.exists(os.path.join(home, ".fatllm-key-way")))
            self.assertEqual(self.srv("exit 8", home=home, key=None, env=env)[::2], (8, ""))
            ways(False, False)
            t = time.time()
            self.assertEqual(self.srv("true", home=home, key=None, env=env)[0], 2)
            self.assertLess(time.time() - t, 15)
        finally:
            if proc:
                proc.terminate()
                proc.wait(5)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_odd_file_names(self):
        box = os.path.join(self.files, "odd")
        os.makedirs(box)
        for name in ("a[1].txt", "b{x,y}.txt", "-", "فایل من.txt", "q?&=#%.txt", 'say "hi".txt'):
            with open(os.path.join(self.files, name), "w") as f:
                f.write(name)
            rc, _, err = self.srv("put", name, os.path.join(box, name))
            self.assertEqual(rc, 0, (name, err))
            with open(os.path.join(box, name)) as f:
                self.assertEqual(f.read(), name)
            rc, out, err = self.srv("get", os.path.join(box, name), "-")
            self.assertEqual((rc, out.decode()), (0, name), err)
            os.unlink(os.path.join(self.files, name))
        shutil.rmtree(box)

    def test_the_key_is_not_in_the_process_list(self):
        env = dict(os.environ, HOME=self.files, NO_PROXY="*", no_proxy="*", FATLLM_KEY=self.c.base)
        p = subprocess.Popen([SRV, "sleep 2"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        seen = b""
        while p.poll() is None:
            for pid in [x for x in os.listdir("/proc") if x.isdigit()]:
                try:
                    with open("/proc/%s/cmdline" % pid, "rb") as f:
                        line = f.read()
                except OSError:
                    continue
                if line.startswith((b"curl", b"/usr/bin/curl")):
                    seen += line
            time.sleep(0.05)
        self.assertIn(b"curl", seen)
        self.assertNotIn(TOKEN.encode(), seen)

    def test_key_from_stdin(self):
        home = os.path.join(self.files, "home-stdin")
        os.makedirs(home)
        rc, out, err = self.srv("key", "-", stdin=("FATLLM key: %s\n" % self.c.base).encode(), home=home, key=None)
        self.assertEqual(rc, 0, err)
        self.assertNotIn(TOKEN.encode(), out)
        self.assertEqual(self.srv("exit 3", home=home, key=None)[0], 3)

    def test_session_hook_ends_in_time(self):
        hook = os.path.join(os.path.dirname(SRV), ".claude", "session-start.sh")
        hole = socket.socket()              # takes the connection and never answers
        hole.bind(("127.0.0.1", 0))
        hole.listen(8)
        try:
            for key, words in ((self.c.base, "connected to the owner's hub"),
                               ("http://127.0.0.1:%d/%s" % (hole.getsockname()[1], TOKEN), "did not answer")):
                t = time.time()
                p = subprocess.run(["bash", hook], stdout=subprocess.PIPE, timeout=58, env=dict(
                    os.environ, HOME=self.files, NO_PROXY="*", no_proxy="*", FATLLM_KEY=key, FATLLM_HOOK_SECONDS="6"))
                self.assertEqual(p.returncode, 0)
                self.assertIn(words, p.stdout.decode())
                self.assertNotIn(TOKEN.encode(), p.stdout)
                self.assertLess(time.time() - t, 12)
        finally:
            hole.close()

    def test_client_with_the_key_built_in(self):
        _, _, body = self.c.call("/srv")
        path = os.path.join(self.files, "srv-baked")
        with open(path, "wb") as f:
            f.write(body)
        env = dict(os.environ, HOME=self.files, NO_PROXY="*", no_proxy="*")
        env.pop("FATLLM_KEY", None)
        p = subprocess.run(["bash", path, "echo baked; exit 3"], env=env, stdout=subprocess.PIPE, timeout=30)
        self.assertEqual((p.returncode, b"baked" in p.stdout), (3, True))


# ================================================================================ firewall and check-up

class FirewallTest(unittest.TestCase):
    """firewall() against stand-ins for ufw, firewalld, iptables and nftables that keep a state file."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        self.log = os.path.join(self.tmp, "calls")
        for name in ("ufw", "firewall-cmd", "iptables", "ip6tables", "nft"):
            self.fake(name, "exit 1")
        self.old_path = os.environ["PATH"]
        os.environ["PATH"] = self.bin + ":" + self.old_path
        self.a = load_agent("fatllm_agent_fw", FATLLM_STATE_DIR=self.tmp)

    def tearDown(self):
        os.environ["PATH"] = self.old_path
        shutil.rmtree(self.tmp, ignore_errors=True)

    def fake(self, name, script):
        path = os.path.join(self.bin, name)
        with open(path, "w") as f:
            f.write('#!/bin/bash\necho "%s $*" >> %s\nS=%s/%s.state; touch $S\n%s\n' % (
                name, self.log, self.tmp, name, script))
        os.chmod(path, 0o755)

    def calls(self):
        with open(self.log) as f:
            return f.read()

    def test_no_firewall(self):
        self.assertEqual(self.a.firewall(9001), [])

    def test_ufw(self):
        self.fake("ufw", """case "$1" in
status) echo "Status: active"; echo; cat $S ;;
allow) echo "$2                   ALLOW       Anywhere                   # FATLLM" >> $S ;;
delete) sed -i "\\#^$3 #d" $S ;; esac""")
        self.assertEqual(self.a.firewall(9001, change=False), [("ufw", "closed")])
        self.assertEqual(self.a.firewall(9001), [("ufw", "opened")])
        self.assertEqual(self.a.firewall(9001), [("ufw", "open")])
        self.assertEqual(self.a.firewall(900, change=False), [("ufw", "closed")])     # not a prefix match
        self.a.firewall_close({9001})
        self.assertEqual(self.a.firewall(9001, change=False), [("ufw", "closed")])
        self.assertEqual(self.a.firewall_holes(), [])

    def test_ufw_rule_of_the_owner_stays(self):
        self.fake("ufw", 'case "$1" in status) printf "Status: active\n\n9001/tcp  ALLOW  Anywhere\n" ;; esac')
        self.assertEqual(self.a.firewall(9001), [("ufw", "open")])
        self.a.firewall_close({9001})
        self.assertNotIn("delete", self.calls())

    def test_a_narrower_rule_of_the_owner_stays(self):
        self.fake("ufw", 'case "$1" in status) printf "Status: active\n\n9001/tcp  ALLOW  203.0.113.5\n" ;; esac')
        self.assertEqual(self.a.firewall(9001), [("ufw", "limited")])
        self.assertNotIn("ufw allow", self.calls())
        self.fake("ufw", "exit 1")
        self.fake("iptables", """[ "$1" = -S ] || exit 1; echo "-P INPUT DROP"
echo "-A INPUT -s 203.0.113.5/32 -p tcp -m tcp --dport 9001 -j ACCEPT" """)
        self.assertEqual(self.a.firewall(9001), [("iptables", "limited")])
        self.assertNotIn("iptables -I", self.calls())

    def test_firewalld(self):
        self.fake("firewall-cmd", """case "$*" in
--state) exit 0 ;; "-q --query-port="*) grep -q "^${2#--query-port=}$" $S ;;
"--permanent "*) exit 0 ;; "--add-port="*) echo "${1#--add-port=}" >> $S ;; "--remove-port="*) : > $S ;; esac""")
        self.assertEqual(self.a.firewall(9001), [("firewalld", "opened")])
        self.assertIn("--permanent --add-port=9001/tcp", self.calls())
        self.assertEqual(self.a.firewall(9001), [("firewalld", "open")])
        self.a.firewall_close({9001})
        self.assertIn("--permanent --remove-port=9001/tcp", self.calls())

    def test_plain_iptables(self):
        # as on Oracle's cloud images: SSH allowed, everything else rejected at the end
        self.fake("iptables", """case "$1" in
-S) echo "-P INPUT ACCEPT"; echo "-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT"
    echo "-A INPUT -j REJECT --reject-with icmp-host-prohibited" ;;
-C) shift; grep -qxF -- "$*" $S ;; -I) shift; echo "$*" >> $S ;; -D) shift; : > $S ;; esac""")
        self.assertEqual(self.a.firewall(9001), [("iptables", "opened")])
        self.assertEqual(self.a.firewall(9001), [("iptables", "open")])
        self.a.firewall_close({9001})
        self.assertEqual(self.a.firewall(9001, change=False), [("iptables", "closed")])
        self.fake("iptables", 'echo "-P INPUT ACCEPT"; echo "-A INPUT -s 1.2.3.4/32 -j DROP"')     # open anyway
        self.assertEqual(self.a.firewall(9001), [])

    def test_nftables(self):
        rules = {"nftables": [
            {"table": {"family": "inet", "name": "filter"}},
            {"chain": {"family": "inet", "table": "filter", "name": "input", "type": "filter", "hook": "input",
                       "prio": 0, "policy": "drop"}},
            {"chain": {"family": "inet", "table": "filter", "name": "forward", "type": "filter", "hook": "forward",
                       "prio": 0, "policy": "drop"}}]}
        with open(os.path.join(self.tmp, "rules.json"), "w") as f:
            json.dump(rules, f)
        self.fake("nft", 'case "$1" in -j) cat %s/rules.json ;; insert) echo ok ;; esac' % self.tmp)
        self.assertEqual(self.a.firewall(9001), [("nftables", "opened")])
        self.assertIn('nft insert rule inet filter input tcp dport 9001 accept comment "fatllm"', self.calls())
        self.assertNotIn("forward tcp", self.calls())


class DoctorTest(HubCase):
    extra = {"FATLLM_RAW": "file:///nowhere"}

    def test_hub_checks_itself(self):
        r = json.loads(self.c.call("/doctor", timeout=60)[2])
        by = {c["what"]: c for c in r["checks"]}
        self.assertEqual(by["disk"]["state"], "good")
        self.assertEqual(by["keys"]["state"], "good")
        self.assertIn("firewall", by)
        _, k = self.c.json("/admin/keys", {"name": "ro-doc", "ro": True})
        ro = Client(self.c.base.rsplit("/", 1)[0] + "/" + k["key"].rsplit("/", 1)[1])
        self.assertEqual(ro.call("/doctor", timeout=60)[0], 200)
        p = subprocess.run([sys.executable, AGENT, "admin", "doctor"], env=self.env, stdout=subprocess.PIPE, timeout=60)
        self.assertEqual(p.returncode, 0)
        self.assertIn(b"good\x1fagent\x1fanswers on port", p.stdout)


# ================================================================================ a node in trouble

class TlsFront(object):
    """Like Caddy in front of the hub: TLS by name with its own certificate, requests passed on."""

    def __init__(self, crt, key, target_port, tls_up=True):
        self.tls_up = tls_up
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(crt, key)
        self.target, self.count = target_port, 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        try:
            c = self.ctx.wrap_socket(c, server_side=True)
            head = b""
            while b"\r\n\r\n" not in head:
                d = c.recv(4096)
                if not d:
                    return
                head += d
            self.count += 1
            head, rest = head.split(b"\r\n\r\n", 1)
            host = re.search(rb"(?i)host: *([^\r\n]+)", head).group(1)
            head = re.sub(rb"(?i)\r\nconnection:[^\r\n]*", b"", head)
            # the whole request first: reading and writing one TLS socket at the same time can block
            length = int((re.search(rb"(?i)content-length: *(\d+)", head) or [0, 0])[1])
            while len(rest) < length:
                d = c.recv(65536)
                if not d:
                    return
                rest += d
            head += b"\r\nX-Forwarded-For: 203.0.113.7\r\nX-Forwarded-Host: " + host + b"\r\nConnection: close"
            up = socket.create_connection(("127.0.0.1", self.target), 10)
            if self.tls_up:
                up = ssl._create_unverified_context().wrap_socket(up)
            up.sendall(head + b"\r\n\r\n" + rest)
            self.pipe(up, c)
        except (OSError, ValueError, AttributeError):
            pass
        finally:
            c.close()

    @staticmethod
    def pipe(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except (OSError, ValueError):
            pass


class SlowLine:
    """Forwards connections; what the hub sends goes through at `rate` bytes a second."""

    def __init__(self, target, rate):
        self.target, self.rate, self.next = target, rate, 0
        self.lock = threading.Lock()
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
                up = socket.socket()
                up.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
                up.connect(("127.0.0.1", self.target))
            except OSError:
                return
            threading.Thread(target=self.pipe, args=(c, up, 0), daemon=True).start()
            threading.Thread(target=self.pipe, args=(up, c, self.rate), daemon=True).start()

    def pipe(self, a, b, rate):
        try:
            while True:
                d = a.recv(16384)
                if not d:
                    break
                if rate:
                    with self.lock:
                        at = max(self.next, time.time())
                        self.next = at + len(d) / float(rate)
                    time.sleep(max(0, at - time.time()))
                b.sendall(d)
        except OSError:
            pass
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


@unittest.skipUnless(shutil.which("openssl"), "needs openssl")
class NodeTroubleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.procs = []
        self.port = free_port()
        self.crt, self.key = make_cert(self.tmp)
        self.keys = os.path.join(self.tmp, "keys.json")
        write_keys(self.keys)
        self.url = "https://127.0.0.1:%d" % self.port
        self.hub_env = dict(os.environ, FATLLM_ROLE="hub", FATLLM_LOCAL_PORT=str(self.port), FATLLM_KEYS=self.keys,
                            FATLLM_LISTEN="127.0.0.1", FATLLM_TLS_CERT=self.crt, FATLLM_TLS_KEY=self.key,
                            FATLLM_MODE="direct", FATLLM_PUBLIC_URL=self.url,
                            FATLLM_STATE_DIR=os.path.join(self.tmp, "hub-state"),
                            FATLLM_LOG_DIR=os.path.join(self.tmp, "hub-log"), FATLLM_NODE_ONLINE="5",
                            FATLLM_POLL_WAIT="2")
        self.c = Client(self.url + "/" + TOKEN, cafile=self.crt)
        self.app = os.path.join(self.tmp, "node-app")
        os.makedirs(self.app)
        shutil.copy(AGENT, os.path.join(self.app, "agent.py"))
        self.conf = os.path.join(self.tmp, "node.env")
        self.state = os.path.join(self.tmp, "node-state")
        self.node_env = dict(os.environ, FATLLM_ROLE="node", FATLLM_NAME="iran", FATLLM_HUB=self.url,
                             FATLLM_HUB_CA=self.crt, FATLLM_STATE_DIR=self.state,
                             FATLLM_LOG_DIR=os.path.join(self.tmp, "node-log"), FATLLM_CONF=self.conf,
                             FATLLM_UI=os.path.join(self.app, "ui.sh"),
                             FATLLM_CLI_DEST=os.path.join(self.app, "fatllm"), FATLLM_POLL_WAIT="2",
                             FATLLM_RESTART="true", FATLLM_HUB_SNI="www.example.com", FATLLM_HUB_SNIS="",
                             _AGENT=os.path.join(self.app, "agent.py"))

    def tearDown(self):
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(5)
                except subprocess.TimeoutExpired:
                    p.kill()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def start(self, env):
        p = start_agent(dict(env))
        self.procs.append(p)
        return p

    def start_hub(self, **extra):
        self.hub_env.update(extra)
        p = self.start(self.hub_env)

        def up():
            try:
                return self.c.call("/info")[0] == 200
            except OSError:
                return False
        self.assertTrue(wait_until(up))
        return p

    def join(self, name="iran"):
        _, r = self.c.json("/admin/servers", {"name": name})
        self.command = r["command"]
        token = re.search(r"/(join_[A-Za-z0-9_-]+)", self.command).group(1)
        self.script = self.c.call("", base=self.url + "/" + token)[2].decode()
        self.node_env["FATLLM_NODE_TOKEN"] = re.search(r"NODE_TOKEN='(node_[^']+)'", self.script).group(1)
        with open(self.conf, "w") as f:
            f.write("".join("%s=%s\n" % (k, v) for k, v in self.node_env.items() if k.startswith("FATLLM_")))

    def settings(self):
        with open(self.conf) as f:
            return dict(ln.rstrip("\n").split("=", 1) for ln in f if "=" in ln)

    def node(self, name="iran"):
        _, r = self.c.json("/servers?json=1", method="GET")
        return next((s for s in r["servers"] if s["name"] == name), {})

    def online(self):
        return bool(self.node().get("online"))

    def test_upload_over_a_slow_line(self):
        """Nothing is heard from the node while a big answer is on its way to it: it is not offline then."""
        self.start_hub()
        self.join()
        line = SlowLine(self.port, 200000)
        self.start(dict(self.node_env, FATLLM_HUB="https://127.0.0.1:%d" % line.port))
        self.assertTrue(wait_until(self.online))
        data, dest = os.urandom(1500000), os.path.join(self.tmp, "over-slow")
        seen = []
        up = threading.Thread(target=lambda: seen.append(self.c.call(
            "/file?on=iran&path=" + quote(dest), data, "PUT", timeout=60)))
        up.start()
        offline = 0
        while up.is_alive():
            offline += not self.online()
            time.sleep(0.3)
        self.assertEqual(seen[0][0], 200, seen[0][2])
        self.assertEqual(offline, 0)
        with open(dest, "rb") as f:
            self.assertTrue(f.read() == data)

    def test_two_machines_with_one_key(self):
        """A server's disk was copied: the copy comes with the same name and key."""
        self.start_hub()
        self.join()
        a = self.start(self.node_env)
        self.assertTrue(wait_until(self.online))
        twin = dict(self.node_env, FATLLM_STATE_DIR=os.path.join(self.tmp, "twin"),
                    FATLLM_LOG_DIR=os.path.join(self.tmp, "twin-log"))
        b = self.start(twin)
        self.assertTrue(wait_until(lambda: "another machine" in str(self.node().get("note")), 20), self.node())
        pids = {self.c.call("/run?on=iran&raw=1", b"echo $FATLLM_STATE_DIR; grep -a PPid /proc/$PPID/status", "POST")[2]
                for _ in range(8)}
        self.assertEqual(len(pids), 1, pids)            # every command goes to the same one of the two
        self.assertTrue(self.online())
        # the one that is in use stops: the other takes over by itself
        states = {}
        for p, d in ((a, self.state), (b, twin["FATLLM_STATE_DIR"])):
            with open(os.path.join(d, "node.json")) as f:
                states[p] = json.load(f)
        used = [p for p in states if states[p].get("connected")]
        self.assertEqual(len(used), 1, states)
        other = b if used[0] is a else a
        self.assertIn("another machine", states[other]["error"])

    def test_a_late_poll_is_not_a_second_machine(self):
        """A poll of the run before the restart was stuck on the way and arrives after the new run's."""
        a = load_agent("fatllm_agent_late")
        lk = a.NodeLink("iran")

        def poll(instance):
            r = lk.admit(instance, "1.2.3.4")
            if r:
                lk.last_seen = time.time()
            return r
        self.assertTrue(poll("old"))
        self.assertTrue(poll("new"))
        self.assertIsNone(poll("old"))              # once more, late
        self.assertTrue(poll("new"))
        self.assertEqual(lk.note(), "")
        for _ in range(3):                          # it goes on: it is alive, so there are two
            last = poll("old")
        self.assertTrue(last)
        self.assertIn("another machine", lk.note())
        self.assertIs(poll("new"), False)

    def test_a_restart_is_not_a_second_machine(self):
        self.start_hub()
        self.join()
        for _ in range(3):
            p = self.start(self.node_env)
            self.assertTrue(wait_until(lambda: self.c.call("/run?on=iran", b"true", "POST")[0] == 200))
            p.terminate()
            p.wait(5)
        self.start(self.node_env)
        self.assertTrue(wait_until(lambda: self.c.call("/run?on=iran", b"true", "POST")[0] == 200))
        self.assertFalse(self.node().get("note"))

    @unittest.skipUnless(shutil.which("curl"), "needs curl")
    def test_agent_restarts_while_a_command_runs(self):
        """Killed or updated: the command goes on, and whoever waits for it gets its answer at once."""
        self.start_hub()
        self.join()
        p = self.start(self.node_env)
        self.assertTrue(wait_until(self.online))
        env = dict(os.environ, HOME=self.tmp, FATLLM_KEY=self.c.base, FATLLM_CERT_FILE=self.crt, NO_PROXY="*",
                   no_proxy="*")
        t = time.time()
        srv = subprocess.Popen([SRV, "--on", "iran", "echo a; sleep 5; echo b; exit 7"], env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertTrue(wait_until(lambda: b"sleep 5" in self.c.call("/jobs?on=iran")[2]))
        p.send_signal(signal.SIGKILL)
        p.wait(5)
        self.start(self.node_env)
        out, err = srv.communicate(timeout=60)
        self.assertEqual((srv.returncode, out.split(b"[")[0]), (7, b"a\nb\n"), err)
        self.assertLess(time.time() - t, 20)

    def test_what_a_failed_call_says(self):
        """Whether the command may be running there decides what the agent does next."""
        self.start_hub(FATLLM_NODE_ONLINE="3")
        self.join()
        p = self.start(self.node_env)
        self.assertTrue(wait_until(self.online))
        jid, got = "abcdef012345", []
        t = threading.Thread(target=lambda: got.append(self.c.call(
            "/run?on=iran&wait=20&id=" + jid, b"sleep 15", "POST", timeout=60)))
        t.start()
        self.assertTrue(wait_until(lambda: jid.encode() in self.c.call("/jobs?on=iran")[2]))
        p.send_signal(signal.SIGSTOP)
        t.join(30)
        p.send_signal(signal.SIGCONT)
        code, _, body = got[0]
        self.assertEqual(code, 503, body)
        self.assertIn(b"job " + jid.encode(), body)
        self.assertIn(b"do not start it again", body)
        entries = json.loads(self.c.call("/audit?json=1&on=iran")[2])["entries"]
        self.assertEqual(len([e for e in entries if e.get("job") == jid]), 1)

    def test_an_update_whose_answer_got_lost_in_the_restart(self):
        a = load_agent("fatllm_agent_lost_answer", FATLLM_KEYS=os.path.join(self.tmp, "keys.json"))
        lk = a.link_for("iran")

        def lost(name, op, args, ctx):
            threading.Timer(0.5, lambda: setattr(lk, "info", {"version": a.VERSION, "build": a.BUILD})).start()
            raise a.Restarted(503, "server iran restarted its agent; try again")
        a.call = lost
        a.update_node("iran", {}, {})               # it runs the new program: that is what counts

    def test_checkup_tries_all_ways_at_once(self):
        a = load_agent("fatllm_agent_ways", FATLLM_ROLE="node", FATLLM_HUB=self.url, FATLLM_NODE_TOKEN="node_x",
                       FATLLM_HUB_CA=self.crt, FATLLM_HUB_SNI="a.example", FATLLM_HUB_SNIS="b.example c.example d.example")
        link = a.HubLink()
        self.assertGreaterEqual(len(link.routes), 4)

        def dead(route, timeout):
            time.sleep(1)
            raise OSError("no answer")
        link.open = dead
        t = time.time()
        out = link.test()
        self.assertLess(time.time() - t, 2.5)
        self.assertEqual([e for _, e in out], ["no answer"] * len(link.routes))

    def test_blocked_port_goes_through_the_name_on_443(self):
        front_dir = os.path.join(self.tmp, "front")
        os.makedirs(front_dir)
        front = TlsFront(*make_cert(front_dir), target_port=self.port)
        self.start_hub(FATLLM_NAME_URL="https://localhost:%d" % front.port)
        self.join()
        self.assertIn("ALT='https://localhost:%d'" % front.port, self.script)
        env = dict(self.node_env, FATLLM_HUB="https://127.0.0.1:%d" % free_port(),    # the hub's port is blocked here
                   FATLLM_HUB_ALT="https://localhost:%d" % front.port, SSL_CERT_FILE=os.path.join(front_dir, "cert.pem"))
        self.start(env)
        self.assertTrue(wait_until(self.online, 20))
        self.assertGreater(front.count, 0)
        self.assertIn("by name", self.node()["via"])
        self.assertIn(b"through", self.c.call("/run?on=iran", b"echo through", "POST")[2])
        front.sock.close()

    def test_offline_while_the_hub_moved(self):
        """It comes back by name, and the hub tells it the address (and certificate) it has now."""
        front_dir = os.path.join(self.tmp, "front")
        os.makedirs(front_dir)
        front = TlsFront(*make_cert(front_dir), target_port=self.port)
        self.start_hub(FATLLM_NAME_URL="https://localhost:%d" % front.port, FATLLM_PUBLIC_URL=self.url)
        self.join()
        gone = "https://127.0.0.1:%d" % free_port()
        self.node_env.update(FATLLM_HUB=gone, FATLLM_HUB_CA="", FATLLM_HUB_ALT="https://localhost:%d" % front.port,
                             SSL_CERT_FILE=os.path.join(front_dir, "cert.pem"))
        with open(self.conf, "w") as f:
            f.write("".join("%s=%s\n" % (k, v) for k, v in self.node_env.items() if k.startswith("FATLLM_")))
        self.start(self.node_env)
        self.assertTrue(wait_until(lambda: self.settings()["FATLLM_HUB"] == self.url, 30))
        self.assertEqual(self.settings()["FATLLM_HUB_PREV"], gone)
        with open(self.settings()["FATLLM_HUB_CA"]) as f, open(self.crt) as g:
            self.assertEqual(f.read(), g.read())
        front.sock.close()

    def test_an_own_name_is_also_followed_by_dns(self):
        for alt, dns in (("https://ai.example.com", True), ("https://fat.1-2-3-4.sslip.io", False)):
            a = load_agent("fatllm_agent_dns%d" % dns, FATLLM_ROLE="node", FATLLM_HUB="https://1.2.3.4:9001",
                           FATLLM_NODE_TOKEN="node_x", FATLLM_HUB_ALT=alt)
            self.assertEqual([r.addr for r in a.HubLink().routes if r.kind == "alt"],
                             ["1.2.3.4"] + (["ai.example.com"] if dns else []))

    def test_the_hub_tells_its_second_address(self):
        self.start_hub(FATLLM_NAME_URL="https://fat.example.test")
        self.join()
        self.assertIn("--resolve 'fat.example.test:443:127.0.0.1' 'https://fat.example.test/join_", self.command)
        self.assertEqual(subprocess.run(["bash", "-n", "-c", self.command]).returncode, 0)
        self.assertEqual(subprocess.run(["bash", "-n"], input=self.script.encode()).returncode, 0)
        self.start(self.node_env)
        self.assertTrue(wait_until(lambda: self.settings().get("FATLLM_HUB_ALT") == "https://fat.example.test", 15))

    def test_a_wrong_new_hub_address_is_survived(self):
        self.start_hub()
        self.join()
        first = self.start(self.node_env)
        self.assertTrue(wait_until(self.online, 20))
        bad = "https://127.0.0.1:%d" % free_port()
        with open(self.crt) as f:
            _, r = self.c.json("/admin/servers/rehome", {"url": bad, "ca": f.read()})
        self.assertEqual(r["servers"]["iran"], "moved")
        first.terminate()
        first.wait(5)
        self.assertTrue(wait_until(lambda: not self.online(), 10))
        env = dict(self.node_env, **self.settings())        # like systemd: the settings file is the environment
        self.assertEqual(env["FATLLM_HUB"], bad)
        self.start(env)
        self.assertTrue(wait_until(self.online, 25))        # it found its way back to the old address
        self.assertIn("old address", self.node()["via"])

    def test_a_hub_that_did_not_move_after_all(self):
        """The hub told its nodes a new address, but the move failed and it stayed where it was: they
        make the old address their own again."""
        self.start_hub()
        self.join()
        self.node_env.update(FATLLM_HUB_PREV=self.url, FATLLM_HUB_PREV_CA=self.crt, FATLLM_MOVE_PATIENCE="2",
                             FATLLM_HUB="https://127.0.0.1:%d" % free_port(), FATLLM_HUB_CA="")
        with open(self.conf, "w") as f:
            f.write("".join("%s=%s\n" % (k, v) for k, v in self.node_env.items() if k.startswith("FATLLM_")))
        self.start(self.node_env)
        self.assertTrue(wait_until(lambda: self.settings()["FATLLM_HUB"] == self.url, 40))
        with open(self.settings()["FATLLM_HUB_CA"]) as f, open(self.crt) as g:
            self.assertEqual(f.read(), g.read())

    def test_node_doctor(self):
        self.start_hub(FATLLM_NAME_URL="https://127.0.0.2:%d" % free_port())
        self.join()
        self.start(dict(self.node_env, FATLLM_HUB_SNIS="www.example.org"))
        self.assertTrue(wait_until(self.online, 20))
        r = json.loads(self.c.call("/doctor?on=iran", timeout=60)[2])
        ways = [c for c in r["checks"] if c["what"] == "way"]
        self.assertGreaterEqual(len(ways), 3)
        self.assertEqual(ways[0]["state"], "good")

    def test_a_hub_with_a_public_certificate_drops_the_pin(self):
        self.start_hub()
        self.join()
        self.start(self.node_env)
        self.assertTrue(wait_until(self.online, 20))
        self.c.json("/admin/servers/rehome", {"url": "https://hub.example.test"})
        self.assertEqual(self.settings()["FATLLM_HUB_CA"], "")
        self.assertEqual(self.settings()["FATLLM_HUB_PREV"], self.url)

    def test_another_certificate_is_refused(self):
        self.start_hub()
        self.join()
        other = os.path.join(self.tmp, "other")
        os.makedirs(other)
        agent = load_agent("fatllm_agent_pin", **dict(
            {k: v for k, v in self.node_env.items() if k.startswith("FATLLM_")}, FATLLM_HUB_CA=make_cert(other)[0]))
        with self.assertRaisesRegex(OSError, "not the hub"):
            agent.HubLink().post("/node/poll", {"wait": 0}, 5)

    def test_connection_stays_open_and_every_result_reaches_the_log(self):
        self.start_hub()
        self.join()
        node = self.start(self.node_env)
        self.assertTrue(wait_until(self.online, 20))

        def ports():
            with open("/proc/%d/net/tcp" % node.pid) as f:
                rows = [ln.split() for ln in f]
            return {r[1] for r in rows if r[2] == "0100007F:%04X" % self.port and r[3] == "01"}
        for _ in range(4):
            self.assertIn(b"exit 0", self.c.call("/run?on=iran", b"true", "POST")[2])
        before = ports()
        for _ in range(10):
            self.c.call("/run?on=iran", b"true", "POST")
        self.assertTrue(ports() & before)                   # not a new connection for every call
        # nobody asks for this command again, yet the activity log learns how it ended
        _, h, _ = self.c.call("/run?on=iran&wait=0", b"sleep 1; exit 8", "POST")
        self.assertTrue(wait_until(lambda: [e for e in self.c.json("/audit", method="GET")[1]["entries"] if (
            e.get("a") == "done" and e.get("job") == h["X-Job"] and e.get("exit") == 8 and e.get("on") == "iran")], 8))

    def test_offline_node_gets_the_update_later(self):
        self.start_hub()
        self.join()
        self.assertEqual(self.c.json("/admin/servers/update", {})[1]["servers"], {"iran": "offline"})
        self.assertTrue(self.node().get("update_waiting"))
        path = os.path.join(self.app, "agent.py")
        with open(path) as f:
            text = f.read()
        with open(path, "w") as f:
            f.write(text.replace('VERSION = "%s"' % VERSION, 'VERSION = "2.0.9"'))
        self.start(self.node_env)

        def updated():
            with open(path) as f:
                return 'VERSION = "%s"' % VERSION in f.read()
        self.assertTrue(wait_until(updated, 20))
        self.assertFalse(self.node().get("update_waiting"))

    def test_another_build_with_the_same_version_is_updated_too(self):
        self.start_hub()
        self.join()
        self.assertEqual(self.c.json("/admin/servers/update", {})[1]["servers"], {"iran": "offline"})
        path = os.path.join(self.app, "agent.py")
        with open(path, "a") as f:
            f.write("# another build\n")
        self.start(self.node_env)

        def updated():
            with open(path) as f:
                return "# another build" not in f.read()
        self.assertTrue(wait_until(updated, 20))

    def test_an_update_that_does_not_work_is_undone(self):
        path, pidfile = os.path.join(self.app, "agent.py"), os.path.join(self.tmp, "pid")
        # the hub runs its own copy, so what it sends to the node can be changed here
        hub_app = os.path.join(self.tmp, "hub-app")
        os.makedirs(hub_app)
        hub_copy = os.path.join(hub_app, "agent.py")
        shutil.copy(AGENT, hub_copy)
        self.start_hub(_AGENT=hub_copy)
        self.join()
        env = dict(self.node_env, FATLLM_RESTART="kill $(cat %s)" % pidfile, FATLLM_UPDATE_TRIES="5")
        env.pop("_AGENT")
        # a small systemd: starts the agent again whenever it ends
        sup = subprocess.Popen(["bash", "-c", "while :; do %s %s & echo $! >%s; wait $!; sleep 0.3; done"
                                % (sys.executable, path, pidfile)], env=env, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            self.assertTrue(wait_until(self.online, 20))
            with open(path) as f:
                good = f.read()

            def push(code):
                with open(hub_copy, "w") as f:
                    f.write(code)
                return self.c.json("/admin/servers/update", {"name": "iran"})[1]["servers"]["iran"]
            # 1. it does not even load: refused, nothing changes
            self.assertIn("does not start here", push(good + "\nraise SystemError('broken build')\n"))
            with open(path) as f:
                self.assertEqual(f.read(), good)
            # 2. it loads but never reaches the hub: the old one comes back by itself
            self.assertEqual(push(good.replace('VERSION = "%s"' % VERSION, 'VERSION = "9.9.9"').replace(
                "def node_main():\n", "def node_main():\n    time.sleep(3600)\n")), "updated")
            self.assertTrue(wait_until(lambda: "9.9.9" in str(self.node().get("note")), 40), self.node())
            with open(path) as f:
                self.assertEqual(f.read(), good)
            self.assertIn(b"alive", self.c.call("/run?on=iran", b"echo alive", "POST")[2])
        finally:
            os.killpg(sup.pid, signal.SIGKILL)
            sup.wait()


class LostPollTest(unittest.TestCase):
    """The hub's side of a poll whose answer got lost on the way."""

    def setUp(self):
        self.a = load_agent("fatllm_agent_lost")
        self.lk = self.a.NodeLink("n")

    def add(self, *rids):
        for r in rids:
            self.lk.pending[r] = (threading.Event(), {})
            self.lk.queue.append({"rid": r, "n": len(self.lk.pending)})

    def rids(self, items):
        return [i["rid"] for i in items]

    def test_unconfirmed_work_is_sent_again_in_order(self):
        self.add("a", "b")
        turn = self.lk.arrived([])
        self.assertEqual(self.rids(self.lk.take(turn, 0, True)), ["a", "b"])
        self.add("c")
        turn = self.lk.arrived([])                      # the node never got a and b
        self.assertEqual(self.rids(self.lk.take(turn, 0, True)), ["a", "b", "c"])
        turn = self.lk.arrived(["a", "b", "c"])         # now it did
        self.assertEqual(self.lk.take(turn, 0, True), [])

    def test_answered_or_given_up_work_is_not_sent_again(self):
        self.add("a", "b")
        self.lk.take(self.lk.arrived([]), 0, True)
        self.lk.pending.pop("a")
        self.assertEqual(self.rids(self.lk.take(self.lk.arrived([]), 0, True)), ["b"])

    def test_a_dead_poll_does_not_take_new_work(self):
        old = self.lk.arrived([])
        got = []
        t = threading.Thread(target=lambda: got.append(self.lk.take(old, 5, True)))
        t.start()
        time.sleep(0.2)
        new = self.lk.arrived([])
        t.join(2)
        self.add("a")
        self.assertEqual(got, [[]])
        self.assertEqual(self.rids(self.lk.take(new, 0, True)), ["a"])


if __name__ == "__main__":
    unittest.main()
