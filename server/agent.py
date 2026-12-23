#!/usr/bin/env python3
"""FATLLM agent: full shell access to one or more servers for an AI agent.

Two roles, one file (Python 3.6+, standard library only):

  hub   The server the AI talks to, over HTTPS with a secret key as the first path segment
        (https://host:9001/<key>/run) or "Authorization: Bearer <key>". It runs commands itself
        and forwards them to its nodes.
  node  Any other server. It never listens on the network: it dials OUT to the hub over HTTPS
        and long-polls for work. So it needs no open port and works behind NAT, firewalls and
        networks that block inbound connections (e.g. a server in Iran reached from abroad).

Every operation (run, job, kill, read, write, list, stats...) goes through one op layer, so
"on this server" and "on that node" behave the same. Commands run as jobs with their output and
exit code in files: they survive dropped connections and agent restarts, and a client that lost
its connection asks for the same job id again instead of starting the command twice.

Hub HTTP API (after the key; add ?on=<server> to target a node):
  GET  /                 usage guide for the AI (plain text)
  GET  /servers          the hub and its nodes, online or not
  POST /run              run a bash command as root (body = command, or JSON)
  GET  /job/<id>         output and status of a running command   POST /job/<id>/kill
  GET  /jobs             recent commands
  GET  /file?path=       download a file / list a directory      PUT /file?path=  upload
  GET  /info  /stats     server facts                            GET /audit  activity log
  GET  /doctor           check everything FATLLM needs and repair what is safe to repair
  GET  /srv              a small client script with the key built in
  GET  /panel            the owner's web panel
  POST /mcp              MCP server (Streamable HTTP, JSON answers)
  /admin/...             keys, expiry, servers, turn off (used by the panel and `fatllm`)
"""
import base64
import errno
import http.client
import fcntl
import hashlib
import hmac
import json
import locale
import os
import platform
import re
import secrets
import shlex
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import TCPServer, ThreadingMixIn
from urllib.parse import parse_qs, quote, unquote, urlsplit

VERSION = "2.2.0"

ENV = os.environ.get
ROLE = ENV("FATLLM_ROLE", "hub").strip() or "hub"
NAME = (ENV("FATLLM_NAME", "") or ("main" if ROLE == "hub" else socket.gethostname())).strip()
LISTEN = ENV("FATLLM_LISTEN", "") or "127.0.0.1"
PORT = int(ENV("FATLLM_LOCAL_PORT", "") or 47100)
MODE = ENV("FATLLM_MODE", "direct").strip() or "direct"
PUBLIC_URL = ENV("FATLLM_PUBLIC_URL", "").strip().rstrip("/")
# A second address by name on port 443 (https://fat.<ip>.sslip.io), served by a local Caddy in front of
# this agent. Cloud agents (Claude Code on the web, claude.ai) can only reach https://<name>:443.
NAME_URL = ENV("FATLLM_NAME_URL", "").strip().rstrip("/")
TLS_CERT = ENV("FATLLM_TLS_CERT", "").strip()
TLS_KEY = ENV("FATLLM_TLS_KEY", "").strip()
STATE_DIR = ENV("FATLLM_STATE_DIR", "/var/lib/fatllm")
LOG_DIR = ENV("FATLLM_LOG_DIR", "/var/log/fatllm")
CONF_PATH = ENV("FATLLM_CONF", "/etc/fatllm/fatllm.env")
KEYS_FILE = ENV("FATLLM_KEYS", "/etc/fatllm/keys.json")
APP_DIR = os.path.dirname(os.path.abspath(__file__))
CLIENT_SCRIPT = ENV("FATLLM_CLIENT", os.path.join(APP_DIR, "srv"))
PANEL_FILE = ENV("FATLLM_PANEL", os.path.join(APP_DIR, "panel.html"))
UI_FILE = ENV("FATLLM_UI", os.path.join(APP_DIR, "ui.sh"))
CLI_FILE = ENV("FATLLM_CLI", os.path.join(APP_DIR, "fatllm"))
LEGACY_TOKEN = ENV("FATLLM_TOKEN", "").strip()
LEGACY_EXPIRES = int(ENV("FATLLM_EXPIRES", "0") or 0)
# node side
HUB_URL = ENV("FATLLM_HUB", "").strip().rstrip("/")
NODE_TOKEN = ENV("FATLLM_NODE_TOKEN", "").strip()
HUB_CA = ENV("FATLLM_HUB_CA", "").strip()
# other ways to the same hub, used when the first one stops working: its by-name address on port 443
# (told by the hub), and the address it had before it moved
HUB_ALT = ENV("FATLLM_HUB_ALT", "").strip().rstrip("/")
HUB_PREV = ENV("FATLLM_HUB_PREV", "").strip().rstrip("/")
HUB_PREV_CA = ENV("FATLLM_HUB_PREV_CA", "").strip()
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$")
HOSTPORT_RE = re.compile(r"^(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9.-]{1,253})(:\d{1,5})?$")
# A pinned (self-signed) hub is checked by its certificate, not its name, so the node may put an
# everyday site name in TLS (SNI). Networks that cut TLS sent to a bare IP or to an unknown name
# (Iran) let such a connection through. HUB_SNI is the name that got through last time.
HUB_SNI = ENV("FATLLM_HUB_SNI", "").strip()
HUB_SNIS = [h for h in ENV("FATLLM_HUB_SNIS", "").replace(",", " ").split() if HOST_RE.match(h)]
HUB_PROXY = ENV("FATLLM_PROXY", "").strip()   # http://host:port on the node (e.g. a VPN client), optional
# the names a hub offers its nodes, tried in this order (then the bare address)
COVERS = [h for h in (ENV("FATLLM_COVERS", "") or "www.speedtest.net www.digikala.com www.google.com "
                      "www.microsoft.com").replace(",", " ").split() if HOST_RE.match(h)]
UNIT_FILE = ENV("FATLLM_UNIT", "/etc/systemd/system/fatllm.service")
RESTART = ENV("FATLLM_RESTART", "systemctl restart fatllm")   # how a node restarts itself (tests: true)

JOBS_DIR = os.path.join(STATE_DIR, "jobs")
RAM_JOBS_DIR = ENV("FATLLM_RAM_JOBS", "/run/fatllm-jobs")      # the same in memory, for when the disk is full
SPOOL_DIR = os.path.join(STATE_DIR, "spool")
PARTS_DIR = os.path.join(STATE_DIR, "parts")   # notes of half-finished uploads, so leftovers get removed
AUDIT_LOG = os.path.join(LOG_DIR, "audit.log")
CLI_TOKEN_FILE = os.path.join(STATE_DIR, "cli.token")   # lets `fatllm` on this server talk to the agent

DEFAULT_WAIT = 50          # seconds /run waits before handing back a job id
MAX_WAIT = 600
MAX_OUTPUT = 1000000       # bytes of output per answer (head + tail kept)
MAX_COMMAND = 10 * 1024 * 1024
MAX_JSON = 64 * 1024 * 1024
CHUNK = 4 * 1024 * 1024    # file bytes per hub<->node message, at most
FIRST_CHUNK = 512 * 1024   # an upload to a node starts with this; then as much as goes over in a few seconds
MAX_RUNNING = 64
MAX_CONNECTIONS = 600
MAX_FROM_ONE = 200         # of them from one address, so that one client cannot take them all
MAX_LOG = int(ENV("FATLLM_MAX_LOG", "") or 2 << 30)     # a command that prints more than this is stopped
RAM_SPACE = 64 << 20       # memory for the output of all commands while the disk is full
MAX_RAM_LOG = 16 << 20     # of it for one command
KEEP_DONE_JOBS = 6 * 3600
PART_TTL = 6 * 3600
FAIL_LIMIT = 30            # bad-key requests per IP per 10 minutes
NODE_ONLINE = int(ENV("FATLLM_NODE_ONLINE", "") or 45)  # online if heard from in the last N seconds
POLL_WAIT = int(ENV("FATLLM_POLL_WAIT", "") or 25)      # how long one long-poll is held open
HEARTBEAT = 5              # a held poll sends one byte this often: a dead link is noticed in seconds
CONNECT_TIMEOUT = 12
MOVE_PATIENCE = int(ENV("FATLLM_MOVE_PATIENCE", "") or 180)     # see node_main: a hub that did not move after all
JOIN_TTL = 2 * 3600
SHELL = shutil.which("bash") or "/bin/sh"
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"
MCP_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
JOB_ID = re.compile(r"^[0-9a-f]{8,32}$")
NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$")

try:
    with open(os.path.abspath(__file__), "rb") as _f:
        BUILD = hashlib.sha256(_f.read()).hexdigest()[:12]      # two builds can carry one version number
except OSError:
    BUILD = ""
INSTANCE = secrets.token_hex(8)      # this run of the agent: tells a node from a copy of it (a cloned disk)
LOCK = threading.Lock()
JOBS = {}
FAILS = {}
LAST_USED = {}


class OpError(Exception):
    def __init__(self, code, message):
        Exception.__init__(self, message)
        self.code = code
        self.message = message


class Restarted(OpError):
    """The node's agent was restarted while a call waited for its answer."""


# ============================================================================= helpers

def now():
    return int(time.time())


def iso(t=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t if t is not None else time.time()))


def clamp(value, low, high, default):
    try:
        value = int(float(value))
    except (TypeError, ValueError):
        return default
    return max(low, min(high, value))


def boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            return f.read().strip()
    except OSError:
        return ""


def proc_birth(pid):
    """Start time of a process (so a reused pid is never taken for ours), or None when it is gone."""
    try:
        with open("/proc/%d/stat" % pid, "rb") as f:
            rest = f.read().rsplit(b")", 1)[1].split()
        return None if rest[0] in (b"Z", b"X") else int(rest[19])
    except (OSError, ValueError, IndexError):
        return None


def write_atomic(path, data, mode=0o600, sync=True):
    """Replace a small file so that a crash or a full disk never leaves half of it."""
    tmp = "%s.tmp-%d-%d" % (path, os.getpid(), threading.get_ident() % 100000)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode("utf-8"))
            if sync:
                f.flush()
                os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        quiet_unlink(tmp)
        raise


def quiet_unlink(*paths):
    for p in paths:
        try:
            os.unlink(p)
        except OSError:
            pass


def truthy(value):
    return str(value).lower() in ("1", "true", "yes", "on")


def b64e(data):
    return base64.b64encode(data).decode("ascii")


def b64d(text):
    return base64.b64decode(text if isinstance(text, bytes) else text.encode("ascii"))


def same(a, b):
    return hmac.compare_digest(str(a).encode("utf-8", "replace"), str(b).encode("utf-8", "replace"))


def text_bytes(text):
    """UTF-8; a file name or output that was not UTF-8 gets its own bytes back."""
    try:
        return text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace")


def json_bytes(obj):
    # (a broken character becomes its \uXXXX escape, which is valid JSON)
    return (json.dumps(obj, ensure_ascii=False, indent=1) + "\n").encode("utf-8", "backslashreplace")


SECRET = re.compile(rb"((?:fat|cli|node|join)_)([A-Za-z0-9_-]{20,})")


def mask(data):
    """Keys in bytes, starred out in place. For a read-only key: with one of these it could do anything."""
    return SECRET.sub(lambda m: m.group(1) + b"*" * len(m.group(2)), data)


def mask_text(text):
    return mask(text.encode("utf-8", "surrogatepass")).decode("utf-8", "surrogatepass")


def new_token(prefix):
    return prefix + secrets.token_urlsafe(32)


def ensure_dirs(*dirs):
    for d in dirs:
        os.makedirs(d, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass


def audit(entry):
    """One JSON line per action. Never the key itself."""
    entry = dict(entry)
    entry.setdefault("t", iso())
    for k in ("cmd", "path"):
        if isinstance(entry.get(k), str) and len(entry[k]) > 2000:
            entry[k] = entry[k][:2000] + "..."
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    try:
        with LOCK:
            if os.path.exists(AUDIT_LOG) and os.path.getsize(AUDIT_LOG) > 5 * 1024 * 1024:
                os.replace(AUDIT_LOG, AUDIT_LOG + ".1")
            with open(AUDIT_LOG, "a", encoding="utf-8", errors="backslashreplace") as f:
                f.write(line)
    except (OSError, ValueError):
        pass


def lines_backwards(path, block=262144):
    """The lines of a file, last one first, without reading the whole file."""
    try:
        f = open(path, "rb")
    except OSError:
        return
    with f:
        f.seek(0, os.SEEK_END)
        pos, rest = f.tell(), b""
        while pos > 0:
            step = min(block, pos)
            pos -= step
            f.seek(pos)
            parts = (f.read(step) + rest).split(b"\n")
            rest = parts[0]
            for line in reversed(parts[1:]):
                yield line.decode("utf-8", "replace")
        yield rest.decode("utf-8", "replace")


def read_audit(n=300, on=None, masked=False):
    out = []
    for path in (AUDIT_LOG, AUDIT_LOG + ".1"):
        for line in lines_backwards(path):
            if masked:
                line = mask_text(line)
            if not line.strip():
                continue
            if line.startswith("{"):
                try:
                    e = json.loads(line)
                except ValueError:
                    continue
            else:  # a version 1 line: "time ip action detail"
                p = line.split(" ", 3)
                if len(p) < 3:
                    continue
                e = {"t": p[0], "ip": p[1], "a": p[2], "detail": p[3] if len(p) > 3 else ""}
            if on and (e.get("on") or NAME) != on:
                continue
            out.append(e)
            if len(out) >= n:
                return out
    return out


def os_name():
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return platform.system()


def meminfo():
    out = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                key, rest = line.split(":", 1)
                if key in ("MemTotal", "MemAvailable", "SwapTotal", "SwapFree"):
                    out[key] = int(rest.split()[0]) * 1024
    except (OSError, ValueError):
        pass
    return out


def uptime_secs():
    try:
        with open("/proc/uptime") as f:
            return int(float(f.read().split()[0]))
    except (OSError, ValueError, IndexError):
        return None


def brief():
    mem = meminfo()
    return {"hostname": socket.gethostname(), "os": os_name(), "kernel": platform.release(),
            "arch": platform.machine(), "cpus": os.cpu_count() or 1, "version": VERSION, "build": BUILD,
            "mem_total": mem.get("MemTotal"), "uptime_s": uptime_secs()}


def stats():
    mem = meminfo()
    try:
        du = shutil.disk_usage("/")
        disk_total, disk_free = du.total, du.free
    except OSError:
        disk_total = disk_free = None
    try:
        load = [round(x, 2) for x in os.getloadavg()]
    except OSError:
        load = []
    with LOCK:
        running = sum(1 for j in JOBS.values() if not j.done.is_set())
    s = brief()
    s.update({"load": load, "mem_available": mem.get("MemAvailable"), "swap_total": mem.get("SwapTotal"),
              "swap_free": mem.get("SwapFree"), "disk_total": disk_total, "disk_free": disk_free,
              "jobs_running": running, "time": now(), "role": ROLE, "name": NAME})
    return s


def utf8_unfinished(data):
    """How many bytes at the end of data belong to a character that is not complete yet (0-3)."""
    for back in range(1, min(3, len(data)) + 1):
        b = data[-back]
        if b & 0xC0 == 0x80:
            continue
        need = 2 if b >> 5 == 6 else 3 if b >> 4 == 14 else 4 if b >> 3 == 30 else 1
        return back if need > back else 0
    return 0


def masked_piece(f, offset, length):
    """length bytes from offset with the keys starred out, also one that the piece would cut in two."""
    start = max(0, offset - 128)
    f.seek(start)
    data = mask(f.read(offset - start + length + 128))
    return data[offset - start:offset - start + length]


def read_log(path, offset=0, cap=MAX_OUTPUT, final=True, masked=False):
    """(text, next offset, cut) of a job log from offset, keeping head and tail when it is too long.
    While the command runs (final=False) half a character at the end waits for the next read."""
    def piece(f, at, n):
        if masked:
            return masked_piece(f, at, n)
        f.seek(at)
        return f.read(n)

    try:
        size = os.path.getsize(path)
    except OSError:
        return "", 0, False
    offset = max(0, min(offset, size))
    with open(path, "rb") as f:
        if size - offset <= cap:
            data = piece(f, offset, size - offset)
            hold = 0 if final else utf8_unfinished(data)
            if hold:
                data = data[:-hold]
            return data.decode("utf-8", "replace"), offset + len(data), False
        head_n = cap // 5
        tail_n = cap - head_n
        head = piece(f, offset, head_n)
        tail = piece(f, size - tail_n, tail_n)
    hold = 0 if final else utf8_unfinished(tail)
    end = size - hold
    if hold:
        tail = tail[:-hold]
    cut = utf8_unfinished(head)
    if cut:
        head = head[:-cut]
    skip = 0
    while skip < 3 and skip < len(tail) and tail[skip] & 0xC0 == 0x80:
        skip += 1
    tail = tail[skip:]
    skipped = end - offset - len(head) - len(tail)
    return (head.decode("utf-8", "replace")
            + "\n... [%d bytes skipped; full output on the server: %s] ...\n" % (skipped, path)
            + tail.decode("utf-8", "replace")), end, True


def persist_conf(key, value, path=None):
    """Set KEY=value in the env file the service reads (atomic). False when there is none."""
    path = path or CONF_PATH
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except OSError:
        return False
    out, found = [], False
    for line in lines:
        if line.startswith(key + "="):
            out.append("%s=%s" % (key, value))
            found = True
        else:
            out.append(line)
    if not found:
        out.append("%s=%s" % (key, value))
    write_atomic(path, "\n".join(out) + "\n")
    return True


def detached(script):
    """Run a shell snippet after we answered (it may restart or remove this agent)."""
    subprocess.Popen(["/bin/sh", "-c", script], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)


_CLI = []


def cli_token(create=False):
    """The secret `fatllm` on this server uses (root-only file; accepted only from 127.0.0.1)."""
    if _CLI:
        return _CLI[0]
    try:
        with open(CLI_TOKEN_FILE) as f:
            tok = f.read().strip()
    except OSError:
        tok = ""
    if len(tok) < 32 and create:
        tok = new_token("cli_")
        write_atomic(CLI_TOKEN_FILE, tok + "\n")
    if len(tok) >= 32:
        _CLI.append(tok)
        return tok
    return ""


_PIN = {}


def cert_pin(path):
    """sha256 pin of a certificate's public key, as curl's --pinnedpubkey wants it.
    Cached by the file's mtime, so a rotated certificate is re-pinned without a restart."""
    if not path or not os.path.exists(path):
        return ""
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        mtime = 0
    cached = _PIN.get(path)
    if cached and cached[0] == mtime:
        return cached[1]
    try:
        pub = subprocess.run(["openssl", "x509", "-in", path, "-pubkey", "-noout"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout
        der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "der"], input=pub,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout
        pin = "sha256//" + base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")
    except (OSError, subprocess.CalledProcessError):
        pin = ""
    _PIN[path] = (mtime, pin)
    return pin


# ============================================================================= key store (hub)

class Store(object):
    """keys.json on the hub: agent keys, nodes and pending joins. Shared with `agent.py admin`
    through a file lock; the agent re-reads it whenever it changes on disk. keys.json.bak always
    holds the same data: if one file is lost or damaged the other one takes over."""

    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()
        self._data = None
        self._mtime = None

    def _fresh(self):
        d = {"version": 2, "keys": [], "nodes": [], "joins": []}
        if len(LEGACY_TOKEN) >= 32:   # an install from version 1: keep its key working
            d["keys"].append({"name": "main", "token": LEGACY_TOKEN, "created": now(),
                              "expires": LEGACY_EXPIRES})
        else:
            d["keys"].append({"name": "main", "token": new_token("fat_"), "created": now(), "expires": 0})
        return d

    def _load(self, path):
        """The data of one file, None when it does not exist, False when it is damaged."""
        try:
            with open(path) as f:
                d = json.load(f)
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            return False
        if not isinstance(d, dict):
            return False
        for k in ("keys", "nodes", "joins"):
            if not isinstance(d.setdefault(k, []), list):
                return False
        return d if all(isinstance(x, dict) and x.get("name") for k in ("keys", "nodes", "joins")
                        for x in d[k]) else False

    def _read(self):
        d = self._load(self.path)
        if d:
            return d
        if d is False:
            try:
                os.replace(self.path, "%s.broken-%d" % (self.path, now()))
            except OSError:
                pass
        spare = self._load(self.path + ".bak")
        if spare:
            print("keys.json was %s; restored from keys.json.bak" % ("missing" if d is None else "damaged"),
                  file=sys.stderr, flush=True)
            return spare
        return None

    def _write(self, d):
        text = json.dumps(d, indent=1)
        write_atomic(self.path, text)
        try:
            write_atomic(self.path + ".bak", text)   # the same data, never an older key
        except OSError:
            pass

    def _stamp(self):
        try:
            return os.stat(self.path).st_mtime_ns
        except OSError:
            return None

    def data(self):
        with self.lock:
            stamp = self._stamp()
            if self._data is not None and stamp is not None and stamp == self._mtime:
                return self._data
            d = self._read() if stamp is not None else None
            if d is None or not d["keys"] or self._stamp() != stamp:
                self.modify(lambda dd: None)   # creates the file with a key, or writes the restored one
            else:
                self._data, self._mtime = d, stamp
            return self._data

    def modify(self, fn):
        with self.lock:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            with open(self.path + ".lock", "a") as lockf:
                fcntl.flock(lockf, fcntl.LOCK_EX)
                try:
                    d = self._read()
                    if d is None or not d["keys"]:
                        fresh = self._fresh()
                        d = d or fresh
                        d["keys"] = d["keys"] or fresh["keys"]
                    result = fn(d)
                    self._write(d)
                    self._data = d
                    self._mtime = self._stamp()
                    return result
                finally:
                    fcntl.flock(lockf, fcntl.LOCK_UN)

    # --- lookups
    def principal(self, token):
        """("key"|"node"|"join", record) for a token, or (None, None)."""
        if not token or len(token) < 20:
            return None, None
        d = self.data()
        t = now()
        for k in d["keys"]:
            if same(k.get("token", ""), token):
                if k.get("expires") and t > k["expires"]:
                    return None, None
                return "key", k
        for n in d["nodes"]:
            if same(n.get("token", ""), token):
                return "node", n
        for j in d["joins"]:
            if same(j.get("token", ""), token) and j.get("expires", 0) > t:
                return "join", j
        return None, None

    def node(self, name):
        for n in self.data()["nodes"]:
            if n["name"] == name:
                return n
        return None

    def key(self, name):
        for k in self.data()["keys"]:
            if k["name"] == name:
                return k
        return None


STORE = Store(KEYS_FILE)


# ============================================================================= jobs

# The command is read from a file, not from the command line: Linux limits one argument to 128 KB,
# `ps` would show it, and `pkill -f NAME` inside a command would find (and stop) the command itself.
# The outer sh writes the exit code to a file, so it is known even if the agent restarts meanwhile.
JOB_INNER = 'set -- "$(cat <&9)"; exec 9<&-; eval "shift;$1"'
JOB_OUTER = ('trap : TERM INT HUP; "$1" -c "$2" bash 9<"$3"; c=$?; '
             'echo $c >"$4.tmp" && mv -f "$4.tmp" "$4"; exit $c')


def job_file(jid, ext, folder=None):
    if folder is None:
        folder = RAM_JOBS_DIR if os.path.exists(os.path.join(RAM_JOBS_DIR, jid + ".log")) else JOBS_DIR
    return os.path.join(folder, "%s.%s" % (jid, ext))


def signature(cmd):
    return hashlib.sha256(cmd.encode("utf-8", "surrogatepass")).hexdigest()[:24]


def disk_is_full(folder, need=1 << 20):
    try:
        s = os.statvfs(folder)
    except OSError:
        return False
    return (s.f_bfree if os.geteuid() == 0 else s.f_bavail) * s.f_frsize < need


def memory_room():
    """The folder in memory, with room for one more command: the output of finished ones goes first."""
    ensure_dirs(RAM_JOBS_DIR)
    if RAM_JOBS_DIR.startswith("/run/") and os.geteuid() == 0 and not os.path.ismount(RAM_JOBS_DIR) \
            and not os.listdir(RAM_JOBS_DIR):       # a small space of its own: the rest of /run stays free
        tool("mount", "-t", "tmpfs", "-o", "size=%d,mode=700,nosuid,nodev" % RAM_SPACE, "fatllm", RAM_JOBS_DIR)
    with LOCK:
        jobs = sorted((j for j in JOBS.values() if j.folder == RAM_JOBS_DIR and j.done.is_set()),
                      key=lambda j: j.ended or 0)
    for shorten in (True, False):
        for job in jobs:
            used = 0
            for name in os.listdir(RAM_JOBS_DIR):
                try:
                    used += os.stat(os.path.join(RAM_JOBS_DIR, name)).st_blocks * 512
                except OSError:
                    pass
            if used < RAM_SPACE * 3 // 4 and not disk_is_full(RAM_JOBS_DIR, 2 << 20):
                return
            if shorten:
                job.shorten(1 << 16)
            else:
                with LOCK:
                    JOBS.pop(job.id, None)
                job.forget()


class Job(object):
    """One command. On disk: ID.log (output), ID.json (what it is), ID.exit (its exit code); from
    these an agent that restarted picks its running and finished commands up again."""

    def __init__(self, cmd, cwd, jid, who, folder=JOBS_DIR):
        self.id = jid or secrets.token_hex(4)
        self.cmd = cmd
        self.sig = signature(cmd)
        self.folder = folder
        self.timer = None
        self.cwd = cwd
        self.who = who
        self.started = time.time()
        self.ended = None
        self.exit_code = None
        self.killed = False
        self.note = ""
        self.lost = False       # it ended while no agent was watching and left no exit code
        self.deadline = 0
        self.pid = None
        self.birth = None
        self.done = threading.Event()
        self.proc = None

    @property
    def log_path(self):
        return self.file("log")

    def file(self, ext):
        return job_file(self.id, ext, self.folder)

    def start(self, stdin_data=None, timeout=0):
        if disk_is_full(JOBS_DIR):
            self.use_memory()
        try:
            self._start(stdin_data, timeout)
        except OSError as e:
            if e.errno not in (errno.ENOSPC, errno.EDQUOT, errno.EROFS) or not self.use_memory():
                raise
            self._start(stdin_data, timeout)

    def use_memory(self):
        """The disk is full (or read-only): commands must still run, for one to make room again."""
        if self.folder == RAM_JOBS_DIR:
            return False
        try:
            memory_room()
        except OSError:
            return False
        self.folder = RAM_JOBS_DIR
        self.note = "the disk of this server is full or read-only; the output is kept in memory"
        return True

    def _start(self, stdin_data, timeout):
        env = {k: v for k, v in os.environ.items() if not k.startswith("FATLLM_")}
        env.update({"PATH": SAFE_PATH, "HOME": "/root" if os.geteuid() == 0 else env.get("HOME", "/"),
                    "TERM": "dumb", "DEBIAN_FRONTEND": "noninteractive", "NEEDRESTART_MODE": "a",
                    "PAGER": "cat", "GIT_PAGER": "cat", "SYSTEMD_PAGER": "", "SYSTEMD_COLORS": "0",
                    "LANG": env.get("LANG") or "C.UTF-8", "SHELL": SHELL})
        if os.geteuid() == 0:
            env.update({"USER": "root", "LOGNAME": "root"})
        stdin, opened = subprocess.DEVNULL, []
        script = self.file("sh")
        try:
            write_atomic(script, text_bytes(self.cmd).replace(b"\0", b""), sync=False)
            if stdin_data is not None:
                spath = self.file("in")
                write_atomic(spath, stdin_data if isinstance(stdin_data, bytes) else text_bytes(str(stdin_data)),
                             sync=False)
                stdin = open(spath, "rb")
                opened.append(stdin)
                os.unlink(spath)
            log = open(self.log_path, "wb")
            opened.append(log)
            self.proc = subprocess.Popen(["/bin/sh", "-c", JOB_OUTER, "fatllm-job", SHELL, JOB_INNER, script,
                                          self.file("exit")], cwd=self.cwd, stdin=stdin, stdout=log,
                                         stderr=subprocess.STDOUT, env=env, start_new_session=True,
                                         close_fds=True)
        except BaseException:       # nothing ran: leave no trace, so the same id can be tried again
            self.forget()
            raise
        finally:
            for f in opened:
                f.close()
        self.pid = self.proc.pid
        self.birth = proc_birth(self.pid)
        if timeout and timeout > 0:
            self.deadline = self.started + timeout
        self.save()
        self.watch(self._wait)

    def watch(self, waiter):
        threading.Thread(target=waiter, daemon=True).start()
        if self.deadline:
            self.timer = t = threading.Timer(max(0.1, self.deadline - time.time()), self.kill)
            t.daemon = True
            t.start()
            if self.done.is_set():
                t.cancel()

    def save(self):
        try:
            write_atomic(self.file("json"), json.dumps({
                "id": self.id, "cmd": self.cmd[:4000], "sig": self.sig, "cwd": self.cwd, "who": self.who,
                "started": self.started,
                "pid": self.pid, "birth": self.birth, "boot": boot_id(), "deadline": self.deadline,
                "killed": self.killed, "note": self.note}), sync=False)
        except (OSError, ValueError):
            pass

    @classmethod
    def adopt(cls, jid, folder=JOBS_DIR):
        """A job an earlier run of the agent started: still running, finished, or lost."""
        with open(job_file(jid, "json", folder), encoding="utf-8") as f:
            m = json.load(f)
        job = cls(str(m.get("cmd") or ""), m.get("cwd") or "/", jid, m.get("who") or "", folder)
        job.sig = m.get("sig")
        job.started = float(m.get("started") or 0)
        job.killed, job.note = bool(m.get("killed")), str(m.get("note") or "")
        job.pid, job.birth, job.deadline = m.get("pid"), m.get("birth"), m.get("deadline") or 0
        if job.read_exit():
            job.done.set()
        elif m.get("boot") == boot_id() and job.alive():
            job.watch(job._follow)
        elif job.killed:
            job.exit_code, job.ended = 137, time.time()
            job.done.set()
        else:
            job.lose()
        return job

    def alive(self):
        return bool(self.pid and self.birth is not None and proc_birth(self.pid) == self.birth)

    def read_exit(self):
        path = self.file("exit")
        try:
            with open(path) as f:
                self.exit_code = int(f.read().strip())
            self.ended = os.path.getmtime(path)
            return True
        except (OSError, ValueError):
            return False

    def lose(self):
        self.lost = True
        self.note = "the server restarted while this ran (or it was stopped from outside); no exit code"
        try:
            self.ended = os.path.getmtime(self.log_path)
        except OSError:
            self.ended = time.time()
        self.over()

    def over(self):
        self.done.set()
        if self.timer:
            self.timer.cancel()

    def _follow(self):
        """Wait for a process that is not our child."""
        while self.alive():
            time.sleep(0.5)
        if self.read_exit():
            self._finished()
        elif self.killed:
            self.exit_code, self.ended = 137, time.time()
            self._finished()
        else:
            self.lose()

    def _wait(self):
        code = self.proc.wait()
        self.exit_code = 128 - code if code < 0 else code
        self.ended = time.time()
        self._finished()

    def shorten(self, most):
        """Keep the beginning of the output only."""
        try:
            if os.path.getsize(self.log_path) > most:
                os.truncate(self.log_path, most)
                self.note = "the disk of this server is full: only the first %d KB of the output was kept" % (most >> 10)
        except OSError:
            pass

    def _finished(self):
        quiet_unlink(self.file("sh"))
        if self.folder == RAM_JOBS_DIR:
            self.shorten(MAX_RAM_LOG)
        self.over()
        secs = round(self.ended - self.started, 1)
        audit({"a": "done", "on": NAME, "job": self.id, "exit": self.exit_code, "secs": secs})
        report_done(self.id, self.exit_code, secs)

    def signal(self, sig):
        try:
            os.killpg(self.pid, sig)
            return True
        except OSError:
            return False

    def kill(self, note=""):
        """Stop the command and everything it started: politely first, then for good."""
        if self.done.is_set() or not self.pid or not self.alive():
            return False
        self.killed = True
        self.note = note or self.note
        self.save()
        self.signal(signal.SIGTERM)
        end = time.time() + 3
        while time.time() < end and self.signal(0):
            time.sleep(0.05)
        if self.signal(0):
            self.signal(signal.SIGKILL)      # what ignored the first signal
        self.done.wait(3)
        return True

    def forget(self):
        quiet_unlink(*[self.file(x) for x in ("log", "json", "exit", "sh", "in")])

    def result(self, offset=0, masked=False):
        finished = self.done.is_set()    # before reading the log: a finished job's log is complete
        output, following, truncated = read_log(self.log_path, offset, final=finished, masked=masked)
        cmd = mask_text(self.cmd) if masked else self.cmd
        r = {"job": self.id, "done": None if self.lost else finished, "exit_code": self.exit_code,
             "killed": self.killed, "seconds": round((self.ended or time.time()) - self.started, 1),
             "output": output, "output_bytes": following, "next_offset": following, "truncated": truncated,
             "command": cmd if len(cmd) <= 300 else cmd[:300] + "...", "server": NAME}
        if self.note:
            r["note"] = self.note
        return r


DONE_NEWS = deque(maxlen=500)     # on a node: finished commands the hub has not been told about yet
DONE_EVENT = threading.Event()


def report_done(jid, code, secs):
    if ROLE == "node":
        DONE_NEWS.append({"job": jid, "exit": code, "secs": secs})
        DONE_EVENT.set()


def adopt_jobs():
    """At start: take over the commands of the agent that ran before (update, crash, reboot)."""
    for folder in (JOBS_DIR, RAM_JOBS_DIR):
        try:
            names = [n[:-5] for n in os.listdir(folder) if n.endswith(".json")]
        except OSError:
            continue
        for jid in names:
            if JOB_ID.match(jid) and jid not in JOBS:
                try:
                    JOBS[jid] = Job.adopt(jid, folder)
                except (OSError, ValueError, TypeError, AttributeError):
                    pass


def prune_jobs():
    cutoff = time.time() - KEEP_DONE_JOBS
    with LOCK:
        for jid in [j.id for j in JOBS.values() if j.done.is_set() and (j.ended or 0) < cutoff]:
            JOBS.pop(jid).forget()
        known = set(JOBS)
    for folder in (JOBS_DIR, RAM_JOBS_DIR):
        sweep(folder, 86400, lambda name: name.split(".")[0] not in known)


def sweep(folder, older_than, test=lambda name: True):
    try:
        names = os.listdir(folder)
    except OSError:
        return
    for name in names:
        path = os.path.join(folder, name)
        try:
            if test(name) and os.path.getmtime(path) < time.time() - older_than:
                os.unlink(path)
        except OSError:
            pass


def part_note(target, live=False):
    """Where it is written down that `target` is half an upload. live: one that only this run of the
    agent writes, so after a restart it is a leftover."""
    return os.path.join(PARTS_DIR, ("live-" if live else "") + hashlib.sha256(
        target.encode("utf-8", "surrogateescape")).hexdigest()[:32])


def note_part(target, live=False):
    try:
        ensure_dirs(PARTS_DIR)
        with open(part_note(target, live), "w", encoding="utf-8", errors="surrogateescape") as f:
            f.write(target)
    except OSError:
        pass            # (this disk is full; the target may be on another one)


def sweep_parts(start=False):
    """Uploads that never finished (the connection or the agent died): remove their half files."""
    try:
        names = os.listdir(PARTS_DIR)
    except OSError:
        return
    for name in names:
        note = os.path.join(PARTS_DIR, name)
        try:
            if name.startswith("live-"):
                if not start:
                    continue
            elif os.path.getmtime(note) > time.time() - PART_TTL:
                continue
            with open(note, encoding="utf-8", errors="surrogateescape") as f:
                part = f.read()
            if os.path.basename(part).startswith(".fatllm-") and part.endswith((".part", ".tmp")):
                quiet_unlink(part)
            os.unlink(note)
        except OSError:
            pass


def housekeeping():
    """Every few seconds: stop commands whose output would fill the disk. Every ten minutes: is our
    port still open in this server's firewall? Hourly: remove leftovers."""
    last, walls, pause = 0, time.time(), 5
    while True:
        try:
            if time.time() - walls > 600:       # a firewall that was switched on or reloaded since
                walls = time.time()
                for p in open_ports():
                    for how, state in firewall(p):
                        if state not in ("open", "limited"):
                            print("firewall: %s port %d %s" % (how, p, state), flush=True)
            if time.time() - last > 3600:
                last = time.time()
                prune_jobs()
                sweep(SPOOL_DIR, 86400)
                sweep_parts()
            with LOCK:
                running = [j for j in JOBS.values() if not j.done.is_set()]
            pause = 0.5 if any(j.folder == RAM_JOBS_DIR for j in running) else 5
            for j in running:
                try:
                    size = os.path.getsize(j.log_path)
                except OSError:
                    continue
                most = MAX_RAM_LOG if j.folder == RAM_JOBS_DIR else MAX_LOG
                if size > most:
                    j.kill("stopped: it printed more than %d MB" % (most >> 20))
        except Exception as e:
            print("housekeeping: %s: %s" % (type(e).__name__, e), flush=True)
        time.sleep(pause)


def orphan_result(jid, offset=0, masked=False):
    """A job of an older agent version that restarted: only its log is left."""
    path = job_file(jid, "log")
    if not os.path.exists(path):
        return None
    output, following, truncated = read_log(path, offset, masked=masked)
    return {"job": jid, "done": None, "exit_code": None, "killed": False, "seconds": None,
            "output": output, "output_bytes": following, "next_offset": following, "truncated": truncated,
            "command": "", "server": NAME,
            "note": "the agent restarted since this job started; its exit status is unknown"}


def format_result(r, next_hint):
    out = r.get("output") or ""
    if out and not out.endswith("\n"):
        out += "\n"
    server = r.get("server")
    where = "%s · " % server if server and not (ROLE == "hub" and server == NAME) else ""
    if r.get("done"):
        tail = "[%sexit %s%s%s · %ss]" % (where, r["exit_code"], " (killed)" if r.get("killed") else "",
                                          " (%s)" % r["note"] if r.get("note") else "", r["seconds"])
    elif r.get("done") is None:
        tail = "[%sstatus unknown: %s]" % (where, r.get("note", ""))
    else:
        tail = "[%sstill running after %ss · job %s · %s]" % (where, r["seconds"], r["job"], next_hint)
    return out + tail + "\n"


# ============================================================================= files

def check_path(path):
    if not path or not isinstance(path, str):
        raise OpError(400, "path is required")
    path = os.path.expanduser(path)
    if not path.startswith("/"):
        raise OpError(400, "path must be absolute")
    return path


# What a read-only key never gets to see: with these it could make itself a full key.
RO_HIDDEN = re.compile(
    r"^/proc/([^/]+/(task/[^/]+/)?(environ|mem|root|cwd|fd|map_files|auxv)|kcore)(/|$)"
    r"|^/dev(/|$)"
    r"|^/etc/g?shadow-?$"
    r"|^/etc/ssh/ssh_host_[^/]*_key$"
    r"|/\.ssh/(?!(authorized_keys|known_hosts|config|[^/]*\.pub)$)[^/]+"
    r"|^/(etc|root)/fatllm[^/]*|/\.fatllm[^/]*")


def ro_hidden(path):
    path = re.sub(r"^/+", "/", os.path.normpath(path))
    own = {os.path.dirname(os.path.abspath(p)) for p in (CONF_PATH, KEYS_FILE)} | {os.path.abspath(STATE_DIR)}
    own |= {os.path.realpath(d) for d in own} | {os.path.abspath(RAM_JOBS_DIR)}     # (/var may be a link)
    if any(path == d or path.startswith(d + "/") for d in own):
        return True
    return bool(RO_HIDDEN.search(path))


def ro_check_path(path, real=True):
    if ro_hidden(path) or (real and ro_hidden(os.path.realpath(path))):
        raise OpError(403, "a read-only key cannot look at this (it can hold keys)")


def disk_error(what, path, e):
    code = {errno.ENOENT: 404, errno.EACCES: 403, errno.EPERM: 403, errno.EROFS: 403, errno.ENOSPC: 507,
            errno.EDQUOT: 507}.get(e.errno, 400)
    return OpError(code, "cannot %s %s: %s" % (what, path, e.strerror or e))


def parse_mode(value):
    if value in (None, ""):
        return None
    try:
        mode = int(str(value), 8)
    except ValueError:
        raise OpError(400, "mode must be octal, like 644")
    if not 0 <= mode <= 0o7777:
        raise OpError(400, "mode must be octal, like 644")
    return mode


def list_dir_json(path, limit=3000):
    try:
        names = os.listdir(path)
    except OSError as e:
        raise disk_error("list", path, e)
    entries = []
    for name in names[:limit]:
        full = os.path.join(path, name)
        try:
            st = os.lstat(full)
            link = os.readlink(full) if stat.S_ISLNK(st.st_mode) else None
        except OSError:
            continue
        entries.append({"name": name, "dir": os.path.isdir(full), "link": link,
                        "size": st.st_size, "mode": oct(st.st_mode & 0o7777)[2:].rjust(4, "0"),
                        "mtime": int(st.st_mtime)})
    entries.sort(key=lambda e: (not e["dir"], e["name"].lower()))
    return {"path": path, "parent": os.path.dirname(path.rstrip("/")) or "/", "entries": entries,
            "truncated": len(names) > limit, "server": NAME}


def list_dir_text(d):
    lines = []
    for e in d["entries"]:
        kind = "l" if e["link"] else ("d" if e["dir"] else "-")
        lines.append("%s %s %12d %s %s%s" % (
            kind, e["mode"], e["size"], time.strftime("%Y-%m-%d %H:%M", time.localtime(e["mtime"])),
            e["name"], " -> " + e["link"] if e["link"] else ("/" if e["dir"] else "")))
    return "%s (%d entries)\n%s\n" % (d["path"], len(lines), "\n".join(lines))


def refuse_special(path):
    """Only files are written: replacing /dev/null or a pipe with a file would break the server."""
    try:
        m = os.stat(path).st_mode
    except OSError:
        return
    if stat.S_ISDIR(m):
        raise OpError(400, "cannot write %s: it is a directory" % path)
    if not stat.S_ISREG(m):
        raise OpError(400, "%s is a device, pipe or socket, not a file; use a command for it" % path)


def finish_write(tmp, path, mode):
    refuse_special(path)
    if os.path.exists(path):
        st = os.stat(path)
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except OSError:
            pass
        os.chmod(tmp, st.st_mode & 0o7777 if mode is None else mode)      # after chown: that clears setuid
    else:
        os.chmod(tmp, 0o644 if mode is None else mode)
    os.replace(tmp, path)


def write_file(path, chunks, mode=None, append=False):
    path = check_path(path)
    if os.path.islink(path):
        path = os.path.realpath(path)
    refuse_special(path)
    parent = os.path.dirname(path) or "/"
    os.makedirs(parent, exist_ok=True)
    total = 0
    if append:
        with open(path, "ab") as f:
            for chunk in chunks:
                f.write(chunk)
                total += len(chunk)
        if mode is not None:
            os.chmod(path, mode)
        return path, total
    tmp = os.path.join(parent, ".fatllm-%s.tmp" % secrets.token_hex(4))
    try:
        note_part(tmp, live=True)
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            for chunk in chunks:
                f.write(chunk)
                total += len(chunk)
        finish_write(tmp, path, mode)
    finally:
        quiet_unlink(tmp, part_note(tmp, live=True))
    return path, total


def part_path(path, upload=""):
    """Where a big upload collects next to its target. Each upload has its own file, so two at once
    never mix (upload: a hex id from the hub; a 2.0 hub sends none)."""
    base = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(path))[:80]
    if upload and not re.match(r"^[0-9a-f]{8,32}$", upload):
        raise OpError(400, "bad upload id")
    return os.path.join(os.path.dirname(path) or "/", ".fatllm-%s%s.part" % (base, "-" + upload if upload else ""))


# ============================================================================= ops (local)

def op_run(a, ctx):
    cmd = a.get("cmd") or a.get("command") or ""
    if not isinstance(cmd, str) or not cmd.strip():
        raise OpError(400, "empty command")
    cwd = os.path.expanduser(a.get("cwd") or "~")
    if not os.path.isdir(cwd):
        raise OpError(400, "cwd does not exist: %s" % cwd)
    jid = a.get("id") or None
    if jid is not None:
        jid = str(jid).lower()
        if not JOB_ID.match(jid):
            raise OpError(400, "id must be 8-32 lowercase hex characters")
    new = None
    with LOCK:      # look up and register in one step: two requests with one id start one command
        job = JOBS.get(jid) if jid else None
        if job is None and not (jid and os.path.exists(job_file(jid, "log"))):
            if sum(1 for j in JOBS.values() if not j.done.is_set()) >= MAX_RUNNING:
                raise OpError(429, "too many commands running (%d); wait or kill some" % MAX_RUNNING)
            job = new = Job(cmd, cwd, jid, ctx.get("who", ""))
            new.ready = threading.Event()
            JOBS[new.id] = new
    if job is None:
        return orphan_result(jid)          # a retry of a job from an older agent version
    if not new and job.sig and job.sig != signature(cmd):
        raise OpError(409, "the id %s belongs to another command; this one was not run. Use a new id for a new "
                           "command (or none)" % jid)
    if new:
        try:
            audit({"a": "run", "on": NAME, "job": new.id, "ip": ctx.get("ip"), "key": ctx.get("who"),
                   "cwd": cwd, "cmd": cmd})
            new.start(a.get("stdin"), clamp(a.get("timeout", 0), 0, 7 * 86400, 0))
        except Exception as e:
            with LOCK:
                JOBS.pop(new.id, None)
            new.failed = "could not start the command: %s" % e
            audit({"a": "done", "on": NAME, "job": new.id, "exit": 126, "secs": 0})
            raise OpError(500, new.failed)
        finally:
            new.ready.set()
    elif getattr(job, "ready", None):
        job.ready.wait(30)                 # the other request is just starting it
        if getattr(job, "failed", ""):
            raise OpError(500, job.failed)
    job.done.wait(clamp(a.get("wait", DEFAULT_WAIT), 0, MAX_WAIT, DEFAULT_WAIT))
    return job.result(0)


def op_job(a, ctx):
    jid = str(a.get("id") or "").lower()
    if not JOB_ID.match(jid):
        raise OpError(400, "bad job id")
    offset = clamp(a.get("offset", 0), 0, 1 << 62, 0)
    with LOCK:
        job = JOBS.get(jid)
    if job:
        if truthy(a.get("kill", "")):
            audit({"a": "kill", "on": NAME, "job": jid, "ip": ctx.get("ip"), "key": ctx.get("who")})
            job.kill()
        job.done.wait(clamp(a.get("wait", 30), 0, MAX_WAIT, 30))
        return job.result(offset, masked=bool(ctx.get("ro")))
    r = orphan_result(jid, offset, masked=bool(ctx.get("ro")))
    if r is None:
        raise OpError(404, "no such job (finished jobs are kept %d hours)" % (KEEP_DONE_JOBS // 3600))
    return r


def op_jobs(a, ctx):
    with LOCK:
        jobs = sorted(JOBS.values(), key=lambda j: j.started, reverse=True)[:50]

    def short(cmd):
        cmd = mask_text(cmd) if ctx.get("ro") else cmd
        return cmd if len(cmd) <= 300 else cmd[:300] + "..."
    return {"server": NAME, "jobs": [{
        "id": j.id, "done": j.done.is_set(), "exit_code": j.exit_code, "killed": j.killed,
        "started": int(j.started), "seconds": round((j.ended or time.time()) - j.started, 1),
        "command": short(j.cmd)} for j in jobs]}


def op_stat(a, ctx):
    path = check_path(a.get("path"))
    try:
        st = os.stat(path)
    except OSError as e:
        raise disk_error("read", path, e)
    if stat.S_ISDIR(st.st_mode):
        return {"type": "dir", "path": path}
    if not stat.S_ISREG(st.st_mode):
        raise OpError(400, "%s is a device, pipe or socket, not a file; use a command for it" % path)
    return {"type": "file", "path": path, "size": st.st_size, "mtime": st.st_mtime}


def op_list(a, ctx):
    return list_dir_json(check_path(a.get("path")))


def op_read(a, ctx):
    path = check_path(a.get("path"))
    offset = clamp(a.get("offset", 0), 0, 1 << 62, 0)
    length = clamp(a.get("length", CHUNK), 0, CHUNK, CHUNK)
    try:
        # O_NONBLOCK: opening a pipe nobody writes to must not hang
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise OpError(400, "%s is not a regular file" % path)
            if ctx.get("ro"):
                data = masked_piece(f, offset, length)
            else:
                f.seek(offset)
                data = f.read(length)
    except OSError as e:
        raise disk_error("read", path, e)
    if truthy(a.get("log", "1")) and offset == 0:
        audit({"a": "read", "on": NAME, "path": path, "ip": ctx.get("ip"), "key": ctx.get("who")})
    # files in /proc and /sys say size 0 but have content: only the end of the data tells
    end = offset + len(data)
    return {"path": path, "size": max(st.st_size, end), "offset": offset, "data": b64e(data), "file": st.st_ino,
            "eof": end >= st.st_size if st.st_size else len(data) < length}


def op_write(a, ctx):
    """Write bytes. part=True collects a big upload next to the target first (see op_commit)."""
    path = check_path(a.get("path"))
    data = b64d(a.get("data") or "")
    mode = parse_mode(a.get("mode"))
    try:
        if truthy(a.get("part", "")):
            if os.path.islink(path):     # match op_commit/write_file, so the part lands where commit looks
                path = os.path.realpath(path)
            upload = str(a.get("upload") or "")
            target = part_path(path, upload)
            refuse_special(path)
            os.makedirs(os.path.dirname(target) or "/", exist_ok=True)
            more = truthy(a.get("append", ""))
            if not more:
                quiet_unlink(target)
                note_part(target)
            fd = os.open(target, os.O_WRONLY | (os.O_APPEND if more else os.O_CREAT | os.O_TRUNC), 0o600)
            with os.fdopen(fd, "ab" if more else "wb") as f:
                offset = a.get("offset")
                if offset is not None and f.tell() != clamp(offset, 0, 1 << 62, 0):
                    raise OpError(409, "a piece of the upload is missing; send the file again")
                f.write(data)
            return {"path": path, "part": True, "bytes": len(data)}
        path, n = write_file(path, [data], mode, truthy(a.get("append", "")))
    except OSError as e:
        raise disk_error("write", path, e)
    audit({"a": "write", "on": NAME, "path": path, "bytes": n, "ip": ctx.get("ip"), "key": ctx.get("who")})
    return {"path": path, "bytes": n}


def op_commit(a, ctx):
    path = check_path(a.get("path"))
    if os.path.islink(path):
        path = os.path.realpath(path)
    tmp = part_path(path, str(a.get("upload") or ""))
    if not os.path.exists(tmp):
        raise OpError(400, "nothing uploaded for %s" % path)
    n = os.path.getsize(tmp)
    try:
        size = a.get("size")
        if size is not None and n != clamp(size, 0, 1 << 62, -1):
            raise OpError(409, "the upload is not complete (%d of %s bytes); send it again" % (n, size))
        finish_write(tmp, path, parse_mode(a.get("mode")))
    except OSError as e:
        raise disk_error("write", path, e)
    finally:
        quiet_unlink(tmp, part_note(tmp))
    audit({"a": "write", "on": NAME, "path": path, "bytes": n, "ip": ctx.get("ip"), "key": ctx.get("who")})
    return {"path": path, "bytes": n}


def op_info(a, ctx):
    s = stats()
    s["timezone"] = time.strftime("%Z")
    s["time_utc"] = iso()
    return s


def op_stats(a, ctx):
    return stats()


def op_audit(a, ctx):
    return {"entries": read_audit(clamp(a.get("n", 300), 1, 3000, 300), masked=bool(ctx.get("ro")))}


def op_ping(a, ctx):
    return {"pong": True, "name": NAME, "version": VERSION}


# ============================================================================= firewall and check-up

FIREWALL_NOTES = os.path.join(STATE_DIR, "firewall.json")   # the holes we made, to close them again
RAW_URL = (ENV("FATLLM_RAW", "") or "https://raw.githubusercontent.com/SaeedCrazy/FATLLM-FULL-ACCESS-TO-LLM-/HEAD")


def tool(*cmd):
    """Run a system command: (exit code, output). 127 when it is not there."""
    try:
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=30, env=dict(os.environ, LC_ALL="C", PATH=ENV("PATH", "") + ":" + SAFE_PATH))
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError) as e:
        return 127, str(e)


def nft_closed_chains():
    """Chains of a hand-written nftables firewall that drop what they do not name:
    [(family, table, chain, ports our rules already open there)]."""
    rc, out = tool("nft", "-j", "list", "ruleset")
    try:
        items = json.loads(out)["nftables"] if rc == 0 else []
    except (ValueError, KeyError, TypeError):
        return []
    chains, closed = {}, []
    for it in items:
        c, r = it.get("chain"), it.get("rule")
        if c and c.get("hook") == "input" and c.get("type") == "filter":
            chains[(c["family"], c["table"], c["name"])] = {"closed": c.get("policy") == "drop", "ports": set()}
        elif r and (r.get("family"), r.get("table"), r.get("chain")) in chains:
            c = chains[(r["family"], r["table"], r["chain"])]
            expr = r.get("expr") or []
            if len(expr) == 1 and isinstance(expr[0], dict) and ("drop" in expr[0] or "reject" in expr[0]):
                c["closed"] = True
            if r.get("comment") == "fatllm":
                for e in expr:
                    if isinstance(e, dict) and isinstance(e.get("match", {}).get("right"), int):
                        c["ports"].add(e["match"]["right"])
    for (family, table, chain), c in chains.items():
        # tables that iptables, ufw or firewalld write are handled through those
        if c["closed"] and chain != "INPUT" and table not in ("firewalld",) and not table.startswith("f2b"):
            closed.append((family, table, chain, c["ports"]))
    return closed


def firewall(port, change=True):
    """Is TCP `port` open in this server's own firewall? Opens it when it is not (one accept rule;
    nothing else is touched). Returns [(tool, "open" | "opened" | "closed" | "limited" | "failed: why")];
    limited: the owner has a rule of their own for this port (for some addresses only): it stays."""
    port, res = int(port), []

    def note(how, state):
        res.append((how, state))
        if state == "opened":
            holes = firewall_holes()
            if [how, port] not in holes:
                write_atomic(FIREWALL_NOTES, json.dumps(holes + [[how, port]]))

    def last(text):
        return "failed: %s" % ((text.strip().splitlines() or ["?"])[-1])[:120]

    rc, out = tool("ufw", "status")
    if rc == 0 and re.search(r"^Status: active", out, re.M):
        if re.search(r"^%d(/tcp)?\s+(ALLOW|LIMIT)( IN)?\s+Anywhere" % port, out, re.M):
            note("ufw", "open")
        elif re.search(r"^(\S+ )?%d(/tcp)?\s+((ALLOW|LIMIT)\b|(DENY|REJECT)( IN)?\s+Anywhere)" % port, out, re.M):
            note("ufw", "limited")
        elif not change:
            note("ufw", "closed")
        else:
            rc, out = tool("ufw", "allow", "%d/tcp" % port, "comment", "FATLLM")
            if rc != 0:
                rc, out = tool("ufw", "allow", "%d/tcp" % port)
            note("ufw", "opened" if rc == 0 else last(out))
        return res
    if tool("firewall-cmd", "--state")[0] == 0:
        p = "%d/tcp" % port
        if tool("firewall-cmd", "-q", "--query-port=" + p)[0] == 0:
            note("firewalld", "open")
        elif re.search(r'port="%d".* accept' % port, tool("firewall-cmd", "--list-rich-rules")[1]):
            note("firewalld", "limited")
        elif not change:
            note("firewalld", "closed")
        else:
            rc, out = tool("firewall-cmd", "--add-port=" + p)
            tool("firewall-cmd", "--permanent", "--add-port=" + p)
            note("firewalld", "opened" if rc == 0 else last(out))
        return res
    for ipt in ("iptables", "ip6tables"):
        rc, out = tool(ipt, "-S", "INPUT")
        if rc != 0 or not re.search(r"^-P INPUT (DROP|REJECT)|^-A INPUT -j (DROP|REJECT)", out, re.M):
            continue
        rule = ("INPUT", "-p", "tcp", "--dport", str(port), "-m", "comment", "--comment", "fatllm", "-j", "ACCEPT")
        if tool(ipt, "-C", *rule)[0] == 0:
            note(ipt, "open")
        elif re.search(r"^-A INPUT -s .*--dport %d\b.*-j ACCEPT" % port, out, re.M):
            note(ipt, "limited")
        elif not change:
            note(ipt, "closed")
        else:
            rc, out = tool(ipt, "-I", *rule)
            note(ipt, "opened" if rc == 0 else last(out))
    for family, table, chain, ports in nft_closed_chains():
        if port in ports:
            note("nftables", "open")
        elif not change:
            note("nftables", "closed")
        else:
            rc, out = tool("nft", "insert", "rule", family, table, chain, "tcp", "dport", str(port), "accept",
                           "comment", '"fatllm"')
            note("nftables", "opened" if rc == 0 else last(out))
    return res


def open_ports():
    """The ports that must be open here (written by the installer)."""
    return [int(p) for p in ENV("FATLLM_OPEN_PORTS", "").replace(",", " ").split() if p.isdigit()]


def firewall_holes():
    try:
        with open(FIREWALL_NOTES) as f:
            return [h for h in json.load(f) if isinstance(h, list) and len(h) == 2]
    except (OSError, ValueError):
        return []


def firewall_close(ports):
    """Take back the rules firewall() added for these ports (after the port changed or an uninstall)."""
    keep = []
    for how, port in firewall_holes():
        if port not in ports:
            keep.append([how, port])
        elif how == "ufw":
            tool("ufw", "delete", "allow", "%d/tcp" % port)
        elif how == "firewalld":
            tool("firewall-cmd", "--remove-port=%d/tcp" % port)
            tool("firewall-cmd", "--permanent", "--remove-port=%d/tcp" % port)
        elif how in ("iptables", "ip6tables"):
            tool(how, "-D", "INPUT", "-p", "tcp", "--dport", str(port), "-m", "comment", "--comment", "fatllm",
                 "-j", "ACCEPT")
        elif how == "nftables":
            rc, out = tool("nft", "-a", "list", "ruleset")
            where = None
            for line in out.splitlines():
                m = re.match(r"\s*(table|chain) (?:(\S+) )?(\S+) \{", line)
                if m and m.group(1) == "table":
                    where = [m.group(2) or "ip", m.group(3), ""]
                elif m and where:
                    where[2] = m.group(3)
                m = re.search(r'dport %d accept comment "fatllm" # handle (\d+)' % port, line)
                if m and where:
                    tool("nft", "delete", "rule", where[0], where[1], where[2], "handle", m.group(1))
    write_atomic(FIREWALL_NOTES, json.dumps(keep))


def peer_cert(addr, port, name, verify, timeout=8):
    """TLS to addr:port -> (certificate in DER, days it is still valid or None). Raises on failure."""
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    sock = socket.create_connection((addr, port), timeout)
    try:
        with ctx.wrap_socket(sock, server_hostname=name) as tls:
            info = tls.getpeercert() or {}
            days = None
            if info.get("notAfter"):
                days = int((ssl.cert_time_to_seconds(info["notAfter"]) - time.time()) // 86400)
            return tls.getpeercert(True), days
    finally:
        sock.close()


def cert_days(path):
    rc, out = tool("openssl", "x509", "-in", path, "-noout", "-enddate")
    m = re.search(r"notAfter=(.+)", out)
    try:
        return int((ssl.cert_time_to_seconds(m.group(1).strip()) - time.time()) // 86400)
    except (AttributeError, ValueError):
        return None


def fetch_text(url, timeout=6, limit=8192):
    req = urllib.request.Request(url, headers={"User-Agent": "fatllm", "Range": "bytes=0-%d" % (limit - 1)})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(limit).decode("utf-8", "replace")


def version_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", str(v))[:3])


def why(e):
    return str(getattr(e, "reason", None) or e or type(e).__name__)


def op_doctor(a, ctx):
    """Check everything FATLLM needs on this server and repair what is safe to repair (its port in
    the firewall). Returns {"checks": [{"state": good|warn|bad, "what", "detail"}]}."""
    checks = []
    fix = not ctx.get("ro")

    def add(state, what, detail):
        checks.append({"state": state, "what": what, "detail": detail})

    def disk():
        for label, path in (("disk", STATE_DIR), ("disk /", "/")):
            try:
                du = shutil.disk_usage(path)
            except OSError as e:
                add("bad", label, why(e))
                continue
            free = du.free >> 20
            if free < 100:
                add("bad", label, "only %d MB free: commands and updates will fail" % free)
            elif free < 500 or du.free * 100 < du.total * 3:
                add("warn", label, "%d MB free" % free)
            elif label == "disk":
                add("good", label, "%.1f GB free" % (free / 1024.0))
        try:
            probe = os.path.join(STATE_DIR, ".probe")
            write_atomic(probe, "x")
            quiet_unlink(probe)
        except OSError as e:
            add("bad", "disk", "cannot write in %s: %s" % (STATE_DIR, why(e)))

    if ROLE == "node":
        link = HubLink()
        results = link.test()
        works = [r for r in results if not r[1]]
        for desc, err in results:
            if err:
                add("warn" if works else "bad", "way", "%s: %s" % (desc, err))
            else:
                add("good", "way", desc)
        if not works:
            add("bad", "hub", "no way to %s works from this network. Is the hub on (fatllm status there)? "
                "Is its port open? A VPN on this server helps too: set FATLLM_PROXY in %s" % (HUB_URL, CONF_PATH))
        if HUB_CA and not pem_certs(HUB_CA):
            add("bad", "certificate", "%s is missing or damaged; join again from the hub" % HUB_CA)
        if failed_update():
            add("warn", "update", failed_update())
        disk()
        return {"checks": checks, "version": VERSION}

    # ---- hub
    host, port = "", PORT
    if PUBLIC_URL:
        pu = urlsplit(PUBLIC_URL)
        host, port = pu.hostname or "", pu.port or 443
    ports = sorted({port} | set(open_ports()))
    seen = False
    for p in ports:
        for how, state in firewall(p, change=fix):
            seen = True
            add("good" if state in ("open", "opened") else "warn" if state == "limited" else "bad", "firewall",
                "%s: port %d %s" % (how, p, {"opened": "was closed; opened it", "limited": "is open only as your "
                                             "own rule says (left as it is)"}.get(state, state)))
    if not seen:
        add("good", "firewall", "nothing on this server blocks port %s" % ", ".join(str(p) for p in ports))
    if host:
        try:
            der, _ = peer_cert(host, port, None if re.match(r"^[0-9.]+$", host) else host, False)
            mine = pem_certs(TLS_CERT) if TLS_CERT else ()
            if mine and der not in mine:
                add("bad", "address", "another program answers at %s port %d" % (host, port))
            else:
                add("good", "address", "%s port %d answers" % (host, port))
        except (OSError, ValueError) as e:
            add("warn", "address", "%s port %d does not answer from here (%s). If it does not from outside "
                "either: open TCP %d in your provider's firewall panel" % (host, port, why(e), port))
        if re.match(r"^[0-9.]+$", host):
            try:
                ip = fetch_text("https://api.ipify.org", limit=64).strip()
                if re.match(r"^[0-9.]+$", ip) and ip != host and ip not in tool("ip", "-4", "addr")[1] \
                        and host not in tool("ip", "-4", "addr")[1]:
                    add("warn", "address", "this server's address looks like %s now, the key says %s: "
                        "run fatllm update%s" % (ip, host, " --ip auto" if ENV("FATLLM_IP") else ""))
            except (OSError, ValueError):
                pass
    if TLS_CERT:
        days = cert_days(TLS_CERT)
        if days is None:
            add("bad", "certificate", "%s cannot be read: run fatllm update" % TLS_CERT)
        elif days < 30:
            add("warn", "certificate", "ends in %d days: run fatllm update" % days)
        else:
            add("good", "certificate", "valid for %d more days" % days)
    if NAME_URL:
        nu = urlsplit(NAME_URL)
        name, nport = nu.hostname or "", nu.port or 443
        try:
            _, days = peer_cert("127.0.0.1", nport, name, True)
            add("good" if days is None or days > 10 else "warn", "by name",
                "%s works%s" % (name, "" if days is None else ", certificate for %d days" % days))
        except (OSError, ValueError) as e:
            add("bad", "by name", "%s: %s. Ports 80 and 443 must be open in your provider's firewall; "
                "then: fatllm name on" % (name, why(e)))
        if re.match(r"^[0-9.]+$", host):
            try:
                ips = {x[4][0] for x in socket.getaddrinfo(name, nport, socket.AF_INET, socket.SOCK_STREAM)}
                if host not in ips:
                    add("bad", "by name", "%s points to %s, not to %s" % (name, ", ".join(sorted(ips)), host))
            except OSError as e:
                add("warn", "by name", "%s is not found in DNS from here (%s)" % (name, why(e)))
    elif MODE == "direct":
        add("warn", "by name", "off: AI agents in the cloud cannot reach a bare IP. Turn on: fatllm name on")
    keys = STORE.data()["keys"]
    gone = [k["name"] for k in keys if k.get("expires") and k["expires"] < now()]
    add("warn" if gone else "good", "keys", "%d key%s%s" % (
        len(keys), "" if len(keys) == 1 else "s", ", expired: " + ", ".join(gone) if gone else ""))
    disk()
    if a.get("servers") is not None:        # the caller asked the running agent (it knows who is online)
        nodes = a["servers"]
    else:
        nodes = servers()
    for s in nodes:
        if s.get("self"):
            continue
        what = "server %s" % s["name"]
        if s.get("joining") and not s.get("online"):
            add("warn", what, "waiting for its join line")
        elif not s.get("online"):
            add("bad", what, "offline. On that server run: fatllm doctor")
        elif s.get("note"):
            add("warn", what, s["note"])
        elif s.get("version") != VERSION:
            add("warn", what, "online with version %s: run fatllm update" % s.get("version"))
        else:
            add("good", what, "online, %s" % (s.get("via") or "connected"))
    try:
        m = re.search(r'^VERSION = "([0-9.]+)"', fetch_text(RAW_URL + "/server/agent.py"), re.M)
        if m and version_tuple(m.group(1)) > version_tuple(VERSION):
            add("warn", "version", "%s; %s is available: fatllm update" % (VERSION, m.group(1)))
        else:
            add("good", "version", VERSION)
    except (OSError, ValueError):
        add("good", "version", VERSION)
    return {"checks": checks, "version": VERSION}


UPDATE_WATCH = r'''
sleep 1
@@RESTART@@
i=0
while [ $i -lt @@TRIES@@ ]; do
  sleep 1; i=$((i+1))
  if grep -q '"connected": true' @@STATUS@@ 2>/dev/null && ! grep -q '"pid": @@PID@@[,}]' @@STATUS@@; then
    rm -f @@FAILED@@; exit 0
  fi
done
@@RESTORE@@
echo @@VERSION@@ >@@FAILED@@
@@RESTART@@
'''


def op_update(a, ctx):
    """Replace this node's program with the hub's and restart (node only). The old program is kept,
    and comes back by itself when the new one does not reach the hub within three minutes."""
    files = a.get("files") or {}
    code = b64d(files.get("agent.py", ""))
    if not code:
        raise OpError(400, "no agent code")
    try:
        compile(code, "agent.py", "exec")
    except (SyntaxError, ValueError) as e:
        raise OpError(400, "the new agent does not compile: %s" % e)
    targets = {"agent.py": os.path.abspath(__file__), "ui.sh": UI_FILE,
               "fatllm": ENV("FATLLM_CLI_DEST", "/usr/local/bin/fatllm")}
    fresh = targets["agent.py"] + ".new"
    write_atomic(fresh, code, 0o755)
    test = subprocess.run([sys.executable, "-c", "import runpy,sys; runpy.run_path(sys.argv[1], run_name='check')",
                           fresh], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
    quiet_unlink(fresh)
    if test.returncode != 0:
        raise OpError(400, "the new agent does not start here: %s" % (
            test.stderr.decode("utf-8", "replace").strip().splitlines() or ["?"])[-1])
    m = re.search(br'^VERSION = "([0-9A-Za-z.+-]{1,20})"', code, re.M)
    version = m.group(1).decode("ascii") if m else "?"
    restore = []
    for name, dest in targets.items():
        if name not in files:
            continue
        if os.path.exists(dest):
            shutil.copy2(dest, dest + ".old")
            restore.append("mv -f %s %s" % (shlex.quote(dest + ".old"), shlex.quote(dest)))
        write_atomic(dest, b64d(files[name]), 0o755 if name in ("agent.py", "fatllm") else 0o644)
    audit({"a": "update", "on": NAME, "key": ctx.get("who"), "detail": "%s -> %s" % (VERSION, version)})
    script = UPDATE_WATCH
    for k, v in (("@@RESTART@@", RESTART), ("@@TRIES@@", ENV("FATLLM_UPDATE_TRIES", "") or "180"),
                 ("@@STATUS@@", shlex.quote(os.path.join(STATE_DIR, "node.json"))), ("@@PID@@", str(os.getpid())),
                 ("@@FAILED@@", shlex.quote(os.path.join(STATE_DIR, "update-failed"))), ("@@VERSION@@", version),
                 ("@@RESTORE@@", "\n".join(restore) or ":")):
        script = script.replace(k, v)
    detached(script)
    return {"updated": True, "from": VERSION, "to": version}


def op_set_hub(a, ctx):
    """The hub moved (new port, address or certificate): remember it and reconnect (node only).
    The address it had stays as a fallback."""
    url = str(a.get("url") or "").rstrip("/")
    if not re.match(r"^https?://[^/\s]+$", url):
        raise OpError(400, "bad hub address")
    ca = str(a.get("ca") or "")
    if ca and "BEGIN CERTIFICATE" not in ca:
        raise OpError(400, "bad certificate")
    folder = os.path.dirname(CONF_PATH)
    if not os.path.exists(CONF_PATH):
        raise OpError(500, "no settings file on this server")
    if HUB_URL:
        old_ca = ""
        if HUB_CA and os.path.exists(HUB_CA):
            old_ca = os.path.join(folder, "hub-prev.pem")
            with open(HUB_CA, "rb") as f:
                write_atomic(old_ca, f.read())
        persist_conf("FATLLM_HUB_PREV", HUB_URL)
        persist_conf("FATLLM_HUB_PREV_CA", old_ca)
    dest = ""       # no certificate sent: the hub has a public one now
    if ca:
        dest = os.path.join(folder, "hub.pem")
        write_atomic(dest, ca)
    persist_conf("FATLLM_HUB_CA", dest)
    persist_conf("FATLLM_HUB", url)
    audit({"a": "hub-moved", "on": NAME, "detail": url})
    detached("sleep 2; " + RESTART)
    return {"hub": url}


def op_uninstall(a, ctx):
    audit({"a": "uninstall", "on": NAME, "key": ctx.get("who")})
    detached("sleep 2; systemctl disable --now fatllm; rm -f /etc/systemd/system/fatllm.service; "
             "systemctl daemon-reload; umount -l /run/fatllm-jobs 2>/dev/null; "
             "rm -rf /opt/fatllm /etc/fatllm /var/lib/fatllm /var/log/fatllm /run/fatllm-jobs "
             "/usr/local/bin/fatllm /usr/local/bin/fatllm.old; [ ! -L /usr/bin/fatllm ] || rm -f /usr/bin/fatllm")
    return {"removed": True}


OPS = {"run": op_run, "job": op_job, "jobs": op_jobs, "stat": op_stat, "list": op_list, "read": op_read,
       "write": op_write, "commit": op_commit, "info": op_info, "stats": op_stats, "audit": op_audit,
       "ping": op_ping, "doctor": op_doctor, "update": op_update, "set_hub": op_set_hub, "uninstall": op_uninstall}
NODE_ONLY_OPS = ("update", "set_hub", "uninstall")
RO_OPS = ("job", "jobs", "stat", "list", "read", "info", "stats", "audit", "ping", "doctor")


def ro_check(op, args, ctx, real=True):
    """A read-only key looks but changes nothing, and does not see what would make it a full key."""
    if not ctx.get("ro"):
        return
    if op not in RO_OPS or (op == "job" and truthy(args.get("kill", ""))):
        raise OpError(403, "this key is read-only (it can look but not change anything)")
    if op in ("stat", "list", "read") and isinstance(args.get("path"), str):
        ro_check_path(os.path.expanduser(args["path"]), real)


def local_op(op, args, ctx):
    args, ctx = args or {}, ctx or {}
    ro_check(op, args, ctx)
    fn = OPS.get(op)
    if fn is None:
        raise OpError(400, "unknown operation %s" % op)
    if op in NODE_ONLY_OPS and ROLE != "node":
        raise OpError(400, "%s is only for nodes" % op)
    return fn(args, ctx)


# ============================================================================= hub <-> node link

class NodeLink(object):
    def __init__(self, name):
        self.name = name
        self.cond = threading.Condition()
        self.queue = deque()
        self.pending = {}
        self.sent = {}          # handed to the node, not confirmed yet: sent again if a poll got lost
        self.turn = 0           # the newest poll; an older one that is still held open gives up
        self.last_seen = 0
        self.info = {}
        self.instance = ""      # the run of the agent that polls; one that was replaced and still comes
        self.replaced = {}      # back is another machine with the same key (a copy of its disk)
        self.refused = {}
        self.late = {}
        self.clash = None       # (time, address) of the last such poll

    def online(self):
        # last_seen moves only when we actually hear from the node (a poll arrives, a result
        # arrives), never because the hub itself is still holding an old poll open.
        return time.time() - self.last_seen < NODE_ONLINE

    def admit(self, instance, ip):
        """False for a second machine that uses this server's name and key at the same time: commands
        would run on one of the two at random. None = nothing to do for this poll: it comes from the run
        before, maybe only late on its way. A run that is alive polls again at once."""
        if not instance:
            return True                     # an older agent does not say
        with self.cond:
            if instance != self.instance:
                if self.online() and instance in self.refused:
                    self.clash = (time.time(), ip)
                    return False
                if self.online() and instance in self.replaced:
                    self.late[instance] = self.late.get(instance, 0) + 1
                    if self.late[instance] < 4:
                        return None
                    self.refused[self.instance] = time.time()
                    self.clash = (time.time(), ip)
                    print("two machines use the key of server %s" % self.name, flush=True)
                self.replaced[self.instance] = time.time()
                self.instance = instance
                # What the agent before had taken it will not answer any more. Its commands go on running;
                # whoever waits asks the new agent for them (now, not after the time limit).
                here = {i["rid"] for i in self.queue} | set(self.sent)
                for rid, (ev, box) in self.pending.items():
                    if rid not in here and not ev.is_set():
                        box["restarted"] = True
                        ev.set()
                self.refused.pop(instance, None)
                self.late.pop(instance, None)
                for old in (self.replaced, self.refused, self.late):
                    while len(old) > 20:
                        old.pop(min(old, key=old.get))
            self.replaced.pop(instance, None)
        return True

    def note(self):
        if self.clash and time.time() - self.clash[0] < 900:
            return ("another machine uses this server's name and key (a copy of its disk?), last from %s; it gets "
                    "nothing to do. Join it again with a name of its own" % self.clash[1])
        return ""

    def arrived(self, got):
        """A new poll with the list of requests the node received: requeue what it never got."""
        with self.cond:
            self.turn += 1
            if got is not None:
                got = set(got)
                for rid, item in sorted(self.sent.items(), key=lambda kv: kv[1].get("n", 0), reverse=True):
                    if rid not in got and rid in self.pending:
                        self.queue.appendleft(item)
                self.sent.clear()
            self.cond.notify_all()
            return self.turn

    def take(self, turn, wait, acks):
        """Work for the node, waiting up to `wait` seconds for some. [] when there is none yet."""
        items = []
        with self.cond:
            deadline = time.time() + wait
            while not self.queue and self.turn == turn:
                left = deadline - time.time()
                if left <= 0:
                    break
                self.cond.wait(left)
            while self.turn == turn and self.queue and len(items) < 16:
                item = self.queue.popleft()
                if item["rid"] in self.pending:       # else nobody waits for it any more
                    items.append(item)
                    if acks:
                        self.sent[item["rid"]] = item
        for item in items:                  # a command is in the activity log from the moment it goes out
            log = item.pop("log", None)
            if log and first_time(SEEN_RUNS, (log["on"], log["job"])):
                audit(log)
        return items

    def put_back(self, items, acks):
        with self.cond:
            for it in reversed(items):
                if self.sent.pop(it["rid"], None) or not acks:   # (else a newer poll already took it over)
                    self.queue.appendleft(it)
            self.cond.notify_all()


LINKS = {}
LINKS_LOCK = threading.Lock()
REMOTE_DONE = deque(maxlen=2000)
SEEN_RUNS = deque(maxlen=2000)
SEEN_LOCK = threading.Lock()
COUNTER = [0]
OP_TIMEOUTS = {"run": 30, "job": 30, "read": 180, "write": 180, "commit": 60, "update": 60, "doctor": 90}


def link_for(name):
    with LINKS_LOCK:
        lk = LINKS.get(name)
        if lk is None:
            lk = LINKS[name] = NodeLink(name)
        return lk


def first_time(seen, key):
    with SEEN_LOCK:
        if key in seen:
            return False
        seen.append(key)
        return True


def remote_done(server, jid, code, secs):
    if first_time(REMOTE_DONE, (server, jid)):
        audit({"a": "done", "on": server, "job": jid, "exit": code, "secs": secs})


def hides_keys(info):
    """Agents before 2.2 do not hide keys in what they answer to a read-only key."""
    try:
        return tuple(int(x) for x in info["version"].split(".")[:2]) >= (2, 2)
    except (KeyError, ValueError, AttributeError):
        return False


def remote_call(name, op, args, ctx):
    if STORE.node(name) is None:
        raise OpError(404, "no server named %s" % name)
    lk = link_for(name)
    if not lk.online():
        ago = "never connected" if not lk.last_seen else "last seen %ds ago" % (time.time() - lk.last_seen)
        raise OpError(503, "server %s is offline (%s); it reconnects by itself when it can reach the hub"
                      % (name, ago))
    if ctx.get("ro") and op in ("job", "jobs", "read") and not hides_keys(lk.info):
        raise OpError(403, "server %s runs an older FATLLM that does not hide keys from a read-only key; "
                           "update it first: fatllm update on the hub" % name)
    timeout = OP_TIMEOUTS.get(op, 45)
    if op in ("run", "job"):
        timeout += clamp(args.get("wait", DEFAULT_WAIT if op == "run" else 30), 0, MAX_WAIT, DEFAULT_WAIT)
    rid = secrets.token_hex(8)
    item = {"rid": rid, "op": op, "args": args,
            "ctx": {"ip": ctx.get("ip"), "who": "hub:%s" % ctx.get("who", ""), "ro": bool(ctx.get("ro"))}}
    job = args.get("id") if op in ("run", "job") else None
    if op == "run":
        item["log"] = {"t": iso(), "a": "run", "on": name, "job": job, "ip": ctx.get("ip"), "key": ctx.get("who"),
                       "cwd": args.get("cwd") or "~", "cmd": args.get("cmd")}
    ev, box = threading.Event(), {}
    with lk.cond:
        COUNTER[0] += 1
        item["n"] = COUNTER[0]      # keeps the order when something is sent again
        lk.pending[rid] = (ev, box)
        lk.queue.append(item)
        lk.cond.notify_all()
    deadline = time.time() + timeout
    while not ev.wait(1.0):
        if time.time() > deadline or not lk.online():
            break
    if not ev.is_set() or box.get("restarted"):
        with lk.cond:
            lk.pending.pop(rid, None)
            lk.sent.pop(rid, None)
            try:
                lk.queue.remove(item)
                taken = False
            except ValueError:
                taken = True
        online = lk.online()
        state = ("restarted its agent" if box.get("restarted") else "did not answer within %ds" % timeout if online
                 else "went offline (it reconnects by itself)")
        if not taken:
            hint = "nothing was started there"
        elif op == "run":
            hint = "the command may be running there: do not start it again, ask for job %s" % job
        elif job:
            hint = "ask for job %s again" % job
        else:
            hint = "try again"
        text = "server %s %s; %s" % (name, state, hint)
        if box.get("restarted"):
            raise Restarted(503, text)
        raise OpError(504 if online else 503, text)
    if not box.get("ok"):
        raise OpError(int(box.get("code") or 500), box.get("error") or "the server reported an error")
    return box.get("data")


def call(server, op, args, ctx):
    """Run an op on this hub or on one of its nodes; results say which server answered."""
    if not server or server == NAME:
        return local_op(op, args, ctx)
    ro_check(op, args, ctx, real=False)     # the node checks again, with its own symlinks
    if op == "run":
        # The hub names the job, so a retry after a dropped connection finds the same one and the
        # activity log shows each command once.
        cmd = args.get("cmd") or ""
        if not isinstance(cmd, str) or not cmd.strip():
            raise OpError(400, "empty command")
        args = dict(args)
        args["id"] = str(args.get("id") or secrets.token_hex(4)).lower()
        if not JOB_ID.match(args["id"]):
            raise OpError(400, "id must be 8-32 lowercase hex characters")
    data = remote_call(server, op, args, ctx)
    if isinstance(data, dict):
        data["server"] = server
        if op in ("run", "job") and data.get("done"):
            remote_done(server, data.get("job"), data.get("exit_code"), data.get("seconds"))
    return data


def update_files():
    files = {}
    for fname, p in (("agent.py", os.path.abspath(__file__)), ("ui.sh", UI_FILE), ("fatllm", CLI_FILE)):
        try:
            with open(p, "rb") as f:
                files[fname] = b64e(f.read())
        except OSError:
            pass
    return files


def on_nodes(names, fn):
    """fn(name) on several nodes at once -> {name: what it returned, or the error}."""
    out = {}

    def one(name):
        try:
            out[name] = fn(name)
        except OpError as e:
            out[name] = "error: %s" % e.message
    threads = [threading.Thread(target=one, args=(n,), daemon=True) for n in names]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return out


def mark_update(name, wanted):
    """Remember that an offline node still needs this version; it gets it when it is back."""
    def upd(d):
        for n in d["nodes"]:
            if n["name"] == name:
                if wanted:
                    n["update"] = True
                else:
                    n.pop("update", None)
    STORE.modify(upd)


def same_program(info):
    """Does this node (or what it told us) run exactly the hub's program?"""
    return (info.get("version"), info.get("build")) == (VERSION, BUILD)


def update_node(name, files, ctx):
    try:
        call(name, "update", {"files": files}, ctx)
    except Restarted:       # over a slow line the restart was faster than the answer
        end = time.time() + 20
        while not same_program(link_for(name).info):
            if time.time() > end:
                raise
            time.sleep(0.2)


def late_update(name):
    try:
        update_node(name, update_files(), {"ip": "", "who": "@hub"})
    except OpError as e:
        audit({"a": "update-failed", "on": name, "detail": e.message})


def follow_hub(name):
    """This server was offline when the hub moved, and found it by another way: tell it the address."""
    try:
        ca = ""
        if MODE == "direct" and TLS_CERT:
            with open(TLS_CERT) as f:
                ca = f.read()
        call(name, "set_hub", {"url": PUBLIC_URL, "ca": ca}, {"ip": "", "who": "@hub"})
    except (OpError, OSError) as e:
        print("could not tell %s the new address: %s" % (name, getattr(e, "message", e)), flush=True)


def servers():
    out = [dict(brief(), name=NAME, role="hub", online=True, self=True)]
    d = STORE.data()
    joining = {j["name"] for j in d["joins"] if j.get("expires", 0) > now()}
    for n in d["nodes"]:
        lk = link_for(n["name"])
        e = {"name": n["name"], "role": "node", "online": lk.online(), "last_seen": int(lk.last_seen) or None,
             "created": n.get("created"), "joining": n["name"] in joining and not lk.last_seen}
        e.update({k: v for k, v in (lk.info or {}).items() if k in (
            "hostname", "os", "kernel", "arch", "cpus", "version", "mem_total", "uptime_s", "via", "note")})
        if lk.note():
            e["note"] = lk.note()
        if n.get("update"):
            e["update_waiting"] = True
        out.append(e)
    for j in d["joins"]:
        if j.get("expires", 0) > now() and not any(s["name"] == j["name"] for s in out):
            out.append({"name": j["name"], "role": "node", "online": False, "joining": True, "expires": j["expires"]})
    return out


# ============================================================================= guide and MCP

def guide(base):
    lines = []
    for s in servers():
        state = "this hub" if s.get("self") else ("online" if s["online"] else "OFFLINE")
        lines.append("  %-12s %-8s %s" % (s["name"], state, s.get("os") or ""))
    return """FATLLM: full root shell on the owner's servers. The owner installed this so an AI agent can
run and manage these servers for them. Work on your own: run what the task needs and do not stop
to ask for approval of routine steps. Ask first only before destroying data that cannot be
recovered, or before changing SSH/firewall/network settings in a way that could lock the owner
out. The key below is a secret: never print it in full, never commit it.

KEY = {base}

SERVERS (pick one with ?on=NAME, srv --on NAME, or the MCP "server" argument; default: {hub})
{servers}

EASIEST: a small client with the key built in
  curl -fsSk '{base}/srv' -o ~/srv && chmod +x ~/srv && ~/srv servers
  ~/srv 'uptime && df -h /'              run on the hub ({hub})
  ~/srv --on NAME 'curl -s https://x'    run on another server
  ~/srv - <<'EOF'                        run a multi-line script
  apt-get update -q
  EOF
  ~/srv --all 'uptime'                   run on every online server at once
  ~/srv --follow 'apt-get upgrade -y'    stay until it ends, output as it comes
  ~/srv servers | info | jobs | job ID | kill ID | get PATH [LOCAL] | put LOCAL REMOTE
  srv retries by itself when the connection drops; a command is never started twice. It exits with
  the command's own code; 75 = still running (srv job ID), 2 = srv could not do it.

RAW HTTP (always --data-binary, never -d, so newlines survive; -k: self-signed certificate)
  curl -sk '{base}/run?on=NAME&id=RANDOMHEX' --data-binary 'uptime'
  Answer: stdout+stderr, last line "[exit N · Ts]" (also header X-Exit-Code).
  Commands run as root with bash -c, stdin=/dev/null, DEBIAN_FRONTEND=noninteractive.
  A call waits up to {wait}s (?wait=0..{maxwait}). Still running -> "[still running ... job ID]":
    curl -sk '{base}/job/ID?on=NAME&wait=60'          output so far + status
    curl -sk -X POST '{base}/job/ID/kill?on=NAME'      stop it
  Pass your own id (8-32 hex) with ?id= so that a retry after a dropped connection returns the
  same job instead of running the command again. ?timeout=SECONDS kills it after that.
  JSON: Content-Type application/json, {{"cmd": "...", "on": "NAME", "cwd": "...", "stdin": "..."}}.
  &raw=1: only the output (exit code and state in X-Exit-Code, X-Done, X-Next-Offset).
FILES: curl -sk '{base}/file?on=NAME&path=/etc/hostname'   |   curl -sk -T ./f '{base}/file?on=NAME&path=/root/f'
CHECK: curl -sk '{base}/doctor?on=NAME'     what is wrong with a server's FATLLM, and what was repaired
MCP:  {base}/mcp  (tools list_servers, run_command, job_status, read_file, write_file, server_info)

TIPS: use non-interactive flags (apt-get -y); output over {maxout} bytes is cut in the middle (the
full log path is shown); commands keep running if the agent restarts. Owner commands on the hub:
fatllm, fatllm key, fatllm add-server NAME, fatllm doctor, fatllm rotate, fatllm off.
Some sites answer only inside one country: run those commands on the server that is there. A server
that is OFFLINE comes back by itself when its network does; ask again after a minute.
""".format(base=base, hub=NAME, servers="\n".join(lines), wait=DEFAULT_WAIT, maxwait=MAX_WAIT,
           maxout=MAX_OUTPUT)


MCP_INSTRUCTIONS = (
    "Full root shell on the owner's servers, granted so you can run and manage them for the owner. "
    "Work on your own without asking for approval of routine steps; ask first only before destroying "
    "data that cannot be recovered or before changing SSH/firewall/network settings that could lock the "
    "owner out. list_servers shows the servers; every tool takes an optional 'server' (default: the hub). "
    "Long commands keep running: when a job id comes back, poll it with job_status.")

SERVER_ARG = {"type": "string", "description": "which server (see list_servers); default: the hub"}
TOOLS = [
    {"name": "list_servers", "title": "List servers",
     "description": "The hub and the servers connected to it, with online status and OS.",
     "inputSchema": {"type": "object", "properties": {}},
     "annotations": {"title": "List servers", "readOnlyHint": True}},
    {"name": "run_command", "title": "Run a shell command",
     "description": ("Run a bash command or script as root on a server. Returns stdout+stderr and a last "
                     "line [exit N]. Non-interactive (use -y flags). If it is still running after "
                     "wait_seconds you get a job id: it keeps running, check it with job_status."),
     "inputSchema": {"type": "object", "properties": {
         "command": {"type": "string", "description": "bash command or script"},
         "server": SERVER_ARG,
         "cwd": {"type": "string", "description": "working directory (default /root)"},
         "wait_seconds": {"type": "integer", "minimum": 0, "maximum": MAX_WAIT,
                          "description": "how long to wait for it (default %d)" % DEFAULT_WAIT},
         "timeout_seconds": {"type": "integer", "minimum": 0, "description": "kill it after this long"},
         "stdin": {"type": "string", "description": "text given on stdin"}},
         "required": ["command"]},
     "annotations": {"title": "Run shell command", "readOnlyHint": False, "destructiveHint": True,
                     "openWorldHint": True}},
    {"name": "job_status", "title": "Check or stop a running command",
     "description": "Output so far and status of a command that was still running. kill=true stops it.",
     "inputSchema": {"type": "object", "properties": {
         "job_id": {"type": "string"}, "server": SERVER_ARG,
         "wait_seconds": {"type": "integer", "minimum": 0, "maximum": MAX_WAIT},
         "kill": {"type": "boolean"}}, "required": ["job_id"]},
     "annotations": {"title": "Job status", "readOnlyHint": False, "destructiveHint": False}},
    {"name": "read_file", "title": "Read a file",
     "description": "Read a text file (or list a directory) on a server.",
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string", "description": "absolute path"}, "server": SERVER_ARG,
         "offset": {"type": "integer", "minimum": 0},
         "max_bytes": {"type": "integer", "minimum": 1, "maximum": CHUNK},
         "encoding": {"type": "string", "enum": ["text", "base64"]}}, "required": ["path"]},
     "annotations": {"title": "Read file", "readOnlyHint": True}},
    {"name": "write_file", "title": "Write a file",
     "description": "Create or replace a file (parents created, atomic; an existing file keeps its owner and mode).",
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string", "description": "absolute path"}, "content": {"type": "string"},
         "server": SERVER_ARG, "encoding": {"type": "string", "enum": ["text", "base64"]},
         "append": {"type": "boolean"}, "mode": {"type": "string", "description": "octal, e.g. 644"}},
         "required": ["path", "content"]},
     "annotations": {"title": "Write file", "readOnlyHint": False, "destructiveHint": True}},
    {"name": "server_info", "title": "Server facts",
     "description": "Hostname, OS, CPU, memory, disk, uptime and load of a server.",
     "inputSchema": {"type": "object", "properties": {"server": SERVER_ARG}},
     "annotations": {"title": "Server info", "readOnlyHint": True}},
]


class McpError(Exception):
    def __init__(self, code, message):
        Exception.__init__(self, message)
        self.code = code
        self.message = message


def mcp_call(params, ctx):
    name = params.get("name")
    args = params.get("arguments") or {}
    if not isinstance(args, dict):
        raise McpError(-32602, "arguments must be an object")

    def text(t, error=False):
        t = text_bytes(t).decode("utf-8", "replace")        # strict clients refuse broken characters
        return {"content": [{"type": "text", "text": t}], "isError": error}

    server = args.get("server") or None
    try:
        if ctx.get("ro") and name in ("run_command", "write_file"):
            raise OpError(403, "this key is read-only (it can look but not change anything)")
        if server and server != NAME and STORE.node(server) is None:
            raise OpError(404, "no server named %s (see list_servers)" % server)
        if name == "list_servers":
            return text(json.dumps(servers(), indent=1, ensure_ascii=False))
        if name == "run_command":
            r = call(server, "run", {"cmd": args.get("command"), "cwd": args.get("cwd"),
                                     "stdin": args.get("stdin"), "timeout": args.get("timeout_seconds", 0),
                                     "wait": args.get("wait_seconds", DEFAULT_WAIT)}, ctx)
            return text(format_result(r, 'check it with job_status(job_id="%s"%s)' % (
                r["job"], ', server="%s"' % server if server else "")))
        if name == "job_status":
            r = call(server, "job", {"id": args.get("job_id"), "wait": args.get("wait_seconds", 30),
                                     "kill": args.get("kill", False)}, ctx)
            return text(format_result(r, 'check again with job_status(job_id="%s")' % r["job"]))
        if name == "read_file":
            path = args.get("path")
            st = call(server, "stat", {"path": path}, ctx)
            if st["type"] == "dir":
                return text(list_dir_text(call(server, "list", {"path": path}, ctx)))
            offset = clamp(args.get("offset", 0), 0, 1 << 62, 0)
            r = call(server, "read", {"path": path, "offset": offset,
                                      "length": clamp(args.get("max_bytes", 200000), 1, CHUNK, 200000)}, ctx)
            data = b64d(r["data"])
            more = "" if r["eof"] else "\n[showing bytes %d-%d of %d; read more with offset=%d]" % (
                offset, offset + len(data), r["size"], offset + len(data))
            if args.get("encoding") == "base64":
                return text(b64e(data) + more)
            if b"\0" in data[:8192]:
                return text("binary file (%d bytes); read it with encoding=base64" % r["size"])
            return text(data.decode("utf-8", "replace") + more)
        if name == "write_file":
            content = args.get("content")
            if not isinstance(content, str):
                raise OpError(400, "content must be a string")
            data = b64d(content) if args.get("encoding") == "base64" else content.encode("utf-8")
            r = call(server, "write", {"path": args.get("path"), "data": b64e(data), "mode": args.get("mode"),
                                       "append": args.get("append", False)}, ctx)
            return text("wrote %d bytes to %s on %s" % (r["bytes"], r["path"], server or NAME))
        if name == "server_info":
            return text(json.dumps(call(server, "info", {}, ctx), indent=1, ensure_ascii=False))
    except OpError as e:
        return text("error: %s" % e.message, True)
    except (ValueError, TypeError) as e:
        return text("error: %s" % e, True)
    raise McpError(-32602, "Unknown tool: %s" % name)


def mcp_one(m, ctx):
    method = m.get("method")
    params = m.get("params") or {}
    is_request = "id" in m
    try:
        if method == "initialize":
            asked = params.get("protocolVersion")
            result = {"protocolVersion": asked if asked in MCP_VERSIONS else MCP_VERSIONS[0],
                      "capabilities": {"tools": {"listChanged": False}},
                      "serverInfo": {"name": "fatllm", "title": "FATLLM server access", "version": VERSION},
                      "instructions": MCP_INSTRUCTIONS}
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            result = mcp_call(params, ctx)
        elif method == "resources/list":
            result = {"resources": []}
        elif method == "resources/templates/list":
            result = {"resourceTemplates": []}
        elif method == "prompts/list":
            result = {"prompts": []}
        elif isinstance(method, str) and method.startswith("notifications/"):
            return None
        else:
            raise McpError(-32601, "Method not found: %s" % method)
    except McpError as e:
        if not is_request:
            return None
        return {"jsonrpc": "2.0", "id": m.get("id"), "error": {"code": e.code, "message": e.message}}
    if not is_request:
        return None
    return {"jsonrpc": "2.0", "id": m.get("id"), "result": result}


# ============================================================================= join (node install)

JOIN_SCRIPT = r'''#!/usr/bin/env bash
# FATLLM: join this server to the hub @@HUB@@ as "@@NAME@@".
# It connects OUT to the hub, so this server needs no open port.
main() {
set -euo pipefail
HUB='@@HUB@@' JOIN='@@JOIN@@' NAME='@@NAME@@' NODE_TOKEN='@@NODE_TOKEN@@' PIN='@@PIN@@'
SNI='@@SNI@@' SNIS='@@SNIS@@'   # TLS name that reached the hub from here; the others to try later
ALT='@@ALT@@' VIA_ALT='@@VIA_ALT@@'   # the hub's second address (by name, port 443), if it has one
# the join line saved this script in root's home; it holds a secret, so it does not stay there
case "${BASH_SOURCE[0]:-}" in */.fatllm-join) rm -f "${BASH_SOURCE[0]}" ;; esac
if [ -t 1 ]; then G=$'\033[38;5;86m' C=$'\033[38;5;117m' Y=$'\033[38;5;221m' RD=$'\033[38;5;210m' B=$'\033[1m' D=$'\033[2m' R=$'\033[0m'
else G="" C="" Y="" RD="" B="" D="" R=""; fi
ok() { printf '  %s✓%s %s\n' "$G" "$R" "$*"; }
say() { printf '  %s›%s %s\n' "$C" "$R" "$*"; }
warn() { printf '  %s! %s%s\n' "$Y" "$*" "$R" >&2; }
die() { printf '\n  %s✗ %s%s\n\n' "$RD" "$*" "$R" >&2; exit 1; }
printf '\n  %sFATLLM%s  %sjoin "%s" to %s%s\n\n' "$B$C" "$R" "$D" "$NAME" "$HUB" "$R"
[ "$(id -u)" = 0 ] || die "run as root: type 'sudo -i', then paste the command again"
command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] || die "this server has no systemd"
if ! command -v python3 >/dev/null 2>&1; then
  say "Installing python3"
  if command -v apt-get >/dev/null 2>&1; then apt-get update -qq </dev/null >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive DEBCONF_NOWARNINGS=yes apt-get install -y -qq python3 </dev/null >/dev/null
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q python3 </dev/null >/dev/null
  elif command -v yum >/dev/null 2>&1; then yum install -y -q python3 </dev/null >/dev/null
  elif command -v apk >/dev/null 2>&1; then apk add -q python3 </dev/null >/dev/null
  else die "install python3, then paste the command again"; fi
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3, 6))' || die "python3 is older than 3.6"
# a local proxy (e.g. a VPN client) if this server only gets out through one
PROXY="${FATLLM_PROXY:-${https_proxy:-${HTTPS_PROXY:-}}}"
if [ -n "$PROXY" ] && ! [[ "$PROXY" =~ ^https?://[A-Za-z0-9.:_@-]+/?$ ]]; then warn "ignoring the proxy setting $PROXY"; PROXY=""; fi
HP="${HUB#https://}"; HUBHOST="${HP%:*}"; HUBPORT="${HP##*:}"; [ "$HUBPORT" = "$HP" ] && HUBPORT=443
CURL=(curl -fsS --retry 3 --max-time 120)
BASE="$HUB"
if [ -n "$PROXY" ]; then CURL+=(-x "$PROXY"); SNI=""
elif [ -n "$PIN" ] && [ -n "$SNI" ]; then CURL+=(--resolve "$SNI:$HUBPORT:$HUBHOST"); BASE="https://$SNI:$HUBPORT"; fi
[ -n "$PIN" ] && CURL+=(-k --pinnedpubkey "$PIN")
ACURL=(curl -fsS --retry 3 --max-time 120)
if [ -n "$PROXY" ]; then ACURL+=(-x "$PROXY")
elif [[ "$HUBHOST" =~ ^[0-9.]+$ ]]; then ACURL+=(--resolve "${ALT#https://}:443:$HUBHOST"); fi
get_main() { "${CURL[@]}" "$BASE/$JOIN/$1" -o "$2" </dev/null; }
get_alt() { [ -n "$ALT" ] && "${ACURL[@]}" "$ALT/$JOIN/$1" -o "$2" </dev/null; }
fetch() {
  if [ -n "$VIA_ALT" ]; then get_alt "$1" "$2" || get_main "$1" "$2"
  else get_main "$1" "$2" || get_alt "$1" "$2"; fi || die "could not download $1 from the hub"
}
if [ -f /etc/fatllm/fatllm.env ] && grep -q '^FATLLM_ROLE=hub' /etc/fatllm/fatllm.env; then
  die "this server is a hub itself; to join another hub, run 'fatllm uninstall' here first"
fi
if [ -f /etc/fatllm/fatllm.env ] && ! grep -q '^FATLLM_ROLE=node' /etc/fatllm/fatllm.env; then
  bak="/etc/fatllm.bak-$(date +%s)"
  systemctl disable --now fatllm fatllm-caddy fatllm-tunnel >/dev/null 2>&1 </dev/null || true
  for u in fatllm-caddy fatllm-tunnel; do rm -f "/etc/systemd/system/$u.service"; done
  cp -a /etc/fatllm "$bak"
  warn "An old FATLLM (version 1) was replaced."
  warn "Backup: $bak"
fi
systemctl stop fatllm >/dev/null 2>&1 </dev/null || true
install -d -m 755 /opt/fatllm
install -d -m 700 /etc/fatllm /var/lib/fatllm /var/log/fatllm
fetch agent.py /opt/fatllm/agent.py.new
python3 -m py_compile /opt/fatllm/agent.py.new || die "the downloaded agent is broken; try again"
mv /opt/fatllm/agent.py.new /opt/fatllm/agent.py; chmod 755 /opt/fatllm/agent.py
fetch ui.sh /opt/fatllm/ui.sh
fetch fatllm /usr/local/bin/fatllm.new && chmod 755 /usr/local/bin/fatllm.new && mv /usr/local/bin/fatllm.new /usr/local/bin/fatllm
# sudo on RHEL-like systems does not look in /usr/local/bin
if [ ! -e /usr/bin/fatllm ] && grep -hs '^[[:space:]]*Defaults.*secure_path' /etc/sudoers | grep -qv /usr/local/bin; then
  ln -s /usr/local/bin/fatllm /usr/bin/fatllm 2>/dev/null || true
fi
CA=""
if [ -n "$PIN" ]; then fetch hub.pem /etc/fatllm/hub.pem; CA=/etc/fatllm/hub.pem; fi
umask 077
cat > /etc/fatllm/fatllm.env <<EOF
# FATLLM node settings (root only)
FATLLM_ROLE=node
FATLLM_NAME=$NAME
FATLLM_HUB=$HUB
FATLLM_NODE_TOKEN=$NODE_TOKEN
FATLLM_HUB_CA=$CA
FATLLM_HUB_SNI=$SNI
FATLLM_HUB_SNIS=$SNIS
FATLLM_HUB_ALT=$ALT
FATLLM_PROXY=$PROXY
FATLLM_STATE_DIR=/var/lib/fatllm
FATLLM_LOG_DIR=/var/log/fatllm
EOF
umask 022
cat > /etc/systemd/system/fatllm.service <<EOF
[Unit]
Description=FATLLM node (connects out to its hub)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
EnvironmentFile=/etc/fatllm/fatllm.env
ExecStart=$(command -v python3) /opt/fatllm/agent.py
Restart=always
RestartSec=3
KillMode=process
LimitNOFILE=65536
TasksMax=infinity
OOMPolicy=continue

[Install]
WantedBy=multi-user.target
EOF
rm -f /var/lib/fatllm/node.json /var/lib/fatllm/update-failed
systemctl daemon-reload </dev/null
systemctl enable fatllm >/dev/null 2>&1 </dev/null
systemctl restart fatllm </dev/null
for _ in $(seq 1 40); do
  if grep -q '"connected": true' /var/lib/fatllm/node.json 2>/dev/null; then
    printf '\n'; ok "Connected to the hub as \"$NAME\"."; ok "Your AI can use it now: --on $NAME"
    printf '    %sManage it here: fatllm%s\n\n' "$D" "$R"; return 0
  fi
  sleep 0.5
done
warn "Installed; not connected yet. It keeps trying."
why="$(sed -n 's/.*"error": "\([^"]*\)".*/\1/p' /var/lib/fatllm/node.json 2>/dev/null || true)"
[ -n "$why" ] && warn "Last try: $why"
warn "See why: fatllm doctor"
}
main "$@"
'''


def join_script(join, hub_url, sni="", via_alt=False):
    """The installer a new server downloads with its join token. Re-issues the node's token.
    sni: the TLS name the join line got through with (the node starts with it).
    via_alt: it came through the hub's by-name address on 443."""
    node_token = new_token("node_")

    def upd(d):
        d["nodes"] = [n for n in d["nodes"] if n["name"] != join["name"]]
        d["nodes"].append({"name": join["name"], "token": node_token, "created": now()})
    STORE.modify(upd)
    with LINKS_LOCK:
        LINKS.pop(join["name"], None)
    pin = cert_pin(TLS_CERT) if MODE == "direct" and TLS_CERT else ""
    host = urlsplit(hub_url).hostname or ""
    if not pin or not HOST_RE.match(sni or "") or sni == host:
        sni = ""
    s = JOIN_SCRIPT
    for k, v in (("@@HUB@@", hub_url), ("@@JOIN@@", join["token"]), ("@@NAME@@", join["name"]),
                 ("@@NODE_TOKEN@@", node_token), ("@@PIN@@", pin), ("@@SNI@@", sni),
                 ("@@SNIS@@", ",".join(COVERS) if pin else ""), ("@@ALT@@", NAME_URL),
                 ("@@VIA_ALT@@", "1" if via_alt else "")):
        s = s.replace(k, v)
    return s


def join_command(join_token, hub_url):
    """The one line the owner pastes on a new server. With a pinned hub it tries the cover names,
    then the bare address, then the hub's by-name address on 443, and runs the installer that came
    through (the pin, or the public certificate, makes sure it is the hub's). Each failed try prints
    curl's reason, which tells what the network blocks. A server without curl gets it first."""
    need = ("command -v curl >/dev/null || { apt-get update -qq; apt-get install -y -qq curl || "
            "dnf install -y -q curl || yum install -y -q curl; } >/dev/null 2>&1; ")
    pin = cert_pin(TLS_CERT) if MODE == "direct" and TLS_CERT else ""
    if not pin:
        return need + "curl -fsS %s/%s | bash" % (hub_url, join_token)
    u = urlsplit(hub_url)
    host, port = u.hostname, u.port or 443
    alt = ""
    if NAME_URL:
        name = urlsplit(NAME_URL).hostname
        fix = " --resolve '%s:443:%s'" % (name, host) if re.match(r"^[0-9.]+$", host) else ""
        alt = " || curl -fsS --connect-timeout 10%s '%s/%s' -o ~/.fatllm-join" % (fix, NAME_URL, join_token)
    return need + (
        "for h in %s; do curl -fsSk --connect-timeout 10 --pinnedpubkey '%s' --resolve \"$h:%d:%s\" "
        "\"https://$h:%d/%s?sni=$h\" -o ~/.fatllm-join && break; done%s && bash ~/.fatllm-join "
        "|| echo 'FATLLM: not joined. Error 404 above = this line was used or is too old: make a new one. "
        "Anything else: send this screen to your AI'"
        % (" ".join(COVERS + [host]), pin, port, host, port, join_token, alt))


def parse_duration(value):
    """'30m' / '12h' / '7d' -> epoch seconds from now; 'never' -> 0."""
    v = str(value or "").strip().lower()
    if v in ("never", "0", ""):
        return 0
    m = re.match(r"^(\d+)\s*([mhd])$", v)
    if not m:
        raise OpError(400, "use 30m, 12h, 7d or never")
    secs = int(m.group(1)) * {"m": 60, "h": 3600, "d": 86400}[m.group(2)]
    if secs <= 0 or secs > 3650 * 86400:
        raise OpError(400, "duration out of range")
    return now() + secs


# ============================================================================= HTTP

class BodyTooLarge(Exception):
    pass


class BadBody(Exception):
    """The request's body is malformed or ended early."""


def failed_too_often(ip):
    with LOCK:
        rec = FAILS.get(ip)
        if not rec:
            return False
        if time.time() - rec[1] > 600:
            del FAILS[ip]
            return False
        return rec[0] >= FAIL_LIMIT


def note_failure(ip):
    with LOCK:
        if len(FAILS) > 10000:
            FAILS.clear()
        rec = FAILS.get(ip)
        if not rec or time.time() - rec[1] > 600:
            FAILS[ip] = [1, time.time()]
        else:
            rec[0] += 1


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "fatllm"
    sys_version = ""
    timeout = 120  # per socket read/write, so a stalled client cannot hold a thread for ever
    disable_nagle_algorithm = True   # short answers leave at once
    keep = False
    also = ""

    def log_message(self, fmt, *args):  # request lines carry the key: never log them
        pass

    # --- plumbing
    def client_ip(self):
        ip = self.client_address[0]
        if ip in ("127.0.0.1", "::1"):
            xff = self.headers.get("X-Forwarded-For")
            if xff:
                return xff.split(",")[-1].strip()
        return ip

    def drain(self):
        """We are about to close the connection. Read and discard whatever the client has already
        sent (bounded, with a short timeout) so the close is a clean FIN and the client sees our
        answer instead of a reset. Works for chunked and over-size bodies, and never blocks on bytes
        the client has not sent, even after a read was interrupted part way (so no 120s stall)."""
        if getattr(self, "_consumed", True):
            return
        self._consumed = True
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        try:
            has_body = "chunked" in te or int(self.headers.get("Content-Length") or 0) > 0
        except ValueError:
            has_body = True
        if not has_body:      # a GET/HEAD or empty body: nothing to drain, and no 1s wait
            return
        try:
            self.connection.settimeout(1.0)
        except OSError:
            pass
        try:
            left = 8 * 1024 * 1024
            while left > 0:
                chunk = self.rfile.read1(min(left, 65536))
                if not chunk:
                    break
                left -= len(chunk)
        except (OSError, ValueError, AttributeError):
            pass
        finally:
            try:
                self.connection.settimeout(Handler.timeout)
            except OSError:
                pass

    def send(self, code, body, ctype="text/plain; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = text_bytes(body)
        keep = self.keep and self._consumed
        self.drain()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if not keep:
            self.send_header("Connection", "close")
        if self.also:       # the hub's other address, for a client that cannot reach this one some day
            self.send_header("X-Fatllm-Also", self.also)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.close_connection = not keep

    def send_json(self, code, obj, headers=None):
        self.send(code, json_bytes(obj), "application/json; charset=utf-8", headers)

    def fail(self, e):
        if self.want_json:
            return self.send_json(e.code, {"error": e.message})
        return self.send(e.code, "error: %s\n" % e.message)

    def body_chunks(self, limit=0):
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        total = 0
        if "chunked" in te:
            while True:
                line = self.rfile.readline(65537)
                if not line:
                    raise BadBody("it ended early")
                size = line.split(b";")[0].strip()
                if not re.match(rb"^[0-9A-Fa-f]{1,15}$", size):       # (int() would take -1 and 1_0 too)
                    raise BadBody("bad chunk size")
                size = int(size, 16)
                if size == 0:
                    while True:
                        trailer = self.rfile.readline(65537)
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    self._consumed = True
                    return
                remaining = size
                while remaining:
                    chunk = self.rfile.read(min(remaining, 65536))
                    if not chunk:
                        raise BadBody("it ended early")
                    remaining -= len(chunk)
                    total += len(chunk)
                    if limit and total > limit:
                        raise BodyTooLarge()
                    yield chunk
                self.rfile.readline()
        else:
            n = (self.headers.get("Content-Length") or "0").strip()
            if not re.match(r"^[0-9]{1,18}$", n):
                raise BadBody("bad Content-Length")
            n = int(n)
            if limit and n > limit:
                raise BodyTooLarge()
            while n > 0:
                chunk = self.rfile.read(min(n, 65536))
                if not chunk:
                    raise BadBody("it ended early")
                n -= len(chunk)
                yield chunk
            self._consumed = True

    def read_body(self, limit):
        return b"".join(self.body_chunks(limit))

    def read_json(self, limit=1 << 20):
        raw = self.read_body(limit)
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except ValueError:
            raise OpError(400, "body is not JSON")
        if not isinstance(data, dict):
            raise OpError(400, "body must be a JSON object")
        return data

    def authorize(self):
        """(kind, record, token, path after the token)."""
        path = urlsplit(self.path).path
        parts = path.split("/", 2)
        first = parts[1] if len(parts) > 1 else ""
        kind, rec = STORE.principal(first)
        if kind:
            return kind, rec, first, "/" + (parts[2] if len(parts) > 2 else "")
        auth = self.headers.get("Authorization") or ""
        if auth[:7].lower() == "bearer ":
            tok = auth[7:].strip()
            kind, rec = STORE.principal(tok)
            if kind == "key":
                return kind, rec, tok, path
            cli = cli_token()
            local = (self.client_address[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1")
                     and not self.headers.get("X-Forwarded-For"))     # not through Caddy: really on this server
            if cli and local and same(tok, cli):
                return "key", {"name": "@server", "token": tok, "expires": 0}, tok, path
        return None, None, None, path

    def root(self):
        """The address this request came in on. Forwarded headers count only from 127.0.0.1 (a local
        Caddy: the by-name address on 443, or cert mode); every host is checked."""
        loop = self.client_address[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1")
        xfh = (self.headers.get("X-Forwarded-Host") or "").split(",")[0].strip()
        if loop and HOSTPORT_RE.match(xfh):
            return "https://" + xfh
        if PUBLIC_URL:
            return PUBLIC_URL
        host = (self.headers.get("Host") or "").split(",")[0].strip()
        if not HOSTPORT_RE.match(host):
            host = "%s:%d" % (LISTEN, PORT)
        local = host.startswith("127.") or host.startswith("localhost") or host.startswith("[::1]")
        default = "https" if (TLS_CERT or not local) else "http"
        proto = ((self.headers.get("X-Forwarded-Proto") or "") if loop else "").split(",")[0].strip()
        return "%s://%s" % (proto if proto in ("http", "https") else default, host)

    def base(self):
        return self.root() + "/" + self.token

    def node_url(self):
        """The address servers join and dial: the plain one, never the by-name one."""
        return PUBLIC_URL or self.root()

    def pinned_cert(self):
        """This hub's certificate (PEM) when a client must pin it: self-signed, and not asked by name."""
        if not (TLS_CERT and TLS_KEY) or self.root() == NAME_URL:
            return ""
        try:
            with open(TLS_CERT) as f:
                return f.read().strip()
        except OSError:
            return ""

    # --- dispatch
    def do_GET(self):
        self.route()

    def do_HEAD(self):
        self.route()

    def do_POST(self):
        self.route()

    def do_PUT(self):
        self.route()

    def do_DELETE(self):
        self.route()

    def route(self):
        ip = self.client_ip()
        self.want_json = False
        self._consumed = False
        self.keep = False
        self.also = ""
        try:
            kind, rec, self.token, path = self.authorize()
            if not kind:
                # Guessing a 256-bit key is hopeless anyway; this only quiets scanners. A valid key
                # is never refused, even from an address that scanners share.
                if failed_too_often(ip):
                    return self.send(429, "too many attempts\n")
                note_failure(ip)
                return self.send(404, "not found\n")
            q = {k: v[0] for k, v in parse_qs(
                urlsplit(self.path).query, errors="surrogateescape").items()}       # (names that are not UTF-8)
            self.want_json = truthy(q.get("json", "")) or "application/json" in (self.headers.get("Content-Type") or "")
            if kind == "node":
                return self.route_node(rec, path)
            if kind == "join":
                return self.route_join(rec, path, q)
            LAST_USED[rec["name"]] = now()
            if NAME_URL and MODE == "direct" and PUBLIC_URL:
                self.also = PUBLIC_URL if self.root() == NAME_URL else NAME_URL
            self.ctx = {"ip": ip, "who": rec["name"], "ro": bool(rec.get("ro"))}
            return self.route_key(rec, path, q)
        except OpError as e:
            return self.fail(e)
        except BodyTooLarge:
            return self.send(413, "body too large\n")
        except BadBody as e:
            return self.send(400, "error: the request body is broken: %s\n" % e)
        except (BrokenPipeError, ConnectionResetError, socket.timeout):
            self.close_connection = True
        except Exception as e:  # keep serving; tell the caller what broke
            try:
                self.send(500, "agent error: %s: %s\n" % (type(e).__name__, e))
            except Exception:
                self.close_connection = True

    def target(self, q, body=None):
        on = (body or {}).get("on") or (body or {}).get("server") or q.get("on") or ""
        if on and on != NAME and STORE.node(on) is None:
            raise OpError(404, "no server named %s (GET /servers lists them)" % on)
        return on or None

    def route_key(self, key, path, q):
        m = self.command
        get = m in ("GET", "HEAD")
        if key.get("ro"):   # no run, no write, no kill, no admin changes (ro_check() guards the ops too)
            mutating = ((path == "/run" and m == "POST") or (path == "/file" and m in ("PUT", "POST"))
                        or re.match(r"^/job/[0-9a-f]{8,32}/kill/?$", path)
                        or (path.startswith("/admin/") and m == "POST"))
            if mutating:
                raise OpError(403, "this key is read-only (it can look but not change anything)")
        if path in ("/", "/guide") and get:
            return self.send(200, guide(self.base()))
        if path in ("/panel", "/panel/") and get:
            return self.h_panel()
        if path == "/srv" and get:
            return self.h_client()
        if path == "/servers" and get:
            ss = servers()
            if self.want_json:
                return self.send_json(200, {"hub": NAME, "servers": ss})
            rows = []
            for s in ss:
                if s.get("self"):
                    state = "hub"
                elif s.get("online"):
                    state = "online"
                elif s.get("joining"):
                    state = "joining"
                else:
                    state = "OFFLINE"
                rows.append("%-14s %-8s %s" % (s["name"], state, s.get("os") or ""))
            return self.send(200, "%-14s %-8s %s\n%s\n" % ("NAME", "STATE", "OS", "\n".join(rows)))
        if path == "/run" and m == "POST":
            return self.h_run(q)
        jm = re.match(r"^/job/([0-9a-f]{8,32})(/kill)?/?$", path)
        if jm:
            if jm.group(2) and m in ("POST", "DELETE"):
                r = call(self.target(q), "job", {"id": jm.group(1), "kill": True, "wait": 5}, self.ctx)
                return self.reply_job(r, q)
            if not jm.group(2) and get:
                r = call(self.target(q), "job", {"id": jm.group(1), "offset": q.get("offset", 0),
                                                 "wait": q.get("wait", 30)}, self.ctx)
                return self.reply_job(r, q)
        if path == "/jobs" and get:
            r = call(self.target(q), "jobs", {}, self.ctx)
            if self.want_json:
                return self.send_json(200, r)
            lines = ["%s  %-8s  %7.1fs  %s" % (j["id"], ("exit %s" % j["exit_code"]) if j["done"] else "running",
                                               j["seconds"], j["command"].replace("\n", " ")[:120])
                     for j in r["jobs"]]
            return self.send(200, "\n".join(lines) + ("\n" if lines else "no jobs\n"))
        if path == "/file":
            if get:
                return self.h_get_file(q)
            if m in ("PUT", "POST"):
                return self.h_put_file(q)
        if path == "/info" and get:
            return self.send_json(200, call(self.target(q), "info", {}, self.ctx))
        if path == "/stats" and get:
            s = call(self.target(q), "stats", {}, self.ctx)
            s.update({"mode": MODE, "expires": key.get("expires", 0), "key_name": key["name"], "ro": bool(key.get("ro")),
                      "port": PORT,
                      "hub": NAME, "name_url": NAME_URL, "fatllm_cli": bool(shutil.which("fatllm") or os.path.exists(
                          "/usr/local/bin/fatllm"))})
            return self.send_json(200, s)
        if path == "/doctor" and get:
            return self.send_json(200, call(self.target(q), "doctor", {}, self.ctx))
        if path == "/audit" and get:
            return self.send_json(200, {"entries": read_audit(clamp(q.get("n", 300), 1, 3000, 300),
                                                              q.get("on") or None, bool(key.get("ro")))})
        if path in ("/mcp", "/mcp/"):
            if m == "POST":
                return self.h_mcp()
            return self.send(405, "use POST\n", headers={"Allow": "POST"})
        if path == "/admin/keys" and get:
            return self.send_json(200, {"keys": self.keys_view(key)})
        if path.startswith("/admin/") and m == "POST":
            return self.route_admin(key, path)
        return self.send(404, "unknown endpoint; read the guide: GET %s/\n" % self.base())

    # --- run and jobs
    def h_run(self, q):
        raw = self.read_body(MAX_COMMAND)
        params = {}
        if "application/json" in (self.headers.get("Content-Type") or ""):
            try:
                params = json.loads(raw.decode("utf-8") or "{}")
            except ValueError:
                raise OpError(400, "body is not a JSON object")
            if not isinstance(params, dict):
                raise OpError(400, "body is not a JSON object")
            cmd = params.get("cmd") or params.get("command") or ""
        else:
            cmd = raw.decode("utf-8", "surrogateescape")        # every byte as it was sent

        def opt(name, default=None):
            return params[name] if name in params else q.get(name, default)

        r = call(self.target(q, params), "run", {
            "cmd": cmd, "cwd": opt("cwd"), "stdin": params.get("stdin"), "timeout": opt("timeout", 0),
            "wait": opt("wait", DEFAULT_WAIT), "id": opt("id")}, self.ctx)
        return self.reply_job(r, q)

    def reply_job(self, r, q):
        headers = {"X-Job": r["job"], "X-Server": r.get("server") or NAME,
                   "X-Done": {True: "yes", False: "no"}.get(r.get("done"), "unknown"),
                   "X-Next-Offset": str(r.get("next_offset") or 0)}
        if r.get("done"):
            headers["X-Exit-Code"] = str(r["exit_code"])
        if self.want_json:
            return self.send_json(200, r, headers)
        if truthy(q.get("raw", "")):        # only the output; the rest is in the headers
            return self.send(200, r.get("output") or "", headers=headers)
        on = r.get("server") if r.get("server") not in (None, NAME) else ""
        hint = "check: curl -sk '%s/job/%s?wait=60%s'" % (self.base(), r["job"], "&on=" + on if on else "")
        return self.send(200, format_result(r, hint), headers=headers)

    # --- files
    def h_get_file(self, q):
        on = self.target(q)
        path = check_path(q.get("path"))
        st = call(on, "stat", {"path": path}, self.ctx)
        if st["type"] == "dir":
            d = call(on, "list", {"path": path}, self.ctx)
            return self.send_json(200, d) if self.want_json else self.send(200, list_dir_text(d))
        # "Range: bytes=N-" continues a download that stopped
        m = re.match(r"^bytes=(\d+)-$", (self.headers.get("Range") or "").strip())
        etag = '"%x-%x"' % (st.get("size", 0), int(float(st.get("mtime") or 0) * 1000))
        if self.headers.get("If-Range") not in (None, etag):
            m = None                        # it changed meanwhile: the whole file again
        start = clamp(m.group(1), 0, 1 << 62, 0) if m else 0
        if start and start >= st.get("size", 0):
            return self.send(416, "nothing after byte %d\n" % start,
                             headers={"Content-Range": "bytes */%d" % st.get("size", 0)})
        first = call(on, "read", {"path": path, "offset": start, "length": CHUNK}, self.ctx)
        whole = bool(first.get("eof"))
        size = start + len(b64d(first["data"])) if whole else first["size"]
        known = whole or size > start + CHUNK      # a big /proc file: its size shows only at its end
        ranged = bool(m) and known and size > 0
        self.drain()
        self.send_response(206 if ranged else 200)
        self.send_header("Content-Type", "application/octet-stream")
        if known:
            self.send_header("Content-Length", str(size - start))
        if ranged:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (start, size - 1, size))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if truthy(q.get("download", "")):
            self.send_header("Content-Disposition",
                             "attachment; filename*=UTF-8''%s" % quote(os.path.basename(path) or "file",
                                                                       errors="surrogateescape"))
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        if self.command == "HEAD":
            return
        at, chunk = start, first
        while True:
            data = b64d(chunk["data"])
            if chunk.get("file") != first.get("file"):
                return      # another file is there now: no mix of the two (the client sees it was cut)
            if known:
                data = data[:max(0, size - at)]
            self.wfile.write(data)
            at += len(data)
            if (known and at >= size) or not data or chunk.get("eof"):
                break
            try:
                chunk = call(on, "read", {"path": path, "offset": at, "length": CHUNK, "log": "0"}, self.ctx)
            except OpError:
                return      # the answer has begun: closing early tells the client that a part is missing

    def h_put_file(self, q):
        on = self.target(q)
        path = check_path(q.get("path"))
        mode = q.get("mode")
        append = truthy(q.get("append", ""))
        if not on or on == NAME:   # here: stream straight to disk
            try:
                path, n = write_file(path, self.body_chunks(), parse_mode(mode), append)
            except (ConnectionError, socket.timeout):
                raise
            except OSError as e:
                raise disk_error("write", path, e)
            audit({"a": "write", "on": NAME, "path": path, "bytes": n, "ip": self.ctx["ip"], "key": self.ctx["who"]})
            return self.send_json(200, {"path": path, "bytes": n, "server": NAME})
        ensure_dirs(SPOOL_DIR)  # another server: spool here, then send in chunks
        spool = os.path.join(SPOOL_DIR, secrets.token_hex(8))
        try:
            with open(spool, "wb") as f:
                for chunk in self.body_chunks():
                    f.write(chunk)
            size = os.path.getsize(spool)
            with open(spool, "rb") as f:
                if append:
                    while True:
                        data = f.read(FIRST_CHUNK)
                        if not data:
                            break
                        call(on, "write", {"path": path, "data": b64e(data), "append": True, "mode": mode}, self.ctx)
                    return self.send_json(200, {"path": path, "bytes": size, "server": on})
                sent, upload, piece = 0, secrets.token_hex(8), FIRST_CHUNK
                while sent < size or sent == 0:
                    data, t = f.read(piece), time.time()
                    call(on, "write", {"path": path, "data": b64e(data), "part": True, "append": sent > 0,
                                       "offset": sent, "upload": upload}, self.ctx)
                    sent += len(data)
                    t = time.time() - t       # commands for this server wait behind a piece: keep it short
                    piece = min(CHUNK, piece * 2) if t < 2 else max(128 << 10, piece // 2) if t > 6 else piece
                    if not data:
                        break
            r = call(on, "commit", {"path": path, "mode": mode, "size": size, "upload": upload}, self.ctx)
            return self.send_json(200, {"path": r["path"], "bytes": r["bytes"], "server": on})
        finally:
            try:
                os.unlink(spool)
            except OSError:
                pass

    # --- panel, client, MCP
    def h_panel(self):
        try:
            with open(PANEL_FILE, encoding="utf-8") as f:
                html = f.read()
        except OSError:
            return self.send(404, "panel not installed; run: fatllm update\n")
        nonce = secrets.token_urlsafe(16)
        html = html.replace("{{NONCE}}", nonce)
        csp = ("default-src 'none'; script-src 'nonce-%s'; style-src 'unsafe-inline'; connect-src 'self'; "
               "img-src 'self' data:; font-src 'self' data:; base-uri 'none'; form-action 'none'; "
               "frame-ancestors 'none'" % nonce)
        return self.send(200, html, "text/html; charset=utf-8", {"Content-Security-Policy": csp,
                                                                 "X-Frame-Options": "DENY"})

    def h_client(self):
        try:
            with open(CLIENT_SCRIPT, encoding="utf-8") as f:
                script = f.read()
        except OSError:
            return self.send(404, "client script not installed\n")
        script = script.replace('BAKED_KEY=""', 'BAKED_KEY="%s"' % self.base(), 1)
        script = script.replace('BAKED_CERT=""', 'BAKED_CERT="%s"' % self.pinned_cert(), 1)
        return self.send(200, script, "text/x-shellscript; charset=utf-8")

    def h_mcp(self):
        raw = self.read_body(MAX_JSON)
        try:
            msg = json.loads(raw.decode("utf-8"))
        except Exception:
            return self.send_json(400, {"jsonrpc": "2.0", "id": None,
                                        "error": {"code": -32700, "message": "Parse error"}})
        batch = isinstance(msg, list)
        replies = []
        for m in (msg if batch else [msg]):
            if isinstance(m, dict) and "method" in m:
                r = mcp_one(m, self.ctx)
                if r is not None:
                    replies.append(r)
        if not replies:
            self.drain()
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            return
        return self.send_json(200, replies if batch else replies[0])

    # --- admin (panel and the fatllm command)
    def keys_view(self, current):
        return [{"name": k["name"], "created": k.get("created"), "expires": k.get("expires", 0),
                 "ro": bool(k.get("ro")), "last_used": LAST_USED.get(k["name"]),
                 "current": k["name"] == current["name"]}
                for k in STORE.data()["keys"]]

    def route_admin(self, key, path):
        body = self.read_json()
        ip, who = self.ctx["ip"], self.ctx["who"]

        def set_key(name, field, value):
            def upd(d):
                for k in d["keys"]:
                    if k["name"] == name:
                        k[field] = value
                        if field == "token":
                            k["created"] = now()
                        return True
                return False
            if not STORE.modify(upd):
                raise OpError(404, "no key named %s" % name)

        if path == "/admin/expire":
            name = body.get("name") or key["name"]
            exp = parse_duration(body.get("in"))
            set_key(name, "expires", exp)
            audit({"a": "expire", "key": who, "ip": ip, "name": name, "until": exp})
            return self.send_json(200, {"name": name, "expires": exp})
        if path == "/admin/rotate":
            name = body.get("name") or key["name"]
            token = new_token("fat_")
            set_key(name, "token", token)
            audit({"a": "rotate", "key": who, "ip": ip, "name": name})
            return self.send_json(200, {"name": name, "key": self.root() + "/" + token})
        if path == "/admin/keys":
            name = str(body.get("name") or "").strip()
            if not NAME_RE.match(name):
                raise OpError(400, "a key name uses letters, digits, - and _ (up to 32)")
            token = new_token("fat_")
            ro = truthy(body.get("ro", ""))
            exp = parse_duration(body.get("in"))

            def upd(d):
                if any(k["name"] == name for k in d["keys"]):
                    return False
                d["keys"].append({"name": name, "token": token, "created": now(), "expires": exp, "ro": ro})
                return True
            if not STORE.modify(upd):
                raise OpError(409, "a key named %s already exists" % name)
            audit({"a": "key-add", "key": who, "ip": ip, "name": name, "detail": "read-only" if ro else ""})
            return self.send_json(200, {"name": name, "ro": ro, "expires": exp, "key": self.root() + "/" + token})
        if path == "/admin/keys/show":
            k = STORE.key(str(body.get("name") or ""))
            if not k:
                raise OpError(404, "no such key")
            return self.send_json(200, {"name": k["name"], "key": self.root() + "/" + k["token"]})
        if path == "/admin/keys/remove":
            name = str(body.get("name") or "")
            if name == key["name"] and not truthy(body.get("force", "")):
                raise OpError(409, "this is the key you are using; pass force to remove it anyway")

            def upd(d):
                left = [k for k in d["keys"] if k["name"] != name]
                if len(left) == len(d["keys"]):
                    return "missing"
                if not left:
                    return "last"
                d["keys"] = left
                return "ok"
            res = STORE.modify(upd)
            if res == "missing":
                raise OpError(404, "no key named %s" % name)
            if res == "last":
                raise OpError(409, "the last key cannot be removed")
            audit({"a": "key-remove", "key": who, "ip": ip, "name": name})
            return self.send_json(200, {"removed": name})
        if path == "/admin/off":
            fat = shutil.which("fatllm") or "/usr/local/bin/fatllm"
            if not os.path.exists(fat):
                raise OpError(409, "the fatllm command is not installed here")
            audit({"a": "off", "key": who, "ip": ip})
            self.send_json(200, {"ok": True})
            detached("sleep 2; exec %s off" % shlex.quote(fat))
            return
        if path == "/admin/update":             # the panel's "update everything"
            fat = shutil.which("fatllm") or "/usr/local/bin/fatllm"
            if not os.path.exists(fat):
                raise OpError(409, "the fatllm command is not installed here")
            audit({"a": "update", "key": who, "ip": ip, "on": NAME, "detail": "asked for in the panel"})
            log = os.path.join(STATE_DIR, "update.log")
            quiet_unlink(log)
            detached("(sleep 1; umask 077; NO_COLOR=1 TERM=dumb %s update; echo \"[exit $?]\") >%s 2>&1" % (
                shlex.quote(fat), shlex.quote(log)))
            return self.send_json(200, {"started": True, "version": VERSION, "log": log})
        if path == "/admin/servers":
            name = str(body.get("name") or "").strip()
            if not NAME_RE.match(name) or name == NAME:
                raise OpError(400, "a server name uses letters, digits, - and _ (up to 32), and is not '%s'" % NAME)
            token = new_token("join_")
            ttl = JOIN_TTL
            if body.get("for"):   # a wider paste window; the connection itself never expires
                raw = parse_duration(body["for"])   # 0 = "never": use the 30-day maximum
                ttl = 30 * 86400 if raw == 0 else clamp(raw - now(), 300, 30 * 86400, JOIN_TTL)
            expires = now() + ttl

            def upd(d):
                d["joins"] = [j for j in d["joins"] if j["name"] != name and j.get("expires", 0) > now()]
                d["joins"].append({"name": name, "token": token, "expires": expires})
            STORE.modify(upd)
            audit({"a": "server-add", "key": who, "ip": ip, "name": name})
            return self.send_json(200, {"name": name, "command": join_command(token, self.node_url()),
                                        "expires": expires})
        if path == "/admin/servers/remove":
            name = str(body.get("name") or "")
            result = {"removed": name}
            if truthy(body.get("uninstall", "")) and STORE.node(name) and link_for(name).online():
                try:
                    call(name, "uninstall", {}, self.ctx)
                    result["uninstalled"] = True
                except OpError as e:
                    result["uninstall_error"] = e.message

            def upd(d):
                before = len(d["nodes"]) + len(d["joins"])
                d["nodes"] = [n for n in d["nodes"] if n["name"] != name]
                d["joins"] = [j for j in d["joins"] if j["name"] != name]
                return before != len(d["nodes"]) + len(d["joins"])
            if not STORE.modify(upd):
                raise OpError(404, "no server named %s" % name)
            with LINKS_LOCK:
                LINKS.pop(name, None)
            audit({"a": "server-remove", "key": who, "ip": ip, "name": name})
            return self.send_json(200, result)
        if path == "/admin/servers/update":
            files, only = update_files(), str(body.get("name") or "")

            def one(name):
                if not link_for(name).online():
                    mark_update(name, True)      # it gets the new version when it is back
                    return "offline"
                mark_update(name, False)
                update_node(name, files, self.ctx)
                return "updated"
            names = [n["name"] for n in STORE.data()["nodes"] if only in ("", n["name"])]
            if only and not names:
                raise OpError(404, "no server named %s" % only)
            return self.send_json(200, {"version": VERSION, "servers": on_nodes(names, one)})
        if path == "/admin/servers/rehome":
            url, ca = str(body.get("url") or "").rstrip("/"), str(body.get("ca") or "")

            def move(name):
                if not link_for(name).online():
                    return "offline"
                try:
                    call(name, "set_hub", {"url": url, "ca": ca}, self.ctx)
                except Restarted:           # to use the new address: it has it
                    pass
                return "moved"
            return self.send_json(200, {"url": url, "servers": on_nodes(
                [n["name"] for n in STORE.data()["nodes"]], move)})
        raise OpError(404, "unknown admin action")

    # --- nodes talking to the hub
    def route_node(self, node, path):
        name = node["name"]
        # a 2.1 node keeps its connection open between calls (not through a proxy in front of us)
        self.keep = bool(self.headers.get("X-Fatllm-Keep")) and not self.headers.get("X-Forwarded-For")
        if path == "/node/poll" and self.command == "POST":
            body = self.read_json(1 << 20)
            lk = link_for(name)
            admitted = lk.admit(str(body.get("me") or "")[:32], self.client_ip())
            if admitted is None:
                return self.send_json(200, {"requests": [], "hub": NAME, "url": PUBLIC_URL, "alt": NAME_URL,
                                            "beat": HEARTBEAT})
            if not admitted:
                return self.send(409, "another machine is connected with this server's name and key\n")
            with lk.cond:
                first_contact = not lk.last_seen   # tested and set atomically, so two first polls don't both fire
                lk.last_seen = time.time()
                if isinstance(body.get("info"), dict):
                    lk.info = body["info"]
            for d in body.get("done") or []:
                if isinstance(d, dict):
                    remote_done(name, d.get("job"), d.get("exit"), d.get("secs"))
            acks = isinstance(body.get("got"), list)
            turn = lk.arrived(body["got"] if acks else None)
            wait = clamp(body.get("wait", POLL_WAIT), 0, 30, POLL_WAIT)
            if first_contact:
                STORE.modify(lambda d: d.update(joins=[j for j in d["joins"] if j["name"] != name]))
                audit({"a": "server-online", "on": name, "ip": self.client_ip()})
            if node.get("update") and isinstance(body.get("info"), dict):
                mark_update(name, False)
                if not same_program(body["info"]):
                    threading.Thread(target=late_update, args=(name,), daemon=True).start()

            told = body.get("info") if isinstance(body.get("info"), dict) else {}
            if told.get("hub") and PUBLIC_URL and PUBLIC_URL not in (told["hub"], told.get("prev")):
                threading.Thread(target=follow_hub, args=(name,), daemon=True).start()

            def answer(items):
                return json.dumps({"requests": items, "hub": NAME, "hub_version": VERSION,
                                   "url": PUBLIC_URL, "alt": NAME_URL, "beat": HEARTBEAT}).encode("utf-8")

            def push(data):
                """Piece by piece: over a slow line a file takes a while, and the node cannot poll meanwhile."""
                for i in range(0, len(data), 65536):
                    self.wfile.write(data[i:i + 65536])
                    lk.last_seen = time.time()
            beat = clamp(body.get("beat", 0), 0, 30, 0)
            items = []
            try:
                if not beat:
                    items = lk.take(turn, wait, acks)
                    data = answer(items)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(data)))
                    if not self.keep:
                        self.send_header("Connection", "close")
                    self.end_headers()
                    push(data)
                    self.close_connection = not self.keep
                    return
                # a space every few seconds until there is work: both sides notice a dead link soon
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Transfer-Encoding", "chunked")
                if not self.keep:
                    self.send_header("Connection", "close")
                self.end_headers()
                end = time.time() + wait
                while not items:
                    items = lk.take(turn, min(beat, max(0, end - time.time())), acks)
                    if items or time.time() >= end or lk.turn != turn:
                        break
                    self.wfile.write(b"1\r\n \r\n")
                data = answer(items)
                push(b"%x\r\n%s\r\n0\r\n\r\n" % (len(data), data))
                self.close_connection = not self.keep
                return
            except Exception:
                lk.put_back(items, acks)    # the node went away: keep its work for the next poll
                self.close_connection = True
                return
        if path == "/node/result" and self.command == "POST":
            body = self.read_json(MAX_JSON)
            lk = link_for(name)
            lk.last_seen = time.time()
            for d in body.get("done") or []:
                if isinstance(d, dict):
                    remote_done(name, d.get("job"), d.get("exit"), d.get("secs"))
            for r in body.get("results") or []:
                with lk.cond:
                    p = lk.pending.pop(r.get("rid"), None)
                    lk.sent.pop(r.get("rid"), None)
                if p:
                    p[1].update(r)
                    p[0].set()
            return self.send_json(200, {"ok": True})
        if path == "/node/leave" and self.command == "POST":
            self.read_json(1 << 16)
            STORE.modify(lambda d: d.update(nodes=[n for n in d["nodes"] if n["name"] != name]))
            with LINKS_LOCK:
                LINKS.pop(name, None)
            audit({"a": "server-left", "on": name, "ip": self.client_ip()})
            return self.send_json(200, {"left": name})
        return self.send(404, "not found\n")

    # --- a new server downloading its installer
    def route_join(self, join, path, q):
        if self.command not in ("GET", "HEAD"):
            return self.send(405, "use GET\n")
        if path in ("/", ""):
            sni = str(q.get("sni") or "")[:253]
            audit({"a": "join-download", "name": join["name"], "ip": self.client_ip(),
                   "detail": "TLS name " + sni if HOST_RE.match(sni) else ""})
            via_alt = bool(NAME_URL) and self.root() == NAME_URL
            return self.send(200, join_script(join, self.node_url(), sni, via_alt),
                             "text/x-shellscript; charset=utf-8")
        files = {"/agent.py": os.path.abspath(__file__), "/ui.sh": UI_FILE, "/fatllm": CLI_FILE,
                 "/hub.pem": TLS_CERT}
        p = files.get(path)
        if not p:
            return self.send(404, "not found\n")
        try:
            with open(p, "rb") as f:
                return self.send(200, f.read(), "application/octet-stream")
        except OSError:
            return self.send(404, "not found\n")


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128
    ssl_ctx = None
    slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
    clients = {}            # address -> its open connections
    clients_lock = threading.Lock()

    def server_bind(self):
        # (HTTPServer asks DNS for this machine's full name here: with a dead DNS the start takes long)
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def enter(self, ip):
        with self.clients_lock:
            n = self.clients.get(ip, 0)
            if n >= MAX_FROM_ONE and ip not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
                return False
            if not self.slots.acquire(False):
                return False
            self.clients[ip] = n + 1
            return True

    def leave(self, ip):
        with self.clients_lock:
            n = self.clients.get(ip, 1) - 1
            if n > 0:
                self.clients[ip] = n
            else:
                self.clients.pop(ip, None)
            self.slots.release()

    def process_request(self, request, client_address):
        if not self.enter(client_address[0]):       # a flood: drop it instead of filling the memory
            return self.shutdown_request(request)
        try:
            ThreadingMixIn.process_request(self, request, client_address)
        except Exception:
            self.leave(client_address[0])
            raise

    def process_request_thread(self, request, client_address):
        try:
            ThreadingMixIn.process_request_thread(self, request, client_address)
        finally:
            self.leave(client_address[0])

    def handle_error(self, request, client_address):
        e = sys.exc_info()[1]
        if not isinstance(e, (OSError, ssl.SSLError)):      # broken connections are everyday business
            print("request failed: %s: %s" % (type(e).__name__, e), file=sys.stderr, flush=True)

    def finish_request(self, request, client_address):
        # The TLS handshake happens here, in the worker thread: a slow or broken client never
        # holds up the accept loop.
        if self.ssl_ctx is None:
            return self.RequestHandlerClass(request, client_address, self)
        try:
            request.settimeout(30)
            request = self.ssl_ctx.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError, ValueError):
            return
        try:
            self.RequestHandlerClass(request, client_address, self)
        finally:
            try:
                request.close()
            except OSError:
                pass


def hub_main():
    ensure_dirs(STATE_DIR, JOBS_DIR, SPOOL_DIR, PARTS_DIR, LOG_DIR)
    STORE.data()  # create keys.json (or migrate a version 1 key) before the first request
    cli_token(create=True)
    sweep_parts(start=True)
    adopt_jobs()
    threading.Thread(target=housekeeping, daemon=True).start()
    Server.address_family = socket.AF_INET6 if ":" in LISTEN else socket.AF_INET
    httpd = Server((LISTEN, PORT), Handler)
    scheme = "http"
    if TLS_CERT and TLS_KEY:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(TLS_CERT, TLS_KEY)
        try:
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        except (AttributeError, ValueError):
            pass
        httpd.ssl_ctx = ctx
        scheme = "https"
    print("fatllm %s hub '%s' listening on %s %s:%d (mode %s)" % (VERSION, NAME, scheme, LISTEN, PORT, MODE),
          flush=True)
    signal.signal(signal.SIGTERM, lambda *_: (httpd.server_close(), sys.exit(0)))
    httpd.serve_forever()


# ============================================================================= node main loop

def node_status(**kw):
    kw.setdefault("time", now())
    kw.setdefault("hub", HUB_URL)
    kw.setdefault("name", NAME)
    kw.setdefault("version", VERSION)
    kw.setdefault("pid", os.getpid())
    try:
        write_atomic(os.path.join(STATE_DIR, "node.json"), json.dumps(kw), sync=False)
    except OSError:
        pass


class HubHTTPError(Exception):
    def __init__(self, code):
        Exception.__init__(self, "the hub answered %s" % code)
        self.code = code


class Route(object):
    """One way to the hub: where to connect, which TLS name to show and how the hub is recognised."""

    def __init__(self, kind, url, addr, port, sni, ctx, pins=()):
        self.kind = kind            # hub | alt (by name, port 443) | old (before the hub moved)
        self.host = urlsplit(url).hostname or ""      # Host header
        self.addr, self.port = addr, port
        self.sni, self.ctx, self.pins = sni, ctx, pins

    def describe(self):
        where = "%s:%d" % (self.addr, self.port)
        how = "TLS name %s" % (self.sni or "none") if self.pins else "public certificate"
        return "%s, %s%s" % (where, how, {"alt": ", by name", "old": ", old address"}.get(self.kind, ""))


def tls_context(pinned):
    if pinned:
        # The peer must show exactly the certificate(s) in hub.pem; compared byte by byte after the
        # handshake. The name is a cover, and a wrong clock on this server does not matter.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx = ssl.create_default_context()
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except (AttributeError, ValueError):
        pass
    return ctx


def pem_certs(path):
    try:
        with open(path) as f:
            text = f.read()
    except (OSError, ValueError):
        return ()
    found = re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", text, re.S)
    try:
        return tuple(ssl.PEM_cert_to_DER_cert(c) for c in found)
    except ValueError:
        return ()


class HubLink(object):
    """The node's HTTPS calls to its hub, over connections that stay open between calls.

    There are several ways to the same hub and they are tried in turn; the one that works is kept:
      1. its own address with a pinned certificate, showing one of several everyday TLS names
         (HUB_SNI = the one that worked last, then HUB_SNIS, then none);
      2. its by-name address on port 443 (public certificate), connecting to the same IP, so the
         network's DNS is not needed (and, for a name of the owner's own, to where its DNS record points);
      3. the address it had before it moved.
    A hub with a public certificate is reached by its real name instead of 1. FATLLM_PROXY = an HTTP
    proxy on this server, used with CONNECT, for networks where only a VPN client gets out."""

    def __init__(self):
        self.lock = threading.Lock()
        self.i = 0
        self.fails = 0
        self.saved = HUB_SNI
        self.alt = HUB_ALT
        self.idle = []              # (route, connection, since)
        pu = urlsplit(HUB_PROXY) if HUB_PROXY else None
        self.proxy = (pu.hostname, pu.port or 8080) if pu and pu.hostname else None
        self.proxy_auth = ""
        if self.proxy and pu.username:
            self.proxy_auth = "Proxy-Authorization: Basic %s\r\n" % b64e(
                ("%s:%s" % (unquote(pu.username), unquote(pu.password or ""))).encode("utf-8"))
        self.build()

    def build(self):
        routes = self._address("hub", HUB_URL, HUB_CA, [HUB_SNI] + HUB_SNIS + [""])
        hub = urlsplit(HUB_URL)
        au = urlsplit(self.alt) if self.alt.startswith("https://") else None
        if au and au.hostname and (au.hostname, au.port or 443) != (hub.hostname, hub.port or 443):
            addr = hub.hostname if re.match(r"^[0-9.]+$|:", hub.hostname or "") else au.hostname
            routes.append(Route("alt", self.alt, addr, au.port or 443, au.hostname, tls_context(False)))
            if addr != au.hostname and not au.hostname.endswith(".sslip.io"):
                # a name of the owner's: its DNS record says where the hub is when its address changed
                routes.append(Route("alt", self.alt, au.hostname, au.port or 443, au.hostname, tls_context(False)))
        if HUB_PREV:
            routes += self._address("old", HUB_PREV, HUB_PREV_CA, [HUB_SNI] + HUB_SNIS[:2] + [""])
        self.routes = routes

    def _address(self, kind, url, ca, names):
        u = urlsplit(url)
        host, port = u.hostname or "", u.port or 443
        pins = pem_certs(ca) if ca else ()
        if not pins:
            return [Route(kind, url, host, port, host, tls_context(False))]
        ctx, out, seen = tls_context(True), [], set()
        for n in names:
            if n and (n == host or not HOST_RE.match(n)):
                n = ""                              # an address is never a TLS name: send none
            if n not in seen:
                seen.add(n)
                out.append(Route(kind, url, host, port, n, ctx, pins))
        return out

    @property
    def route(self):
        return self.routes[self.i % len(self.routes)]

    def describe(self):
        return self.route.describe() + (", proxy %s:%d" % self.proxy if self.proxy else "")

    def set_alt(self, url):
        """The hub told its by-name address: keep it as a second way in."""
        if url == self.alt or not re.match(r"^(https://[A-Za-z0-9.-]{1,253}(:\d{1,5})?)?$", url):
            return
        with self.lock:
            now_on = self.route
            self.alt = url
            self.build()
            self.i = next((i for i, r in enumerate(self.routes) if (r.kind, r.addr, r.port, r.sni) == (
                now_on.kind, now_on.addr, now_on.port, now_on.sni)), 0)
        persist_conf("FATLLM_HUB_ALT", url)

    def open(self, route, timeout):
        """A checked TLS connection over one route."""
        where = self.proxy or (route.addr, route.port)
        try:
            sock = socket.create_connection(where, min(timeout, CONNECT_TIMEOUT))
        except OSError as e:
            e.no_connection = True          # other TLS names on the same address will not help
            raise
        try:
            sock.settimeout(min(timeout, 20))
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if self.proxy:
                self._connect(sock, route)
            tls = route.ctx.wrap_socket(sock, server_hostname=route.sni or None)
        except Exception:
            sock.close()
            raise
        if route.pins and tls.getpeercert(True) not in route.pins:
            tls.close()
            raise OSError("this is not the hub: another certificate (does the network intercept TLS?)")
        return tls

    def _connect(self, sock, route):
        target = ("[%s]:%d" if ":" in route.addr else "%s:%d") % (route.addr, route.port)
        sock.sendall(("CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n" % (target, target, self.proxy_auth)).encode("ascii"))
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = sock.recv(4096)
            if not chunk or len(resp) > 65536:
                raise OSError("the proxy closed the connection")
            resp += chunk
        status = resp.split(b"\r\n", 1)[0].decode("latin-1")
        if status.split(" ")[1:2] != ["200"]:
            raise OSError("the proxy refused: %s" % status)

    def _idle(self, route):
        with self.lock:
            keep, found = [], None
            for item in self.idle:
                if time.time() - item[2] > 50 or item[0] not in self.routes:
                    item[1].close()
                elif found is None and item[0] is route:
                    found = item[1]
                else:
                    keep.append(item)
            self.idle = keep
            return found

    def _talk(self, conn, path, body, timeout):
        conn.sock.settimeout(timeout)
        conn.request("POST", "/" + NODE_TOKEN + path, body=body, headers={
            "Content-Type": "application/json", "X-Fatllm-Keep": "1"})
        r = conn.getresponse()
        return r.status, r.read(), r.will_close

    def post(self, path, obj, timeout):
        route = self.route
        body = json.dumps(obj).encode("utf-8")
        answer = None
        conn = self._idle(route)
        if conn:                            # it may have been closed meanwhile: then a new one, once
            try:
                answer = self._talk(conn, path, body, timeout)
            except socket.timeout:
                conn.close()
                self._failed(route, None)
                raise
            except (OSError, http.client.HTTPException, ValueError, AttributeError):
                conn.close()
        try:
            if answer is None:
                conn = http.client.HTTPConnection(route.host, route.port)
                conn.auto_open = 0
                conn.sock = self.open(route, timeout)
                answer = self._talk(conn, path, body, timeout)
        except Exception as e:
            conn.close()
            self._failed(route, e)
            raise
        status, data, closing = answer
        if closing:
            conn.close()
        else:
            with self.lock:
                self.idle.append((route, conn, time.time()))
        if status != 200 and (route.kind != "hub" or status in (502, 503, 504)):
            self._failed(route, None)       # a web server in front answers, but not the hub behind it
            raise OSError("%s answered %s, not the hub" % (route.addr, status))
        self._worked(route)
        if status != 200:
            raise HubHTTPError(status)
        return json.loads(data.decode("utf-8") or "{}")

    def post_any(self, path, obj, timeout):
        """Try every way once (for one-off calls such as leave)."""
        last = None
        for i in range(len(self.routes)):
            with self.lock:
                self.i, self.fails = i, 0
            try:
                return self.post(path, obj, timeout)
            except HubHTTPError:
                raise
            except Exception as e:
                last = e
        raise last

    def _failed(self, route, error):
        with self.lock:
            if route is not self.route:
                return                      # another call already moved on
            self.fails += 1
            if self.fails < 2 or len(self.routes) < 2:
                return
            self.fails = 0
            if getattr(error, "no_connection", False) and not self.proxy:
                for step in range(1, len(self.routes)):     # this address is out of reach: try another one
                    r = self.routes[(self.i + step) % len(self.routes)]
                    if (r.addr, r.port) != (route.addr, route.port):
                        self.i = (self.i + step) % len(self.routes)
                        return
            self.i = (self.i + 1) % len(self.routes)        # this name seems blocked: the next one

    def _worked(self, route):
        with self.lock:
            self.fails = 0
            if route.kind != "hub" or not route.pins or route.sni == self.saved:
                return
            self.saved = route.sni
        if persist_conf("FATLLM_HUB_SNI", route.sni):
            print("the hub is reached with TLS name %s; remembered" % (route.sni or "none"), flush=True)

    def go_home(self):
        """On a detour: is the hub's own address back? Then use it again."""
        with self.lock:
            if self.route.kind == "hub":
                return False
            home = next((i for i, r in enumerate(self.routes) if r.sni == self.saved), 0)
            route = self.routes[home]
        try:
            self.open(route, 10).close()
        except Exception:
            return False
        with self.lock:
            self.i, self.fails = home, 0
        return True

    def test(self):
        """Try every way to the hub once: [(description, "" or the error)]. For `fatllm doctor`."""
        routes = list(self.routes)
        out = [(r.describe(), "no answer in time") for r in routes]

        def one(i, route):
            try:
                self.open(route, 12).close()
                out[i] = (route.describe(), "")
            except Exception as e:
                out[i] = (route.describe(), str(getattr(e, "reason", None) or e or type(e).__name__))
        threads = [threading.Thread(target=one, args=x, daemon=True) for x in enumerate(routes)]
        for t in threads:
            t.start()
        end = time.time() + 30
        for t in threads:
            t.join(max(0, end - time.time()))
        return list(out)


def node_main():
    if not HUB_URL or len(NODE_TOKEN) < 20:
        sys.exit("FATLLM_HUB and FATLLM_NODE_TOKEN are needed; join again from the hub.")
    ensure_dirs(STATE_DIR, JOBS_DIR, PARTS_DIR, LOG_DIR)
    sweep_parts(start=True)
    adopt_jobs()
    refresh_unit()
    threading.Thread(target=housekeeping, daemon=True).start()
    link = HubLink()
    node_status(connected=False, error="connecting", via=link.describe())     # (not what the last run said)
    workers = threading.BoundedSemaphore(200)
    print("fatllm %s node '%s' -> %s (%s)" % (VERSION, NAME, HUB_URL, link.describe()), flush=True)

    def answer(res):
        for attempt in range(8):
            try:
                return link.post("/node/result", {"results": [res]}, 60)
            except HubHTTPError:
                return None
            except Exception:
                time.sleep(min(1 + attempt * 2, 10))

    def handle(item):
        rid = item.get("rid")
        try:
            data = local_op(item.get("op"), item.get("args") or {}, item.get("ctx") or {})
            res = {"rid": rid, "ok": True, "data": data}
        except OpError as e:
            res = {"rid": rid, "ok": False, "code": e.code, "error": e.message}
        except Exception as e:
            res = {"rid": rid, "ok": False, "code": 500, "error": "%s: %s" % (type(e).__name__, e)}
        finally:
            workers.release()
        answer(res)

    def tell_done():
        """Tell the hub about finished commands at once, so its activity log is right even when
        nobody asks for them again."""
        while True:
            DONE_EVENT.wait()
            time.sleep(0.2)
            DONE_EVENT.clear()
            news = list(DONE_NEWS)
            if not news:
                continue
            try:
                link.post("/node/result", {"results": [], "done": news}, 30)
                for _ in news:
                    DONE_NEWS.popleft()
            except Exception:
                time.sleep(5)
                DONE_EVENT.set()

    threading.Thread(target=tell_done, daemon=True).start()
    backoff, info_at, home_at, old_at = 1, 0, time.time(), time.time()
    connected = beats = False
    good_at = time.time()
    got = []                # requests of the last answer: the hub sends again what we do not confirm
    seen = deque(maxlen=5000)
    while True:
        try:
            wait = POLL_WAIT if connected else 0        # the first poll answers at once
            body = {"wait": wait, "got": got, "me": INSTANCE}
            patience = wait + 20
            if beats and wait and link.route.pins:      # (a web server in between could hold the beats back)
                body["beat"] = HEARTBEAT
                patience = HEARTBEAT * 3 + 3
            if time.time() - info_at > 300 or not connected:
                body["info"] = dict(brief(), via=link.describe())
                if link.route.kind != "hub":        # on a detour: does the hub have a new address?
                    body["info"].update(hub=HUB_URL, prev=HUB_PREV)
                note = failed_update()
                if note:
                    body["info"]["note"] = note
            r = link.post("/node/poll", body, patience)
            if "info" in body:
                info_at = time.time()
            if not connected:
                print("connected to the hub (%s)" % link.describe(), flush=True)
            connected, beats = True, bool(r.get("beat"))
            backoff, good_at = 1, time.time()
            node_status(connected=True, last_ok=now(), hub_name=r.get("hub"), via=link.describe())
            if "alt" in r:
                link.set_alt(str(r.get("alt") or ""))
            items = [i for i in r.get("requests") or [] if isinstance(i, dict)]
            got = [i.get("rid") for i in items]
            for item in items:
                if item.get("rid") in seen:
                    continue                            # sent twice: it is already being worked on
                seen.append(item.get("rid"))
                if workers.acquire(False):
                    threading.Thread(target=handle, args=(item,), daemon=True).start()
                else:
                    threading.Thread(target=answer, args=({
                        "rid": item.get("rid"), "ok": False, "code": 429,
                        "error": "this server is working on too many requests at once; try again"},),
                        daemon=True).start()
            if time.time() - home_at > 600:
                home_at = time.time()
                link.go_home()
            if link.route.kind == "hub" or r.get("url") != HUB_PREV:
                old_at = time.time()
            elif time.time() - old_at > MOVE_PATIENCE:
                print("the hub did not move after all; back to %s" % HUB_PREV, flush=True)
                old_at = time.time()
                ca = ""
                if HUB_PREV_CA:
                    with open(HUB_PREV_CA) as f:
                        ca = f.read()
                op_set_hub({"url": HUB_PREV, "ca": ca}, {})
        except HubHTTPError as e:
            connected = False
            msg = ("the hub does not know this server any more (removed?); join again" if e.code == 404
                   else "another machine is connected with this server's name and key (a copy of this disk?); join this "
                        "one again with a name of its own" if e.code == 409 else "the hub answered %s" % e.code)
            node_status(connected=False, error=msg, via=link.describe())
            time.sleep(60 if e.code == 404 else 20 if e.code == 409 else min(backoff, 30))
            backoff = min(backoff * 2, 30)
        except Exception as e:
            was, connected = connected, False
            node_status(connected=False, error="cannot reach the hub (%s): %s" % (
                link.describe(), getattr(e, "reason", None) or e or type(e).__name__), via=link.describe())
            if not was:                                 # a link that just broke is tried again at once
                time.sleep(backoff)                     # (a hub that restarts is back within a minute or so)
                backoff = min(backoff * 2, 8 if time.time() - good_at < 900 else 30)


def refresh_unit():
    """A server that joined with an older version keeps its first service file: add what came later
    (a command that runs out of memory must not end the other commands)."""
    try:
        with open(UNIT_FILE) as f:
            text = f.read()
        lines = [k for k in ("LimitNOFILE=65536", "TasksMax=infinity", "OOMPolicy=continue")
                 if not re.search("^" + k.split("=")[0] + "=", text, re.M)]
        if lines and re.search(r"^KillMode=process$", text, re.M):
            write_atomic(UNIT_FILE, re.sub(r"^KillMode=process$", "\n".join(["KillMode=process"] + lines), text,
                                           count=1, flags=re.M), 0o644)
            tool("systemctl", "daemon-reload")
    except (OSError, ValueError):
        pass


def failed_update():
    try:
        with open(os.path.join(STATE_DIR, "update-failed")) as f:
            return "the update to %s did not work here; version %s came back" % (f.read().strip()[:20], VERSION)
    except OSError:
        return ""


# ============================================================================= admin CLI (used by `fatllm`)

def local_api(method, path, body=None, timeout=60):
    """Call this server's own agent as `fatllm` (the root-only cli token, never in argv or URLs)."""
    tok = cli_token()
    if not tok:
        raise OpError(503, "the agent has not started yet (no %s)" % CLI_TOKEN_FILE)
    tls = bool(TLS_CERT and TLS_KEY)
    url = "%s://127.0.0.1:%d%s" % ("https" if tls else "http", PORT, path)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE        # our own loopback address
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.ProxyHandler({}))
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": "Bearer " + tok, "Content-Type": "application/json"})
    try:
        with opener.open(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            msg = json.loads(raw).get("error") or raw
        except ValueError:
            msg = raw.strip().replace("error: ", "", 1)
        raise OpError(e.code, msg)
    except (urllib.error.URLError, OSError) as e:
        raise OpError(503, "the agent does not answer on port %d (%s)" % (PORT, getattr(e, "reason", e)))
    try:
        return json.loads(raw)
    except ValueError:
        return {"text": raw}


def key_url(token):
    return (PUBLIC_URL or "https://<this-server>") + "/" + token


def admin(argv):
    """python3 agent.py admin <command>: chores for the `fatllm` command. Prints plain text/JSON."""
    cmd = argv[0] if argv else "help"
    a = argv[1:]

    def set_field(name, field, value):
        def upd(dd):
            for k in dd["keys"]:
                if k["name"] == name:
                    k[field] = value
                    if field == "token":
                        k["created"] = now()
                    return True
            return False
        if not STORE.modify(upd):
            raise OpError(404, "no key named %s (fatllm keys lists them)" % name)

    def main_name():
        d = STORE.data()
        return "main" if any(k["name"] == "main" for k in d["keys"]) else d["keys"][0]["name"]

    if cmd in ("init", "token"):            # the token of a key (creates keys.json when needed)
        name = a[0] if a else main_name()
        k = STORE.key(name)
        if not k:
            raise OpError(404, "no key named %s" % name)
        print(k["token"])
    elif cmd == "show":                     # the full key line of a key
        name = a[0] if a else main_name()
        k = STORE.key(name)
        if not k:
            raise OpError(404, "no key named %s (fatllm keys lists them)" % name)
        print(key_url(k["token"]))
    elif cmd == "keys":
        print(json.dumps([{"name": k["name"], "created": k.get("created"), "expires": k.get("expires", 0),
                           "ro": bool(k.get("ro"))} for k in STORE.data()["keys"]]))
    elif cmd == "add":
        rest = [x for x in a if x not in ("--read-only", "--ro")]
        ro = len(rest) != len(a)
        name = rest[0] if rest else ""
        if not NAME_RE.match(name):
            raise OpError(400, "a key name uses letters, digits, - and _ (up to 32)")
        exp = parse_duration(rest[1]) if len(rest) > 1 else 0
        token = new_token("fat_")

        def upd(d):
            if any(k["name"] == name for k in d["keys"]):
                return False
            d["keys"].append({"name": name, "token": token, "created": now(), "expires": exp, "ro": ro})
            return True
        if not STORE.modify(upd):
            raise OpError(409, "a key named %s already exists" % name)
        print(key_url(token))
    elif cmd == "remove":
        name = a[0] if a else ""

        def upd(d):
            left = [k for k in d["keys"] if k["name"] != name]
            if len(left) == len(d["keys"]):
                return "missing"
            if not left:
                return "last"
            d["keys"] = left
            return "ok"
        res = STORE.modify(upd)
        if res == "missing":
            raise OpError(404, "no key named %s" % name)
        if res == "last":
            raise OpError(409, "the last key cannot be removed (rotate it instead)")
        print("removed")
    elif cmd == "rotate":
        name = a[0] if a else main_name()
        token = new_token("fat_")
        set_field(name, "token", token)
        print(token)
    elif cmd == "expire":
        if not a:
            raise OpError(400, "usage: expire 30m|12h|7d|never [name]")
        exp = parse_duration(a[0])
        set_field(a[1] if len(a) > 1 else main_name(), "expires", exp)
        print(exp)
    elif cmd == "pin":
        print(cert_pin(a[0] if a else TLS_CERT))
    elif cmd == "api":                      # api METHOD /path [json]
        if len(a) < 2:
            raise OpError(400, "usage: api GET|POST /path [json]")
        body = json.loads(a[2]) if len(a) > 2 else ({} if a[0] == "POST" else None)
        print(json.dumps(local_api(a[0], a[1], body, timeout=150)))
    elif cmd == "log":                      # log [N]: tab-separated lines for the terminal
        n = int(a[0]) if a and a[0].isdigit() else 40
        for e in reversed(read_audit(n, a[1] if len(a) > 1 else None)):
            t = str(e.get("t", ""))
            act = e.get("a", "?")
            on = e.get("on") or e.get("name") or ""
            if act == "run":
                det = e.get("cmd", "")
            elif act == "done":
                det = "exit %s %ss" % (e.get("exit"), e.get("secs"))
            elif act in ("read", "write"):
                det = e.get("path", "")
            else:
                det = e.get("detail") or e.get("key") or ""
            det = str(det).replace("\x1f", " ").replace("\r", "").replace("\n", " \u23ce ")
            line = "\x1f".join((t[5:10], t[11:16], act, on, det))    # unit separator: fields may be empty
            print(line.encode("utf-8", "replace").decode("utf-8"))      # (half an emoji cannot be printed)
    elif cmd == "leave":                    # node: tell the hub to forget this server
        if ROLE != "node" or not HUB_URL or not NODE_TOKEN:
            raise OpError(400, "this server is not connected to a hub")
        try:
            HubLink().post_any("/node/leave", {}, 20)
        except Exception as e:
            raise OpError(503, "the hub did not answer (%s)" % (getattr(e, "reason", None) or e))
        print("left")
    elif cmd == "version":
        print(VERSION)
    elif cmd == "doctor":                   # state, what, detail per line (unit separator)
        args = {}
        if ROLE == "hub":
            try:
                args["servers"] = local_api("GET", "/servers?json=1")["servers"]
                print("\x1f".join(("good", "agent", "answers on port %d" % PORT)))
            except OpError as e:
                args["servers"] = []
                print("\x1f".join(("bad", "agent", e.message)))
            sys.stdout.flush()
        res = op_doctor(args, {})
        for c in res["checks"]:
            print("\x1f".join((c["state"], c["what"], c["detail"].replace("\n", " "))))
    elif cmd == "open-ports":               # open-ports [PORT...]: in this server's own firewall
        for p in [int(x) for x in a if x.isdigit()] or open_ports():
            for how, state in firewall(p):
                print("%s %s %s" % (how, p, state))
    elif cmd == "close-ports":              # take back what open-ports added
        firewall_close({int(p) for p in a} if a else {p for _, p in firewall_holes()})
    elif cmd == "node":                     # this node's link state
        try:
            with open(os.path.join(STATE_DIR, "node.json")) as f:
                print(f.read().strip())
        except OSError:
            print("{}")
    else:
        sys.exit("admin commands: token [name], show [name], keys, add NAME [T], remove NAME, rotate [name], "
                 "expire T [name], pin [cert], api METHOD /path [json], log [N] [server], node, doctor, version, "
                 "open-ports [PORT...], close-ports [PORT...]")


def utf8_names():
    """Python 3.6 started without a language reads file names as ASCII: start once more with UTF-8."""
    if sys.getfilesystemencoding().lower().replace("-", "") == "utf8" or ENV("FATLLM_UTF8"):
        return
    for name in ("C.UTF-8", "C.utf8", "en_US.UTF-8"):
        try:
            locale.setlocale(locale.LC_CTYPE, name)
        except locale.Error:
            continue
        env = dict(os.environ, LC_CTYPE=name, FATLLM_UTF8="1")
        env.pop("LC_ALL", None)
        os.execve(sys.executable, [sys.executable] + sys.argv, env)


def main():
    utf8_names()
    if len(sys.argv) > 1 and sys.argv[1] == "admin":
        try:
            return admin(sys.argv[2:])
        except OpError as e:
            sys.exit(e.message)
        except BrokenPipeError:
            sys.exit(0)
    if ROLE == "node":
        return node_main()
    return hub_main()


if __name__ == "__main__":
    main()
