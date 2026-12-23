#!/usr/bin/env bash
# FATLLM installer: one command on a server you can reach from the internet (the "hub"); it gives
# you a key that lets an AI agent work on it, and on every other server you connect to it, as root.
#
#   bash <(curl -Ls https://raw.githubusercontent.com/SaeedCrazy/FATLLM-FULL-ACCESS-TO-LLM-/HEAD/install.sh)
#
# Other servers (e.g. one in Iran that can't be reached from outside) are not installed with this:
# run `fatllm add-server NAME` on the hub and paste the line it prints on the other server.
#
# Options (after the command: bash <(curl ...) --port 9123):
#   --port N|random   HTTPS port (default 9001, else a random free one in 9002-9999; never 80/443)
#   --cert            also get a public certificate (Let's Encrypt via Caddy) so web connectors
#                     (claude.ai, ChatGPT) accept it; needs port 80 free. Default: self-signed + IP.
#   --domain NAME     public certificate for your own domain (its DNS must point here); implies --cert
#   --email ADDR      e-mail for the Let's Encrypt account (optional)
#   --expire T        the main key stops working after T (30m, 12h, 7d)
#   --new-key         make a new main key even if one exists
#   --ip ADDR         this server's public IPv4, when it is not found right by itself; kept for
#                     later runs (--ip auto: find it by itself again)
#   --name            also serve it by name on 443 (https://fat.<ip>.sslip.io), through the Caddy that
#                     runs here or our own when 443 is free; by default only an existing Caddy with an
#                     import folder (Hamrah's /etc/caddy/hamrah.d) is used. Cloud AI agents reach only
#                     https://<name>:443.
#   --name-host NAME  the same with your own domain name (its DNS must point here); implies --name
#   --no-name         remove the by-name address
#   --local           use the files next to this script instead of downloading (development)
# Running it again repairs/updates the install and keeps the keys, the port and the servers.
# Fully automatic: it never asks anything (only sudo may ask for your password).
set -euo pipefail
umask 022

RAW="${FATLLM_RAW:-https://raw.githubusercontent.com/SaeedCrazy/FATLLM-FULL-ACCESS-TO-LLM-/HEAD}"
APP=/opt/fatllm
CONF_DIR=/etc/fatllm
CONF=$CONF_DIR/fatllm.env
KEYS=$CONF_DIR/keys.json
STATE=/var/lib/fatllm
LOGS=/var/log/fatllm

# Plain output until server/ui.sh (colours, logo, spinners) is loaded below.
say() { printf '> %s\n' "$*"; }
ok() { printf '+ %s\n' "$*"; }
note() { printf '  %s\n' "$*"; }
warn() { printf '! %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
ui_wait() { sleep "$2"; }
ui_box() { printf '%s\n' "$2"; }
G=""

# Not root? Run again through sudo, automatically.
if [ "$(id -u)" != 0 ]; then
  command -v sudo >/dev/null 2>&1 || die "run as root: type 'su -', then paste the command again"
  self="${BASH_SOURCE[0]:-}"
  if [ -n "$self" ] && [ -f "$self" ]; then exec sudo bash "$self" "$@"; fi
  dl="$(mktemp -d)"
  curl -fsSL --retry 3 "$RAW/install.sh" -o "$dl/install.sh" || die "download failed: $RAW/install.sh"
  exec sudo bash "$dl/install.sh" "$@"
fi

# ------------------------------------------------------------------ options
PORT="" WANT_CERT=0 DOMAIN="" EMAIL="" EXPIRE="" NEW_KEY=0 LOCAL=0 BYNAME_ARG="" NAME_HOST_ARG="" IP_ARG=""
host_ok() { [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] && [[ "$1" == *.* ]]; }
while [ $# -gt 0 ]; do
  case "$1" in
    --port | --domain | --email | --expire | --ip | --name-host) [ -n "${2:-}" ] || die "$1 needs a value (see --help)" ;;
  esac
  case "$1" in
    --port) PORT="${2:-}"; shift 2 ;;
    --ip) IP_ARG="$2"; shift 2 ;;
    --name-host) NAME_HOST_ARG="$2"; BYNAME_ARG=on; shift 2 ;;
    --cert) WANT_CERT=1; shift ;;
    --no-cert | --direct) WANT_CERT=0; NO_CERT=1; shift ;;
    --domain) DOMAIN="${2:-}"; WANT_CERT=1; shift 2 ;;
    --email) EMAIL="${2:-}"; shift 2 ;;
    --expire) EXPIRE="${2:-}"; shift 2 ;;
    --new-key) NEW_KEY=1; shift ;;
    --name) BYNAME_ARG=on; shift ;;
    --no-name) BYNAME_ARG=off; shift ;;
    --update) shift ;;            # re-running is always an update
    --tunnel) die "the Cloudflare tunnel mode was removed (it was unstable). A server that can't be reached from outside joins a hub instead: run 'fatllm add-server NAME' on the hub." ;;
    --local) LOCAL=1; shift ;;
    -h | --help)
      if [ -f "${BASH_SOURCE[0]:-}" ]; then awk 'NR>1 && !/^#/{exit} NR>1{sub(/^# ?/, ""); print}' "${BASH_SOURCE[0]}"
      else echo "Options: --port N|random, --cert, --domain NAME, --email ADDR, --expire T, --new-key, --ip ADDR,"
           echo "         --name, --name-host NAME, --no-name. More: README.md in the repository"; fi
      exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
done
NO_CERT="${NO_CERT:-0}"
[ -z "$PORT" ] || [ "$PORT" = random ] || { [[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ]; } \
  || die "--port needs a number (1-65535) or 'random'"
[ -z "$DOMAIN" ] || host_ok "$DOMAIN" || die "--domain needs a name such as ai.example.com"
[ -z "$NAME_HOST_ARG" ] || host_ok "$NAME_HOST_ARG" || die "--name-host needs a name such as ai.example.com"
[ -z "$IP_ARG" ] || [ "$IP_ARG" = auto ] || [[ "$IP_ARG" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "--ip needs an IPv4 address (or auto)"

# ------------------------------------------------------------------ look
SRC=""
if [ "$LOCAL" = 1 ]; then
  SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  [ -f "$SRC/server/agent.py" ] || die "--local: no server/agent.py next to install.sh"
fi
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP:?}"' EXIT
if command -v flock >/dev/null 2>&1; then
  if { exec 9>"${FATLLM_LOCK:-/run/fatllm-install.lock}"; } 2>/dev/null; then
    flock -w 300 9 || die "another FATLLM install or update is still running here"
  fi
fi
command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] || die "this server has no systemd; FATLLM needs it"
if [ -f "$CONF" ] && grep -q '^FATLLM_ROLE=node' "$CONF"; then
  hub="$(sed -n 's/^FATLLM_HUB=//p' "$CONF")"
  die "this server is connected to the hub $hub. To make it a hub instead: run 'fatllm leave' here, then this again."
fi
case "$(uname -m)" in
  x86_64 | amd64) ARCH=amd64 ;;
  aarch64 | arm64) ARCH=arm64 ;;
  armv7* | armv6* | armhf) ARCH=arm ;;
  i386 | i686) ARCH=386 ;;
  *) ARCH="$(uname -m)" ;;        # the agent runs anywhere; only Caddy needs a build for the CPU
esac

pkg_install() {
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive DEBCONF_NOWARNINGS=yes apt-get install -y -qq "$@" >/dev/null
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q "$@" >/dev/null
  elif command -v yum >/dev/null 2>&1; then yum install -y -q "$@" >/dev/null
  elif command -v apk >/dev/null 2>&1; then apk add -q "$@" >/dev/null
  elif command -v zypper >/dev/null 2>&1; then zypper -q install -y "$@" >/dev/null
  else return 1; fi
}
NEED=""
for c in curl python3 openssl tar; do command -v "$c" >/dev/null 2>&1 || NEED="$NEED $c"; done
if [ -n "$NEED" ]; then       # before the first download: that needs curl
  say "Installing:$NEED"
  # shellcheck disable=SC2086
  pkg_install $NEED || die "could not install:$NEED (install them, then run this again)"
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3, 6))' || die "python3 is older than 3.6"
PY="$(command -v python3)"

# All files from one moment: the repository as one archive; else file by file (raw, then a mirror).
REPO=SaeedCrazy/FATLLM-FULL-ACCESS-TO-LLM-
if [ -z "$SRC" ] && [ -z "${FATLLM_RAW:-}" ]; then
  mkdir -p "$TMP/src"
  if curl -fsSL --retry 2 --connect-timeout 15 --max-time 120 "https://github.com/$REPO/archive/HEAD.tar.gz" -o "$TMP/src.tgz" 2>/dev/null \
      && tar -xzf "$TMP/src.tgz" -C "$TMP/src" --strip-components=1 2>/dev/null && [ -s "$TMP/src/server/agent.py" ]; then
    SRC="$TMP/src"
  fi
fi
fetch() {  # repo path -> local file
  if [ -n "$SRC" ]; then cp "$SRC/$1" "$2"; return; fi
  curl -fsSL --retry 3 --connect-timeout 15 --max-time 90 "$RAW/$1" -o "$2" 2>/dev/null && return 0
  if [ -z "${FATLLM_RAW:-}" ] && curl -fsSL --retry 2 --connect-timeout 15 --max-time 90 \
    "https://cdn.jsdelivr.net/gh/$REPO@main/$1" -o "$2" 2>/dev/null; then return 0; fi
  die "download failed: $RAW/$1 (does this server reach github.com?)"
}
fetch server/ui.sh "$TMP/ui.sh"
if bash -n "$TMP/ui.sh" 2>/dev/null; then
  # shellcheck source=server/ui.sh
  . "$TMP/ui.sh"
  ui_init
  ui_logo "installer · server access for AI agents"
fi
os_pretty="$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | tr -d '"' || true)"
ok "System: ${os_pretty:-Linux} · $ARCH · $(uname -n)"
[ -z "$NEED" ] || ok "Installed:$NEED"

# ------------------------------------------------------------------ files
mkdir -p "$APP" "$CONF_DIR" "$STATE/jobs" "$LOGS"
chmod 700 "$CONF_DIR" "$STATE" "$LOGS"
fetch server/agent.py "$TMP/agent.py"
fetch server/fatllm "$TMP/fatllm"
fetch srv "$TMP/srv"
fetch server/panel.html "$TMP/panel.html"
NEW_VERSION="$("$PY" -B "$TMP/agent.py" admin version 2>/dev/null)" || die "the downloaded agent does not run here; try again"
bash -n "$TMP/fatllm" || die "downloaded fatllm script is broken; try again"
grep -q '</html>' "$TMP/panel.html" || die "the downloaded panel is not complete; try again"
# what is here now, to go back to when the new version does not start
OLD_VERSION=""
PREV="$TMP/prev"
mkdir -p "$PREV/app" "$PREV/conf" "$PREV/units"
if [ -f "$CONF" ] && [ -f "$APP/agent.py" ]; then
  OLD_VERSION="$(sed -n 's/^VERSION = "\(.*\)"/\1/p' "$APP/agent.py" | head -n 1)"
  for f in agent.py srv panel.html ui.sh fatllm; do [ ! -f "$APP/$f" ] || cp -p "$APP/$f" "$PREV/app/"; done
  for f in "$CONF" "$CONF_DIR/Caddyfile"; do [ ! -f "$f" ] || cp -p "$f" "$PREV/conf/"; done
  for f in fatllm fatllm-caddy; do
    [ ! -f "/etc/systemd/system/$f.service" ] || cp -p "/etc/systemd/system/$f.service" "$PREV/units/"
  done
  [ ! -f "$STATE/tls/cert.pem" ] || cp -Rp "$STATE/tls" "$PREV/tls"
fi
# shellcheck disable=SC1090
agent_api() { ( set -a; . "$CONF"; set +a; "$PY" "$APP/agent.py" admin api "$@" ); }
online_nodes() {  # names of the connected servers that are online now
  agent_api GET "/servers?json=1" 2>/dev/null | "$PY" -c 'import json,sys
for s in json.load(sys.stdin)["servers"]:
    if s.get("online") and not s.get("self"): print(s["name"])' 2>/dev/null || true
}
WERE_ONLINE="$([ -z "$OLD_VERSION" ] || online_nodes)"
install -m 0755 "$TMP/agent.py" "$APP/agent.py"
install -m 0644 "$TMP/srv" "$APP/srv"
install -m 0644 "$TMP/panel.html" "$APP/panel.html"
install -m 0644 "$TMP/ui.sh" "$APP/ui.sh"
install -m 0755 "$TMP/fatllm" "$APP/fatllm"          # served to servers that join
install -m 0755 "$TMP/fatllm" /usr/local/bin/fatllm
# sudo on RHEL-like systems does not look in /usr/local/bin
if [ ! -e /usr/bin/fatllm ] && grep -hs '^[[:space:]]*Defaults.*secure_path' /etc/sudoers | grep -qv /usr/local/bin; then
  ln -s /usr/local/bin/fatllm /usr/bin/fatllm 2>/dev/null || true
fi
rm -f "$APP/cloudflared"
if [ -n "$OLD_VERSION" ] && [ "$OLD_VERSION" != "$NEW_VERSION" ]; then ok "Version $OLD_VERSION -> $NEW_VERSION"
else ok "Version $NEW_VERSION, command: fatllm"; fi

# This version's own files, for later: "fatllm port", "mode" and "name" work without a download.
save_src() {
  local d="$TMP/keep" f
  mkdir -p "$d/server"
  for f in agent.py panel.html ui.sh fatllm; do cp "$TMP/$f" "$d/server/$f"; done
  cp "$TMP/srv" "$d/srv"
  if [ -f "${BASH_SOURCE[0]:-}" ]; then cp "${BASH_SOURCE[0]}" "$d/install.sh"
  else ( fetch install.sh "$d/install.sh" ) 2>/dev/null || return 0; fi
  rm -rf "${APP:?}/src"
  cp -R "$d" "$APP/src"
}
roll_back() {  # the new version does not start: put the old one back, as it was
  [ -n "$OLD_VERSION" ] || return 1
  warn "Going back to version $OLD_VERSION"
  local f
  for f in "$PREV"/app/*; do install -m "$(stat -c %a "$f")" "$f" "$APP/${f##*/}"; done
  [ ! -f "$PREV/app/fatllm" ] || install -m 0755 "$PREV/app/fatllm" /usr/local/bin/fatllm
  for f in "$PREV"/conf/*; do cp -p "$f" "$CONF_DIR/${f##*/}"; done
  for f in "$PREV"/units/*; do [ ! -f "$f" ] || cp -p "$f" "/etc/systemd/system/${f##*/}"; done
  [ ! -d "$PREV/tls" ] || cp -Rp "$PREV/tls/." "$STATE/tls/"
  for f in $OPEN_PORTS; do      # a port that was opened for the new settings only
    case " $OLD_OPEN $OLD_PORT " in *" $f "*) ;; *) FATLLM_STATE_DIR="$STATE" "$PY" "$TMP/agent.py" admin close-ports "$f" >/dev/null 2>&1 || true ;; esac
  done
  systemctl daemon-reload
  systemctl restart fatllm || true
  [ ! -f "$PREV/units/fatllm-caddy.service" ] || systemctl enable --now fatllm-caddy >/dev/null 2>&1 || true
  check_local && ok "Version $OLD_VERSION is running again; your key still works"
}

# ------------------------------------------------------------------ previous install
# (a fresh server has no settings file: that must give "", not stop the script under set -e)
old() { [ -f "$CONF" ] || return 0; sed -n "s/^$1=//p" "$CONF" | tail -n 1; }
OLD_MODE="$(old FATLLM_MODE)" OLD_HOST="$(old FATLLM_HOST)" OLD_PORT="$(old FATLLM_PORT)"
OLD_LOCAL="$(old FATLLM_LOCAL_PORT)" OLD_URL="$(old FATLLM_PUBLIC_URL)" OLD_EMAIL="$(old FATLLM_EMAIL)"
OLD_TOKEN="$(old FATLLM_TOKEN)" OLD_EXPIRES="$(old FATLLM_EXPIRES)" HUB_NAME="$(old FATLLM_NAME)"
OLD_NAME_URL="$(old FATLLM_NAME_URL)"
IP_ARG="${IP_ARG:-$(old FATLLM_IP)}"; [ "$IP_ARG" != auto ] || IP_ARG=""      # the address the owner gave
BYNAME="${BYNAME_ARG:-$(old FATLLM_BYNAME)}"; BYNAME="${BYNAME:-auto}"   # auto | on | off
NAME_HOST="${NAME_HOST_ARG:-${FATLLM_NAME_HOST:-$(old FATLLM_NAME_HOST)}}"       # your own name for it, if any
OLD_OPEN="$(old FATLLM_OPEN_PORTS | tr , " ")" OPEN_PORTS=""
case "$OLD_MODE" in caddy) OLD_MODE=cert ;; tunnel) OLD_MODE=""; OLD_PORT=""; OLD_URL="" ;; esac
HUB_NAME="${HUB_NAME:-main}"
[ -n "$EMAIL" ] || EMAIL="$OLD_EMAIL"
if [ "$WANT_CERT" = 0 ] && [ "$NO_CERT" = 0 ] && [ "$OLD_MODE" = cert ]; then WANT_CERT=1; fi
# a version 1 install kept its relays: they are replaced by joined servers
for u in /etc/systemd/system/fatllm-relay-*.service /etc/systemd/system/fatllm-tunnel.service; do
  [ -e "$u" ] || continue
  systemctl disable --now "$(basename "$u" .service)" >/dev/null 2>&1 || true
  rm -f "$u"
done

port_free() {  # exit 0 when nothing listens on TCP port $1
  "$PY" - "$1" <<'PY'
import errno, socket, sys
port = int(sys.argv[1])
for fam, addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
    try:
        s = socket.socket(fam, socket.SOCK_STREAM)
    except OSError:
        continue
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if fam == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((addr, port))
    except OSError as e:
        if e.errno == errno.EADDRINUSE:
            sys.exit(1)
    finally:
        s.close()
PY
}

ours_on() {  # is our own service the one listening on port $1?
  systemctl is-active --quiet fatllm 2>/dev/null || systemctl is-active --quiet fatllm-caddy 2>/dev/null || return 1
  [ "$1" = "$OLD_PORT" ]
}

pick_port() {  # [random]: 9001, else a random free port in 9002-9999 (away from 80/443 and common panels)
  local p
  if [ -n "${1:-}" ]; then :        # asked for another one: not 9001 and not the present one
  elif port_free 9001 || ours_on 9001; then echo 9001; return 0; fi
  for _ in $(seq 1 80); do
    p=$(( 9002 + RANDOM % 998 ))
    [ "$p" != "$OLD_PORT" ] && port_free "$p" && { echo "$p"; return 0; }
  done
  return 1
}

own_ips() {  # public IPv4 addresses that sit on this server's own network cards
  local i
  for i in $(ip -4 -o addr show scope global 2>/dev/null | awk '$2 !~ /^(docker|br-|veth|tun|tap|wg|warp|wgcf|virbr|cni|flannel)/{sub("/.*", "", $4); print $4}'); do
    is_private "$i" || echo "$i"
  done
}
public_ip() {
  local ip u own
  [ -z "$IP_ARG" ] || { echo "$IP_ARG"; return 0; }
  own="$(own_ips)"
  # The address in the key stays while the server still has it: when traffic leaves through a VPN
  # (WARP...), the sites below would see the VPN's address.
  if [ -n "$OLD_HOST" ] && printf '%s\n' "$own" | grep -qxF "$OLD_HOST"; then echo "$OLD_HOST"; return 0; fi
  for u in https://api.ipify.org https://ipv4.icanhazip.com https://checkip.amazonaws.com https://ifconfig.me/ip; do
    ip="$(curl -4 -fsS --max-time 6 "$u" 2>/dev/null | tr -d ' \r\n' || true)"
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
    if [ -n "$own" ] && ! printf '%s\n' "$own" | grep -qxF "$ip"; then ip="$(printf '%s\n' "$own" | head -n 1)"; fi
    echo "$ip"; return 0
  done
  ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit }}' || true)"
  [ -n "$ip" ] || return 1
  echo "$ip"
}

is_private() {
  [[ "$1" =~ ^(10\.|127\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.) ]]
}

# ------------------------------------------------------------------ keys
EXPIRE_ARGS=()
[ -n "$EXPIRE" ] && EXPIRE_ARGS=(expire "$EXPIRE" main)
# keys.json (a version 1 key is carried over as "main")
HAD_KEYS=0; [ -s "$KEYS" ] && HAD_KEYS=1
FATLLM_KEYS="$KEYS" FATLLM_TOKEN="$OLD_TOKEN" FATLLM_EXPIRES="${OLD_EXPIRES:-0}" "$PY" "$APP/agent.py" admin token >/dev/null \
  || die "could not create the keys file"
if [ "$NEW_KEY" = 1 ]; then
  FATLLM_KEYS="$KEYS" "$PY" "$APP/agent.py" admin rotate >/dev/null || die "could not make a new key"
  ok "New main key (the old one stopped)"
elif [ "$HAD_KEYS" = 1 ]; then
  ok "Keys kept (your key still works)"
elif [ -n "$OLD_TOKEN" ]; then
  ok "Your version 1 key is kept"
else
  ok "New key made"
fi
if [ "${#EXPIRE_ARGS[@]}" -gt 0 ]; then
  FATLLM_KEYS="$KEYS" "$PY" "$APP/agent.py" admin "${EXPIRE_ARGS[@]}" >/dev/null || die "--expire takes 30m, 12h, 7d or never"
fi

# ------------------------------------------------------------------ port and address
IP="$(public_ip || true)"
if [ -z "$IP_ARG" ] && { [ -z "$IP" ] || is_private "$IP"; }; then
  [[ "$OLD_HOST" =~ ^[0-9.]+$ ]] && IP="$OLD_HOST"
fi
if [ "$PORT" = random ]; then
  PUB_PORT="$(pick_port random)" || die "no free port"
elif [ -n "$PORT" ]; then
  PUB_PORT="$PORT"
  port_free "$PUB_PORT" || ours_on "$PUB_PORT" || die "port $PUB_PORT is already in use; pick another or use --port random"
elif [ -n "$OLD_PORT" ] && { port_free "$OLD_PORT" || ours_on "$OLD_PORT"; }; then
  PUB_PORT="$OLD_PORT"
else
  PUB_PORT="$(pick_port)" || die "no free port"
fi

# ------------------------------------------------------------------ units
NAME_URL=""
[ "$BYNAME" = off ] || NAME_URL="$OLD_NAME_URL"        # known from the start; setup_name looks again
write_conf() {  # mode host public_url listen local_port cert key
  umask 077
  cat > "$CONF" <<EOF
# FATLLM hub settings (root only). The keys are in $KEYS.
FATLLM_ROLE=hub
FATLLM_NAME=$HUB_NAME
FATLLM_MODE=$1
FATLLM_HOST=$2
FATLLM_PORT=$PUB_PORT
FATLLM_PUBLIC_URL=$3
FATLLM_LISTEN=$4
FATLLM_LOCAL_PORT=$5
FATLLM_TLS_CERT=$6
FATLLM_TLS_KEY=$7
FATLLM_EMAIL=$EMAIL
FATLLM_IP=$IP_ARG
FATLLM_NAME_URL=$NAME_URL
FATLLM_BYNAME=$BYNAME
FATLLM_NAME_HOST=$NAME_HOST
FATLLM_OPEN_PORTS=$PUB_PORT
FATLLM_KEYS=$KEYS
FATLLM_STATE_DIR=$STATE
FATLLM_LOG_DIR=$LOGS
EOF
  chmod 600 "$CONF"
  umask 022
}

agent_unit() {
  cat > /etc/systemd/system/fatllm.service <<EOF
[Unit]
Description=FATLLM hub (shell access for AI agents)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
EnvironmentFile=$CONF
# our port in this server's own firewall (again after a reboot, when the rule was not saved)
ExecStartPre=-$PY $APP/agent.py admin open-ports
ExecStart=$PY $APP/agent.py
Restart=always
RestartSec=2
# Restarting the agent, or a command that ran out of memory, must not end the other commands.
KillMode=process
OOMPolicy=continue
LimitNOFILE=65536
TasksMax=infinity

[Install]
WantedBy=multi-user.target
EOF
}

open_port() {  # in ufw, firewalld, iptables or nftables, whichever this server uses
  local how port state
  case " $OPEN_PORTS " in *" $1 "*) ;; *) OPEN_PORTS="${OPEN_PORTS:+$OPEN_PORTS }$1" ;; esac
  while read -r how port state; do
    case "$state" in
      opened) ok "Firewall ($how): port $port open" ;;
      limited) warn "Firewall ($how): you have a rule of your own for port $port; it stays as it is" ;;
      failed*) warn "Firewall ($how): could not open port $port (${state#failed: })" ;;
    esac
  done < <(FATLLM_STATE_DIR="$STATE" "$PY" "$APP/agent.py" admin open-ports "$1" 2>/dev/null || true)
}
close_old_ports() {  # ports we opened earlier and no longer use
  local p gone=()
  for p in $OLD_OPEN; do case " $OPEN_PORTS " in *" $p "*) ;; *) gone+=("$p") ;; esac; done
  [ "${#gone[@]}" = 0 ] || FATLLM_STATE_DIR="$STATE" "$PY" "$APP/agent.py" admin close-ports "${gone[@]}" >/dev/null 2>&1 || true
}

# Talk to the running agent the way `fatllm` does (root-only token, never on a command line).
# shellcheck disable=SC1090

check_local() {  # the new agent answers
  local i
  for i in $(seq 1 30); do
    if agent_api GET /info >/dev/null 2>&1; then return 0; fi
    ui_wait "Starting the agent ($i)" 1
  done
  return 1
}

# Tell connected servers about a new address/certificate before we move (they reconnect to it).
# Runs while the old agent is still up, with the old settings file.
rehome() {  # url [ca-pem-file]
  local ca="" body out
  [ -f "$CONF" ] && grep -q '^FATLLM_ROLE=hub' "$CONF" || return 0
  "$PY" -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("nodes") else 1)' "$KEYS" 2>/dev/null || return 0
  [ -n "${2:-}" ] && ca="$(cat "$2")"
  body="$("$PY" -c 'import json,sys; print(json.dumps({"url": sys.argv[1], "ca": sys.argv[2]}))' "$1" "$ca")"
  if out="$(agent_api POST /admin/servers/rehome "$body" 2>/dev/null)"; then
    printf '%s' "$out" | "$PY" -c 'import json,sys
for n, v in json.load(sys.stdin)["servers"].items():
    print("%s %s" % (n, v))' 2>/dev/null | while read -r n v; do
      if [ "$v" = moved ]; then ok "Server $n knows the new address"
      else
        warn "Server $n is offline: it does not know the"
        warn "new address yet. If it does not come back by"
        warn "itself: fatllm add-server $n"
      fi
    done || true
  else
    warn "Could not tell the connected servers about the new address; join them again: fatllm add-server NAME"
  fi
}

setup_direct() {  # the agent serves HTTPS itself with a long-lived self-signed cert; key = bare IP
  local host url crt key san want cfg
  [ -n "$IP" ] || die "could not find this server's public IPv4; is it online?"
  host="$IP"
  url="https://$host"; [ "$PUB_PORT" = 443 ] || url="$url:$PUB_PORT"
  mkdir -p "$STATE/tls"; chmod 700 "$STATE/tls"
  crt="$STATE/tls/cert.pem"; key="$STATE/tls/key.pem"
  local before=""
  [ -s "$crt" ] && before="$(openssl x509 -in "$crt" -noout -fingerprint -sha256 2>/dev/null || true)"
  san="IP:$host"; want="Address:$host"
  if [ -s "$crt" ] && [ -s "$key" ] && openssl x509 -in "$crt" -noout -checkend 2592000 >/dev/null 2>&1 \
      && openssl x509 -in "$crt" -noout -text 2>/dev/null | tr -s ', ' '\n' | grep -xF "$want" >/dev/null; then
    ok "Kept the certificate for $host"
  else
    cfg="$TMP/openssl.cnf"
    printf '[req]\ndistinguished_name = dn\nx509_extensions = v3\nprompt = no\n[dn]\nCN = %s\n[v3]\nsubjectAltName = %s\n' \
      "$host" "$san" > "$cfg"
    openssl req -x509 -newkey rsa:2048 -nodes -keyout "$key" -out "$crt" -days 3650 -config "$cfg" >/dev/null 2>&1 \
      || die "openssl could not make a certificate"
    ok "Self-signed certificate for $host"
  fi
  chmod 600 "$key" "$crt"
  if [ "$url" != "$OLD_URL" ] || [ "$before" != "$(openssl x509 -in "$crt" -noout -fingerprint -sha256 2>/dev/null)" ]; then
    rehome "$url" "$crt"
  fi
  systemctl disable --now fatllm-caddy >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/fatllm-caddy.service
  systemctl stop fatllm >/dev/null 2>&1 || true
  write_conf direct "$host" "$url" 0.0.0.0 "$PUB_PORT" "$crt" "$key"
  agent_unit
  systemctl daemon-reload
  systemctl enable fatllm >/dev/null 2>&1 || die "systemd refused the fatllm service"
  systemctl restart fatllm || die "could not start the fatllm service"
  open_port "$PUB_PORT"
  if ! check_local; then
    journalctl -u fatllm -n 15 --no-pager >&2 || true
    if roll_back; then die "the new version did not start (its last words are above); nothing changed"; fi
    die "the agent did not start (its last words are above)"
  fi
  ok "Serving on $url"
}

get_caddy() {
  if [ -x "$APP/caddy" ] && "$APP/caddy" version >/dev/null 2>&1; then return 0; fi
  if command -v caddy >/dev/null 2>&1; then ln -sf "$(command -v caddy)" "$APP/caddy"; return 0; fi
  case "$ARCH" in amd64 | arm64 | arm | 386) ;; *) warn "There is no Caddy for this CPU ($ARCH)"; return 1 ;; esac
  say "Downloading Caddy (for the public certificate)"
  local carch="$ARCH" extra="" ver
  [ "$ARCH" = arm ] && { carch=arm; extra="&arm=7"; }
  if curl -fsSL --max-time 180 "https://caddyserver.com/api/download?os=linux&arch=$carch$extra" -o "$TMP/caddy" \
      && chmod +x "$TMP/caddy" && "$TMP/caddy" version >/dev/null 2>&1; then
    install -m 0755 "$TMP/caddy" "$APP/caddy"; return 0
  fi
  ver="$(curl -fsSI --max-time 20 https://github.com/caddyserver/caddy/releases/latest 2>/dev/null \
    | tr -d '\r' | awk 'tolower($1)=="location:"{print $2}' | sed 's#.*/tag/v##')"
  [ -n "$ver" ] || return 1
  [ "$ARCH" = arm ] && carch=armv7
  curl -fsSL --max-time 180 "https://github.com/caddyserver/caddy/releases/download/v$ver/caddy_${ver}_linux_${carch}.tar.gz" \
    -o "$TMP/caddy.tgz" || return 1
  tar -xzf "$TMP/caddy.tgz" -C "$TMP" caddy || return 1
  install -m 0755 "$TMP/caddy" "$APP/caddy"
}

setup_cert() {  # 0 = HTTPS with a public certificate in front of the agent
  local host url http_ok=0 local_port i code
  if [ -n "$DOMAIN" ]; then host="$DOMAIN"
  elif [ -n "$OLD_HOST" ] && [ "$OLD_MODE" = cert ] && [ "${OLD_HOST%.sslip.io}" = "$OLD_HOST" ] \
      && ! [[ "$OLD_HOST" =~ ^[0-9.]+$ ]]; then host="$OLD_HOST"
  elif [ -n "$IP" ] && ! is_private "$IP"; then host="${IP//./-}.sslip.io"
  else warn "could not find this server's public IPv4"; return 1; fi
  if port_free 80; then http_ok=1; fi
  if [ "$PUB_PORT" != 443 ] && [ "$http_ok" = 0 ]; then
    warn "Port 80 is busy: no public certificate"; return 1
  fi
  get_caddy || { warn "could not download Caddy"; return 1; }
  url="https://$host"; [ "$PUB_PORT" = 443 ] || url="$url:$PUB_PORT"
  [ "$url" = "$OLD_URL" ] || rehome "$url"
  local_port="$OLD_LOCAL"
  if [ -z "$local_port" ] || [ "$local_port" = "$PUB_PORT" ] || ! { port_free "$local_port" || [ "$OLD_MODE" = cert ]; }; then
    for _ in $(seq 1 50); do local_port=$(( 20000 + RANDOM % 40000 )); port_free "$local_port" && break; done
  fi
  {
    echo "{"
    echo "	admin off"
    echo "	auto_https disable_redirects"
    [ -n "$EMAIL" ] && echo "	email $EMAIL"
    echo "}"
    echo
    echo "$url {"
    echo "	reverse_proxy 127.0.0.1:$local_port {"
    echo "		flush_interval -1"
    echo "	}"
    echo "}"
  } > "$CONF_DIR/Caddyfile"
  "$APP/caddy" validate --config "$CONF_DIR/Caddyfile" --adapter caddyfile >/dev/null 2>&1 \
    || { warn "Caddy rejected its config"; return 1; }
  cat > /etc/systemd/system/fatllm-caddy.service <<EOF
[Unit]
Description=FATLLM public certificate (Caddy)
After=network-online.target fatllm.service
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Environment=HOME=$STATE XDG_DATA_HOME=$STATE XDG_CONFIG_HOME=$STATE
ExecStart=$APP/caddy run --config $CONF_DIR/Caddyfile --adapter caddyfile
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
  systemctl stop fatllm fatllm-caddy >/dev/null 2>&1 || true
  write_conf cert "$host" "$url" 127.0.0.1 "$local_port" "" ""
  agent_unit
  systemctl daemon-reload
  systemctl enable fatllm fatllm-caddy >/dev/null 2>&1
  systemctl restart fatllm
  check_local || { warn "the agent did not start"; return 1; }
  open_port "$PUB_PORT"; [ "$http_ok" = 1 ] && open_port 80
  systemctl restart fatllm-caddy
  for i in $(seq 1 "${FATLLM_CERT_TRIES:-60}"); do
    # any answer over a verified TLS connection proves the certificate (no key needed)
    code="$(curl -sS -o /dev/null -w '%{http_code}' --noproxy '*' --max-time 5 \
      --resolve "$host:$PUB_PORT:127.0.0.1" "$url/" 2>/dev/null || true)"
    if [ -n "$code" ] && [ "$code" != 000 ]; then
      ok "HTTPS with a public certificate: $url"
      return 0
    fi
    ui_wait "Getting a certificate ($(( i * 3 ))s, up to 3 min)" 3
  done
  warn "No certificate after 3 minutes. Caddy's last words:"
  journalctl -u fatllm-caddy -n 3 --no-pager -o cat 2>/dev/null | cut -c1-$(( ${UI_COLS:-80} - 6 )) \
    | while IFS= read -r l; do note "$l"; done || true
  systemctl disable --now fatllm-caddy >/dev/null 2>&1 || true
  return 1
}

# ------------------------------------------------------------------ by name on 443
# AI agents that run in the cloud (Claude Code on the web, claude.ai) reach only https://<name>:443:
# their network refuses bare IP addresses and other ports. So the agent also answers by name on 443,
# through a Caddy in front of it, with a public certificate. Servers that join keep the plain address.
CADDY_MAIN=/etc/caddy/Caddyfile
NAME_MARK="# FATLLM: written by install.sh"
set_conf() { if grep -q "^$1=" "$CONF"; then sed -i "s|^$1=.*|$1=$2|" "$CONF"; else echo "$1=$2" >> "$CONF"; fi; }
system_caddy() {
  local c
  for c in "${FATLLM_CADDY:-}" "$(command -v caddy 2>/dev/null || true)" /usr/local/bin/caddy /usr/bin/caddy; do
    [ -n "$c" ] && [ -x "$c" ] && { echo "$c"; return 0; }
  done
  return 1
}
name_import_dir() {  # the folder an existing Caddy imports site files from (Hamrah: /etc/caddy/hamrah.d)
  [ -f "$CADDY_MAIN" ] || return 1
  local d
  d="$(sed -n 's#^[[:space:]]*import[[:space:]][[:space:]]*\(/[^[:space:]*]*\)/\*\(\.caddy\)\{0,1\}[[:space:]]*$#\1#p' "$CADDY_MAIN" | head -n 1)"
  [ -n "$d" ] || return 1
  echo "$d"
}
name_site() {  # host port
  printf '%s (fatllm name). FATLLM by name on 443; remove with: fatllm name off\n' "$NAME_MARK"
  printf '%s {\n\theader -Server\n\treverse_proxy https://127.0.0.1:%s {\n' "$1" "$2"
  printf '\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n\t\tflush_interval -1\n\t}\n}\n'
}
reload_caddy() {  # the system Caddy, by its unit or by itself
  local cb
  cb="$(system_caddy)" || return 1
  systemctl reload caddy >/dev/null 2>&1 || "$cb" reload --config "$CADDY_MAIN" --adapter caddyfile --force >/dev/null 2>&1
}
remove_name() {
  local dir
  if dir="$(name_import_dir)" && [ -f "$dir/fatllm.caddy" ] && grep -q "^$NAME_MARK" "$dir/fatllm.caddy"; then
    rm -f "$dir/fatllm.caddy" "$dir/fatllm.caddy.prev"
    reload_caddy || true
    ok "Removed the by-name address from Caddy"
  fi
  if [ -f "$CADDY_MAIN" ] && grep -q '^import /etc/caddy/fatllm.d/' "$CADDY_MAIN"; then
    sed -i "/^$NAME_MARK (fatllm name)\$/d; /^import \/etc\/caddy\/fatllm.d\//d" "$CADDY_MAIN"
    rmdir /etc/caddy/fatllm.d 2>/dev/null || true
    reload_caddy || true
  fi
  if [ -f /etc/systemd/system/fatllm-name.service ]; then
    systemctl disable --now fatllm-name >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/fatllm-name.service "$CONF_DIR/Caddyfile.name"
    systemctl daemon-reload
  fi
}
own_name_caddy() {  # host: our own Caddy on 443, only when nobody else uses it
  local on80=1
  # ours from an earlier run may be the one on the ports: off while we look
  systemctl stop fatllm-name >/dev/null 2>&1 || true
  if ! port_free 443; then
    warn "Port 443 is in use by another program (a VPN or web"
    warn "server?): no by-name address on this server."
    systemctl start fatllm-name >/dev/null 2>&1 || true
    return 1
  fi
  port_free 80 || on80=0          # the certificate can also be checked on 443 alone
  get_caddy || { warn "could not download Caddy"; return 1; }
  {
    printf '{\n\tadmin off\n'
    [ -z "$EMAIL" ] || printf '\temail %s\n' "$EMAIL"
    [ "$on80" = 1 ] || printf '\tauto_https disable_redirects\n'
    printf '}\n\n'
    if [ "$on80" = 1 ]; then name_site "$1" "$PUB_PORT"
    else name_site "$1" "$PUB_PORT" | sed '$d'
      printf '\ttls {\n\t\tissuer acme {\n\t\t\tdisable_http_challenge\n\t\t}\n\t}\n}\n'; fi
  } > "$CONF_DIR/Caddyfile.name"
  "$APP/caddy" validate --config "$CONF_DIR/Caddyfile.name" --adapter caddyfile >/dev/null 2>&1 \
    || { warn "Caddy rejected the by-name config"; return 1; }
  {
    printf '[Unit]\nDescription=FATLLM by name on 443 (Caddy)\nAfter=network-online.target fatllm.service\n'
    printf 'Wants=network-online.target\nStartLimitIntervalSec=0\n\n[Service]\n'
    printf 'Environment=HOME=%s XDG_DATA_HOME=%s XDG_CONFIG_HOME=%s\n' "$STATE" "$STATE" "$STATE"
    printf 'ExecStart=%s/caddy run --config %s/Caddyfile.name --adapter caddyfile\n' "$APP" "$CONF_DIR"
    printf 'Restart=always\nRestartSec=3\nLimitNOFILE=65536\n\n[Install]\nWantedBy=multi-user.target\n'
  } > /etc/systemd/system/fatllm-name.service
  systemctl daemon-reload
  systemctl enable fatllm-name >/dev/null 2>&1 || true
  systemctl restart fatllm-name || { warn "could not start the by-name Caddy"; return 1; }
  open_port 443
  [ "$on80" = 0 ] || open_port 80
}
add_import() {  # an existing Caddy without an import folder (only for an explicit `fatllm name on`)
  local cb; cb="$(system_caddy)" || return 1
  [ -f "$CADDY_MAIN" ] && systemctl is-active --quiet caddy 2>/dev/null || return 1
  mkdir -p /etc/caddy/fatllm.d
  cp -p "$CADDY_MAIN" "$TMP/Caddyfile.before"
  printf '\n%s (fatllm name)\nimport /etc/caddy/fatllm.d/*.caddy\n' "$NAME_MARK" >> "$CADDY_MAIN"
  "$cb" validate --config "$CADDY_MAIN" --adapter caddyfile >/dev/null 2>&1 && return 0
  cat "$TMP/Caddyfile.before" > "$CADDY_MAIN"
  return 1
}
setup_name() {
  local host dir cb f code i wait="${FATLLM_NAME_WAIT:-90}" had=0
  NAME_URL=""
  if [ "$BYNAME" = off ]; then remove_name; return 0; fi
  if [ -n "$NAME_HOST" ]; then host="$NAME_HOST"
  elif [ -n "$IP" ] && ! is_private "$IP"; then host="fat.${IP//./-}.sslip.io"
  elif [ "$IP" = 127.0.0.1 ] && [ -n "${FATLLM_NAME_TEST:-}" ]; then host="fat.127-0-0-1.sslip.io"   # tests
  else return 0; fi
  [ "$BYNAME" != on ] || name_import_dir >/dev/null || add_import || true
  if dir="$(name_import_dir)" && cb="$(system_caddy)"; then
    # an existing Caddy (Hamrah's) imports site files from $dir: add ours there; its own sites stay
    f="$dir/fatllm.caddy"
    if [ -f "$f" ] && ! grep -q "^$NAME_MARK" "$f"; then warn "$f is not ours; left alone"; return 0; fi
    mkdir -p "$dir"
    # (no copies next to it: a Caddyfile may import every file of the folder)
    rm -f "$f.prev" "$f.new"
    if [ -f "$f" ]; then cp -p "$f" "$TMP/name.prev"; had=1; fi
    name_site "$host" "$PUB_PORT" > "$TMP/name.site"
    install -m 0644 "$TMP/name.site" "$f"
    if ! "$cb" validate --config "$CADDY_MAIN" --adapter caddyfile >"$TMP/name-validate.log" 2>&1; then
      warn "Caddy refused the by-name site; nothing changed:"
      tail -n 1 "$TMP/name-validate.log" | cut -c1-200 >&2 || true
      if [ "$had" = 1 ]; then       # the one from before goes on working
        cat "$TMP/name.prev" > "$f"; NAME_URL="$OLD_NAME_URL"
        [ -z "$NAME_URL" ] || open_port 443
      else rm -f "$f"; fi
      return 0
    fi
    reload_caddy || warn "Caddy did not reload; the by-name address waits for its next restart"
    open_port 443
  elif [ "$BYNAME" = on ]; then
    own_name_caddy "$host" || return 0
  else
    return 0   # auto: no Caddy to share here; `fatllm name on` sets one up
  fi
  NAME_URL="https://$host"
  for i in $(seq 1 "$wait"); do
    # any answer over a publicly trusted TLS connection proves the name works (no key needed)
    code="$(curl -sS -o /dev/null -w '%{http_code}' --noproxy '*' --max-time 5 \
      --resolve "$host:443:127.0.0.1" "$NAME_URL/" 2>/dev/null || true)"
    if [ -n "$code" ] && [ "$code" != 000 ]; then ok "By name: $NAME_URL"; return 0; fi
    ui_wait "Certificate for $host ($i s)" 1
  done
  ui_spin_end
  note "By name: $NAME_URL (certificate still on"
  note "its way; Caddy keeps trying by itself)"
}

if [ "$WANT_CERT" = 1 ]; then
  if ! setup_cert; then
    if [ -n "$DOMAIN" ] && [ "$OLD_MODE" = cert ] && roll_back; then
      die "the certificate for $DOMAIN did not work (see above); the old address stays"
    fi
    say "Using a self-signed certificate instead"
    setup_direct
  fi
else
  setup_direct
fi
if [ "$(old FATLLM_MODE)" = direct ]; then
  setup_name
else
  remove_name; NAME_URL=""      # with a public certificate the hub already has a name
fi
set_conf FATLLM_NAME_URL "$NAME_URL"
set_conf FATLLM_OPEN_PORTS "${OPEN_PORTS// /,}"      # (the file is also read by a shell: no spaces)
close_old_ports
if [ "$NAME_URL" != "$OLD_NAME_URL" ]; then   # the agent reads it at start (the panel shows it)
  systemctl restart fatllm >/dev/null 2>&1 || true
  check_local || warn "the agent did not come back after the by-name change"
fi

# servers already connected get the new version too
if "$PY" -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("nodes") else 1)' "$KEYS" 2>/dev/null; then
  for _ in $(seq 1 20); do       # the ones that were online come back within seconds
    now_online=" $(online_nodes | tr '\n' ' ')" missing=0
    for n in $WERE_ONLINE; do case "$now_online" in *" $n "*) ;; *) missing=1 ;; esac; done
    [ "$missing" = 1 ] || break
    ui_wait "Waiting for the connected servers" 1
  done
  ui_spin_end
  if out="$(agent_api POST /admin/servers/update 2>/dev/null)"; then
    printf '%s' "$out" | "$PY" -c 'import json,sys
for n, v in sorted(json.load(sys.stdin)["servers"].items()): print("%s\t%s" % (n, v))' 2>/dev/null \
      | while IFS=$'\t' read -r n v; do
          case "$v" in
            updated) ok "Server $n updated" ;;
            offline) note "Server $n is offline; it updates when it is back" ;;
            *) warn "Server $n: $v" ;;
          esac
        done || true
  fi
fi

echo
save_src
ui_box "$G" "FATLLM is ready"
/usr/local/bin/fatllm key
port_now="$(sed -n 's/^FATLLM_PORT=//p' "$CONF")"
note "Not reachable? Open TCP port $port_now in"
note "your provider's panel. Anything wrong:"
note "  fatllm doctor"
note "Connect another server (e.g. in Iran):"
note "  fatllm add-server iran"
if [ -n "$DOMAIN" ] && [ "$(old FATLLM_MODE)" = direct ]; then
  warn "The certificate for $DOMAIN did not work"
  warn "(see above): this server is reached by its IP."
  warn "Fix the domain's DNS and port 80, then:"
  warn "  fatllm mode cert --domain $DOMAIN"
fi
echo
