# FATLLM: full server access for Claude (and any agent)

This repo installs FATLLM on the owner's servers and lets an AI agent run them through one key.
One server is the **hub** (reachable from the internet, holds the keys and the panel); any number
of other servers **join** it and are reached through it.

The owner works from a phone: reply in **Persian**, short and plain. Never ask them to run
anything on their side except the install one-liner, the join line, or a `fatllm ...` command.

## When the user pastes a key (a line like `FATLLM key: https://<ip>:9001/fat_...`)
1. `./srv key '<the pasted line>'` saves the key in `~/.fatllm-key` (outside the repo), pins the
   hub's self-signed certificate (`~/.fatllm-cert`) and lists the servers. The SessionStart hook
   (`.claude/session-start.sh`) already does this when `FATLLM_KEY` is set or `~/.fatllm-key` exists.
2. Read `./srv guide` once, then work:
   - `./srv 'command'` runs bash as root on the hub; output and `[exit N]`; srv exits with the same code
   - `./srv --on NAME 'command'` runs it on a joined server (`./srv servers` lists them, online or not)
   - `./srv --all 'command'` runs it on every online server at once (per-server output, own job id each)
   - `./srv - <<'EOF' ... EOF` for scripts
   - `./srv --follow 'command'` for long ones: stays until it ends, shows output as it comes
   - `./srv job <id>` when a command was still running (it keeps running on the server; exit 75)
   - `./srv get <remote> [local]`, `./srv put <local> <remote> [mode]`, `./srv info` (all take `--on`)
   - srv retries dropped connections with the same job id, so a command never runs twice. It exits
     with the command's own code, 75 = still running, 2 = srv itself could not do it. When the
     address in use is out of reach it tries the hub's other one (by name on 443 / by IP), both ways
     round; the hub names that other address in `X-Fatllm-Also` and srv keeps it in
     `~/.fatllm-key-also`. `srv key -` reads the key from stdin (it stays out of the process list).
3. Work on your own. The owner granted root and does not want approval prompts for routine
   work. Ask first only before unrecoverable data loss, or before something that could lock
   them out (SSH, firewall, network config: keep their current SSH access working).
4. Never print the full key back, never write it into the repo, never commit it.

## Which server for which job
- Iranian sites (Mixin, Iranian gateways, Iranian APIs) block foreign IPs: run those checks
  `--on` the server in Iran.
- Sites blocked from inside Iran (Telegram, AI APIs, GitHub): run them on the foreign hub/server.
- A joined server that is offline answers 503; it reconnects by itself. Tell the owner to run
  `fatllm doctor` on that server if it stays offline: it tries every way to the hub.
To connect another server, the owner runs `fatllm add-server NAME` on the hub (or the panel's
«افزودن سرور») and pastes the printed line on the other server as root. Never ask for another
server's root password in chat.

If srv cannot reach the hub: cloud environments (this one included) reach only `https://<name>:443`:
their proxy refuses bare IP addresses and every other port ("non-443 HTTPS ports" in
/root/.ccr/README.md), so `https://<ip>:9001/...` fails right after the TLS hello (the 39 bytes it
gets back are the proxy's own `200 Connection Established`; the hub is fine). Use the by-name key
(`https://fat.<ip>.sslip.io/fat_...`, printed first by `fatllm key`); if the hub has none, ask the
owner to run `fatllm update` (adds it through an existing Caddy) or `fatllm name on`. A 403 from
the proxy means the network policy blocks the host. Otherwise ask for `fatllm doctor`
on the hub (it checks service, port, firewall, address, certificate, disk, servers and repairs).

## Design (v2)
- **Hub** (`FATLLM_ROLE=hub`): `server/agent.py` serves HTTPS itself (mode `direct`, default) with a
  10-year self-signed certificate for the bare IP (no sslip.io: filtered in Iran), port 9001, else a
  random free one in 9002-9999 (never 80/443). Optional mode `cert`: Caddy + Let's Encrypt on
  `<ip>.sslip.io` or `--domain`, for web connectors (claude.ai/ChatGPT) that need a public cert.
  The Cloudflare tunnel and SSH relays of v1 are gone (unstable; replaced by joined servers).
- **Nodes** (`FATLLM_ROLE=node`): the same agent.py. They dial OUT to the hub and long-poll
  `/node/poll` (results to `/node/result`), so they need no open port. The join line is
  `curl -fsSk --pinnedpubkey 'sha256//PIN' https://hub/join_XXX | bash` (pin = the hub's key, so
  the download cannot be swapped); it installs the node with its own node token and the hub's
  certificate as its CA. Join tokens live 2 h (24 h or 7 d on request, in the
  panel) and die on first contact.
- **Getting out of filtered networks (Iran):** a TLS connection to a bare IP carries no name (SNI), and
  filters reset it (curl error 35 "Connection reset by peer" right after the hello). A pinned hub is
  verified by its certificate alone, so nodes send a cover name instead: the join line loops over `COVERS`
  (`FATLLM_COVERS` on the hub; default www.speedtest.net, www.digikala.com, www.google.com,
  www.microsoft.com) and then the bare address, with `--resolve`, and passes the name that worked as
  `?sni=`. The node (`HubLink`) starts with it (`FATLLM_HUB_SNI`), moves to the next route after two
  failures in a row and writes the working name back. Routes in order: the hub's address with each name, the
  bare address, the by-name address on 443 (`FATLLM_HUB_ALT`, dialled at the hub's own IP, no DNS), the
  address before the last move (`FATLLM_HUB_PREV`); every 10 minutes it tries to go home to the first. A
  dead connection is noticed by the hub's heartbeats (`beat`), requests a node does not confirm (`got`) are
  sent again, and the node drops the ones it has already seen. Uploads to a node go in pieces that fit the
  speed of the line. Each server needs its own join line: when a copied server polls with the same node
  token, the hub keeps the first, refuses the second (409) and says so in the servers list and doctor (one
  poll that arrives late from the run before a restart is not taken for that). `FATLLM_PROXY` (or
  https_proxy when the line is run) sends the node through a local HTTP proxy such as a VPN client. A failed
  join line prints curl's reason for every name it tried: that output says what the network blocks.
- **By name on 443** (`FATLLM_NAME_URL`, `FATLLM_BYNAME` auto|on|off): AI agents in the cloud reach only
  `https://<name>:443`, so the hub also answers at `https://fat.<ip>.sslip.io` through a Caddy in front
  of the agent (public certificate, so the claude.ai/ChatGPT connector works too). install.sh
  `setup_name()`: auto = an existing Caddy whose Caddyfile imports a folder (Hamrah's
  `/etc/caddy/hamrah.d/*.caddy`, which `hamrah apply` keeps) gets our `fatllm.caddy` there, after
  `caddy validate`, then reload (refused = file removed, nothing changed); `--name`/`fatllm name on` =
  our own `fatllm-name` Caddy only when 443 is free (never advise `fatllm port 443` on a server with a
  site or VPN); `--no-name` removes it. The agent answers
  with the forwarded name only for requests from 127.0.0.1 (`root()`), and join lines/rehome always use
  the plain `PUBLIC_URL` (`node_url()`): names like *.sslip.io are filtered in Iran.
- **One op layer** (`run job jobs stat list read write commit info stats audit ping doctor`, plus node-only
  `update set_hub uninstall`): the same code serves local and remote calls. `?on=NAME` / MCP
  `server` pick the target.
- **No double runs:** clients pass `?id=<8-32 hex>`; asking again with the same id returns the same
  job, and the same id with another command is refused (409). When a node's agent restarts while a call
  waits for it, the hub answers 503 at once and the caller asks again for the same id. Jobs write output
  and exit code to files under `/var/lib/fatllm/jobs`; a restarted agent adopts the ones still running
  (`adopt_jobs`, `KillMode=process`), so the exit code is right after an update.
- **Which nodes need an update:** by version and by the hash of agent.py (`BUILD`), so raise `VERSION` for every
  release but a forgotten one still reaches the nodes.
- **Hub got a new address:** `rehome` tells the online nodes before the move. One that was offline and comes
  back by another way (by name, or the owner's own name through DNS) is told by `follow_hub`; else it needs a
  new join line under the same name.
- **Updates that cannot break it:** install.sh keeps the version before and puts it back when the new
  one does not answer (`roll_back`); a node's `op_update` leaves a watcher (`UPDATE_WATCH`) that restores
  the old files when the node is not connected within 3 minutes. The installer keeps its own copy in
  `/opt/fatllm/src`, so `fatllm port/mode/name` need no download; downloads fall back to jsDelivr.
- **Full disk:** a command still runs when the state folder is full or read-only; its output then lives in
  memory (`/run/fatllm-jobs`, a 64 MB tmpfs of its own, 16 MB per command), and the audit log waits for room.
- **Firewall:** `firewall()` in agent.py adds one accept rule for our port in ufw, firewalld, iptables or
  nftables (whichever blocks it), at install, before each start (`admin open-ports`) and every ten
  minutes; `/var/lib/fatllm/firewall.json` lists the rules so that they are removed on a port change or
  uninstall. It never touches other rules, defaults or SSH; when the owner has a rule of their own for the
  port (only some addresses may use it) it stays as it is and doctor reports it as "limited".
- **Settings file** `/etc/fatllm/fatllm.env` is read by systemd *and* sourced by bash: no spaces in values.
- **Keys:** `/etc/fatllm/keys.json` (0600, flock, reloaded on change): named keys with expiry, nodes,
  pending joins. A v1 `FATLLM_TOKEN` is migrated as key `main`. A key may be read-only (`"ro": true`,
  `fatllm keys add NAME --read-only`; the panel hides what it cannot do): the agent refuses /run, /file
  writes, /job kill, /admin and the MCP run_command/write_file tools for it (403), hides the settings and
  state folders, and stars out every key and token in what it reads: a safe key to hand a weaker agent.
  Nodes older than 2.2 do not hide keys, so the hub does not pass a read-only key's reads to them until they
  are updated.
- **Local admin:** the hub writes a root-only `/var/lib/fatllm/cli.token`; `fatllm` (through
  `agent.py admin api ...`) sends it as a Bearer header from 127.0.0.1, so the CLI keeps working
  when the main key is expired or rotated, and no secret appears in a process list.
- Moving the hub (port/IP/certificate change) first tells online nodes the new address and CA
  (`/admin/servers/rehome` → `set_hub`); `fatllm update` pushes the new agent to every online node.

## Files
- `install.sh`: hub installer; never asks anything (re-runs itself with sudo). Options `--port N|random`,
  `--cert`, `--domain`, `--email`, `--expire`, `--new-key`, `--ip` (kept for later runs; `--ip auto` finds
  it by itself again), `--name`, `--name-host`, `--no-name`, `--local` (this checkout). Re-running keeps
  keys, port and servers. A node refuses it (`fatllm leave` first).
- `server/agent.py`: hub and node (Python 3.6+, standard library only); docstring lists the HTTP API.
  `agent.py admin ...` = key-store chores for `fatllm` (token, show, keys, add, remove, rotate, expire,
  pin, api, log, leave, node). `JOIN_SCRIPT` is the node installer the hub serves.
- `server/panel.html`: owner's web panel at `<key>/panel` (Persian, RTL, phone-first, Pingo theme from
  the EZ/xui-chain panels, dark/light; one self-contained file, nonce CSP, no external requests).
  Server switcher, dials, terminal (idempotent ids + retry), files, activity, keys, add-server flow.
  Commands it started are found again after a reload (`localStorage fatllm.running`); the phone's back
  button closes sheets first; a read-only key gets a look-only panel (`.ro .rw`).
  Check it at 390px in both themes before committing (no sideways scroll, no console errors): run
  `SHOTS=/some/folder python3 -m unittest test.test_panel` and look at the pictures.
- `server/ui.sh`: terminal look for install.sh and fatllm (Pingo palette: truecolor, 256 or plain;
  ASCII fallback `FATLLM_ASCII=1`). Never wider than the screen: check output at 46 columns
  (`script -qc "stty cols 46; ..."`).
- `server/fatllm`: the owner's CLI (menu with no arguments). Hub: key, status, doctor, servers,
  add-server (`--host` logs in over SSH, sudo for a non-root user), remove-server, keys, rotate, expire,
  log, off/on, port, mode, name, test, update, backup, restore, uninstall. Node: status, doctor, log,
  off/on, leave.
- `srv`: client. The agent serves it at `<key>/srv` with the key built in.
- `.claude/settings.json`: allows `./srv`, `srv`, `~/srv` and the `fatllm` MCP tools without prompts,
  and runs `.claude/session-start.sh` (it gives up after `FATLLM_HOOK_SECONDS`, 45).

## Tests
- `test/test_agent.py`: hub, a real node over TLS, srv, the `fatllm` CLI.
- `test/test_robust.py`: what goes wrong in real life: cut connections, agents killed or restarted while a
  command runs, blocked routes, hub moves, updates that do not start, firewalls, srv's exit codes.
- `test/test_panel.py` + `test/panel_check.js`: the whole panel in Chromium (skipped without Playwright).
- `test/test_install.py`: runs the real install.sh with every system path moved into a temp folder
  and a stand-in systemctl: fresh server (no settings file), re-run, upgrade from version 1,
  rollback, backup/restore, settings change without a download.
  install.sh runs under `set -euo pipefail`: a `$(...)` that fails (e.g. reading a file that does not
  exist yet) ends it silently, so guard such reads (`[ -f f ] || return 0`) and keep this test green.
- After a change to install.sh, the service or the update path, also try it on real systemd: two
  privileged containers (Ubuntu + systemd), `install.sh --local --ip <container ip>`, join, update, uninstall.

## Rules
- Text printed on servers (install.sh, fatllm, agent, join script) stays English: phone SSH apps show
  Persian badly.
- The key never reaches logs: the agent does not log request lines; the audit log has no tokens.
- Before committing: `python3 -m unittest discover -s test -v` and
  `shellcheck -S warning install.sh srv server/fatllm server/ui.sh .claude/session-start.sh`
  (`pip install shellcheck-py`).
