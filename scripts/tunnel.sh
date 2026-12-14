#!/usr/bin/env bash
# ONE reverse SSH tunnel from this laptop to the Windows dev VM, so a tool running ON the VM (Claude Code, where the company policy
# allows adding an MCP server) can reach everything that runs HERE. VM 127.0.0.1:<port> -> laptop 127.0.0.1:<same port> for each of:
#     Kong                         (KONG_PORT, 8000)          the Kong gateway: https://localhost:8000/mcp/<server>
#     Prisma AIRS gateway          (AIRS_GATEWAY_PORT, 8788)  the Prisma AIRS gateway: https://localhost:8788/ais/<server>/mcp
#     Idira SAI                    (SAI_PORT, 8792)           always: the browser approves and lands here after signing in
#     Idira Identity (simulated)   (IDENTITY_PORT, 8795)      only while the simulated Identity runs (the real tenant needs no forward)
# Ports come from .env.local (override with the same names in the environment). A service that is not running on the laptop is
# skipped with a note, so one script serves Kong, Prisma AIRS, or both. Idira SAI must be running; so must at least one gateway.
# Modelled on directory-sync-engine/scripts/tunnel.sh (the Kafka tunnel), with the direction reversed: Kafka's clients are on the
# laptop and its broker is on the VM (a local forward, -L); here the clients are on the VM and the servers are on the laptop (-R).
#
#   scripts/tunnel.sh            open it and keep it working; Ctrl+C closes it
#   scripts/tunnel.sh --status   is it up, and can the VM really reach each service through it
#   scripts/tunnel.sh --stop     close it (from another terminal)
#
# A tunnel can look alive (ssh running) while nothing gets through, so every CHECK_SECONDS a watchdog asks the VM, over a second ssh,
# to fetch each forwarded service's /health through the tunnel. Only an answer proves it works. After FAILS_BEFORE_RESTART failures
# in a row ssh is restarted. ssh exits by itself when the connection dies (keepalives) and is then restarted. A service that stops
# running on the laptop is reported and not counted against the tunnel; one started later is forwarded at the next restart.
#
# The VM must allow remote forwarding (sshd_config: AllowTcpForwarding yes). ExitOnForwardFailure makes ssh EXIT if it does not,
# instead of looking connected. Bound to 127.0.0.1 on the VM, so it is not exposed on the network: only someone logged in on the VM
# can use it. That is acceptable for a demo; say so.
#
# SSH host: the "devvm" alias from ~/.ssh/config (override with DEVVM_HOST=...). Plain /usr/bin/ssh: Warp's wrapper does not forward.
set -euo pipefail

POC="$(cd "$(dirname "$0")/.." && pwd)"
# A port: the environment first, then .env.local, then the default. Only port numbers are read; nothing secret is printed.
port() { local v="${!1:-}"; [ -z "$v" ] && v="$(grep -m1 "^$1=" "$POC/.env.local" 2>/dev/null | cut -d= -f2- || true)"; echo "${v:-$2}"; }

HOST="${DEVVM_HOST:-devvm}"
KONG_PORT="$(port KONG_PORT 8000)"
AIRS_PORT="$(port AIRS_GATEWAY_PORT 8788)"
SAI_PORT="$(port SAI_PORT 8792)"
IDENTITY_PORT="$(port IDENTITY_PORT 8795)"
CHECK_SECONDS="${TUNNEL_CHECK_SECONDS:-30}"
FAILS_BEFORE_RESTART="${TUNNEL_FAILS_BEFORE_RESTART:-3}"
RETRY_SECONDS=5
# One supervisor at a time; holds the supervisor's pid.
LOCK_FILE="${TMPDIR:-/tmp}/ais-poc-tunnel.pid"
# The tunnel's connection also carries the health probe (ssh ControlMaster), so there is no second login and no second password prompt.
CONTROL_SOCKET="${TMPDIR:-/tmp}/ais-poc-tunnel.sock"

# One line per service: label|port|scheme the VM uses|health path ("-" = forwarded but not probed)|when it is forwarded.
# Idira SAI is the one every run has, so its forward is also what identifies our ssh process.
services() {
  echo "Kong|${KONG_PORT}|https|/health|listening"
  echo "Prisma AIRS gateway|${AIRS_PORT}|https|/health|listening"
  echo "Idira SAI|${SAI_PORT}|http|/health|always"
  echo "Idira Identity (simulated)|${IDENTITY_PORT}|http|-|listening"
  return 0
}
MARK="-R 127.0.0.1:${SAI_PORT}:127.0.0.1:${SAI_PORT}"
listening() { lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }

is_our_tunnel() {
  local cmd
  cmd="$(ps -o command= -p "$1" 2>/dev/null || true)"
  [[ "$cmd" == *ssh* && "$cmd" == *"$MARK"* ]]
}
our_tunnel_pids() { pgrep -f "ssh.*$MARK" 2>/dev/null || true; }
supervisor_pid() {
  local pid
  pid="$(cat "$LOCK_FILE" 2>/dev/null || true)"
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then echo "$pid"; fi
}

# Does the VM really reach a service through the tunnel? Asks the VM itself (a second ssh), and only a healthy answer counts.
# No $ variables inside, so Windows PowerShell quoting cannot mangle it (see the remote-windows-dev skill).
vm_reaches() {
  local scheme="$1" port="$2" path="$3" out
  # Reuse the tunnel's own connection through its control socket. No socket (tunnel down) means no answer, never a new login.
  [ -S "$CONTROL_SOCKET" ] || return 1
  # The probe only proves the forward reaches a listener, so curl.exe (in Windows since 1803) is told not to check the local CA (-k).
  out="$(/usr/bin/ssh -n -o ControlPath="$CONTROL_SOCKET" -o ControlMaster=no -o BatchMode=yes -o ConnectTimeout=10 "$HOST" \
    "powershell -NoProfile -Command \"curl.exe -s -k -o NUL -w '%{http_code}' --max-time 8 ${scheme}://127.0.0.1:${port}${path}\"" 2>/dev/null || true)"
  [[ "$out" == *200* ]]
}

# The ports ssh was really started with, read from its own command line (so --status is right even for a tunnel opened by hand).
forwarded_on_ssh() { local cmd; cmd="$(ps -o command= -p "$1" 2>/dev/null || true)"; [[ "$cmd" == *"-R 127.0.0.1:$2:"* ]]; }

status() {
  local pids sup pid label port scheme path when ok=0 line
  pids="$(our_tunnel_pids)"
  if [ -z "$pids" ]; then echo "Tunnel: down (no ssh -R to $HOST). Open it with scripts/tunnel.sh"; return 1; fi
  sup="$(supervisor_pid)"
  if [ -n "$sup" ]; then echo "Supervisor: scripts/tunnel.sh pid $sup (restarts the tunnel if it stops working)"; else echo "Supervisor: none (an ssh opened by hand; it won't be restarted)"; fi
  for pid in $pids; do echo "Tunnel: ssh pid $pid, up since $(ps -o lstart= -p "$pid" | sed 's/^ *//; s/ *$//')"; done
  pid="$(echo "$pids" | head -1)"
  # The probe reuses the tunnel's own connection (control socket), so it never asks for a password.
  while IFS='|' read -r label port scheme path when; do
    if ! forwarded_on_ssh "$pid" "$port"; then
      if listening "$port"; then echo "  - $label (:$port): running here but NOT in this tunnel (it started after it). Restart the tunnel to add it."
      else echo "  - $label (:$port): not forwarded (not running here)"; fi
      continue
    fi
    if [ "$path" = "-" ]; then echo "  ✔ $label (:$port): forwarded (not probed)"; continue; fi
    if vm_reaches "$scheme" "$port" "$path"; then echo "  ✔ $label (:$port): the VM reaches it through the tunnel ($(echo "$scheme" | tr a-z A-Z) 200)"
    else echo "  ✘ $label (:$port): the VM gets NO answer through the tunnel (down here, or the VM refused the forward)"; ok=1; fi
  done < <(services)
  return $ok
}

stop() {
  local stopped=0 pid
  pid="$(supervisor_pid)"
  if [ -n "$pid" ]; then
    echo "==> Stopping the tunnel script (pid $pid)"
    kill "$pid" 2>/dev/null || true
    stopped=1
    for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.25; done
  fi
  for pid in $(our_tunnel_pids); do
    if is_our_tunnel "$pid"; then echo "==> Closing the tunnel (ssh pid $pid)"; kill "$pid" 2>/dev/null || true; stopped=1; fi
  done
  [ "$stopped" -eq 1 ] || echo "==> No tunnel was open."
}

case "${1:-}" in
  --status) status; exit $? ;;
  --stop) stop; exit $? ;;
  "") ;;
  *) echo "Usage: scripts/tunnel.sh [--status | --stop]" >&2; exit 2 ;;
esac

running="$(supervisor_pid)"
if [ -n "$running" ]; then echo "!! scripts/tunnel.sh is already running (pid $running). Use --status, or --stop it first." >&2; exit 1; fi
if [ -n "$(our_tunnel_pids)" ]; then echo "!! A tunnel to $HOST is already open (started by hand or by an older copy of this script). Close it first: scripts/tunnel.sh --stop" >&2; exit 1; fi
echo "$$" > "$LOCK_FILE"

# Decides what to forward from what is running on the laptop right now. Fills FORWARDS (the -R arguments), ACTIVE (labels and ports)
# and PROBES (scheme|port|path for the watchdog). A tunnel to a dead port looks fine and does nothing, so say what is skipped.
plan_forwards() {
  FORWARDS=(); ACTIVE=(); PROBES=()
  local label port scheme path when gateways=0
  while IFS='|' read -r label port scheme path when; do
    if ! listening "$port"; then
      if [ "$when" = "always" ]; then echo "!! Nothing is listening on this laptop's port $port ($label). Start the stack first (scripts/ais2-up.sh), or the tunnel will lead nowhere." >&2; return 1; fi
      case "$label" in Kong|Prisma*) echo "==> $label (:$port) is not running here: not forwarded." ;; esac
      continue
    fi
    FORWARDS+=(-R "127.0.0.1:${port}:127.0.0.1:${port}")
    ACTIVE+=("$label :$port")
    [ "$path" != "-" ] && PROBES+=("${scheme}|${port}|${path}")
    case "$label" in Kong|Prisma*) gateways=$((gateways + 1)) ;; esac
  done < <(services)
  if [ "$gateways" -eq 0 ]; then echo "!! Neither Kong (:$KONG_PORT) nor the Prisma AIRS gateway (:$AIRS_PORT) is running here. Start the stack first (scripts/ais2-up.sh, scripts/airs-gateway-up.sh)." >&2; return 1; fi
  return 0
}

SSH_PID=""
close_ssh() {
  if [ -n "$SSH_PID" ] && kill -0 "$SSH_PID" 2>/dev/null; then kill "$SSH_PID" 2>/dev/null || true; wait "$SSH_PID" 2>/dev/null || true; fi
  SSH_PID=""
}
release() { close_ssh; rm -f "$CONTROL_SOCKET"; if [ "$(cat "$LOCK_FILE" 2>/dev/null || true)" = "$$" ]; then rm -f "$LOCK_FILE"; fi; }
trap 'echo; release; echo "==> Tunnel closed."; exit 0' INT TERM
trap 'release' EXIT

# Does the VM reach every probed service? Prints one line per service that does not. A service that has stopped running on the
# laptop is not the tunnel's fault: it is named and left out of the verdict.
probe_all() {
  local ok=0 p scheme port path
  for p in ${PROBES[@]+"${PROBES[@]}"}; do
    IFS='|' read -r scheme port path <<<"$p"
    if ! listening "$port"; then echo "    :$port stopped running on this laptop (not counted)"; continue; fi
    if ! vm_reaches "$scheme" "$port" "$path"; then echo "    :$port gets no answer on the VM"; ok=1; fi
  done
  return $ok
}

# Starts ssh in the background (a password prompt still reaches this terminal). Success = the VM reaches Idira SAI through the
# tunnel; with ExitOnForwardFailure, if the VM refuses a remote forward, ssh exits straight away and we return 1.
open_ssh() {
  plan_forwards || return 2
  rm -f "$CONTROL_SOCKET"
  /usr/bin/ssh -N \
    -o ControlMaster=yes -o ControlPath="$CONTROL_SOCKET" \
    -o ExitOnForwardFailure=yes \
    -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
    -o ConnectTimeout=15 \
    "${FORWARDS[@]}" "$HOST" &
  SSH_PID=$!
  # Up to 4 minutes, so there is time to type the password.
  for _ in $(seq 1 240); do
    if ! kill -0 "$SSH_PID" 2>/dev/null; then wait "$SSH_PID" 2>/dev/null || true; SSH_PID=""; return 1; fi
    if vm_reaches http "$SAI_PORT" /health 2>/dev/null; then return 0; fi
    sleep 1
  done
  echo "!! ssh did not open a working tunnel within 4 minutes." >&2
  close_ssh
  return 1
}

echo "==> Reverse tunnel to $HOST (VM 127.0.0.1 -> this laptop). Checks every ${CHECK_SECONDS}s; Ctrl+C closes it."
quick_failures=0
while true; do
  rc=0; open_ssh || rc=$?
  if [ "$rc" -eq 2 ]; then exit 1; fi
  if [ "$rc" -ne 0 ]; then
    quick_failures=$((quick_failures + 1))
    if [ "$quick_failures" -ge 3 ]; then
      echo "!! The tunnel failed $quick_failures times in a row. Likely causes: the VM's sshd refuses remote forwarding (AllowTcpForwarding no)," >&2
      echo "   a refused login, the VM unreachable (VPN), or a remote port already in use on the VM. Run: /usr/bin/ssh -v -N ${FORWARDS[*]} $HOST" >&2
      exit 1
    fi
    echo "==> The tunnel did not come up; retrying in ${RETRY_SECONDS}s."
    sleep "$RETRY_SECONDS"
    continue
  fi
  quick_failures=0
  echo "==> $(date '+%H:%M:%S') Connected. The VM reaches, through the tunnel:"
  for a in "${ACTIVE[@]}"; do echo "      $a"; done
  failed=0
  while kill -0 "$SSH_PID" 2>/dev/null; do
    sleep "$CHECK_SECONDS" &
    wait $! || true
    kill -0 "$SSH_PID" 2>/dev/null || break
    if bad="$(probe_all)"; then
      [ "$failed" -gt 0 ] && echo "==> $(date '+%H:%M:%S') The VM reaches everything again."
      failed=0
      [ -n "$bad" ] && echo "==> $(date '+%H:%M:%S') Note:" && echo "$bad"
    else
      failed=$((failed + 1))
      echo "==> $(date '+%H:%M:%S') Check failed ($failed/$FAILS_BEFORE_RESTART):"; echo "$bad"
      if [ "$failed" -ge "$FAILS_BEFORE_RESTART" ]; then echo "==> Restarting the tunnel."; break; fi
    fi
  done
  if [ -n "$SSH_PID" ] && ! kill -0 "$SSH_PID" 2>/dev/null; then
    wait "$SSH_PID" 2>/dev/null && code=0 || code=$?
    echo "==> $(date '+%H:%M:%S') ssh exited (code $code): the connection dropped."
    SSH_PID=""
  fi
  close_ssh
  sleep "$RETRY_SECONDS"
done
