#!/usr/bin/env bash
# Starts the two web pages you look at, on top of the running stack (scripts/ais2-up.sh and the gateways):
#
#   http://localhost:8801   the DEMO PAGE: ten steps on a map. Press a step, watch the journey, read the evidence. Switch gateways
#                           (Kong / Prisma AIRS) at the top.
#   http://localhost:8800   the AIS PORTAL: what every component holds and decided (Activity timeline, SAI Broker, Idira SAI,
#                           Stored tokens, Signed tokens, Gateways, Logs). Click a row, press Reveal to see the real value.
#
#   scripts/portals-up.sh            start both (replaces an earlier copy of either)
#   scripts/portals-up.sh --stop     stop both
#   scripts/portals-up.sh --status   are they up, and which stack are they showing
#
# They need the stack first:  IDIRA=sim GITHUB=fake scripts/ais2-up.sh > /tmp/ais2-up.txt 2>&1
# Give them the SAME mode as the stack: with IDIRA=sim GITHUB=fake the demo page runs its steps with a scripted browser (nobody signs
# in); without them it uses the real tenant and real GitHub and waits for a person. The portal shows whichever stack is running.
# Logs: /tmp/ais-demo.log, /tmp/proof.log. Never pipe this script's own start commands: redirect to a file.
set -euo pipefail
POC="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="/opt/homebrew/opt/node@24/bin:$PATH"
unset NODE_TLS_REJECT_UNAUTHORIZED   # the pages trust certs/ca.pem instead of turning TLS checks off
CA="$POC/certs/ca.pem"

up() { NODE_EXTRA_CA_CERTS="$CA" node -e "fetch('$1',{signal:AbortSignal.timeout(2500)}).then(r=>process.exit(r.status<500?0:1)).catch(()=>process.exit(1))"; }
holder() { lsof -ti "tcp:$1" -sTCP:LISTEN 2>/dev/null | head -1 || true; }
ours() { ps -p "$1" -o command= 2>/dev/null | grep -qE "demo/server\.mjs|proof/server\.mjs"; }

stop_one() {   # port, label
  local pid; pid="$(holder "$1")"
  [ -z "$pid" ] && return 0
  if ours "$pid"; then kill "$pid" 2>/dev/null && echo "stopped $2 (port $1, pid $pid)"; sleep 1
  else echo "port $1 is held by another program (pid $pid); not touching it" >&2; return 1; fi
}

case "${1:-}" in
  --stop) stop_one 8801 "the demo page"; stop_one 8800 "the AIS portal"; exit 0 ;;
  --status)
    for pair in "8801:the demo page:/health" "8800:the AIS portal:/admin"; do
      IFS=: read -r port label path <<<"$pair"
      if up "http://localhost:$port$path"; then printf '    ok   %-14s http://localhost:%s\n' "$label" "$port"; else printf '    DOWN %-14s http://localhost:%s   (start: scripts/portals-up.sh)\n' "$label" "$port"; fi
    done
    NODE_EXTRA_CA_CERTS="$CA" node -e "fetch('http://localhost:8801/stack',{signal:AbortSignal.timeout(4000)}).then(r=>r.json()).then(s=>console.log('    stack in use: Idira Identity = '+s.identityKind+', GitHub = '+s.github+(s.ok?'':'   (the demo page says this stack cannot run the steps: '+(s.problems||[]).length+' problem(s))'))).catch(()=>{})" 2>/dev/null || true
    exit 0 ;;
  "") ;;
  *) echo "Usage: scripts/portals-up.sh [--stop | --status]" >&2; exit 2 ;;
esac

# The stack must be there: the pages are only windows onto it.
if ! up "http://localhost:$(grep -m1 '^SAI_PORT=' "$POC/.env.local" 2>/dev/null | cut -d= -f2-)/health"; then
  echo "!! Idira SAI is not answering, so there is no stack to look at. Start it first:" >&2
  echo "   IDIRA=sim GITHUB=fake scripts/ais2-up.sh > /tmp/ais2-up.txt 2>&1" >&2
  exit 1
fi

stop_one 8801 "the demo page" || exit 1
stop_one 8800 "the AIS portal" || exit 1

start() {   # logfile, env..., command...
  local log=$1; shift
  (cd "$POC" && perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV or die "exec: $!"' env NODE_EXTRA_CA_CERTS="$CA" "$@" > "$log" 2>&1 < /dev/null &)
}
# IDIRA/GITHUB come from this script's environment, the same as for ais2-up.sh. DEMO_BROWSER=scripted only with the stand-ins.
if [ "${IDIRA:-}" = sim ] && [ "${GITHUB:-}" = fake ]; then
  start /tmp/ais-demo.log IDIRA=sim GITHUB=fake DEMO_BROWSER=scripted node demo/server.mjs
  MODE="stand-ins: the demo page runs the steps itself, nobody signs in"
else
  start /tmp/ais-demo.log node demo/server.mjs
  MODE="REAL tenant and GitHub: the demo page waits for a person at the sign-in steps"
fi
start /tmp/proof.log node proof/server.mjs

for i in $(seq 1 40); do up "http://localhost:8801/health" && up "http://localhost:8800/admin" && break; sleep 0.5; done
printf '\n==> The two pages\n'
if up "http://localhost:8801/health"; then printf '    ok   the demo page  http://localhost:8801   (%s)\n' "$MODE"; else echo "    FAIL the demo page did not start; see /tmp/ais-demo.log" >&2; tail -5 /tmp/ais-demo.log >&2; exit 1; fi
if up "http://localhost:8800/admin"; then printf '    ok   the AIS portal http://localhost:8800   (Activity is the tab to leave open)\n'; else echo "    FAIL the portal did not start; see /tmp/proof.log" >&2; tail -5 /tmp/proof.log >&2; exit 1; fi
cat <<INFO

    Demo page:  ten steps. Pick the gateway at the top (Kong, Prisma AIRS), press a step's button, read the evidence under the map.
    Portal:     Activity shows every component's decisions as they happen. Overview, SAI Broker, Idira SAI, Stored tokens, Signed tokens,
                Gateways and Logs show what each part holds. Press "Start over (everything)" to forget all sign-ins and tokens.
    Check them: node scripts/admin-check.mjs     (the portal, in headless Chrome)    node scripts/demo-check.mjs    (the demo, both gateways)
    Stop them:  scripts/portals-up.sh --stop
INFO
