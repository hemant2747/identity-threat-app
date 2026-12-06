#!/usr/bin/env bash
# =============================================================================
# stop-all.sh - stop the services started by start-all.sh
#
# Purpose : read logs/.pids/<service>.pid and stop each service together with its child processes
#           (npm -> node -> next workers; uvicorn), politely first (TERM, up to 10 s), then forcefully.
#           Stops in reverse dependency order: frontend, backend, agent. Writes a "stopped" line into each
#           service's log so the appended history shows where a run ended.
# Usage   : ./stop-all.sh                 stop everything
#           ./stop-all.sh frontend        stop only some services (agent | backend | frontend)
# Works on : Linux, macOS, Windows Git Bash (uses taskkill /T there). PowerShell: stop-all.ps1.
# Used by : you, and start-all.sh -f (on Ctrl+C).
# =============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # repository root
LOG_DIR="$ROOT/logs"                                    # logs and pid files
PID_DIR="$LOG_DIR/.pids"
mkdir -p "$PID_DIR"                                     # logs/ may have been deleted: recreate it
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) WINDOWS=1 ;; *) WINDOWS=0 ;; esac

SERVICES=("$@")
[ ${#SERVICES[@]} -eq 0 ] && SERVICES=(frontend backend agent)   # reverse of the start order

descendants() {   # every child, grandchild ... of a pid (Linux/macOS)
  local c
  for c in $(pgrep -P "$1" 2>/dev/null); do descendants "$c"; echo "$c"; done
}

stop_one() {
  local s="$1" pid tree i
  pid="$(cat "$PID_DIR/$s.pid" 2>/dev/null)"
  if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
    printf '  --  %-9s not running\n' "$s"; rm -f "$PID_DIR/$s.pid" "$PID_DIR/$s.winpid"; return
  fi
  if [ "$WINDOWS" = 1 ] && [ -f "$PID_DIR/$s.winpid" ]; then
    taskkill //F //T //PID "$(cat "$PID_DIR/$s.winpid")" >/dev/null 2>&1   # whole Windows process tree
  else
    tree="$(descendants "$pid") $pid"                     # children first, then the service
    kill -TERM -- "-$pid" 2>/dev/null                      # process group (started with setsid on Linux)
    kill -TERM $tree 2>/dev/null                           # and each process (macOS / no setsid)
    for (( i = 0; i < 20; i++ )); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
    kill -KILL $tree 2>/dev/null                           # anything still alive after 10 s
  fi
  printf '===== %s %s stopped (stop-all.sh) =====\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$s" >> "$LOG_DIR/$s.log"
  rm -f "$PID_DIR/$s.pid" "$PID_DIR/$s.winpid"
  printf '  ok  %-9s stopped (pid %s)\n' "$s" "$pid"
}

for s in "${SERVICES[@]}"; do
  case "$s" in agent|backend|frontend) stop_one "$s" ;; *) echo "unknown service '$s' (agent | backend | frontend)" >&2 ;; esac
done
