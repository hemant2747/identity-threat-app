#!/usr/bin/env bash
# =============================================================================
# stop-all.sh - stop the services started by start-all.sh
#
# Purpose : read .run/<service>.pid and stop each service together with its child processes
#           (log runner -> npm -> node -> next workers; log runner -> uvicorn), politely first (TERM, up to 10 s),
#           then forcefully. Pid files of a run started by an older start-all (logs/.pids/) are read too.
#           Stops in reverse dependency order: frontend, backend, agent. Writes a "stopped" line into each
#           service's log so the appended history shows where a run ended.
# Usage   : ./stop-all.sh                 stop everything
#           ./stop-all.sh frontend        stop only some services (agent | backend | frontend)
# Works on : Linux, macOS, Windows Git Bash (uses taskkill /T there). PowerShell: stop-all.ps1.
# Used by : you, and start-all.sh -f (on Ctrl+C).
# =============================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # repository root
LOG_DIR="$ROOT/logs"                                    # one log per service
RUN_DIR="$ROOT/.run"                                    # pid files written by start-all.sh
OLD_PID_DIR="$LOG_DIR/.pids"                            # where older versions kept them
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) WINDOWS=1 ;; *) WINDOWS=0 ;; esac

SERVICES=("$@")
[ ${#SERVICES[@]} -eq 0 ] && SERVICES=(frontend backend agent)   # reverse of the start order

descendants() {   # every child, grandchild ... of a pid (Linux/macOS)
  local c
  for c in $(pgrep -P "$1" 2>/dev/null); do descendants "$c"; echo "$c"; done
}

stop_one() {
  local s="$1" pid tree i dir="$RUN_DIR"
  [ -f "$RUN_DIR/$s.pid" ] || dir="$OLD_PID_DIR"           # started by an older start-all.sh
  pid="$(cat "$dir/$s.pid" 2>/dev/null)"
  if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
    printf '  --  %-9s not running\n' "$s"; rm -f "$dir/$s.pid" "$dir/$s.winpid"; return
  fi
  if [ "$WINDOWS" = 1 ] && [ -f "$dir/$s.winpid" ]; then
    taskkill //F //T //PID "$(cat "$dir/$s.winpid")" >/dev/null 2>&1   # whole Windows process tree
  else
    tree="$(descendants "$pid") $pid"                     # children first, then the service
    kill -TERM -- "-$pid" 2>/dev/null                      # process group (started with setsid on Linux)
    kill -TERM $tree 2>/dev/null                           # and each process (macOS / no setsid)
    for (( i = 0; i < 20; i++ )); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
    kill -KILL $tree 2>/dev/null                           # anything still alive after 10 s
  fi
  mkdir -p "$LOG_DIR"                                      # logs/ may have been deleted: recreate it
  printf '===== %s %s stopped (stop-all.sh) =====\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$s" >> "$LOG_DIR/$s.log"
  rm -f "$dir/$s.pid" "$dir/$s.winpid" "$RUN_DIR/$s.out"
  printf '  ok  %-9s stopped (pid %s)\n' "$s" "$pid"
}

for s in "${SERVICES[@]}"; do
  case "$s" in agent|backend|frontend) stop_one "$s" ;; *) echo "unknown service '$s' (agent | backend | frontend)" >&2 ;; esac
done
