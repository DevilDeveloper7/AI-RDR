#!/bin/sh
# Safe end-to-end demo: run inside the airdr-target container.
#   docker compose exec airdr-target /opt/airdr-test/attack_demo.sh
#
# One process behaves like ransomware: it touches the honeyfile decoys, then
# "encrypts" files in its own scratch directory: creates them, overwrites them
# with random data and renames them to .locked (at 20 files per second, so
# about three minutes if left alone). Nothing outside the
# scratch directory is changed; decoys are restored by the script.
#
# Expected: Falco -> Kafka -> Faust flags the process when its 30 s window
# closes, ARM runs PB-FAST-CONTAIN over SSH and the process is FROZEN
# (SIGSTOP) long before it finishes. A frozen process is held for an
# analyst: release it from the dashboard (Response Actions -> Undo) or kill it.
set -u
SCRIPT=/opt/airdr-test/mock_ransomware_behavior.py
python3 "$SCRIPT" --target-dir /srv --cleanup >/dev/null 2>&1 || true
echo "[demo] starting mock ransomware..."
START=$(date +%s)
python3 -u "$SCRIPT" --target-dir /srv \
    --honeyfiles /opt/airdr-test/honeyfile_registry.json \
    --simulate-mass-encryption --file-count 1200 --files-per-second 20 >/tmp/attack_demo.log 2>&1 &
PID=$!
echo "[demo] mock ransomware running as pid $PID"
while kill -0 "$PID" 2>/dev/null; do
  # Read the process state with shell builtins only (no ps/grep per loop),
  # so the monitor itself adds as little activity as possible.
  STATE=""
  read -r STATLINE < "/proc/$PID/stat" 2>/dev/null && STATE=${STATLINE##*) } && STATE=${STATE%% *}
  case "$STATE" in
    T*) DONE=$(grep -c file_high_entropy_write /tmp/attack_demo.log 2>/dev/null); DONE=${DONE:-0}
        echo "[demo] CONTAINED: pid $PID was FROZEN by ARM after $(( $(date +%s) - START ))s ($DONE of 1200 files overwritten with random data)"
        echo "[demo] it stays frozen for the analyst: release it on the dashboard"
        echo "[demo] (Response Actions -> Undo) or kill it: kill -9 $PID"
        exit 0 ;;
  esac
  sleep 2
done
wait "$PID"; RC=$?
ELAPSED=$(( $(date +%s) - START ))
DONE=$(grep -c file_high_entropy_write /tmp/attack_demo.log 2>/dev/null); DONE=${DONE:-0}
if [ "$RC" -eq 137 ] || [ "$RC" -eq 143 ]; then
  echo "[demo] CONTAINED: pid $PID was killed by ARM after ${ELAPSED}s ($DONE of 1200 files overwritten with random data)"
else
  echo "[demo] NOT contained: finished on its own after ${ELAPSED}s (exit $RC, $DONE files overwritten)"
fi
python3 "$SCRIPT" --target-dir /srv --cleanup >/dev/null 2>&1 || true
