#!/bin/sh
# Safe end-to-end demo: run inside the airdr-target container.
#   docker compose exec airdr-target /opt/airdr-test/attack_demo.sh
#
# One process behaves like ransomware: it touches the honeyfile decoys, then
# "encrypts" 1200 synthetic files in its own scratch directory, 20 per second:
# for each one it writes a random-data .locked copy and deletes the original.
# Nothing outside the scratch directory is changed; decoys are restored.
#
# Expected: the fast local watcher in this container sees the burst in
# Falco's event stream and FREEZES the process (SIGSTOP) within seconds,
# then reports it to ARM (PB-FAST-FREEZE, pending corroboration). The ML
# path (Falco -> Kafka -> Faust -> model v5) then scores the same process;
# when it agrees, ARM confirms the freeze and kills the process over SSH.
# Without corroboration the process stays frozen for an analyst to release
# (dashboard: Response Actions -> Undo) or kill.
#
# Like real malware, the demo runs from a dropped binary (a copy of the
# Python interpreter at /var/tmp/.cache/encryptor). The fast local watcher
# never freezes programs installed under /usr/bin, /bin, /usr/lib, ... so
# that it can't stop a system service. Pass --system-python to run from
# /usr/bin/python3 instead: then only the ML path contains it.
set -u
SCRIPT=/opt/airdr-test/mock_ransomware_behavior.py
PY=/var/tmp/.cache/encryptor
if [ "${1:-}" = "--system-python" ]; then
  PY=/usr/bin/python3
else
  mkdir -p /var/tmp/.cache && rm -f "$PY" && cp /usr/bin/python3 "$PY"
fi
python3 "$SCRIPT" --target-dir /srv --cleanup >/dev/null 2>&1 || true
echo "[demo] starting mock ransomware..."
START=$(date +%s)
"$PY" -u "$SCRIPT" --target-dir /srv \
    --honeyfiles /opt/airdr-test/honeyfile_registry.json \
    --simulate-mass-encryption --encryption-style copy-delete \
    --file-count 1200 --files-per-second 20 >/tmp/attack_demo.log 2>&1 &
PID=$!
echo "[demo] mock ransomware running as pid $PID"
while kill -0 "$PID" 2>/dev/null; do
  # Read the process state with shell builtins only (no ps/grep per loop),
  # so the monitor itself adds as little activity as possible.
  STATE=""
  read -r STATLINE < "/proc/$PID/stat" 2>/dev/null && STATE=${STATLINE##*) } && STATE=${STATE%% *}
  case "$STATE" in
    T*) DONE=$(grep -c file_encrypted_copy_delete /tmp/attack_demo.log 2>/dev/null); DONE=${DONE:-0}
        echo "[demo] CONTAINED: pid $PID was FROZEN after $(( $(date +%s) - START ))s ($DONE of 1200 files 'encrypted')"
        if [ "$PY" = /usr/bin/python3 ]; then
          echo "[demo] frozen by ARM over SSH on the ML verdict (the fast watcher ignores /usr/bin)."
          echo "[demo] It stays frozen for the analyst: release it on the dashboard"
          echo "[demo] (Response Actions -> Undo) or kill it: kill -9 $PID"
          exit 0
        fi
        echo "[demo] waiting up to 90 s for the ML pipeline to corroborate..."
        i=0
        while [ $i -lt 180 ] && kill -0 "$PID" 2>/dev/null; do sleep 0.5; i=$((i + 1)); done
        if kill -0 "$PID" 2>/dev/null; then
          echo "[demo] not corroborated yet: pid $PID stays frozen for the analyst."
          echo "[demo] Release it on the dashboard (Response Actions -> Undo) or kill it: kill -9 $PID"
        else
          echo "[demo] CONFIRMED: ARM corroborated the freeze with the ML verdict and killed pid $PID after $(( $(date +%s) - START ))s"
        fi
        rm -f "$PY" 2>/dev/null
        exit 0 ;;
  esac
  sleep 0.5
done
wait "$PID"; RC=$?
ELAPSED=$(( $(date +%s) - START ))
DONE=$(grep -c file_encrypted_copy_delete /tmp/attack_demo.log 2>/dev/null); DONE=${DONE:-0}
if [ "$RC" -eq 137 ] || [ "$RC" -eq 143 ]; then
  echo "[demo] CONTAINED: pid $PID was killed by ARM after ${ELAPSED}s ($DONE of 1200 files 'encrypted')"
else
  echo "[demo] NOT contained: finished on its own after ${ELAPSED}s (exit $RC, $DONE files 'encrypted')"
fi
python3 "$SCRIPT" --target-dir /srv --cleanup >/dev/null 2>&1 || true
[ "$PY" = /usr/bin/python3 ] || rm -f "$PY"
