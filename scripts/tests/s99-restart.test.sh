#!/usr/bin/env bash
# s99-restart.test.sh — BUG-S99 hotfix: тесты examples/S99kgate.
#  1) Синтаксис: dash -n (POSIX, ближайший к Entware busybox ash) + bash -n.
#  2) Структурные ассерты: честные вердикты (start/stop FAILED), эскалация
#     killall -9, boot-маркер «dns-health: монитор стартовал», restart
#     пробрасывает провалы шагов.
#  3) Функциональная песочница: копия скрипта с переписанными путями
#     (DAEMON/PIDFILE/LOG/BOOTLOG) и укороченными таймаутами; фейк-демоны:
#     честный бут (маркер + sleep), мгновенная смерть, живой без маркера.
#     Сценарии: start verified / start FAILED (2 моды) / stop verified /
#     restart e2e (pid сменился) / status / already running.
#
# ОГРАНИЧЕНИЕ (честно): в песочнице dev-box pidof «kgate» всегда пуст
# (fake-демон — sh/sleep, не бинарь с comm=kgate), поэтому stack_dead-ветка
# stop-верификации в песочнице вырождена — её фиделити проверяется полем
# (деплой v1.15.1) и структурными ассертами п.2. proc_alive/маркер/таймауты
# и rc-семантика проверяются функционально.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
T=$(mktemp -d)
FAKE_PIDS=""
trap 'kill $FAKE_PIDS 2>/dev/null || true; rm -rf "$T"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "ok: $*"; }
S99=examples/S99kgate

# ---------- 1. синтаксис ----------
dash -n "$S99" || fail "dash -n: синтакс-ошибка POSIX/busybox-ash"
ok "dash -n чисто"
bash -n "$S99" || fail "bash -n: синтакс-ошибка"
ok "bash -n чисто"

# ---------- 2. структурные ассерты ----------
grep -q 'MARKER="dns-health: монитор стартовал"' "$S99" \
  || fail "нет константы boot-маркера (canon поля: маркер обязателен)"
grep -q 'MARKER_FB="supervisor: принял стек"' "$S99" \
  || fail "нет фолбэк-маркера (конфиги без dns-manage не дают «монитор стартовал»)"
grep -q 'kgate start FAILED (no recycle' "$S99" \
  || fail "нет честного вердикта start FAILED"
grep -q 'kgate stop FAILED' "$S99" \
  || fail "нет честного вердикта stop FAILED"
grep -q 'killall -9 kgate' "$S99" \
  || fail "нет эскалации SIGKILL в stop-верификации"
grep -q '^stack_dead()' "$S99" \
  || fail "нет stack_dead (verify-dead)"
grep -q "proc_alive" "$S99" || fail "нет proc_alive (зомби-осознанная живость)"
grep -q 'grep -ac "$1"' "$S99" && grep -q '^boot_marker_grew()' "$S99" \
  || fail "верификация старта не сверяет счётчик boot-строк (свежесть маркера)"
# restart пробрасывает провалы (rc!=0 поверх живого демона недопустим)
grep -q '"\$0" stop ||' "$S99" && grep -q '"\$0" start ||' "$S99" \
  || fail "restart не пробрасывает провал шага"
# безусловного рапорта успеха больше нет
grep -q '^    echo "kgate daemon started"$' "$S99" \
  && fail "остался безусловный «kgate daemon started» без верификации"
ok "структурные ассерты: вердикты/эскалация/маркер/probe-pass"

# ---------- 3. функциональная песочница ----------
# переписываем пути и таймауты детерминированным sed (строки X=... однострочные)
mk_sandbox() { # $1 = DAEMON-путь
  sed -e "s|^DAEMON=.*|DAEMON=$1|" \
      -e "s|^CFG=.*|CFG=$T/cfg|" \
      -e "s|^PIDFILE=.*|PIDFILE=$T/kgate.pid|" \
      -e "s|^LOG=.*|LOG=$T/kgate.log|" \
      -e "s|^BOOTLOG=.*|BOOTLOG=$T/boot.log|" \
      -e "s|^START_TIMEOUT=.*|START_TIMEOUT=4|" \
      -e "s|^STOP_TIMEOUT=.*|STOP_TIMEOUT=6|" \
      "$S99" > "$T/S99sandbox"
  chmod +x "$T/S99sandbox"
}

# честный бут: маркер через 0.5с (после exec-оптимизации pid сохраняется)
gen_daemon_ok() {
  cat > "$T/daemon-ok" <<EOF
#!/bin/sh
(sleep 0.5; echo "Dec 16 21:00:00 kgate: dns-health: монитор стартовал (fake)" >> "$T/kgate.log") &
exec sleep 60
EOF
  chmod +x "$T/daemon-ok"
}
# мгновенная смерть
cat > "$T/daemon-die" <<'EOF'
#!/bin/sh
exit 7
EOF
chmod +x "$T/daemon-die"
# жив, но маркера нет
cat > "$T/daemon-nomarker" <<'EOF'
#!/bin/sh
exec sleep 60
EOF
chmod +x "$T/daemon-nomarker"
: > "$T/cfg"

# --- c1: start verified (маркер +1, живой pid) ---
gen_daemon_ok
mk_sandbox "$T/daemon-ok"
OUT=$("$T/S99sandbox" start 2>&1) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c1: честный старт должен дать rc=0, получили $RC: $OUT"
echo "$OUT" | grep -q "verified: pid" || fail "c1: нет верифицированного рапорта: $OUT"
PID1=$(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p')
[ -n "$PID1" ] || fail "c1: не извлёк pid из рапорта"
FAKE_PIDS="$FAKE_PIDS $PID1"
CNT=$(grep -ac "монитор стартовал" "$T/kgate.log")
[ "$CNT" -ge 1 ] || fail "c1: маркер не в логе"
ok "c1: start верифицирован (pid $PID1, маркер +1)"

# --- c1b: повторный start = already running, rc=0 (идемпотентность) ---
OUT=$("$T/S99sandbox" start 2>&1) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c1b: already running должен быть rc=0"
echo "$OUT" | grep -q "already running" || fail "c1b: нет already running: $OUT"
ok "c1b: повторный start = already running (rc=0)"

# --- c1c: status running ---
"$T/S99sandbox" status | grep -q "^running$" || fail "c1c: status != running"
ok "c1c: status = running"

# --- c2: демоn умер мгновенно → быстрый честный отказ ---
kill "$PID1" 2>/dev/null || true   # песочница общая: гасим демона из c1
rm -f "$T/kgate.pid"
mk_sandbox "$T/daemon-die"
START=$(date +%s)
OUT=$("$T/S99sandbox" start 2>&1) && RC=0 || RC=$?
ELAPSED=$(( $(date +%s) - START ))
[ "$RC" -ne 0 ] || fail "c2: смерть демона должна дать rc!=0: $OUT"
echo "$OUT" | grep -q "start FAILED (no recycle" || fail "c2: нет честного вердикта: $OUT"
echo "$OUT" | grep -q "умер" || fail "c2: вердикт без причины (умер): $OUT"
[ "$ELAPSED" -lt 3 ] || fail "c2: отказ не быстрый (${ELAPSED}s) — нет fail-fast на мёртвый pid"
[ -f "$T/kgate.pid" ] && fail "c2: после провала pidfile должен быть убран"
ok "c2: мгновенная смерть → rc!=0 за ${ELAPSED}s, pidfile вычищен"

# --- c3: жив, но маркера нет → отказ по таймауту ---
mk_sandbox "$T/daemon-nomarker"
OUT=$("$T/S99sandbox" start 2>&1) && RC=0 || RC=$?
[ "$RC" -ne 0 ] || fail "c3: живой pid без boot-маркера должен дать rc!=0"
echo "$OUT" | grep -q "boot-маркер не появился" || fail "c3: нет вердикта про маркер: $OUT"
ok "c3: жив без маркера → честный отказ по таймауту"

# --- c4: stop verified dead (pidfile-kill + вычищенный pidfile) ---
gen_daemon_ok
mk_sandbox "$T/daemon-ok"
"$T/daemon-ok" & FAKE_PIDS="$FAKE_PIDS $!"; PIDX=$!
echo "$PIDX" > "$T/kgate.pid"
OUT=$("$T/S99sandbox" stop 2>&1) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c4: stop живого демона должен пройти: $OUT"
echo "$OUT" | grep -q "verified dead" || fail "c4: нет verified dead: $OUT"
[ -f "$T/kgate.pid" ] && fail "c4: pidfile не вычищен"
kill -0 "$PIDX" 2>/dev/null && fail "c4: процесс пережил stop"
ok "c4: stop верифицирован (pidfile вычищен, процесс мёртв)"

# --- c5: restart e2e — pid сменился, оба шага верифицированы ---
gen_daemon_ok
mk_sandbox "$T/daemon-ok"
OUT=$("$T/S99sandbox" start 2>&1) || fail "c5: первичный старт: $OUT"
PID_A=$(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p')
FAKE_PIDS="$FAKE_PIDS $PID_A"
OUT=$("$T/S99sandbox" restart 2>&1) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c5: restart должен пройти: $OUT"
echo "$OUT" | grep -q "verified dead" || fail "c5: stop-ветка не верифицирована: $OUT"
PID_B=$(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p' | tail -n 1)
[ -n "$PID_B" ] || fail "c5: не извлёк pid после рестарта: $OUT"
[ "$PID_B" != "$PID_A" ] || fail "c5: pid не сменился ($PID_A → $PID_B) — NO-OP вернулся"
FAKE_PIDS="$FAKE_PIDS $PID_B"
CNT=$(grep -ac "монитор стартовал" "$T/kgate.log")
[ "$CNT" -ge 2 ] || fail "c5: после рестарта должно быть >=2 маркеров, в логе $CNT"
ok "c5: restart e2e верифицирован (pid $PID_A → $PID_B, маркеров $CNT)"

echo "ВСЕ ТЕСТЫ S99kgate ПРОШЛИ"
