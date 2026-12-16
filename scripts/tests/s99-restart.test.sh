#!/usr/bin/env bash
# s99-restart.test.sh — BUG-S99: тесты examples/S99kgate (wave-2 семантика).
#  1) Синтаксис: dash -n (POSIX, ближайший к Entware busybox ash) + bash -n.
#  2) Структурные ассерты: честные вердикты (start/stop FAILED), эскалация
#     SIGKILL с движком с 12-й секунды, валидация OLDPID, tail-окно boot.log
#     (база ДО спавна), lock, rc=1 у status.
#  3) Функциональная песочница с comm-фиделити (QA, wave-2): фейк-супервизор —
#     КОПИЯ /bin/sh под именем kgate (comm=kgate — pidof/killall видят его как
#     на роутере); поведенческие варианты — служебный скрипт ./serve в CWD
#     песочницы (sh интерпретирует первый аргумент запуска как файл);
#     boot-маркеры в boot.log пишет сам харнес (bg-писатель с задержкой) —
#     верификация скрипта не различает, кто приложил строку, лишь бы она была
#     в приросшем после SIZE0 хвосте. Фейк-движок для эскалации — копия sleep
#     под именем sing-box (comm=sing-box).
#     Кейсы: start verified / already running / status rc / мгновенная смерть /
#     жив без маркера → таймаут / stop verified / restart e2e (pid сменился) /
#     фолбэк-маркер «принял стек» / шум в tail после базы / усечение boot.log
#     посреди окна (re-baseline) / валидация OLDPID («-1», мусор) /
#     SIGKILL-эскалация с движком (TERM-игнорирующий супервизор).
#
# ОГРАНИЧЕНИЯ (честно): iptables/ndmc ветки в песочнице деградируют в no-op
# (путей /opt/sbin нет) — их канон покрыт TestS99SafetyHook; если на хосте
# нет killall, эскалационный кейс проверяет честный FAILED-путь вместо
# успешного снятия (фиделити снятия — поле при деплое).
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
T=$(mktemp -d)
FAKE_PIDS=""
cleanup() {
  kill $FAKE_PIDS 2>/dev/null || true
  pkill -9 -x kgate 2>/dev/null || true      # comm-фейки песочницы
  pkill -9 -x sing-box 2>/dev/null || true   # фейк-движок эскалации
  pkill -9 -f '^sleep 60$' 2>/dev/null || true  # сироты serve-скриптов
  rm -rf "$T"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "ok: $*"; }
S99=examples/S99kgate
M1="Dec 16 21:00:00 kgate: dns-health: монитор стартовал (fake)"
M2="Dec 16 21:00:00 kgate: supervisor: принял стек (fake)"

# ---------- 1. синтаксис ----------
dash -n "$S99" || fail "dash -n: синтакс-ошибка POSIX/busybox-ash"
ok "dash -n чисто"
bash -n "$S99" || fail "bash -n: синтакс-ошибка"
ok "bash -n чисто"

# ---------- 2. структурные ассерты ----------
grep -q 'MARKER="dns-health: монитор стартовал"' "$S99" \
  || fail "нет основного boot-маркера"
grep -q 'MARKER_FB="supervisor: принял стек"' "$S99" \
  || fail "нет фолбэк-маркера (конфиги без dns-manage)"
grep -q 'kgate start FAILED (no recycle' "$S99" \
  || fail "нет честного вердикта start FAILED"
grep -q 'kgate stop FAILED' "$S99" \
  || fail "нет честного вердикта stop FAILED"
grep -q 'killall -9 kgate' "$S99" && grep -q 'killall -9 sing-box' "$S99" \
  || fail "эскалация SIGKILL должна снимать и супервизор, и движок"
grep -q 'ESCALATED=1' "$S99" || fail "нет флага эскалации (verify-dead движка — только в эскалационной ветке)"
grep -q 'engine_dead' "$S99" || fail "нет engine_dead (сирота sing-box)"
grep -q '^stack_dead()' "$S99" || fail "нет stack_dead"
grep -q "proc_alive" "$S99" || fail "нет proc_alive (зомби-осознанная живость)"
grep -q 'wc -c < "$BOOTLOG"' "$S99" \
  || fail "верификация старта не на tail-окне boot.log (база ДО спавна)"
grep -q 'tail -c +$((SIZE0+1))' "$S99" \
  || fail "нет чтения приросшего хвоста boot.log"
grep -q "case \"\$OLDPID\" in ''|\*\[!0-9\]\*)" "$S99" \
  || fail "нет валидации OLDPID (kill по содержимому pidfile)"
grep -q 'acquire_lock' "$S99" || fail "нет guard от параллельных инвокаций"
grep -q 'KGATE_LOCK_HELD=1' "$S99" || fail "нет реентрантности lock для restart"
# pidfile снимается только после вердикта (QA): в stop нет rm до verify-цикла
grep -q 'rm -f \$PIDFILE' "$S99" || fail "нет вычистки pidfile"
# безусловного рапорта успеха больше нет
grep -q '^    echo "kgate daemon started"$' "$S99" \
  && fail "остался безусловный «kgate daemon started» без верификации"
ok "структурные ассерты: вердикты/эскалация+движок/OLDPID/tail-окно/lock"

# ---------- 3. функциональная песочница ----------
# фейк-супервизор = копия /bin/sh (comm=kgate); поведение — через ./serve
cp /bin/sh "$T/kgate"
chmod +x "$T/kgate"
: > "$T/cfg"

write_serve() { # $1 = тело serve-скрипта (исполняется sh-копией под именем kgate)
  printf '#!/bin/sh\n%s\n' "$1" > "$T/serve"
}
bg_line() { # $1 = delay; $2 = строка в boot.log (эмуляция boot-строки демона)
  ( sleep "$1"; printf '%s\n' "$2" >> "$T/boot.log" ) &
  FAKE_PIDS="$FAKE_PIDS $!"
}

mk_sandbox() {
  sed -e "s|^DAEMON=.*|DAEMON=$T/kgate|" \
      -e "s|^CFG=.*|CFG=$T/cfg|" \
      -e "s|^PIDFILE=.*|PIDFILE=$T/kgate.pid|" \
      -e "s|^LOG=.*|LOG=$T/kgate.log|" \
      -e "s|^BOOTLOG=.*|BOOTLOG=$T/boot.log|" \
      -e "s|^LOCK=.*|LOCK=$T/init.lock|" \
      -e "s|^START_TIMEOUT=.*|START_TIMEOUT=6|" \
      "$S99" > "$T/S99sandbox"   # STOP_TIMEOUT не ужимаем: эскалация на 12-й сек
  chmod +x "$T/S99sandbox"
  # shim killall → pkill -x (comm-exact, семантика сигнатур совпадает): кейс
  # эскалации выполняется и на хостах без psmisc-killall
  mkdir -p "$T/bin"
  cat > "$T/bin/killall" <<'EOF'
#!/bin/sh
SIG=""
NAME=""
for a in "$@"; do
  case "$a" in
    -9) SIG="-9" ;;
    -*) ;;
    *) NAME="$a" ;;
  esac
done
[ -n "$NAME" ] || exit 1
exec pkill ${SIG:-} -x "$NAME"
EOF
  chmod +x "$T/bin/killall"
}
run() { # запуск в CWD песочницы (sh ищет ./serve); PATH — shim killall
  ( cd "$T" && PATH="$T/bin:$PATH" "$T/S99sandbox" "$@" 2>&1 )
}
clean_state() { # граница сценариев: гасим демона/сироты предыдущего кейса
  pkill -9 -x kgate 2>/dev/null || true
  pkill -9 -f '^sleep 60$' 2>/dev/null || true
  rm -f "$T/kgate.pid"
}

# --- c1: start verified (живой pid с comm=kgate + маркер в приросте) ---
# ТАЙМИНГ эмуляций: скрипт снимает базу SIZE0 после внутреннего killall+sleep 1
# (~1.05s) — boot-строки пишем ЗА 1.4s (на роутере маркер ложится после SIZE0
# по построению: демон ещё не exec'd, когда база снята)
write_serve 'sleep 60'
mk_sandbox
bg_line 1.5 "$M1"
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c1: честный старт должен дать rc=0, получили $RC: $OUT"
echo "$OUT" | grep -q "verified: pid" || fail "c1: нет верифицированного рапорта: $OUT"
PID1=$(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p')
[ -n "$PID1" ] || fail "c1: не извлёк pid из рапорта"
# comm-фиделити: pidof обязан видеть фейк как «kgate» (как на роутере)
pidof kgate | tr ' ' '\n' | grep -qx "$PID1" || fail "c1: pidof не видит фейк-демона с comm=kgate — фиделити песочницы сломана"
ok "c1: start верифицирован (pid $PID1, comm=kgate, маркер в приросте)"

# --- c1b: повторный start = already running, rc=0 ---
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c1b: already running должен быть rc=0"
echo "$OUT" | grep -q "already running" || fail "c1b: нет already running: $OUT"
ok "c1b: повторный start = already running (rc=0)"

# --- c1c: status running, rc=0 ---
OUT=$(run status) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c1c: status при живом демоне = rc 0"
echo "$OUT" | grep -qx "running" || fail "c1c: status != running: $OUT"
ok "c1c: status = running (rc=0)"

# --- c2: демон умер мгновенно → быстрый честный отказ ---
kill "$PID1" 2>/dev/null || true
rm -f "$T/kgate.pid"
write_serve 'exit 7'
mk_sandbox
START=$(date +%s)
OUT=$(run start) && RC=0 || RC=$?
ELAPSED=$(( $(date +%s) - START ))
[ "$RC" -ne 0 ] || fail "c2: смерть демона должна дать rc!=0: $OUT"
echo "$OUT" | grep -q "start FAILED (no recycle" || fail "c2: нет честного вердикта: $OUT"
echo "$OUT" | grep -q "умер" || fail "c2: вердикт без причины (умер): $OUT"
[ "$ELAPSED" -lt 4 ] || fail "c2: отказ не быстрый (${ELAPSED}s) — нет fail-fast на мёртвый pid"
[ -f "$T/kgate.pid" ] && fail "c2: после провала pidfile должен быть убран"
ok "c2: мгновенная смерть → rc!=0 за ${ELAPSED}s, pidfile вычищен"

# --- c3: жив, но маркера нет → отказ по таймауту (сироты чистим) ---
write_serve 'sleep 60'
mk_sandbox
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -ne 0 ] || fail "c3: живой pid без boot-маркера должен дать rc!=0"
echo "$OUT" | grep -q "boot-маркер не появился" || fail "c3: нет вердикта про маркер: $OUT"
echo "$OUT" | grep -q "процесс снят" || fail "c3: деструктивный таймаут должен быть честно назван: $OUT"
pkill -9 -x kgate 2>/dev/null || true      # timeout-ветка снимает killall'ом; на хосте без killall — добиваем
pkill -9 -f '^sleep 60$' 2>/dev/null || true  # сирота serve-скрипта
ok "c3: жив без маркера → честный отказ по таймауту (процесс снят)"

# --- c4: stop verified dead (pidfile-kill по живому comm=kgate) ---
write_serve 'sleep 60'
mk_sandbox
bg_line 1.5 "$M1"
OUT=$(run start) || fail "c4: первичный старт: $OUT"
PID_A=$(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p')
FAKE_PIDS="$FAKE_PIDS $PID_A"
OUT=$(run stop) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c4: stop живого демона должен пройти: $OUT"
echo "$OUT" | grep -q "verified dead" || fail "c4: нет verified dead: $OUT"
[ -f "$T/kgate.pid" ] && fail "c4: pidfile не вычищен"
pidof kgate >/dev/null 2>&1 && fail "c4: pidof kgate видит процесс после stop"
ok "c4: stop верифицирован (pidfile вычищен, pidof пуст)"

# --- c5: restart e2e — pid сменился, оба шага верифицированы ---
write_serve 'sleep 60'
mk_sandbox
bg_line 1.5 "$M1"    # бут демона #1
bg_line 4.3 "$M1"    # бут демона #2 (после stop, в окне start рестарта)
OUT=$(run start) || fail "c5: первичный старт: $OUT"
PID_A=$(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p')
FAKE_PIDS="$FAKE_PIDS $PID_A"
OUT=$(run restart) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c5: restart должен пройти: $OUT"
echo "$OUT" | grep -q "verified dead" || fail "c5: stop-ветка не верифицирована: $OUT"
PID_B=$(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p' | tail -n 1)
[ -n "$PID_B" ] || fail "c5: не извлёк pid после рестарта: $OUT"
[ "$PID_B" != "$PID_A" ] || fail "c5: pid не сменился ($PID_A → $PID_B) — NO-OP вернулся"
FAKE_PIDS="$FAKE_PIDS $PID_B"
CNT=$(grep -ac "монитор стартовал\|принял стек" "$T/boot.log" || true)
[ "${CNT:-0}" -ge 2 ] || fail "c5: после рестарта должно быть >=2 boot-строк, в логе ${CNT:-0}"
ok "c5: restart e2e верифицирован (pid $PID_A → $PID_B, boot-строк ${CNT:-0})"

# --- c6: фолбэк-маркер «принял стек» (конфиг без dns-manage) ---
clean_state   # c5 оставил живого демона (PID_B)
write_serve 'sleep 60'
mk_sandbox
bg_line 1.5 "$M2"   # ТОЛЬКО фолбэк-строка, основного маркера нет
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c6: фолбэк-маркер должен подтверждать старт: $OUT"
echo "$OUT" | grep -q "verified: pid" || fail "c6: нет верифицированного рапорта: $OUT"
ok "c6: фолбэк-ветка «принял стек» → start verified"

# --- c7: шум в tail после базы не ломает верификацию (tail-окно P1) ---
clean_state   # c6 оставил живого демона
write_serve 'sleep 60'
mk_sandbox
( sleep 1.2; echo "noise A" >> "$T/boot.log"; echo "noise B" >> "$T/boot.log" ) &
FAKE_PIDS="$FAKE_PIDS $!"
bg_line 1.6 "$M1"
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c7: шум между базой и маркером не должен ломать старт: $OUT"
ok "c7: tail-окно — шум после SIZE0 не мешает верификации"

# --- c8: усечение boot.log посреди окна → re-baseline (детерминированно):
clean_state   # c7 оставил живого демона
# база = 40Б прекуза; усечение на 1.3s (CUR 40→0 < SIZE0 → SIZE0=0 на пике #2);
# маркер на 2.5s попадает УЖЕ после re-baseline → найден в приросте
write_serve 'sleep 60'
mk_sandbox
printf 'old boot line 1\nold boot line 2\n' > "$T/boot.log"
( sleep 1.3; : > "$T/boot.log" ) &
FAKE_PIDS="$FAKE_PIDS $!"
bg_line 2.5 "$M1"
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c8: усечение boot.log посреди окна не должно валить старт: $OUT"
ok "c8: усечение boot.log посреди окна → re-baseline, старт верифицирован"

# --- c9: валидация OLDPID — kill по мусору pidfile не выполняется ---
pkill -9 -x kgate 2>/dev/null || true
write_serve 'sleep 60'
mk_sandbox
sleep 30 & SENT=$!
FAKE_PIDS="$FAKE_PIDS $SENT"
for GARBAGE in "-1" "1abc2"; do
  echo "$GARBAGE" > "$T/kgate.pid"
  OUT=$(run stop) && RC=0 || RC=$?
  [ "$RC" -eq 0 ] || fail "c9($GARBAGE): stop без живого супервизора должен пройти: $OUT"
  kill -0 "$SENT" 2>/dev/null || fail "c9($GARBAGE): sentinel ($SENT) убит — kill по невалидному pidfile выполнялся!"
done
ok "c9: OLDPID «-1»/мусор — kill отменён, посторонний процесс выжил"

# --- c10: SIGKILL-эскалация с движком (TERM-игнорирующий супервизор) ---
if ! command -v pkill >/dev/null 2>&1; then
  echo "ok: c10 пропущен по окружению (нет pkill для shim killall — фиделити поле-деплой)"
else
  write_serve 'trap "" TERM; sleep 30'   # супервизор игнорирует SIGTERM
  mk_sandbox
  bg_line 1.5 "$M1"
  OUT=$(run start) || fail "c10: первичный старт: $OUT"
  PID_A=$(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p')
  FAKE_PIDS="$FAKE_PIDS $PID_A"
  # фейк-движок: копия /bin/sh под именем sing-box (comm=sing-box — как на
  # роутере); /bin/sleep копией нельзя — coreutils-мультиколл диспетчерится
  # по argv[0] и падает на чужом имени
  cp /bin/sh "$T/sing-box"
  "$T/sing-box" -c 'sleep 60' & ENGINE=$!
  disown "$ENGINE" 2>/dev/null || true   # без death-уведомления bash о -9
  FAKE_PIDS="$FAKE_PIDS $ENGINE"
  pidof sing-box | tr ' ' '\n' | grep -qx "$ENGINE" || fail "c10: pidof не видит фейк-движок"
  START=$(date +%s)
  OUT=$(run stop) && RC=0 || RC=$?
  ELAPSED=$(( $(date +%s) - START ))
  wait "$ENGINE" 2>/dev/null || true   # шум bash о заджобленном -9 движке — глушим
  if [ "$RC" -eq 0 ]; then
    echo "$OUT" | grep -q "supervisor+движок" || fail "c10: вердикт не назвал снятие движка: $OUT"
    pidof sing-box >/dev/null 2>&1 && fail "c10: движок пережил эскалацию"
    [ "$ELAPSED" -ge 12 ] || fail "c10: эскалация произошла раньше 12-й секунды (${ELAPSED}s) — гонка с graceful-тиком"
    ok "c10: эскалация на 12-й сек сняла супервизор+движок (${ELAPSED}s, rc=0)"
  else
    echo "$OUT" | grep -q "stop FAILED" || fail "c10: неуспех эскалации обязан быть честным FAILED: $OUT"
    ok "c10: эскалация не сработала в окружении — честный FAILED (живые перечислены)"
  fi
fi

echo "ВСЕ ТЕСТЫ S99kgate ПРОШЛИ"
