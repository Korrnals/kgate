#!/usr/bin/env bash
# s99-restart.test.sh — BUG-S99: тесты examples/S99kgate (wave-4 семантика).
#  1) Синтаксис: dash -n (POSIX, ближайший к Entware busybox ash) + bash -n.
#  2) Структурные ассерты: честные вердикты (start/stop FAILED), эскалация
#     SIGKILL с движком с 12-й секунды, валидация OLDPID (comm), tail-окно
#     boot.log (база ДО спавна), кап 8MB, lock (pid+starttime+boot_id),
#     rc=1 у status.
#  3) Функциональная песочница с comm-фиделити (QA, wave-2): фейк-супервизор —
#     КОПИЯ /bin/sh под именем kgate (comm=kgate — pidof/killall видят его как
#     на роутере); поведенческие варианты — служебный скрипт ./serve в CWD
#     песочницы (sh интерпретирует первый аргумент запуска как файл);
#     boot-маркеры в boot.log пишет САМ serve-скрипт фейк-демона (каузально:
#     каждый exec кладёт свою строку в своё окно верификации); харнес-писатель
#     (bg_line) — только для ПОСТОРОННИХ воздействий (шум, усечение).
#     Фейк-движок для эскалации — копия /bin/sh под именем sing-box
#     (comm=sing-box; cp sleep нельзя — coreutils-мультиколл по argv[0]).
#     Кейсы: start verified / already running / status rc / мгновенная смерть /
#     жив без маркера → таймаут / stop verified / restart e2e (pid сменился) /
#     фолбэк-маркер «принял стек» / шум в tail после базы / усечение boot.log
#     посреди окна (re-baseline) / кап boot.log 8MB / валидация OLDPID
#     («-1», мусор) / comm-гвард (живой чужой pid) / SIGKILL-эскалация
#     с движком (TERM-игнорирующий супервизор) / s1 стеклянный lock /
#     s2 переиспользованный живой pid (другой starttime) / s3 живой держатель
#     (совпал pid+starttime) → refused.
#
# ОГРАНИЧЕНИЯ (честно): iptables/ndmc ветки в песочнице деградируют в no-op
# (путей /opt/sbin нет) — их канон покрыт TestS99SafetyHook.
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
grep -q '"\$0" stop --inner' "$S99" && grep -q '"\$0" start --inner' "$S99" \
  || fail "нет реентрантности lock для restart (--inner, не env)"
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

# boot-маркеры пишут САМИ serve-скрипты (каскад wave-3 Quality P3-1 + QA P3-1:
# причинность — строка появляется изнутри бута фейк-демона, а не абсолютной
# осью харнеса; каждый exec демона сам кладёт свой маркер в своё окно).
# bg_line остаётся только для ПОСТОРОННИХ писателей (шум, усечение).
write_serve() { # $1 = маркер-строка; $2 = задержка маркера после exec (сек)
  printf '#!/bin/sh\nsleep %s\necho "%s" >> "%s"\nsleep 60\n' "${2:-0.5}" "$1" "$T/boot.log" > "$T/serve"
}
write_serve_plain() { # $1 = тело без маркера (die/no-marker сценарии)
  printf '#!/bin/sh\n%s\n' "$1" > "$T/serve"
}
write_serve_hang() { # $1 = маркер; $2 = задержка; TERM-игнор (эскалация c10)
  printf '#!/bin/sh\ntrap "" TERM\nsleep %s\necho "%s" >> "%s"\nsleep 60\n' "${2:-0.5}" "$1" "$T/boot.log" > "$T/serve"
}
bg_line() { # $1 = delay; $2 = строка в boot.log (ПОСТОРОННИЙ писатель: шум)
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
# ТАЙМИНГ: маркер пишется serve-скриптом через +0.5s ПОСЛЕ exec демона
# (~1.55s абс.) — база SIZE0 снимается раньше (~1.05s), на роутере то же
# по построению (демон ещё не exec'd, когда снята база)
write_serve "$M1"
mk_sandbox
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
write_serve_plain 'exit 7'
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
write_serve_plain 'sleep 60'
mk_sandbox
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -ne 0 ] || fail "c3: живой pid без boot-маркера должен дать rc!=0"
echo "$OUT" | grep -q "boot-маркер не появился" || fail "c3: нет вердикта про маркер: $OUT"
echo "$OUT" | grep -q "процесс снят" || fail "c3: деструктивный таймаут должен быть честно назван: $OUT"
pkill -9 -x kgate 2>/dev/null || true      # timeout-ветка снимает killall'ом; на хосте без killall — добиваем
pkill -9 -f '^sleep 60$' 2>/dev/null || true  # сирота serve-скрипта
ok "c3: жив без маркера → честный отказ по таймауту (процесс снят)"

# --- c4: stop verified dead (pidfile-kill по живому comm=kgate) ---
write_serve "$M1"
mk_sandbox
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
# каждый exec демона кладёт СВОЙ маркер (каузальность из serve-скрипта)
write_serve "$M1"
mk_sandbox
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
write_serve "$M2"   # ТОЛЬКО фолбэк-строка, основного маркера нет
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c6: фолбэк-маркер должен подтверждать старт: $OUT"
echo "$OUT" | grep -q "verified: pid" || fail "c6: нет верифицированного рапорта: $OUT"
ok "c6: фолбэк-ветка «принял стек» → start verified"

# --- c7: шум в tail после базы не ломает верификацию (tail-окно P1) ---
clean_state   # c6 оставил живого демона
write_serve "$M1"
mk_sandbox
bg_line 1.2 "noise A"
bg_line 1.2 "noise B"
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c7: шум между базой и маркером не должен ломать старт: $OUT"
ok "c7: tail-окно — шум после SIZE0 не мешает верификации"

# --- c8: усечение boot.log посреди окна → re-baseline (детерминированно):
clean_state   # c7 оставил живого демона
# база = 40Б прекуза; усечение на 1.2s видится пиком #2 (2.05s: CUR 0<SIZE0 →
# SIZE0=0); маркер serve-скрипта УМЫШЛЕННО поздний (+1.5s после exec ≈ 2.55s)
# — попадает УЖЕ после re-baseline → найден в приросте
write_serve "$M1" 1.5
mk_sandbox
printf 'old boot line 1\nold boot line 2\n' > "$T/boot.log"
( sleep 1.2; : > "$T/boot.log" ) &
FAKE_PIDS="$FAKE_PIDS $!"
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c8: усечение boot.log посреди окна не должно валить старт: $OUT"
ok "c8: усечение boot.log посреди окна → re-baseline, старт верифицирован"

# --- c8b: кап boot.log (>8MB, каскад wave-3 QA P2-1) — стрим до хвоста 8MB
# до снятия SIZE0, старт верифицируется по приросту; «30s» не ломается
# полными чтениями на больших логах
clean_state   # c8 оставил живого демона
write_serve "$M1"
mk_sandbox
head -c 9437184 /dev/zero | tr '\0' 'x' > "$T/boot.log"   # 9MB мусора
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c8b: старт с >8MB boot.log должен пройти: $OUT"
CSZ=$(wc -c < "$T/boot.log")
[ "$((CSZ + 0))" -le 8388700 ] || fail "c8b: boot.log не подрезан капом ($CSZ байт)"
ok "c8b: кап boot.log — 9MB → хвост 8MB (${CSZ} байт), старт верифицирован"

# --- c9: валидация OLDPID — kill по мусорному/чужому pidfile не выполняется ---
pkill -9 -x kgate 2>/dev/null || true
write_serve_plain 'sleep 60'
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

# --- c9b: comm-валидация (каскад wave-3 QA P2-2): ЖИВОЙ ЧУЖОЙ процесс в
# pidfile (пост-ребут переиспользование) — его настоящий pid, proc_alive его
# пропустил бы; comm ≠ kgate → сигнал не доставляется, sentinel выживает
echo "$SENT" > "$T/kgate.pid"
OUT=$(run stop) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c9b: stop должен пройти (живых kgate нет): $OUT"
kill -0 "$SENT" 2>/dev/null || fail "c9b: sentinel ($SENT) получил SIGTERM — comm-валидация OLDPID не сработала"
ok "c9b: живой чужой pid в pidfile — comm-гвард, sentinel выжил"

# --- c10: SIGKILL-эскалация с движком (TERM-игнорирующий супервизор) ---
if ! command -v pkill >/dev/null 2>&1; then
  echo "ok: c10 пропущен по окружению (нет pkill для shim killall — фиделити поле-деплой)"
else
  write_serve_hang "$M1"   # супервизор игнорирует SIGTERM, маркер — изнутри бута
  mk_sandbox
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
    [ -f "$T/kgate.pid" ] || fail "c10: FAILED должен СОХРАНИТЬ pidfile (rm только после вердикта — живой процесс без pidfile = status врёт)"
    ok "c10: эскалация не сработала в окружении — честный FAILED, pidfile сохранён (живые перечислены)"
  fi
fi

# --- s1-s3: lock steal/hold — идентичность держателя (каскад wave-4 P1/P3-1).
# starttime_of-копия для подготовки фикстур (та же семантика, что в скрипте).
hstarttime_of() { sed -n 's/^[0-9]* (.*) //p' "/proc/$1/stat" 2>/dev/null | awk '{print $20}'; }
write_serve "$M1"
mk_sandbox

# --- s1: стеклянный lock (мёртвый pid) → start обязан пройти, вскрыв атомарно;
# .broken-обломок подчищен, новый lock живой
sleep 30 & DPID=$!
DST=$(hstarttime_of "$DPID")       # настоящий starttime ДО смерти
kill -9 "$DPID" 2>/dev/null || true
wait "$DPID" 2>/dev/null || true   # pid гарантированно мёртв
echo "$DPID $DST" > "$T/init.lock"
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "s1: стеклянный lock должен вскрываться (rc=$RC): $OUT"
[ -z "$(ls "$T"/init.lock.*.broken 2>/dev/null)" ] || fail "s1: .broken-обломок не подчищен"
[ -f "$T/init.lock" ] && fail "s1: lock должен быть освобождён trap'ом при выходе (held только на время инвокации)"
ok "s1: стеклянный lock вскрыт атомарно, обломки подчищены, start rc=0"
run stop >/dev/null 2>&1 || true   # гасим демона, lock освобождается trap'ом
clean_state

# --- s2: переиспользованный ЖИВОЙ чужой pid с ДРУГИМ starttime в lock →
# start проходит (identity-гвард: живость совпадает, идентичность — нет),
# чужой процесс выживает
sleep 30 & SENT=$!
FAKE_PIDS="$FAKE_PIDS $SENT"
echo "$SENT 424242" > "$T/init.lock"   # starttime нарочно чужой
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "s2: переиспользованный pid с чужим starttime должен вскрываться: $OUT"
kill -0 "$SENT" 2>/dev/null || fail "s2: чужой процесс ($SENT) убит — starttime-гвард не сработал"
ok "s2: живой чужой pid (другой starttime) — lock вскрыт, чужой процесс выжил"
run stop >/dev/null 2>&1 || true
clean_state

# --- s3: ЖИВОЙ держатель с совпавшими pid+starttime → refused rc=1 ---
sleep 30 & HOLD=$!
FAKE_PIDS="$FAKE_PIDS $HOLD"
HST=$(hstarttime_of "$HOLD")
echo "$HOLD $HST" > "$T/init.lock"
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -ne 0 ] || fail "s3: живой держатель lock обязан давать rc!=0: $OUT"
echo "$OUT" | grep -q "параллельная инвокация" || fail "s3: нет вердикта параллельной инвокации: $OUT"
kill -0 "$HOLD" 2>/dev/null || fail "s3: держатель ($HOLD) убит — refusal не должен трогать чужие процессы"
[ -f "$T/init.lock" ] || fail "s3: отказ не должен вскрывать валидный lock"
ok "s3: живой держатель (pid+starttime совпали) → refused rc=1, lock не тронут"

echo "ВСЕ ТЕСТЫ S99kgate ПРОШЛИ"
