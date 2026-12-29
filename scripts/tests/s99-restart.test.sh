#!/usr/bin/env bash
# s99-restart.test.sh — BUG-S99: тесты examples/S99kgate (семантика BUG-S99).
#  1) Синтаксис: dash -n (POSIX, ближайший к Entware busybox ash) + bash -n.
#  2) Структурные ассерты: честные вердикты (start/stop FAILED), эскалация
#     SIGKILL с движком с 12-й секунды, валидация OLDPID (comm), tail-окно
#     boot.log (база ДО спавна), кап 8MB, lock (pid+starttime+boot_id),
#     rc=1 у status.
#  3) Функциональная песочница с comm-фиделити (каскад BUG-S99): фейк-супервизор —
#     КОПИЯ /bin/sh под именем kgate (comm=kgate — pidof/killall видят его как
#     на роутере); поведенческие варианты — служебный скрипт ./serve в CWD
#     песочницы (sh интерпретирует первый аргумент запуска как файл);
#     boot-маркеры в boot.log пишет САМ serve-скрипт фейк-демона (каузально:
#     каждый exec кладёт свою строку в своё окно верификации); харнес-писатель
#     (bg_line) — только для ПОСТОРОННИХ воздействий (шум, усечение).
#     Фейк-движок для эскалации — копия /bin/sh под именем sing-box
#     (comm=sing-box; cp sleep нельзя — coreutils-мультиколл по argv[0]).
#     Кейсы: start verified / already running / status rc / мгновенная смерть /
#     жив без маркера → таймаут / stop verified / stop каталог-на-штампе →
#     WARN + cleanup tmp-осадка + подсказка ls -ld (F-4 read-back, c4d+F-3
#     колесо-4) / self-heal: повторный stop публикует штамп (c4g, F-3) /
#     tmp write fail → WARN (c4e,
#     F-4 leg записи, колесо-3) / read-only каталог штампа → WARN первой
#     записи date>tmp (c4f, C5 V-8) / restart e2e (pid сменился) /
#     фолбэк-маркер «принял стек» / шум в tail после базы / усечение boot.log
#     посреди окна (re-baseline) / кап boot.log 8MB / валидация OLDPID
#     («-1», мусор) / comm-гвард (живой чужой pid) / SIGKILL-эскалация
#     с движком (TERM-игнорирующий супервизор) / s1 стеклянный lock /
#     s2 переиспользованный живой pid (другой starttime) / s3 живой держатель
#     (совпал pid+starttime) → refused / s4 чужой boot_id → steal / s5 текущий
#     boot_id → refused / s6 legacy 2-полевой lock (пустой LBID = стекло) /
#     s7 publish-failed (непубликуемый lock-каталог; на root — честный skip) /
#     s8 инвертированный self-тест (живой pid в pid-листе → self-check роняет).
#     ИТОГО 26 исполняемых кейсов (c10 — одна логическая единица с двумя
#     ветками вердикта: успех эскалации и честный FAILED).
#
# КОНВЕНЦИЯ ЗЕЛЁНОГО ЛОГА: в зелёном прогоне НЕТ ни одной FAIL-строки;
# expected-fail инверта s8 (подложенный живой pid обязан ронять guard) уходит
# в stderr-файлы $T/s8-*.err (ассертятся самим кейсом и удаляются purge'ем)
# и в лог НЕ попадает; bash-нотисы «Killed …» о снятых фикстурах — норма;
# гейт прогона = rc==0 и строка «ВСЕ ТЕСТЫ S99kgate ПРОШЛИ».
#
# ОГРАНИЧЕНИЯ (честно): iptables/ndmc ветки в песочнице деградируют в no-op
# (путей /opt/sbin нет) — их канон покрыт TestS99SafetyHook.
# SELF_H_ABS — абсолютный путь к харнесу, захват ДО первого cd (каскад
# BUG-S99 wave-9 п.2: dirname относительного пути резолвится ПОСЛЕ cd в
# корень репо и даёт ROOT/basename — якоря не резолвятся, ложный RED)
SELF_H_ABS="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"

set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD

# сериализация прогонов (каскад BUG-S99, сериализация): два параллельных харнеса
# делят /tmp-фикстуры и comm-имена — flock держит очередь; на хостах без
# flock — деградация с WARN (гонка возможна, об изоляции честно)
if command -v flock >/dev/null 2>&1; then
  exec 9>/tmp/kgate-harness.lock
  # -w 600: loud-фейл вместо вечного ожидания (зависший соседний прогон —
  # ошибка окружения, а не повод молча бежать без сериализации)
  flock -w 600 -x 9 || { echo "FAIL: другой прогон харнеса держит flock дольше 600с" >&2; exit 1; }
else
  echo "WARN: flock недоступен — параллельные прогоны харнеса могут мешать друг другу" >&2
fi

T=$(mktemp -d)
FAKE_PIDS=""
# drain_pids — снять свои фейки и ДРЕНИРОВАТЬ оба pid-листа (дети serve-
# скриптов + ребёнок движка); БЕЗ rm: порядок дренаж→self-check→purge
# пинен маркерами order:1..4 (каскад wave-7 п.1: прежний cleanup делал
# rm -rf $T ДО self-check — guard читал несуществующий файл и был вакуумным)
drain_pids() {
  # строго по своему списку pid'ов + pid-листы: никаких машинных pkill по
  # comm (изоляция прогонов)
  # P3-2 (QA, колесо-5): после kill — wait на тот же pid, тихо: нежатые
  # фоновые дети заставляли bash эмитить «NNN Killed sleep 30»-уведомления
  # в teardown (шум в чистом логе прогона; на rc не влияет, но «красное
  # на глаз» ловит приёмку). wait по чужому pid — ошибка, глушится.
  for p in $FAKE_PIDS; do
    kill -9 "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  for PF in "$T/serve.pids" "$T/engine.pids"; do
    if [ -f "$PF" ]; then
      while read -r sp; do kill -9 "$sp" 2>/dev/null || true; wait "$sp" 2>/dev/null || true; done < "$PF"
    fi
  done
}

# snapshot_pids — копия pid-листов ДО дренажа: self-check сверяет ИМЕННО
# отслеженных детей (снапшот переживает дренаж и purge)
snapshot_pids() {
  cp "$T/serve.pids" "$T/serve.pids.snap" 2>/dev/null || : > "$T/serve.pids.snap"
  cp "$T/engine.pids" "$T/engine.pids.snap" 2>/dev/null || : > "$T/engine.pids.snap"
}

# purge_tmp — финальное удаление песочницы (только после self-check)
purge_tmp() {
  rm -rf "$T"
}
trap 'drain_pids; purge_tmp' EXIT
trap 'drain_pids; purge_tmp; trap - INT; kill -INT $$' INT
trap 'drain_pids; purge_tmp; trap - TERM; kill -TERM $$' TERM
trap 'drain_pids; purge_tmp; trap - HUP; kill -HUP $$' HUP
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
grep -q '^publish_lock()' "$S99" || fail "нет publish_lock (атомарная ln-публикация содержимого lock)"
grep -q 'НЕ удалось создать lock' "$S99" || fail "нет честного publish-вердикта «НЕ удалось создать lock» (root-зазор s7: ветка верифицируется только чтением кода)"
grep -q 'НЕ удалось перепубликовать lock' "$S99" || fail "нет честного publish-вердикта «НЕ удалось перепубликовать lock» (root-зазор s7)"
# порядок финальной секции харнеса: snapshot -> drain -> self-check -> purge
# (каскад wave-7 п.2b: rm до self-check делал guard вакуумным)
# пины по ЯКОРЯМ ВЫЗОВОВ (строка вызова начинается с имени функции):
# определения «name() {» и вызовы s8 с отступом не матчатся; маркерные
# комментарии order:N остаются чистой документацией и в пины не входят
L1=$(grep -n '^snapshot_pids$' "$SELF_H_ABS" | cut -d: -f1 | head -n 1 || true)
L2=$(grep -n '^drain_pids$' "$SELF_H_ABS" | cut -d: -f1 | head -n 1 || true)
L3=$(grep -n '^self_check_no_tracked_sleep$' "$SELF_H_ABS" | cut -d: -f1 | head -n 1 || true)
L4=$(grep -n '^purge_tmp$' "$SELF_H_ABS" | cut -d: -f1 | head -n 1 || true)
if [ -z "$L1" ] || [ -z "$L2" ] || [ -z "$L3" ] || [ -z "$L4" ]; then
  fail "якоря финальной секции не резолвятся (путь к харнесу?) — $SELF_H_ABS: ${L1:-?}/${L2:-?}/${L3:-?}/${L4:-?}"
fi
[ "$L1" -lt "$L2" ] && [ "$L2" -lt "$L3" ] && [ "$L3" -lt "$L4" ] || fail "порядок финальной секции нарушен: snapshot->drain->self-check->purge"
# uniq-check (каскад BUG-S99 wave-9 п.1, предписан волной-8): дублированный
# вызов якоря ревакуумизирует order-пин (head -n 1 берёт только первый)
for ANCHOR in snapshot_pids drain_pids self_check_no_tracked_sleep purge_tmp; do
  [ "$(grep -c "^$ANCHOR\$" "$SELF_H_ABS")" -eq 1 ] || fail "дублированный вызов $ANCHOR — order-пин ревакуумизируется"
done
grep -q 'random/boot_id' "$S99" || fail "нет boot_id в identity lock (класс «тот же pid+starttime после ребута»)" 
grep -q '"\$0" stop --inner' "$S99" && grep -q '"\$0" start --inner' "$S99" \
  || fail "нет реентрантности lock для restart (--inner, не env)"
# pidfile снимается только после вердикта (QA): в stop нет rm до verify-цикла
grep -q 'rm -f \$PIDFILE' "$S99" || fail "нет вычистки pidfile"
# безусловного рапорта успеха больше нет
grep -q '^    echo "kgate daemon started"$' "$S99" \
  && fail "остался безусловный «kgate daemon started» без верификации"
# KN-1810 E6-F1: self-stop штамп пишется в СТОП-ветке ДО ndm-down верба —
# иначе живой супервизор в зазоре stop→start принимает опускание как веб-тумблер.
# Порядок пинится по номерам строк (литеры уникальны в скрипте).
# C2 (security S2, каскад-Е): форма записи — АТОМАРНАЯ tmp+mv (прямой `> "$STOPSTAMP"`
# запрещён: рваная запись даёт штамп битой формы, а вечное окно читателя закрыто
# теперь только mtime-границей — атомарность снимает причину).
L_STAMP=$(grep -n '> "\$STOPSTAMP\.tmp"' "$S99" | head -n 1 | cut -d: -f1 || true)
L_MV=$(grep -n 'mv -f "\$STOPSTAMP\.tmp" "\$STOPSTAMP"' "$S99" | head -n 1 | cut -d: -f1 || true)
L_DOWN=$(grep -n 'ndmc -c "interface Proxy0 down"' "$S99" | head -n 1 | cut -d: -f1 || true)
[ -n "$L_STAMP" ] || fail "stop не пишет штамп self-stop через tmp (KN-1810: окно само-стопа не оставляемо)"
[ -n "$L_MV" ] || fail "штамп self-stop не атомарен (нет mv -f tmp→STOPSTAMP) — класс рваной записи S2"
[ -n "$L_DOWN" ] || fail "нет пиновемого ndm-down верба (харнес протух)"
[ "$L_STAMP" -lt "$L_DOWN" ] || fail "штамп self-stop пишется ПОСЛЕ ndm-down — окно стартует задним числом"
[ "$L_MV" -lt "$L_DOWN" ] || fail "атомарная публикация штампа идёт ПОСЛЕ ndm-down — окно стартует задним числом"
grep -q 'self-stop штамп не записан' "$S99" || fail "пропущен громкий WARN на непись штампа (молчаливая дыра = исход KN-1810)"
# F-4 (design, каскад-Е C4): публикация проверяется read-back числа ПОСЛЕ mv
# (mv-в-каталог даёт rc=0, файл внутри каталога ≠ опубликованный штамп —
# прежняя `|| WARN` на этом векторе не исполнялась).
# design F-2 (каскад-Е C6): read-back в интервальном эквиваленте БЕЗ ERE
# {6,} — minimal busybox grep может не иметь интервалов (шапка S99 обещает
# POSIX-узкий набор; прецедент — BRE без интервалов у deploy.epoch).
grep -qF 'grep -q "[0-9][0-9][0-9][0-9][0-9][0-9]" "$STOPSTAMP"' "$S99" \
  || fail "нет read-back публикации штампа после mv интервальным эквивалентом — mv-в-каталог проходит успехом (F-4/F-2)"
if grep -E '\bgrep\b' "$S99" | grep -qE '\{[0-9]+(,[0-9]*)?\}'; then
  fail "design F-2: в grep-строках S99 остался интервал {n,m} — minimal busybox grep может его не иметь"
fi
# design F-3 (каскад-Е C6): WARN-ветка чистит tmp-осадки (включая уехавший
# ВНУТРЬ каталога-мишени) и освобождает пустой путь — без этого c4d-вектор
# травил механизм навсегда (штамп не публиковся никогда).
grep -q 'rm -f "\$STOPSTAMP.tmp" "\$STOPSTAMP.tmp.\$\$" 2>/dev/null' "$S99" \
  || fail "design F-3: WARN-ветка не снимает точные tmp-имена publication-пути"
# P3-4 (design, колесо-5): inner-cleanup обязан следовать РЕАЛЬНОМУ basename
# STOPSTAMP (mv-в-каталог кладёт "<basename>.tmp" ВНУТРЬ; литеральный
# «self-stop» — прежний дефект: при другом STOPSTAMP WARN-rm мимо).
grep -q 'rm -rf "\$STOPSTAMP/\${STOPSTAMP##\*/}\.tmp"' "$S99" \
  || fail "P3-4: tmp внутри каталога-мишени не вычищается basename-эквивалентной формой (само-отравление)"
if grep -q 'rm -rf "\$STOPSTAMP/self-stop\.tmp"' "$S99"; then
  fail "P3-4: inner-cleanup снова литерален basename 'self-stop' — не следует за STOPSTAMP"
fi
# C10 P3 (quality P3-7): повтор тройки в else-ветке обязан чистить и
# TOCTOU inner-tmp (путь могли снова занять каталогом между rmdir и mv —
# tmp уезжает ВНУТРЬ; прежний else снимал только внешний). Inner-cleanup
# теперь в ДВУХ отказных ветках (первичная WARN + else повтора).
N_INNER=$(grep -c 'rm -rf "\$STOPSTAMP/\${STOPSTAMP##\*/}\.tmp"' "$S99" || true)
[ "${N_INNER:-0}" -eq 2 ] \
  || fail "C10 P3-7: inner-cleanup не продублирован в else-ветку повтора (ожидаем 2 вхождения, найдено ${N_INNER:-0})"
grep -q 'rmdir "\$STOPSTAMP" 2>/dev/null' "$S99" \
  || fail "design F-3: пустой путь-мишень не освобождается"
grep -q 'занят каталогом' "$S99" || grep -q 'ls -ld' "$S99" \
  || fail "design F-3: WARN потерял подсказку «путь занят каталогом: ls -ld»"
# P3-5 (design, колесо-5): освобождение пути в ЭТОМ stop — один повтор
# тройки здесь же (было: само-излечение только на следующем stop); ровно
# ДВЕ тройки (первичная + повтор), не больше (без ретрай-цикла).
N_TRIPLES=$(grep -c 'date +%s > "\$STOPSTAMP\.tmp"' "$S99" || true)
[ "${N_TRIPLES:-0}" -eq 2 ] \
  || fail "P3-5: ожидалось ровно 2 тройки штампа в stop (первичная + один повтор), найдено ${N_TRIPLES:-0}"
ok "структурные ассерты: вердикты/эскалация+движок/OLDPID/tail-окно/lock/self-stop+F-4/F-2/F-3"

# ---------- 3. функциональная песочница ----------
# фейк-супервизор = копия /bin/sh (comm=kgate); поведение — через ./serve
cp /bin/sh "$T/kgate"
chmod +x "$T/kgate"
: > "$T/cfg"

# boot-маркеры пишут САМИ serve-скрипты (каскад BUG-S99, причинность:
# причинность — строка появляется изнутри бута фейк-демона, а не абсолютной
# осью харнеса; каждый exec демона сам кладёт свой маркер в своё окно).
# bg_line остаётся только для ПОСТОРОННИХ писателей (шум, усечение).
# Хвостовой сон serve-скрипта — отслеживаемый ребёнок: pid ДОПИСЫВАЕТСЯ в
# serve.pids (аккумулятор); дренаж — cleanup/kill_fake (читают весь список),
# никаких машинных pkill между кейсами (изоляция прогонов).
TRACK='sleep 60 & CP=$!; echo "$CP" >> "'"$T"'/serve.pids"; wait "$CP"'
write_serve() { # $1 = маркер-строка; $2 = задержка маркера после exec (сек)
  printf '#!/bin/sh\nsleep %s\necho "%s" >> "%s"\n%s\n' "${2:-0.5}" "$1" "$T/boot.log" "$TRACK" > "$T/serve"
}
write_serve_plain() { # $1 = тело без маркера (die/no-marker сценарии; хвост = tracked child)
  printf '#!/bin/sh\n%s\n%s\n' "$1" "$TRACK" > "$T/serve"
}
write_serve_hang() { # $1 = маркер; $2 = задержка; TERM-игнор (эскалация c10)
  printf '#!/bin/sh\ntrap "" TERM\nsleep %s\necho "%s" >> "%s"\n%s\n' "${2:-0.5}" "$1" "$T/boot.log" "$TRACK" > "$T/serve"
}
kill_fake() { # точечное снятие СВОИХ фейков: список pid + все serve-дети
  for p in $FAKE_PIDS; do kill -9 "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done  # P3-2: wait глушит «Killed»
  if [ -f "$T/serve.pids" ]; then
    while read -r sp; do kill -9 "$sp" 2>/dev/null || true; wait "$sp" 2>/dev/null || true; done < "$T/serve.pids"
    rm -f "$T/serve.pids"
  fi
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
      -e "s|^STOPSTAMP=.*|STOPSTAMP=$T/self-stop|" \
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
clean_state() { # граница сценариев: гасим ТОЛЬКО своих фейков по pid-списку
  kill_fake
  rm -f "$T/kgate.pid"
}
assert_no_kgate() { # $1 = метка кейса: граница кейса обязана быть чистой
  if [ -n "$(pidof kgate 2>/dev/null)" ]; then
    echo "FAIL($1): граница кейса грязная — жив kgate:" >&2
    ps -ef | grep -a "[k]gate" >&2 || true
    fail "$1: pidof kgate не пуст на входе в кейс"
  fi
}
hstarttime_of() { # копия starttime_of из S99kgate — для подготовки фикстур
  sed -n 's/^[0-9]* (.*) //p' "/proc/$1/stat" 2>/dev/null | awk '{print $20}'
}
hbootid() { # та же нормализация boot_id, что в скрипте (fallback nobootid симметричен)
  B=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null | tr -d ' \t\n\r')
  [ -n "$B" ] || B="nobootid"
  echo "$B"
}

# --- c1: start verified (живой pid с comm=kgate + маркер в приросте) ---
# ТАЙМИНГ: маркер пишется serve-скриптом через +0.5s ПОСЛЕ exec демона
assert_no_kgate "c1"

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
# ребёнок отслеживается: body кладёт pid в serve.pids сам (TRACK ниже недостижим
# при foreground-сне — именно здесь утечка была найдена)
write_serve_plain 'sleep 60 & CP=$!; echo "$CP" >> "'"$T"'/serve.pids"; wait "$CP"'
mk_sandbox
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -ne 0 ] || fail "c3: живой pid без boot-маркера должен дать rc!=0"
echo "$OUT" | grep -q "boot-маркер не появился" || fail "c3: нет вердикта про маркер: $OUT"
echo "$OUT" | grep -q "процесс снят" || fail "c3: деструктивный таймаут должен быть честно назван: $OUT"
kill_fake   # timeout-ветка снимает killall'ом; добиваем точным pid (свой список)
assert_no_kgate "c3"
ok "c3: жив без маркера → честный отказ по таймауту (процесс снят)"

# --- c4: stop verified dead (pidfile-kill по живому comm=kgate) ---

assert_no_kgate "c4"
write_serve "$M1"
mk_sandbox
rm -f "$T/self-stop"   # граница кейса: штамп обязан появиться именно этим stop
OUT=$(run start) || fail "c4: первичный старт: $OUT"
PID_A=$(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p')
FAKE_PIDS="$FAKE_PIDS $PID_A"
OUT=$(run stop) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c4: stop живого демона должен пройти: $OUT"
echo "$OUT" | grep -q "verified dead" || fail "c4: нет verified dead: $OUT"
[ -f "$T/kgate.pid" ] && fail "c4: pidfile не вычищен"
pidof kgate >/dev/null 2>&1 && fail "c4: pidof kgate видит процесс после stop"
# KN-1810 E6-F1: stop оставил различимый след — числовой штамп self-stop
# (супервизор в окне stop→start не принимает down как операторский intent)
[ -s "$T/self-stop" ] || fail "c4: stop не написал штамп self-stop (пуст/нет $T/self-stop)"
case "$(cat "$T/self-stop")" in
  ''|*[!0-9]*) fail "c4: штамп self-stop не числовая эпоха: $(cat "$T/self-stop")" ;;
esac
ok "c4: stop верифицирован (pidfile вычищен, pidof пуст, штамп self-stop записан)"

# --- c4d: F-4 (design, каскад-Е C4) вектор «каталог на STOPSTAMP» + F-3 (C6) cleanup ---
# `mv -f tmp КАТАЛОГ` даёт rc=0 и кладёт файл ВНУТРЬ (пробой на живом shell
# доказан): прежняя `|| WARN` не исполнялась — stop шёл без различимого
# следа, живой супервизор угонял intent (KN-дыра с ПОТЕРЕЙ предупреждения).
# Read-back числа обязан проводить этот вектор в WARN-ветку.
# F-3 (design, каскад-Е C6): до фикса tmp оставался ВНУТРИ каталога
# (WARN-rm его не доставал) — само-отравление: каждый stop WARN'ит, штамп
# не публикуется никогда. Здесь каталог НЕпустой (keepme) — cleanup обязан
# снять точное tmp-имя, НЕ снести законные данные, и оставить
# не removable путь с подсказкой ls -ld.
assert_no_kgate "c4d"
write_serve "$M1"
mk_sandbox
rm -f "$T/self-stop"
OUT=$(run start) || fail "c4d: первичный старт: $OUT"
PID_D=$(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p')
FAKE_PIDS="$FAKE_PIDS $PID_D"
rm -f "$T/self-stop"
mkdir -p "$T/self-stop"
printf 'stale' > "$T/self-stop/self-stop.tmp"   # осадок прежних отказов (c4d-класс)
printf 'owner-data' > "$T/self-stop/keepme"     # законное содержимое — не трогать!
OUT=$(run stop) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c4d: stop с непубликуемым штампом обязан не падать (WARN, не отказ): $OUT"
echo "$OUT" | grep -q "self-stop штамп не записан/не подтверждён" \
  || fail "c4d: mv-в-каталог (rc=0) не дал WARN — публикация не проверена read-back (F-4 KN-дыра): $OUT"
[ ! -e "$T/self-stop/self-stop.tmp" ] \
  || fail "c4d/F-3: tmp внутри каталога-мишени не вычищен WARN-веткой — само-отравление механизма"
[ -e "$T/self-stop/keepme" ] || fail "c4d/F-3: cleanup снёс законное содержимое каталога (только точные tmp-имена!)"
echo "$OUT" | grep -qE 'занят каталогом|ls -ld' \
  || fail "c4d/F-3: непустой путь-мишень без подсказки «занят каталогом: ls -ld»"
[ -d "$T/self-stop" ] || fail "c4d: каталог-мишень с данными перезаписан/снесён (семантика vector сломана)"
rm -rf "$T/self-stop"
ok "c4d: каталог на STOPSTAMP → WARN + cleanup tmp/подсказка ls -ld (F-4/F-3)"

# --- c4g: F-3 (design, каскад-Е C6) self-heal + P3-5 (колесо-5) — излечение
# в ТОМ ЖЕ stop: rmdir освободил путь, повтор тройки публикует штамп здесь ---
# Пустой после cleanup каталог-мишень освобождается rmdir'ом (непустой —
# только с подсказкой, см. c4d). До колеса-5 само-излечение откладывалось на
# следующий stop (окно stop→start жилось без штампа); P3-5 добавляет один
# повтор тройки в этом же stop — здесь же пин: ни WARN, ни tmp-остатка,
# штамп — числовая эпоха. Имя кейса сохранён (c4g), семантика — строго
# сильнее прежней.
assert_no_kgate "c4g"
write_serve "$M1"
mk_sandbox
rm -f "$T/self-stop"
mkdir -p "$T/self-stop"
printf 'stale' > "$T/self-stop/self-stop.tmp"   # ровно c4d-осадок (mv-в-каталог)
OUT=$(run stop) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c4g: stop с занят путём обязан не падать: $OUT"
if echo "$OUT" | grep -q "self-stop штамп не записан"; then
  fail "c4g: P3-5 не состоялся — освобождённый в этом stop путь опубликован НЕ был (stop всё ещё WARN'ит): $OUT"
fi
[ -f "$T/self-stop" ] || fail "c4g: rmdir+повтор не опубликовали штамп в этом stop (файла нет): $OUT"
case "$(cat "$T/self-stop")" in
  ''|*[!0-9]*) fail "c4g: восстановленный штамп не числовая эпоха: $(cat "$T/self-stop")" ;;
esac
[ ! -e "$T/self-stop.tmp" ] || fail "c4g: повтор оставил tmp publication-пути (cleanup деградировал)"
# повторный stop на живом файле штампа — штатная перезапись, без WARN
OUT=$(run stop) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c4g: повторный stop упал: $OUT"
if echo "$OUT" | grep -q "self-stop штамп не записан"; then
  fail "c4g: второй stop WARN'ит на штатной перезаписи: $OUT"
fi
[ -s "$T/self-stop" ] || fail "c4g: после повторного stop штамп пуст/нет ($T/self-stop)"
rm -rf "$T/self-stop"
ok "c4g: self-heal в том же stop (P3-5) — штамп опубликован, WARN снят"

# --- c4e: F-4/W3-QA leg «tmp write fail» — первая ссылка &&-цепочки ---
# `date +%s > "$STOPSTAMP.tmp"` не пишет (каталог на tmp-пути, EISDIR):
# mv/read-back не исполняются вовсе, WARN-ветка обязана сработать, stop —
# не упасть, штамп — не появиться. Пин на регресс «&& → ;»/потерю первой
# ссылки (самый тихий класс: stop без штампа молча).
assert_no_kgate "c4e"
write_serve "$M1"
mk_sandbox
rm -f "$T/self-stop"
OUT=$(run start) || fail "c4e: первичный старт: $OUT"
PID_E=$(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p')
FAKE_PIDS="$FAKE_PIDS $PID_E"
rm -f "$T/self-stop"
mkdir -p "$T/self-stop.tmp"
OUT=$(run stop) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c4e: stop с непубликуемым tmp обязан не падать (WARN, не отказ): $OUT"
echo "$OUT" | grep -q "self-stop штамп не записан/не подтверждён" \
  || fail "c4e: отказ записи tmp не дал WARN — цепочка потеряла первую ссылку (F-4 tmp-leg): $OUT"
[ ! -f "$T/self-stop" ] || fail "c4e: штамп появился при мёртвом tmp (цепочка не закорочена?)"
[ -d "$T/self-stop.tmp" ] \
  || fail "c4e: вектор не состоялся — tmp-каталог пропал (харнес деградировал, ассерт слеп)"
rm -rf "$T/self-stop.tmp"
ok "c4e: tmp write fail → WARN-ветка (F-4 leg записи)"

# --- c4f: C5-deploy (W3QA V-8) ветка «date > tmp упал» — первая запись в ----
# нечитаемый каталог: open(2) на создание $STOPSTAMP.tmp даёт rc!=0,
# &&-цепочка (mv, read-back) не исполняется, WARN обязан сработать, а stop —
# остаться rc=0 (штамп — предупреждение, не отказ). Merge TL: кейс C5b,
# переименован из столкнувшегося c4e (C5a держит c4e = EISDIR-на-tmp вектор).
# Root обходит права каталога (прецедент s7) — на root честный skip.
assert_no_kgate "c4f"
if [ "$(id -u)" = "0" ]; then
  echo "ok: c4f пропущен (root обходит права каталога — ветка читается по коду S99kgate)"
else
  write_serve "$M1"
  mk_sandbox
  mkdir -p "$T/ro-stamp" && chmod 555 "$T/ro-stamp"
  sed -i "s|^STOPSTAMP=.*|STOPSTAMP=$T/ro-stamp/self-stop|" "$T/S99sandbox"
  OUT=$(run start) || fail "c4f: первичный старт: $OUT"
  PID_E=$(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p')
  FAKE_PIDS="$FAKE_PIDS $PID_E"
  OUT=$(run stop) && RC=0 || RC=$?
  [ "$RC" -eq 0 ] || fail "c4f: stop при отказе первой записи штампа обязан не падать (WARN, не отказ): $OUT"
  echo "$OUT" | grep -q "self-stop штамп не записан/не подтверждён" \
    || fail "c4f: отказ первой записи (date>tmp в read-only каталог) не дал WARN — непиненная ветка: $OUT"
  echo "$OUT" | grep -q "verified dead" || fail "c4f: stop не верифицирован (кейс деградировал в функциональный сбой): $OUT"
  [ ! -e "$T/ro-stamp/self-stop" ] || fail "c4f: штамп всё же появился в read-only каталоге (вектор не состоялся)"
  chmod 755 "$T/ro-stamp" 2>/dev/null || true
  ok "c4f: read-only каталог штампа → WARN-ветка первой записи (date>tmp)"
fi

# --- c5: restart e2e — pid сменился, оба шага верифицированы ---
# каждый exec демона кладёт СВОЙ маркер (каузальность из serve-скрипта)

assert_no_kgate "c5"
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
assert_no_kgate "c6"

OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c6: фолбэк-маркер должен подтверждать старт: $OUT"
echo "$OUT" | grep -q "verified: pid" || fail "c6: нет верифицированного рапорта: $OUT"
FAKE_PIDS="$FAKE_PIDS $(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p')"
kill_fake   # гасим своего: c7 начинает с чистой границы
ok "c6: фолбэк-ветка «принял стек» → start verified"

# --- c7: шум в tail после базы не ломает верификацию (tail-окно P1) ---
clean_state   # c6 оставил живого демона
assert_no_kgate "c7"
write_serve "$M1"
mk_sandbox
bg_line 1.2 "noise A"
bg_line 1.2 "noise B"
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c7: шум между базой и маркером не должен ломать старт: $OUT"
FAKE_PIDS="$FAKE_PIDS $(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p')"
kill_fake   # гасим своего: c8 начинает с чистой границы
ok "c7: tail-окно — шум после SIZE0 не мешает верификации"

# --- c8: усечение boot.log посреди окна → re-baseline (детерминированно):
clean_state   # c7 оставил живого демона
assert_no_kgate "c8"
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
FAKE_PIDS="$FAKE_PIDS $(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p')"
kill_fake   # гасим своего: c8b начинает с чистой границы
ok "c8: усечение boot.log посреди окна → re-baseline, старт верифицирован"

# --- c8b: кап boot.log (>8MB, каскад BUG-S99) — стрим до хвоста 8MB
# до снятия SIZE0, старт верифицируется по приросту; «30s» не ломается
# полными чтениями на больших логах
clean_state   # c8 оставил живого демона
assert_no_kgate "c8b"
write_serve "$M1"
mk_sandbox
head -c 9437184 /dev/zero | tr '\0' 'x' > "$T/boot.log"   # 9MB мусора
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "c8b: старт с >8MB boot.log должен пройти: $OUT"
CSZ=$(wc -c < "$T/boot.log")
[ "$((CSZ + 0))" -le 8388700 ] || fail "c8b: boot.log не подрезан капом ($CSZ байт)"
FAKE_PIDS="$FAKE_PIDS $(echo "$OUT" | sed -n 's/.*verified: pid \([0-9]*\).*/\1/p')"
kill_fake   # гасим своего: c9 начинает с чистой границы
ok "c8b: кап boot.log — 9MB → хвост 8MB (${CSZ} байт), старт верифицирован"

# --- c9: валидация OLDPID — kill по мусорному/чужому pidfile не выполняется ---
assert_no_kgate "c9"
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

assert_no_kgate "c9b"
# --- c9b: comm-валидация (каскад BUG-S99): ЖИВОЙ ЧУЖОЙ процесс в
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
  # ребёнок движка tracked в engine.pids: killall -9 снимает sh-обёртку,
  # его sleep-ребёнок без записи становился сиротой (1 за прогон)
  "$T/sing-box" -c 'sleep 60 & CP=$!; echo "$CP" >> "'"$T"'/engine.pids"; wait "$CP"' & ENGINE=$!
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

# --- s1-s3: lock steal/hold — идентичность держателя (каскад BUG-S99).
# starttime_of-копия для подготовки фикстур (та же семантика, что в скрипте).
hstarttime_of() { sed -n 's/^[0-9]* (.*) //p' "/proc/$1/stat" 2>/dev/null | awk '{print $20}'; }
write_serve "$M1"
mk_sandbox
assert_no_kgate "s1"

# --- s1: стеклянный lock (мёртвый pid) → start обязан пройти, вскрыв атомарно;
# .broken-обломок подчищен, новый lock живой
sleep 30 & DPID=$!
DST=$(hstarttime_of "$DPID")       # настоящий starttime ДО смерти
kill -9 "$DPID" 2>/dev/null || true
wait "$DPID" 2>/dev/null || true   # P3-2 (QA, колесо-5): тихий reap
wait "$DPID" 2>/dev/null || true   # pid гарантированно мёртв
echo "$DPID $DST" > "$T/init.lock"
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "s1: стеклянный lock должен вскрываться (rc=$RC): $OUT"
[ -z "$(ls "$T"/init.lock.*.broken 2>/dev/null)" ] || fail "s1: .broken-обломок не подчищен"
[ -f "$T/init.lock" ] && fail "s1: lock должен быть освобождён trap'ом при выходе (held только на время инвокации)"
ok "s1: стеклянный lock вскрыт атомарно, обломки подчищены, start rc=0"
run stop >/dev/null || fail "s1: stop после старта не подтвердился (честный rc проглочен || true)"
clean_state

# --- s2: переиспользованный ЖИВОЙ чужой pid с ДРУГИМ starttime в lock →
# start проходит (identity-гвард: живость совпадает, идентичность — нет),
# чужой процесс выживает
assert_no_kgate "s2"
sleep 30 & SENT=$!
FAKE_PIDS="$FAKE_PIDS $SENT"
echo "$SENT 424242" > "$T/init.lock"   # starttime нарочно чужой
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "s2: переиспользованный pid с чужим starttime должен вскрываться: $OUT"
kill -0 "$SENT" 2>/dev/null || fail "s2: чужой процесс ($SENT) убит — starttime-гвард не сработал"
ok "s2: живой чужой pid (другой starttime) — lock вскрыт, чужой процесс выжил"
run stop >/dev/null || fail "s2: stop после старта не подтвердился (честный rc проглочен || true)"
clean_state

# --- s3: ЖИВОЙ держатель, идентичность подтверждена полностью
# (pid+starttime+ТЕКУЩИЙ boot_id) → refused rc=1; 2-полевой lock — это
# legacy-стекло (s6), полный 3-полевой — единственная форма «занят»
assert_no_kgate "s3"
sleep 30 & HOLD=$!
FAKE_PIDS="$FAKE_PIDS $HOLD"
HST=$(hstarttime_of "$HOLD")
echo "$HOLD $HST $(hbootid)" > "$T/init.lock"
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -ne 0 ] || fail "s3: живой держатель lock обязан давать rc!=0: $OUT"
echo "$OUT" | grep -q "параллельная инвокация" || fail "s3: нет вердикта параллельной инвокации: $OUT"
kill -0 "$HOLD" 2>/dev/null || fail "s3: держатель ($HOLD) убит — refusal не должен трогать чужие процессы"
[ -f "$T/init.lock" ] || fail "s3: отказ не должен вскрывать валидный lock"
ok "s3: живой держатель (pid+starttime совпали) → refused rc=1, lock не тронут"

# --- s4/s5/s6: boot_id-измерение держателя (каскад BUG-S99: 4 ноги сошлись).
write_serve "$M1"
mk_sandbox

# --- s4: живой держатель pid+starttime + ЧУЖОЙ boot_id → lock стеклянный
# для этой машины: steal, rc=0, держатель выживает
sleep 30 & H4=$!
FAKE_PIDS="$FAKE_PIDS $H4"
echo "$H4 $(hstarttime_of "$H4") 00000000-0000-0000-0000-000000000000" > "$T/init.lock"
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "s4: чужой boot_id должен делать lock стеклянным (rc=$RC): $OUT"
kill -0 "$H4" 2>/dev/null || fail "s4: держатель ($H4) убит — boot_id-гвард не должен сигналить"
ok "s4: чужой boot_id → steal, держатель выжил"
run stop >/dev/null || fail "s4: stop не подтвердился"
clean_state

# --- s5: живой держатель pid+starttime + ТЕКУЩИЙ boot_id → refused rc=1
sleep 30 & H5=$!
FAKE_PIDS="$FAKE_PIDS $H5"
echo "$H5 $(hstarttime_of "$H5") $(hbootid)" > "$T/init.lock"
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -ne 0 ] || fail "s5: текущий boot_id обязан держать lock (rc=0 — гвард сломан): $OUT"
echo "$OUT" | grep -q "параллельная инвокация" || fail "s5: нет вердикта параллельной инвокации: $OUT"
kill -0 "$H5" 2>/dev/null || fail "s5: держатель ($H5) убит"
ok "s5: текущий boot_id → refused rc=1, держатель выжил"
kill -9 "$H5" 2>/dev/null || true
wait "$H5" 2>/dev/null || true   # P3-2: без «Killed sleep 30»-уведомления
rm -f "$T/init.lock"

# --- s6: legacy-мост (каскад BUG-S99): lock в ДВУ полях (без boot_id) от
# старого поколения скрипта — пустой LBID трактуется как СТЕКЛО: start
# проходит, держатель выживает. RED на до-фиксном гварде (пустой LBID
# засчитывался в совпадение → refused)
sleep 30 & H6=$!
FAKE_PIDS="$FAKE_PIDS $H6"
echo "$H6 $(hstarttime_of "$H6")" > "$T/init.lock"
OUT=$(run start) && RC=0 || RC=$?
[ "$RC" -eq 0 ] || fail "s6: legacy 2-полевой lock (пустой LBID) должен трактоваться как стекло (rc=$RC): $OUT"
kill -0 "$H6" 2>/dev/null || fail "s6: держатель ($H6) убит"
ok "s6: legacy-мост — пустой LBID = стекло, start rc=0, держатель выжил"
run stop >/dev/null || fail "s6: stop не подтвердился"
clean_state

# --- s7: честная ветка publish-failed (каскад BUG-S99, Security P3-3):
# lock-каталог без права записи → «НЕ удалось создать lock», rc!=0 —
# и НЕ маскируется под «параллельную инвокацию». Root права каталога
# обходит — на root-хосте ветка читается по коду acquire_lock (publish rc=1).
if [ "$(id -u)" = "0" ]; then
  echo "ok: s7 пропущен (root обходит права каталога — ветка верифицируется чтением acquire_lock)"
else
  write_serve "$M1"
  mk_sandbox
  mkdir -p "$T/ro" && chmod 555 "$T/ro"
  sed -i "s|^LOCK=.*|LOCK=$T/ro/init.lock|" "$T/S99sandbox"
  OUT=$(run start) && RC=0 || RC=$?
  [ "$RC" -ne 0 ] || fail "s7: непубликуемый lock обязан дать rc!=0: $OUT"
  echo "$OUT" | grep -q "НЕ удалось создать lock" || fail "s7: нет честного publish-вердикта: $OUT"
  if echo "$OUT" | grep -q "параллельная"; then
    fail "s7: publish-ошибка маскируется под «параллельную инвокацию»: $OUT"
  fi
  chmod 755 "$T/ro" 2>/dev/null || true
  ok "s7: publish-failed → честный отказ (место/ROFS/права), не «параллельная»"
fi

# self-check: после дренажа не должно остаться НИ ОДНОГО отслеженного sleep
# (рассинхрон writer/дренаж ловим навсегда, а не по утечкам на машине).
# ГАРД АУДИРУЕТ LEDGER (снапшот pid-листов), НЕ РЕАЛЬНОСТЬ: дети, не
# записанные writer'ом, невидимы (каскад BUG-S99: граница ledger).
# Писатели ledger — известные места харнеса: TRACK-шаблон (write_serve/
# write_serve_hang), c3-инлайн (write_serve_plain с tracked-телом),
# c10-движковый (engine.pids). Новые писатели — только через эти шаблоны.
# Читает СНАПШОТ pid-листов (снят до дренажа); зомби = мёртв (State:Z, по
# образцу proc_alive S99); репент-окно ограничено 3с — иначе ложный RED.
self_check_no_tracked_sleep() {
  # поведенческий пин порядка (каскад BUG-S99 wave-8 п.1a): purge ДО проверки
  # удаляет снапшоты — guard честно красит вместо вакуумного прохода
  [ -f "$T/serve.pids.snap" ] && [ -f "$T/engine.pids.snap" ] ||     fail "self-check после purge — порядок нарушен (снапшоты pid-листов отсутствуют)"
  # EXPECTED-FAIL-префикс: s8 подкладывает живой pid и ЖДЁТ этого вердикта
  SPFX="${SELF_CHECK_FAIL_PREFIX:-FAIL}"
  waited=0
  while :; do
    ALIVE=""
    for PF in "$T/serve.pids.snap" "$T/engine.pids.snap"; do
      [ -f "$PF" ] || continue
      while read -r sp; do
        [ -n "$sp" ] || continue
        if [ -d "/proc/$sp" ] && ! grep -qs '^State:.*Z' "/proc/$sp/status" 2>/dev/null; then
          if grep -qs 'sleep' "/proc/$sp/comm" 2>/dev/null; then
            ALIVE="$ALIVE $sp"
          fi
        fi
      done < "$PF"
    done
    [ -z "$ALIVE" ] && break
    [ "$waited" -ge 15 ] && break   # 15 x 0.2s = 3s bounded reap
    sleep 0.2
    waited=$((waited + 1))
  done
  if [ -n "$ALIVE" ]; then
    echo "$SPFX: self-check — выжили отслеженные sleep:$ALIVE (рассинхрон writer/дренажа)" >&2
    exit 1
  fi
}

# --- s8 (инвертированный self-тест): ЖИВОЙ pid в СНАПШОТЕ pid-листа →
# self_check обязан уронить прогон (exit 1). Дренаж в кейс не вызывается
# (он честно убил бы подложенный pid — и проверка стала бы вакуумной);
# subject — сам guard против снапшота. Обе ноги (serve + engine — утечка
# волны-6 была в engine.pids) в ПОДСЕЛЛАХ: exit 1 читается как rc, stderr
# подселла — в файл (ассертим ПРИЧИНУ: литерал «self-check — выжили» + вхождение
# подложенного pid, а не любой rc!=0); префикс EXPECTED-FAIL — конвенция шапки.
sleep 30 & F8=$!
FAKE_PIDS="$FAKE_PIDS $F8"
( export SELF_CHECK_FAIL_PREFIX="EXPECTED-FAIL"
  snapshot_pids
  echo "$F8" >> "$T/serve.pids.snap"   # живой «выживший» в serve-снапшоте
  self_check_no_tracked_sleep          # обязан exit 1
) 2> "$T/s8-serve.err" && RC8=0 || RC8=$?
[ "$RC8" -ne 0 ] || fail "s8: живой sleep в serve-снапшоте должен ронять self-check (вакуумный guard)"
grep -q "self-check — выжили" "$T/s8-serve.err" || fail "s8: stderr без причины провала: $(cat "$T/s8-serve.err")"
grep -qE "(^| )$F8( |$)" "$T/s8-serve.err" || fail "s8: в вердикте нет подложенного pid $F8"

sleep 30 & F8E=$!
FAKE_PIDS="$FAKE_PIDS $F8E"
( export SELF_CHECK_FAIL_PREFIX="EXPECTED-FAIL"
  snapshot_pids
  echo "$F8E" >> "$T/engine.pids.snap" # симметричная engine-нога (утечка волны-6 была здесь)
  self_check_no_tracked_sleep          # обязан exit 1
) 2> "$T/s8-engine.err" && RC8E=0 || RC8E=$?
[ "$RC8E" -ne 0 ] || fail "s8e: живой sleep в engine-снапшоте должен ронять self-check"
grep -q "self-check — выжили" "$T/s8-engine.err" || fail "s8e: stderr без причины провала: $(cat "$T/s8-engine.err")"
grep -qE "(^| )$F8E( |$)" "$T/s8-engine.err" || fail "s8e: в вердикте нет подложенного pid $F8E"
ok "s8: инверт обеих ног — живой pid в снапшоте → exit 1, причина и pid в stderr"
kill -9 "$F8" "$F8E" 2>/dev/null || true
wait "$F8" "$F8E" 2>/dev/null || true   # P3-2: тихий reap

# порядок финальной секции пинен маркерами (каскад wave-7 п.2b):
# snapshot -> drain -> self-check -> purge (никогда не rm ДО проверки)
# order:1 snapshot
snapshot_pids
# order:2 drain
drain_pids
# order:3 self-check
self_check_no_tracked_sleep
# order:4 purge
purge_tmp

echo "ВСЕ ТЕСТЫ S99kgate ПРОШЛИ"
