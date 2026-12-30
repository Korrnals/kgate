#!/usr/bin/env bash
# mips-native.test.sh — kgate-016: тесты mips/legacy-пути.
#  1) build-ipk.sh: control-файл читается ОБРАТНО из готового .ipk; дефолт
#     (aarch64-3.10) байт-в-байт = прежний вывод; ARCH-аргумент и ARCH-env
#     дают mipsel-3.4; S99kgate/ndm-commands.sh внутри пакета == examples/.
#  2) Makefile-пины: SB_MIPSLE_VER/SHA256/URL присутствуют и согласованы,
#     sed-костыль build-ipk-mipsel.sh удалён.
#  3) Структурные ассерты: field-уроки 9c1071c закодированы в ndm-commands.sh,
#     шаблоне sing-box и deploy.go; скрипты проходят bash -n.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$PWD
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "ok: $*"; }

# ---------- fixtures: минимальные ELF-заголовки для INC-1712-гейта ----------
# гейт build-ipk.sh проверяет EI_CLASS (байт 4) и e_machine (байты 18-19) —
# фикстура несёт ровно эти поля (магия + класс + нули + machine LE)
mkelf() { { printf '\x7fELF'; printf "$(printf '\\%03o' "$2")"; printf '\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'; printf "$(printf '\\%03o' "$3")$(printf '\\%03o' "$4")"; } > "$1"; }
mkelf "$T/kgate-bin"    2 183 0   # aarch64: ELFCLASS64, EM_AARCH64
mkelf "$T/sb-bin"       2 183 0
mkelf "$T/kgate-mipsle" 1 8 0     # mipsle: ELFCLASS32, EM_MIPS
mkelf "$T/sb-mipsle"    1 8 0
chmod +x "$T/kgate-bin" "$T/sb-bin" "$T/kgate-mipsle" "$T/sb-mipsle"
[ -s assets/ca-bundle.crt ] || fail "assets/ca-bundle.crt отсутствует (нужен для ipk)"

# ---------- 1. aarch64 default: контроль-файл байт-в-байт ----------
IPK_DIR="$T/out" bash scripts/build-ipk.sh 0.0.0-test "$T/kgate-bin" "$T/sb-bin" > "$T/log-aarch64" 2>&1 \
  || fail "build-ipk.sh (aarch64 default) упал: $(cat "$T/log-aarch64")"
IPK_A="$T/out/kgate_0.0.0-test-1_aarch64-3.10.ipk"
[ -f "$IPK_A" ] || fail "нет $IPK_A"
ok "aarch64 default ipk собран"

mkdir -p "$T/ca" "$T/da" "$T/cm" "$T/cf"
tar -xzOf "$IPK_A" ./control.tar.gz | tar -xz -C "$T/ca"
# прежний вывод control (до параметризации) — байт-в-байт
cat > "$T/control.expected" <<EOF
Package: kgate
Version: 0.0.0-test-1
Architecture: aarch64-3.10
Maintainer: Korrnals
Depends: iptables, openssh-server
Description: VPN-stack supervisor for Netcraze/Keenetic (sing-box + tolerant socks relay + mTLS API)
EOF
cmp "$T/ca/control" "$T/control.expected" || { diff "$T/control.expected" "$T/ca/control"; fail "control (aarch64) изменился против прежнего вывода"; }
ok "control aarch64-3.10 байт-в-байт = прежний вывод"

[ "$(tar -xzOf "$IPK_A" ./debian-binary)" = "2.0" ] || fail "debian-binary не 2.0"
[ -x "$T/ca/postinst" ] || fail "postinst не exec"
tar -xzOf "$IPK_A" ./data.tar.gz | tar -xz -C "$T/da"
cmp "$T/da/opt/etc/init.d/S99kgate" examples/S99kgate || fail "S99kgate в пакете != examples/S99kgate (S99 один)"
cmp "$T/da/opt/etc/ndm-commands.sh" examples/ndm-commands.sh || fail "ndm-commands.sh в пакете != examples/"
cmp "$T/da/opt/sbin/kgate" "$T/kgate-bin" || fail "kgate-бинарь не тот, что передали"
ok "debian-binary/postinst/S99==examples/бинари — внутри пакета корректны"

# ---------- 2. mipsle-режим: 4-й позиционный аргумент ----------
IPK_DIR="$T/out" bash scripts/build-ipk.sh 0.0.0-test "$T/kgate-mipsle" "$T/sb-mipsle" mipsel-3.4 >/dev/null 2>&1 \
  || fail "build-ipk.sh (ARCH arg mipsel-3.4) упал"
IPK_M="$T/out/kgate_0.0.0-test-1_mipsel-3.4.ipk"
[ -f "$IPK_M" ] || fail "нет $IPK_M"
tar -xzOf "$IPK_M" ./control.tar.gz | tar -xz -C "$T/cm"
grep -q '^Architecture: mipsel-3.4$' "$T/cm/control" || fail "control mipsel: Architecture не mipsel-3.4"
# кроме строки Architecture контроль-файл идентичен aarch64 (Entware mipselsf-k3.4 token)
diff "$T/ca/control" "$T/cm/control" > "$T/ctrl.diff" || true
[ "$(grep -c '^[<>]' "$T/ctrl.diff")" = "2" ] || fail "mipsle control отличается не только Architecture: $(cat "$T/ctrl.diff")"
ok "ARCH-аргумент: mipsel-3.4 token, остальной control идентичен"

# env-путь тоже работает (обратная совместимость вызовов)
IPK_DIR="$T/out" ARCH=mipsel-3.4 bash scripts/build-ipk.sh 0.0.0-test "$T/kgate-mipsle" "$T/sb-mipsle" >/dev/null 2>&1 \
  || fail "build-ipk.sh (ARCH env mipsel-3.4) упал"
[ -f "$T/out/kgate_0.0.0-test-1_mipsel-3.4.ipk" ] || fail "ARCH env не применился"
ok "ARCH env-переменная работает"

# ---------- 2b. INC-1712: ELF-гейт архитектуры — fail-loud ----------
IPK_DIR="$T/out" bash scripts/build-ipk.sh 0.0.0-test "$T/kgate-bin" "$T/sb-mipsle" > "$T/log-inc1712" 2>&1 \
  && fail "гейт пропустил mipsle sing-box в aarch64-пакет (INC-1712 мёртв)"
grep -q 'INC-1712' "$T/log-inc1712" || fail "FATAL гейта не называет INC-1712"
ok "INC-1712: ELF-гейт отклонил чужую архитектуру с внятной причиной"

# ---------- 2c. engine-guard: пин движка в ipk (v1.19.4 P1-2) ----------
# Инцидент 25.12: ipk 1.19.3 подменил полевой sing-box 1.14.11 → 1.14.10.
# ipk ОБЯЗАН нести декларации пина (SB_DECL_VER + sha256 упакованного бинаря)
# в postinst (pin/backup/чужой-движок-детект) и write-once preinst-бэкап.
IPK_DIR="$T/out" SB_DECL_VER=1.14.11 bash scripts/build-ipk.sh 0.0.0-test "$T/kgate-bin" "$T/sb-bin" >/dev/null 2>&1 \
  || fail "build-ipk.sh с SB_DECL_VER упал"
tar -xzOf "$T/out/kgate_0.0.0-test-1_aarch64-3.10.ipk" ./control.tar.gz | tar -xz -C "$T/ca"
grep -q "EG_DECL_VER='1.14.11'" "$T/ca/postinst" || fail "postinst: SB_DECL_VER не дошёл до engine.pin-блока"
grep -q "EG_DECL_SHA='[0-9a-f]\{64\}'" "$T/ca/postinst" || fail "postinst: нет 64-hex sha-декларации движка"
grep -q '/opt/etc/kgate/engine.pin' "$T/ca/postinst" || fail "postinst: пин пишется не в установленную конфиг-точку engine.pin"
grep -q '/opt/etc/kgate/engine-backup/sing-box' "$T/ca/postinst" || fail "postinst: бэкап-каталог kgate не задействован"
grep -q 'ВОССТАНОВЛЕН из бэкапа' "$T/ca/postinst" || fail "postinst: нет авто-restore ветки чужого движка"
grep -q 'restore руками: cp' "$T/ca/postinst" || fail "postinst: нет restore-подсказки"
[ -x "$T/ca/preinst" ] || fail "preinst не exec внутри control.tar.gz"
grep -q 'engine-backup/sing-box' "$T/ca/preinst" && grep -q 'exit 0' "$T/ca/preinst" \
  || fail "preinst: нет write-once бэкапа полевого движка"
# sha-декларация = фактический sha упакованного бинаря (источник пина — сборка)
grep -q "EG_DECL_SHA='$(sha256sum "$T/sb-bin" | awk '{print $1}')'" "$T/ca/postinst" \
  || fail "EG_DECL_SHA не равен sha256 упакованного sing-box (пин оторвался от артефакта)"
ok "engine-guard: пин (SB_DECL_VER+sha256 артефакта), бэкап и restore-ветки в ipk"

# Makefile обязан передавать SB_DECL_VER из объявлений (порядок мерджей ног
# безразличен: значение берётся из $(SINGBOX_VER)/$(SB_MIPSLE_VER))
grep -q 'SB_DECL_VER=$(SINGBOX_VER) IPK_DIR' Makefile || fail "Makefile ipk: SB_DECL_VER не из SINGBOX_VER"
grep -q 'SB_DECL_VER=$(SB_MIPSLE_VER) IPK_DIR' Makefile || fail "Makefile ipk-mipsel: SB_DECL_VER не из SB_MIPSLE_VER"
ok "Makefile: SB_DECL_VER наследует объявленный SINGBOX_VER/SB_MIPSLE_VER (без хардкода)"

# ---------- 2d. engine-guard postinst: поведенческие сценарии ----------
# Логика eg-блока исполняется ПО-НАСТОЯЩЕМУ: пути /opt переписываются в
# песочницу, прогоняются три сценария — свежая установка, ЧУЖОЙ движок
# (класс инцидента 25.12: равная-или-старшая версия пина при другом sha),
# легитимный апгрейд (decl строго старше пина).
awk '/# ---- engine-guard \(v1.19.4 P1-2\)/{flag=1} /# ---- restart-required/{flag=0} flag' "$T/ca/postinst" > "$T/eg-block.sh" \
  || fail "engine-guard: eg-блок не извлечён из postinst"
sed -e "s|/opt/etc/kgate/engine.pin|$T/sbx/engine.pin|g" \
    -e "s|/opt/etc/kgate/engine-backup/sing-box|$T/sbx/engine-backup/sing-box|g" \
    -e "s|/opt/etc/kgate/engine-backup/.ipk-sing-box-|$T/sbx/engine-backup/.ipk-sing-box-|g" \
    -e "s|/opt/etc/kgate/engine-backup/ipk-sing-box-|$T/sbx/engine-backup/ipk-sing-box-|g" \
    -e "s|/opt/sbin/sing-box|$T/sbx/sing-box|g" \
    "$T/eg-block.sh" > "$T/eg-postinst.sh"
mkdir -p "$T/sbx/engine-backup"
mkengine() { printf '%s' "$2" > "$1"; }

# сценарий 1 — свежая установка: пин записан, бэкап сеян из установленного
mkengine "$T/sbx/sing-box" "ipk engine first"
sh "$T/eg-postinst.sh" >/dev/null 2>&1
grep -q '^version=1.14.11 sha256=[0-9a-f]\{64\}$' "$T/sbx/engine.pin" || fail "fresh: пин не записан/не той формы"
[ -f "$T/sbx/engine-backup/sing-box" ] || fail "fresh: бэкап не сеян"
[ "$(cat "$T/sbx/engine-backup/sing-box")" = "ipk engine first" ] || fail "fresh: бэкап не равен установленному движку"
ok "engine-guard fresh: пин + бэкап сеются"

# сценарий 2 — ЧУЖОЙ движок (инцидент 25.12): пин поля 1.14.11, ipk приносит
# ту же/старшую-равную версию с другим sha → ГРОМКИЙ WARN + авто-restore из
# бэкапа + пин НЕ переписан + чужой бинарь сохранён рядом
printf 'version=1.14.11 sha256=%s\n' "$(sha256sum "$T/sbx/engine-backup/sing-box" | awk '{print $1}')" > "$T/sbx/engine.pin"
mkengine "$T/sbx/sing-box" "FOREIGN ipk engine"
sh "$T/eg-postinst.sh" > "$T/eg2.log" 2>&1
grep -q 'ГРОМКИЙ WARN' "$T/eg2.log" || fail "foreign: нет ГРОМКОГО WARN"
grep -q 'ВОССТАНОВЛЕН из бэкапа' "$T/eg2.log" || fail "foreign: нет строки восстановления"
[ "$(cat "$T/sbx/sing-box")" = "FOREIGN ipk engine" ] && fail "foreign: движок НЕ восстановлен из бэкапа"
ls "$T/sbx/engine-backup/"ipk-sing-box-* >/dev/null 2>&1 || fail "foreign: чужой бинарь не сохранён для осознанного adoption"
# F-7 (design, колесо-Е C6): суффикс улики — ровно 12 hex (паритет с
# deploy-путём C5 S8: sha8 сталкивался у двух чужих, затирали друг друга)
EGBASE=$(basename "$(ls "$T/sbx/engine-backup/"ipk-sing-box-* | head -n 1)")
case "$EGBASE" in
  ipk-sing-box-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
  *) fail "F-7: суффикс ipk-sing-box-* не 12 hex: $EGBASE" ;;
esac
grep -q 'version=1.14.11 sha256=' "$T/sbx/engine.pin" || fail "foreign: пин переписан чужим ipk"
[ "$(cat "$T/sbx/sing-box")" = "ipk engine first" ] || fail "foreign: восстановлен не тот движок"
ok "engine-guard foreign: WARN + auto-restore + пин цел + чужой сохранён"

# сценарий 3 — легитимный апгрейд: decl строго старше пина → принят, пин
# переписан, бэкап refresh на новый объявленный движок
printf 'version=1.14.10 sha256=%s\n' "$(sha256sum "$T/sbx/sing-box" | awk '{print $1}')" > "$T/sbx/engine.pin"
mkengine "$T/sbx/sing-box" "NEW declared engine"
sh "$T/eg-postinst.sh" > "$T/eg3.log" 2>&1
grep -q 'принят как новый объявленный пин' "$T/eg3.log" || fail "upgrade: новый пин не принят"
grep -q '^version=1.14.11 sha256=' "$T/sbx/engine.pin" || fail "upgrade: пин не переписан на объявленный"
[ "$(cat "$T/sbx/sing-box")" = "NEW declared engine" ] || fail "upgrade: движок затронут при легитимном апгрейде"
[ "$(cat "$T/sbx/engine-backup/sing-box")" = "NEW declared engine" ] || fail "upgrade: бэкап не refresh-нут на новый объявленный"
ok "engine-guard upgrade: decl>пин принят, пин и бэкап refresh-нуты"

# ---------- 2d-доп. сценарии колеса-7 (W7 design F-3/F-6/F-7) ----------
# сценарий 4 — pin-цель = КАТАЛОГ: прежняя форма «mv && grep» на каталог-
# ловушке либо молчала, либо врала; теперь ГРОМКАЯ строка с КАТАЛОГ и
# снятие осколка (mv rc0 кладёт tmp ВНУТРЬ каталога — ложный успех).
rm -f "$T/sbx/engine.pin"
mkdir "$T/sbx/engine.pin"
mkengine "$T/sbx/sing-box" "another declared"
sh "$T/eg-postinst.sh" > "$T/eg4.log" 2>&1 || fail "fresh-dirtrap: rc!=0 — postinst не должен валиться"
grep -q 'КАТАЛОГ (mv temp-пина положил tmp внутрь' "$T/eg4.log" \
  || fail "W7 F-3: mv-в-каталог по цели пина не пойман ГРОМКОЙ строкой: $(cat "$T/eg4.log")"
if [ -n "$(ls -A "$T/sbx/engine.pin" 2>/dev/null)" ]; then
  fail "W7 F-3: осколок tmp остался внутри каталога-цели: $(ls -A "$T/sbx/engine.pin")"
fi
ok "W7 F-3: каталог-ловушка pin-цели поймана, осколок в песочнице снесён (операторская строка с C12 — «снятие запрошено»)"

# сценарий 5 — движок НЕ regular (каталог-ловушка FIFO-класса; [ -f ] stat
# одинаково отсекает и FIFO, и chardev, и каталог) + живой пин с sha:
# W7 design F-6 (EG_MEASURED): sha не замерена → детект чужого
# неработоспособен → пин НЕ перезаписывается декларацией (keep, как
# deploy-путь), ГРОМКАЯ строка. Прежняя форма падала в else-ветку и ТИХО
# затирала пин декларацией ipk.
rm -rf "$T/sbx/engine.pin"
printf 'version=1.14.11 sha256=%s\n' "$(sha256sum "$T/sbx/engine-backup/sing-box" | awk '{print $1}')" > "$T/sbx/engine.pin"
KEEP_PIN=$(cat "$T/sbx/engine.pin")
rm -f "$T/sbx/sing-box"
mkdir "$T/sbx/sing-box"   # не-regular по пути движка (тот же предикат, что FIFO)
sh "$T/eg-postinst.sh" > "$T/eg5.log" 2>&1 || fail "unmeasured-keep: rc!=0"
grep -q 'НЕ замерен' "$T/eg5.log" || fail "W7 F-6: нет ГРОМКОЙ строки «sha не замерен» : $(cat "$T/eg5.log")"
grep -q 'пин поля НЕ перезаписан декларацией ipk (пин оставлен)' "$T/eg5.log" \
  || fail "W7 F-6: keep-ветка не названа по имени: $(cat "$T/eg5.log")"
[ "$(cat "$T/sbx/engine.pin")" = "$KEEP_PIN" ] || fail "W7 F-6: пин перезаписан при НЕзамеренной sha (слепой регресс защиты)"
ok "W7 F-6: неизмеренная sha + живой пин — keep громко"

# сценарий 5b — W8 (security P3-4 + W8-D4, п.5б): идемпотентный reinstall на
# НЕмеряемом роутере: декларация ipk == живой пин, sha256sum мёртв (шим
# печатает пусто — класс «нет applet/rc127→пусто», движок при этом regular).
# decideEnginePin-порядок (pinWriteSame РАНЬШЕ unmeasured-keep): пин не
# меняется → ни keep-warn, ни loud-причина на write-ветке — тишина +
# write-once seed бэкапа. Пре-C12 форма на немереной sha орала «пин поля НЕ
# перезаписан» даже когда объявление УЖЕ стояло в пине (ложно-страшно).
rm -rf "$T/sbx/engine.pin"
rm -rf "$T/sbx/sing-box"                        # снять каталог-ловушку сценария 5
mkengine "$T/sbx/sing-box" "engine 5b bytes"   # regular — [ -f ] гейт проходит
printf 'version=1.14.11 sha256=%s\n' "$(sha256sum "$T/sb-bin" | awk '{print $1}')" > "$T/sbx/engine.pin"
rm -f "$T/sbx/engine-backup/sing-box"          # seed-ветка обязана сработать
mkdir -p "$T/shim5b"
printf '#!/bin/sh\nexit 0\n' > "$T/shim5b/sha256sum"
chmod +x "$T/shim5b/sha256sum"
PATH="$T/shim5b:$PATH" sh "$T/eg-postinst.sh" > "$T/eg5b.log" 2>&1 \
  || fail "unmeasured-same-decl: rc!=0"
if grep -q 'НЕ перезаписан декларацией ipk' "$T/eg5b.log"; then
  fail "W8 п.5б: keep-warn на идемпотентном reinstall (декларация==пин, немерено) — порядок decideEnginePin нарушен: $(cat "$T/eg5b.log")"
fi
if grep -q 'детект чужого не работоспособен' "$T/eg5b.log"; then
  fail "W8 п.5б: ложно-страшный loud причины на no-op ветке (same-decl): $(cat "$T/eg5b.log")"
fi
if grep -q 'принят как новый объявленный пин' "$T/eg5b.log"; then
  fail "W8 п.5б: фальш-accept на неизмеренной sha: $(cat "$T/eg5b.log")"
fi
[ "$(cat "$T/sbx/engine.pin")" = "version=1.14.11 sha256=$(sha256sum "$T/sb-bin" | awk '{print $1}')" ] \
  || fail "W8 п.5б: пин изменился при no-op перезаписи: $(cat "$T/sbx/engine.pin")"
[ -f "$T/sbx/engine-backup/sing-box" ] || fail "W8 п.5б: write-once seed не сработал на same-decl"
[ "$(cat "$T/sbx/engine-backup/sing-box")" = "engine 5b bytes" ] || fail "W8 п.5б: seed не равен движку"
ok "W8 п.5б: немерено + декларация==пин — тишина/seed, НЕ keep-warn"
rm -f "$T/sbx/sing-box"
mkdir "$T/sbx/sing-box"   # состояние сценария 6: не-regular по пути движка

# сценарий 6 — tmp-семейный свип (W7 design F-7): осколки прошлых прогонов
# сносятся над ветвлениями; первая установка при НЕ regular-движке — seed
# ГРОМКО скипается (cp на такой источник виснет на open — opkg без ctx).
rm -rf "$T/sbx/engine.pin"
rm -f "$T/sbx/engine-backup/sing-box"   # seed-ветка обязана сработать заново
# W9 quality: суффикс-шим за пределом pid_max (был .666 — штатный живая pid;
# при совпадении с $$ постинста исключение «свой tmp.$$» пощадило бы осколок
# и сценарий покраснел бы ложно).
touch "$T/sbx/engine.pin.tmp.999999901" "$T/sbx/engine-backup/sing-box.tmp.999999901"
sh "$T/eg-postinst.sh" > "$T/eg6.log" 2>&1 || fail "tmp-sweep: rc!=0"
[ ! -e "$T/sbx/engine.pin.tmp.999999901" ] || fail "W7 F-7: осколок engine.pin.tmp.* не снесён свипом"
[ ! -e "$T/sbx/engine-backup/sing-box.tmp.999999901" ] || fail "W7 F-7: осколок sing-box.tmp.* не снесён свипом"
grep -q 'НЕ посеян (cp на' "$T/eg6.log" || fail "W7 F-1: seed-cp на не-regular источник не скипнут ГРОМКО: $(cat "$T/eg6.log")"
rm -rf "$T/sbx/sing-box"   # cleanup: следующие сценарии строят движок заново
ok "W7 F-7/F-1: tmp-свип над ветвлениями + loud-skip seed на не-regular источник"

# ---------- 2e. restart-required маркер postinst (v1.19.5 волна B, B2) ----------
# Поле 26.12 (k8-F/G): opkg НЕ рестартует демона — прежний процесс продолжает
# работать старым кодом молча (postinst нес только echo-подсказки). Маркер
# обязан быть громким в ОБА канала (echo → stdout opkg + logger → syslog/
# boot.log) и НЕ рестартовать сервис сам (граница брифа: рестарт вне postinst).
# Структурно:
grep -q 'RESTART REQUIRED' "$T/ca/postinst" || fail "postinst: нет громкого RESTART REQUIRED маркера (B2)"
grep -q 'logger -t kgate-postinst' "$T/ca/postinst" || fail "postinst: маркер не идёт в syslog (logger -t kgate-postinst)"
grep -q 'pidof kgate' "$T/ca/postinst" || fail "postinst: нет best-effort pidof демона"
grep -q "kg_installed='0.0.0-test-1'" "$T/ca/postinst" || fail "postinst: версия пакета не подставилась в маркер (@KGATE_VER@)"
grep -q '/opt/etc/init.d/S99kgate restart' "$T/ca/postinst" || fail "postinst: маркер не называет ручку рестарта"
# Граница брифа: путь S99kgate — ТОЛЬКО внутри текстов сообщений, не в
# командной позиции (автоперезапуск запрещён).
if grep -E '^[[:space:]]*/opt/etc/init\.d/S99kgate' "$T/ca/postinst" | grep -q .; then
  fail "postinst вызывает S99kgate — автоперезапуск запрещён границей B2 (только громкость)"
fi
ok "restart-required: структурно — оба канала, pidof, версия, ручка рестарта, без автоперезапуска"

# Поведенчески: rr-блок исполняется по-настоящему (/bin/sh) с шимами
# pidof/readlink/logger — каналы маркера и rc=0 при провалах каналов.
awk '/# ---- restart-required/{flag=1} flag' "$T/ca/postinst" > "$T/rr-block.sh" \
  || fail "restart-required: rr-блок не извлечён из postinst"
bash -n "$T/ca/postinst" || fail "bash -n: собранный postinst не парсится"
mkdir -p "$T/shims"
printf '#!/bin/sh\nprintf "%%s\\n" "$*" >> "${FAKE_LOGGER_LOG:?}"\nexit 0\n' > "$T/shims/logger"
printf '#!/bin/sh\n[ -n "${FAKE_PIDOF:-}" ] && printf "%%s\\n" "$FAKE_PIDOF"\nexit 0\n' > "$T/shims/pidof"
printf '#!/bin/sh\n[ -n "${FAKE_EXE:-}" ] && printf "%%s\\n" "$FAKE_EXE"\nexit 0\n' > "$T/shims/readlink"
chmod +x "$T/shims/logger" "$T/shims/pidof" "$T/shims/readlink"

# сценарий A — апгрейд с живым демоном на удалённом (заменённом ipk) образе:
# echo-маркер с pid + факт старого образа + ручка рестарта; logger получил
# сообщение (тег kgate-postinst, версия пакета); rc=0
FAKE_PIDOF="8149" FAKE_EXE="/opt/sbin/kgate (deleted)" FAKE_LOGGER_LOG="$T/logger-a.log" \
  PATH="$T/shims:$PATH" sh "$T/rr-block.sh" > "$T/rr-a.log" 2>&1 \
  || fail "restart-required (upgrade-running): rc!=0 — маркер не должен валить postinst"
grep -q 'RESTART REQUIRED' "$T/rr-a.log" || fail "restart-required: нет echo-маркера в stdout opkg: $(cat "$T/rr-a.log")"
grep -q 'pid 8149' "$T/rr-a.log" || fail "restart-required: pid демона не в маркере"
grep -q 'УДАЛЁННЫЙ старый образ' "$T/rr-a.log" || fail "restart-required: факт старого образа (/proc/exe deleted) не отражён"
grep -q '/opt/etc/init.d/S99kgate restart' "$T/rr-a.log" || fail "restart-required: нет ручки рестарта в маркере"
grep -q 'kgate-postinst' "$T/logger-a.log" && grep -q 'RESTART REQUIRED' "$T/logger-a.log" \
  || fail "restart-required: logger-строка не в syslog-канале (тег/текст): $(cat "$T/logger-a.log")"
grep -q '0.0.0-test-1' "$T/logger-a.log" || fail "restart-required: установленная версия не в logger-строке"
ok "restart-required upgrade-running: echo + logger, pid/старый-образ/ручка, rc=0"

# сценарий B — свежая установка (демона нет): ветка «демон не запущен»,
# ручка start вместо restart
FAKE_PIDOF="" FAKE_EXE="" FAKE_LOGGER_LOG="$T/logger-b.log" \
  PATH="$T/shims:$PATH" sh "$T/rr-block.sh" > "$T/rr-b.log" 2>&1 \
  || fail "restart-required (fresh): rc!=0"
grep -q 'демон не запущен' "$T/rr-b.log" && grep -q '/opt/etc/init.d/S99kgate start' "$T/rr-b.log" \
  || fail "restart-required (fresh): нет ветки «демон не запущен» с ручкой start: $(cat "$T/rr-b.log")"
ok "restart-required fresh: ветка «демон не запущен» + ручка start"

# сценарий C — провал каналов (logger/readlink отсутствуют в PATH): rc=0,
# echo-маркер жив (громкость не зависит от утилит)
mkdir -p "$T/shims2" && cp "$T/shims/pidof" "$T/shims2/pidof"
FAKE_PIDOF="8149" PATH="$T/shims2:/usr/bin:/bin" sh "$T/rr-block.sh" > "$T/rr-c.log" 2>&1 \
  || fail "restart-required (no logger/readlink): rc!=0 — провал каналов не должен валить postinst"
grep -q 'RESTART REQUIRED' "$T/rr-c.log" || fail "restart-required: echo-маркер пропал при отсутствии logger: $(cat "$T/rr-c.log")"
ok "restart-required resilience: без logger/readlink — rc=0, echo жив"

# ---------- 3. Makefile-пины ----------
grep -q '^SB_MIPSLE_VER := ' Makefile || fail "Makefile: нет SB_MIPSLE_VER"
SB_SHA=$(sed -n 's/^SB_MIPSLE_SHA256 := \([0-9a-f]\{64\}\)$/\1/p' Makefile)
[ -n "$SB_SHA" ] || fail "Makefile: SB_MIPSLE_SHA256 не 64-hex pin"
grep -q 'sing-box-$(SB_MIPSLE_VER)-linux-mipsle-softfloat.tar.gz' Makefile \
  || fail "Makefile: SB_MIPSLE_URL не ссылается на linux-mipsle-softfloat ассет"
MAKE_SB=$(sed -n 's/^SINGBOX_VER := \([0-9.]*\)$/\1/p' Makefile)
MAKE_SB_M=$(sed -n 's/^SB_MIPSLE_VER := \([0-9.]*\)$/\1/p' Makefile)
INST_SB=$(sed -n 's/^SINGBOX_VER=\([0-9.]*\).*$/\1/p' scripts/install.sh)
# Two engine pin lines (v1.19.4 k8-batch): the arm64 line (Makefile
# SINGBOX_VER) must equal install.sh SINGBOX_VER — one engine across build
# and installer paths. SB_MIPSLE_VER is a SEPARATE field-tested line
# (KN-1810, own sha256 pin): since v1.19.2 the field runs arm64 musl
# 1.14.11 (bit-parity, binary sha256 64063d77…) while mipsle stays 1.14.10 —
# three-way equality is no longer the invariant.
[ -n "$MAKE_SB" ] && [ "$MAKE_SB" = "$INST_SB" ] \
  || fail "пины arm64-линии рассинхронизированы: Makefile SINGBOX_VER=$MAKE_SB != install.sh SINGBOX_VER=$INST_SB"
[ -n "$MAKE_SB_M" ] || fail "Makefile: SB_MIPSLE_VER отсутствует — mipsle-линия обязана остаться запиненной"
ok "пины: SINGBOX_VER=$MAKE_SB (Makefile=install.sh), SB_MIPSLE_VER=$MAKE_SB_M (своя линия, sha256 64-hex)"

grep -q 'build-ipk-mipsel.sh' Makefile && fail "Makefile: sed-костыль build-ipk-mipsel.sh ещё жив"
grep -q 'scripts/build-ipk.sh $(VERSION)-mipsel build/kgate-mipsle build/sing-box-mipsle mipsel-3.4' Makefile \
  || fail "Makefile: ipk-mipsel не передаёт mipsel-3.4 в build-ipk.sh"
ok "ipk-mipsel: sed-костыль удалён, ARCH передаётся аргументом"

# R16 C1 (security SC-1): arm64-линия обязана нести свой 64-hex пин tarball'а и
# исполнять его в build/sing-box до распаковки (форма — зеркало mipsle); пин
# кросс-сверен с install.sh SINGBOX_SHA256_arm64 (тот же linux-arm64-musl ассет).
# Размещено ПОСЛЕ цитируемой ADR-0006 строки 329 (class «код сдвинулся после
# репина» — анкор не должен двигать запиненные docs-координаты).
SB_SHA_A=$(sed -n 's/^SB_SHA256 := \([0-9a-f]\{64\}\)$/\1/p' Makefile)
[ -n "$SB_SHA_A" ] || fail "Makefile: нет SB_SHA256 (64-hex пин linux-arm64-musl tarball) — supply-chain гейт R16 C1 потерян"
grep -Fq '"$(SB_SHA256)  build/sb.tgz" | sha256sum -c -' Makefile \
  || fail "Makefile: build/sing-box не верифицирует скачанный tarball по SB_SHA256 (sha256sum -c до tar) — R16 C1"
INST_SHA_A=$(sed -n 's/^SINGBOX_SHA256_arm64="\([0-9a-f]\{64\}\)".*/\1/p' scripts/install.sh)
[ "$SB_SHA_A" = "$INST_SHA_A" ] \
  || fail "SB_SHA256 (Makefile) != SINGBOX_SHA256_arm64 (install.sh) — один ассет, пины рассинхронизированы (R16 C1)"
ok "R16 C1: SB_SHA256 (arm64-musl tarball) запинен, исполняется в цели, == install.sh pin"

# F-7 (design, колесо-Е C6): все deploy-sing-box-/ipk-sing-box- суффиксы —
# 12 hex; в build-ipk.sh не должно остаться 8-среза (тот же антиколлизия-
# аргумент, что C5 S8 на deploy-пути; Go-зеркало гейта —
# TestEvidenceSuffixWidthGate_C8 в deployer/internal/deploy (модуль kgate/deployer с волны F F3))
if grep -q 'cut -c1-8' scripts/build-ipk.sh; then
  fail "F-7: build-ipk.sh содержит cut -c1-8 (sha8-коллизия двух чужих улик)"
fi
grep -q 'ipk-sing-box-\$(echo "\$EG_SHA" | cut -c1-12)' scripts/build-ipk.sh \
  || fail "F-7: суффикс ipk-sing-box-* не cut -c1-12 (паритет с deploy-sing-box-*)"
ok "F-7: evidence-суффиксы 12 hex (структурный гейт build-ipk.sh)"

# ---------- 4. структурные ассерты (bash -n + field-уроки 9c1071c) ----------
for f in scripts/build-ipk.sh scripts/build-feed.sh scripts/deploy-keenetic.sh scripts/install.sh examples/S99kgate examples/ndm-commands.sh; do
  bash -n "$f" || fail "bash -n: $f"
done
ok "bash -n: все скрипты парсятся"

grep -q 'auto_detect_interface": false' examples/etc/sing-box/config.json \
  || fail "шаблон sing-box: нет route.auto_detect_interface=false (ndm-ядро, 9c1071c)"
grep -q '^GW=$(ndmc' examples/ndm-commands.sh \
  || fail "ndm-commands.sh: пин не через GATEWAY default-маршрута (9c1071c)"
grep -q '^ndmc -c "ip route 0.0.0.0/0 Proxy0"$' examples/ndm-commands.sh \
  || fail "ndm-commands.sh: нет standby-дефолта 0/0 Proxy0 (9c1071c)"
grep -q '^ndmc -c "ip name-server 77.88.8.8"' examples/ndm-commands.sh \
  && fail "ndm-commands.sh: мёртвый name-server 77.88.8.8 вернулся (9c1071c: ТСПУ режет внешний UDP:53)"
grep -q '^ndmc -c "ip route 77.88.8.8' examples/ndm-commands.sh \
  && fail "ndm-commands.sh: мёртвый pin 77.88.8.8 вернулся (9c1071c)"
grep -q 'verify standby 0/0 via Proxy0' deployer/internal/deploy/deploy.go \
  || fail "deploy.go: нет presence-gate standby 0/0 Proxy0 (9c1071c)"
grep -q 'un-route stale' deployer/internal/deploy/deploy.go \
  && fail "deploy.go: старый un-route шаг вернулся (9c1071c заменил его presence-gate)"
grep -q 'dnsUpstreamsUnbindScript' deployer/internal/deploy/deploy.go \
  || fail "deploy.go: потерян kgate-015 dns-upstreams unbind (пересечение 9c1071c x main)"
grep -q '^ndmc -c "no ip route $SERVER_IP ISP"' examples/ndm-commands.sh \
  || fail "ndm-commands.sh: нет cleanup легаси on-link пина \$SERVER_IP перед GW-формой (каскад-2 P2)"
grep -q '^ndmc -c "no ip route 77.88.8.8 ISP"' examples/ndm-commands.sh \
  || fail "ndm-commands.sh: нет cleanup легаси пина 77.88.8.8 перед GW-формой (каскад-2 P2)"
# Поле 17.12 (полный блэкаут VPN): gateway-less point-to-point дефолт (t2s0)
# больше не FATAL — apply умирал, пины не восстанавливались. Новый контракт:
# dev-форма для ppp/t2s/tun/wg + WARN, иначе WARN; apply продолжается.
grep -qE '^[[:space:]]*echo "WARN: дефолт без next-hop' examples/ndm-commands.sh \
  || fail "ndm-commands.sh: нет dev-формы пина для gateway-less point-to-point (поле 17.12)"
grep -qE 'WARN: шлюз дефолтного маршрута не распознан' examples/ndm-commands.sh \
  || fail "ndm-commands.sh: нет WARN-ветки нераспознанного шлюза (поле 17.12)"
# exit-1-гвард скоупится пин-секцией (QA-ревью 17.12: легитимный exit 1 в
# другой секции файла давал ложный RED с вводящим в заблуждение текстом)
sed -n '/# PIN-SECTION-BEGIN/,/# PIN-SECTION-END/p' examples/ndm-commands.sh | grep -qE '^[[:space:]]*exit 1' \
  && fail "ndm-commands.sh: остался exit 1 в pin-секции (поле 17.12: apply не блокируется пином)"
# DEFIF-SCAN-FIELDS: парсер WAN-дефолта сканирует поля и отсекает tun-строку
grep -q 'DEFIF-SCAN-FIELDS' examples/ndm-commands.sh \
  || fail "ndm-commands.sh: DEFIF-парсер не на скане полей (QA-ревью 17.12: \$NF брал метрику, пин молча не ставился)"
grep '^DEFIF=' examples/ndm-commands.sh | grep -q 'Proxy0' \
  || fail "ndm-commands.sh: DEFIF-парсер не отсекает tun-строку по Proxy0"
# функциональная проба парсера гонит БОЕВОЙ awk из ndm-commands.sh (P3
# quality-ревью 17.12: копия однострочника не ловит дрейф тела). Литерал
# ниже — НЕ вызов head, а sed-паттерн, байтово сверяемый с obsolescent-
# формой «head» без ключа -n в examples/ndm-commands.sh (pinned-долг
# KGATE/P15): конверсия ДО починки examples сломает извлечение; исключение
# запинено в TestHeadPortability_C13 (круг 11 quality P3-4), снимается
# вместе с долгом.
DEFIF_AWK=$(sed -n "s/^DEFIF=.*| awk '//p" examples/ndm-commands.sh | sed "s/' | head -1)\$//")
[ -n "$DEFIF_AWK" ] || fail "ndm-commands.sh: не извлёк DEFIF-awk (изменилась структура строки — синхронизируй тест)"
parse_defif() { awk "$DEFIF_AWK"; }
got=$(printf '0.0.0.0/0\t0.0.0.0\tProxy0\tU\t1000\n0.0.0.0/0\t91.238.91.1\tISP\tU\t1000\n' | parse_defif)
[ "$got" = "ISP" ] || fail "DEFIF-парсер: WAN-дефолт не распознан (got: '$got', хочу ISP)"
got=$(printf '0.0.0.0/0\t0.0.0.0\tt2s0\tU\t1000\n' | parse_defif)
[ "$got" = "t2s0" ] || fail "DEFIF-парсер: gateway-less p2p-дефолт не распознан (got: '$got', хочу t2s0)"
ok "DEFIF-парсер: скан полей, WAN- и t2s0-фикстуры распознаны"
grep -q 'proxy0Missing' deployer/internal/deploy/deploy.go \
  || fail "deploy.go: нет presence-гейта Proxy0 (каскад-2 P1: verify standby только при существующем Proxy0)"
grep -q 'InsecureSkipVerify:    true, //nolint:gosec // trust-on-pin' internal/dnsprobe/dnsprobe.go \
  || fail "dnsprobe.go: режим пина изменён (trust-on-pin) или пропала no-pin chain-validation (каскад-2 P2)"
ok "field-уроки 9c1071c закодированы; kgate-015 блок не задет; каскад-2: cleanup-пины, fail-loud шлюза, presence-гейт"

# build-feed.sh: чтение control нашего tar-формата (ar на нём не работает)
tar -xzOf "$IPK_A" ./control.tar.gz | tar -xz -C "$T/cf" 2>/dev/null && grep -q '^Package: kgate' "$T/cf/control" \
  || fail "build-feed паттерн (tar-в-tar) не читает наш ipk"
grep -q 'ar p' scripts/build-feed.sh || fail "build-feed.sh: ar-fallback для чужих ipk удалён"
ok "build-feed.sh: tar-чтение control (наш формат) + ar-fallback"

# ---------- 5. каскад-2: build-feed fail-loud на битых ipk, build-ipk VER/ARCH ----------
mk_valid_ipk() { # $1 = путь результата: минимальный ipk нашего tar-формата
	local W
	W=$(mktemp -d)
	mkdir -p "$W/c"
	printf 'Package: kgate\nVersion: 0.0.0-test-1\nArchitecture: aarch64-3.10\nDescription: test\n' > "$W/c/control"
	tar -czf "$W/control.tar.gz" -C "$W/c" control
	printf '2.0\n' > "$W/debian-binary"
	tar -czf "$1" -C "$W" ./debian-binary ./control.tar.gz
	rm -rf "$W"
}

# битый среди валидных → rc=1 с перечнем (НЕ тихий skip при rc=0)
mkdir -p "$T/src-mixed" "$T/feed-mixed"
mk_valid_ipk "$T/src-mixed/kgate_0.0.0-test-1_aarch64-3.10.ipk"
printf 'это не tar, а мусор' > "$T/src-mixed/kgate_0.0.0-broken-1_aarch64-3.10.ipk"
if bash scripts/build-feed.sh "$T/src-mixed" "$T/feed-mixed" >"$T/feed-mixed.log" 2>&1; then
	fail "build-feed.sh: битый ipk среди валидных — rc=0 (skip-loud вернулся, каскад-2 P2)"
fi
grep -q 'kgate_0.0.0-broken-1_aarch64-3.10.ipk' "$T/feed-mixed.log" \
  || fail "build-feed.sh: перечень битых ipk не выведен: $(cat "$T/feed-mixed.log")"
[ ! -f "$T/feed-mixed/Packages" ] || fail "build-feed.sh: фид опубликован при битом ipk"
ok "build-feed.sh: битый среди валидных → rc=1 + перечень"

# только битые → rc=1
mkdir -p "$T/src-broken" "$T/feed-broken"
printf 'мусор' > "$T/src-broken/kgate_0.0.0-broken-1_aarch64-3.10.ipk"
if bash scripts/build-feed.sh "$T/src-broken" "$T/feed-broken" >/dev/null 2>&1; then
	fail "build-feed.sh: только битые ipk — rc=0"
fi
ok "build-feed.sh: только битые → rc=1"

# только валидные → rc=0 (регресс-контроль fail-loud не сломал happy path)
mkdir -p "$T/src-ok" "$T/feed-ok"
mk_valid_ipk "$T/src-ok/kgate_0.0.0-test-1_aarch64-3.10.ipk"
bash scripts/build-feed.sh "$T/src-ok" "$T/feed-ok" >"$T/feed-ok.log" 2>&1 \
  || fail "build-feed.sh: валидный ipk — rc!=0: $(cat "$T/feed-ok.log")"
grep -q '^Package: kgate' "$T/feed-ok/Packages" || fail "build-feed.sh: Packages без Package: kgate"
ok "build-feed.sh: только валидные → rc=0, индекс собирается"

# Depends индекса = ЗЕРКАЛО control (инцидент 22.12: хардкод «…, ca-bundle»
# обещал зависимость, которой в ipk нет — 22 записи чинили вручную).
# Контракт: Depends из control — ДОСЛОВНО (зеркальность проверяем ОТЛИЧНЫМ
# от дефолта значением); нет Depends в control — дефолт «iptables,
# openssh-server»; «ca-bundle» в индексе не изобретается.
grep -qE '^Depends:.*ca-bundle' scripts/build-feed.sh \
  && fail "build-feed.sh: хардкод ca-bundle в Depends вернулся (инцидент 22.12 — Depends зеркалит control)"
dep_of() { awk '/^Depends:/{sub(/^Depends: /,""); print; exit}' "$1"; }
mk_ipk_dep() { # $1 = путь результата, $2 = Depends-строка ('' = без Depends)
	local W
	W=$(mktemp -d); mkdir -p "$W/c"
	{ printf 'Package: kgate\nVersion: 0.0.0-test-1\nArchitecture: aarch64-3.10\n'
	  [ -n "$2" ] && printf 'Depends: %s\n' "$2"
	  printf 'Description: test\n'; } > "$W/c/control"
	tar -czf "$W/control.tar.gz" -C "$W/c" control
	printf '2.0\n' > "$W/debian-binary"
	tar -czf "$1" -C "$W" ./debian-binary ./control.tar.gz
	rm -rf "$W"
}
mkdir -p "$T/src-dep" "$T/feed-mirror" "$T/feed-nodep"
mk_ipk_dep "$T/src-dep/kgate_0.0.0-test-1_aarch64-3.10.ipk" 'iptables'
bash scripts/build-feed.sh "$T/src-dep" "$T/feed-mirror" >/dev/null 2>&1 \
  || fail "build-feed.sh (зеркало): rc!=0"
got=$(dep_of "$T/feed-mirror/Packages")
[ "$got" = "iptables" ] \
  || fail "build-feed.sh: Depends не зеркалит control (got: '$got', хочу 'iptables')"
mk_ipk_dep "$T/src-dep/kgate_0.0.0-test-1_aarch64-3.10.ipk" ''
bash scripts/build-feed.sh "$T/src-dep" "$T/feed-nodep" >/dev/null 2>&1 \
  || fail "build-feed.sh (дефолт): rc!=0"
got=$(dep_of "$T/feed-nodep/Packages")
[ "$got" = "iptables, openssh-server" ] \
  || fail "build-feed.sh: control без Depends — дефолт не применён (got: '$got')"
! grep -q 'ca-bundle' "$T/feed-mirror/Packages" "$T/feed-nodep/Packages" \
  || fail "build-feed.sh: ca-bundle изобретается в индексе"
ok "build-feed.sh: Depends = зеркало control (дословно), дефолт при пустом control, ca-bundle не изобретается"

# build-ipk.sh: VER/ARCH regex-валидация (каскад-2 P3) — метасимволы fail-loud
if IPK_DIR="$T/out-bad" bash scripts/build-ipk.sh '1.0; rm -rf /' "$T/kgate-bin" "$T/sb-bin" >"$T/ver.log" 2>&1; then
	fail "build-ipk.sh: VER с shell-метасимволом принят"
fi
grep -q 'FATAL: VER' "$T/ver.log" || fail "build-ipk.sh: нет FATAL на битом VER: $(cat "$T/ver.log")"
if IPK_DIR="$T/out-bad" bash scripts/build-ipk.sh 0.0.0-test "$T/kgate-bin" "$T/sb-bin" 'aarch64$(x)' >"$T/arch.log" 2>&1; then
	fail "build-ipk.sh: ARCH с shell-метасимволом принят"
fi
grep -q 'FATAL: ARCH' "$T/arch.log" || fail "build-ipk.sh: нет FATAL на битом ARCH: $(cat "$T/arch.log")"
ok "build-ipk.sh: VER/ARCH regex-валидация fail-loud"

# W9: тест-версии мipsel-ноги (Makefile клеит $(VERSION)-mipsel) — форма
# X.Y.Z-test.N-mipsel легальна (regex допускает несколько дефис-сегментов),
# метасимволы по-прежнему fail-loud.
if IPK_DIR="$T/out-bad" bash scripts/build-ipk.sh '1.19.6-test.1-mipsel' "$T/kgate-bin" "$T/sb-bin" 'mipsel-3.4' >"$T/ver-ok.log" 2>&1; then
	: # полная сборка на заглушках может уйти дальше regex — это тоже приемлемо
elif grep -q 'FATAL: VER' "$T/ver-ok.log"; then
	fail "build-ipk.sh: форма 1.19.6-test.1-mipsel отвергнута VER_RE (W9-дефект): $(cat "$T/ver-ok.log")"
fi
ok "build-ipk.sh: VER принимает X.Y.Z-test.N-mipsel (W9), метасимволы всё так же reject"

# ---------- KGATE_INTERNAL_IPK: гейт cred-embedded one-shot (каскад 16.12 G0) ----------
# Песочница с examples/assets-копиями и маркер-кредом в local/etc: dev-машина с
# local/etc обязана давать САНИТИЗИРОВАННЫЙ ipk по умолчанию, cred-embedded —
# только с явным флагом. Маркер — фейковая строка, не реальные креды.
REPO="$(pwd)"
SB="$T/sbx"
mkdir -p "$SB/examples/etc/sing-box" "$SB/local/etc/kgate" "$SB/assets"
cp examples/S99kgate examples/ndm-commands.sh examples/kgate.yaml.example "$SB/examples/" 2>/dev/null || fail "sandbox: examples-копирование упало"
[ -f examples/etc/sing-box/config.json ] && cp examples/etc/sing-box/config.json "$SB/examples/etc/sing-box/" || printf '{}\n' > "$SB/examples/etc/sing-box/config.json"
cp assets/ca-bundle.crt "$SB/assets/"
printf 'server: KGATE-INTERNAL-TEST-MARKER\n' > "$SB/local/etc/kgate/kgate.yaml"
# sanitized default: local/etc ЕСТЬ, флага НЕТ → маркер обязан отсутствовать
( cd "$SB" && IPK_DIR="$T/out-def" bash "$REPO/scripts/build-ipk.sh" 0.0.0-test "$T/kgate-mipsle" "$T/sb-mipsle" mipsel-3.4 >"$T/def.log" 2>&1 ) \
  || fail "sanitized ipk (default, sandbox) упал: $(tail -3 "$T/def.log")"
DEF_YAML=$(tar -xzOf "$T/out-def/kgate_0.0.0-test-1_mipsel-3.4.ipk" ./data.tar.gz | tar -xzO opt/etc/kgate/kgate.yaml.example)
echo "$DEF_YAML" | grep -q "KGATE-INTERNAL-TEST-MARKER" && fail "САНТИЗАЦИЯ ПРОРВАНА: маркер-кред в default ipk без KGATE_INTERNAL_IPK"
ok "KGATE_INTERNAL_IPK: default ipk sanitized (маркер-кред не попал)"
# internal: флаг ЕСТЬ → маркер обязан присутствовать в staged yaml.example
( cd "$SB" && IPK_DIR="$T/out-int" KGATE_INTERNAL_IPK=1 bash "$REPO/scripts/build-ipk.sh" 0.0.0-test "$T/kgate-mipsle" "$T/sb-mipsle" mipsel-3.4 >/dev/null 2>&1 ) \
  || fail "internal ipk (KGATE_INTERNAL_IPK=1) упал"
INT_YAML=$(tar -xzOf "$T/out-int/kgate_0.0.0-test-1_mipsel-3.4.ipk" ./data.tar.gz | tar -xzO opt/etc/kgate/kgate.yaml.example)
echo "$INT_YAML" | grep -q "KGATE-INTERNAL-TEST-MARKER" || fail "internal ipk: маркер-кред не дошёл до staged yaml.example"
ok "KGATE_INTERNAL_IPK=1: cred-embedded one-shot работает"
# local/etc/sing-box без флага = SANITIZED + громкий WARN (каскад P1: креды не встраиваются НИКОГДА)
( cd "$SB" && mkdir -p local/etc/sing-box && printf '{"password":"FAKE-CRED-MARKER"}\n' > local/etc/sing-box/config.json && IPK_DIR="$T/out-leak" bash "$REPO/scripts/build-ipk.sh" 0.0.0-test "$T/kgate-mipsle" "$T/sb-mipsle" mipsel-3.4 >"$T/leak.log" 2>&1 ) \
  || fail "sanitized-with-local/etc сборка упала: $(tail -2 "$T/leak.log")"
grep -q "FAKE-CRED-MARKER" "$T/leak.log" && fail "cred-утечка: маркер-кред встроился без флага"
LEAK_YAML=$(tar -xzOf "$T/out-leak/kgate_0.0.0-test-1_mipsel-3.4.ipk" ./data.tar.gz | tar -xzO opt/etc/sing-box/config.json.example 2>/dev/null)
echo "$LEAK_YAML" | grep -q "FAKE-CRED-MARKER" && fail "cred-утечка в config.json.example без флага"
echo "$LEAK_YAML" | grep -q "HY2_PASSWORD" || fail "sanitized config потерял плейсхолдер HY2_PASSWORD"
grep -q "WARN: local/etc/sing-box/config.json exists" "$T/leak.log" || fail "нет WARN о санитизации local/etc: $(tail -2 "$T/leak.log")"
ok "local/etc без флага = sanitized + WARN, креды не утекли"

echo "ALL PASS: mips-native tests"
