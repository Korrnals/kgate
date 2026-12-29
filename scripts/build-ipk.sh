#!/usr/bin/env bash
# build-ipk.sh <VERSION> <kgate-bin> <sing-box-bin> [ARCH]
# Собирает Entware .ipk. ФОРМАТ ВАЖЕН: ipk для Entware/opkg — это
# gzip(tar), внутри tar'а три файла:
#   ./debian-binary   (текст "2.0\n")
#   ./control.tar.gz  (control, conffiles, postinst)
#   ./data.tar.gz     (дерево /opt)
# Классический Debian ar-формат этим opkg НЕ читается («Malformed package»).
# ARCH: opkg architecture token (default: aarch64-3.10); mipsel legacy —
# mipsel-3.4 (Entware mipselsf-k3.4 repo token, сверено с Packages-индексом
# bin.entware.net 2026-12-15).
set -euo pipefail
VER=${1:?usage: build-ipk.sh <version> <kgate-bin> <sing-box-bin> [ARCH]}
KGATE_BIN=${2:?}
SB=${3:?}
ARCH=${4:-${ARCH:-aarch64-3.10}}
RULESETS_DIR=${RULESETS_DIR:-}
OUT_DIR=${IPK_DIR:-dist}

# VER/ARCH идут в имя артефакта и control-файл (каскад-2, P3): shell-метасимвол
# или пустота в аргументах отравили бы имя пакета и путь установки — fail-loud
# ДО любых файловых операций.
VER_RE='^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)*$' # 1.13.0 | 1.13.0-mipsel | 1.13.0-test.1-mipsel (wave W9)
ARCH_RE='^[a-z0-9]+(-[0-9.]+)?$'                   # aarch64-3.10 | mipsel-3.4
[[ "$VER" =~ $VER_RE ]] || { echo "FATAL: VER \"$VER\" не формы X.Y.Z[-суффикс] (regex: $VER_RE)" >&2; exit 1; }
[[ "$ARCH" =~ $ARCH_RE ]] || { echo "FATAL: ARCH \"$ARCH\" не формы <opkg-token>[-<abi>] (regex: $ARCH_RE)" >&2; exit 1; }

# ELF-гейт архитектуры (INC-1712, инцидент 17.12): в aarch64-ipk уехал
# mipsle sing-box → на Ultra `exec format error` → crash-loop → kill-switch →
# LAN без интернета ~1.5 ч. Machine-тип проверяем ДО упаковки, fail-loud:
#   aarch64 = ELFCLASS64 (байт 4 = 2), e_machine = 183 (байты 18-19 = b7 00);
#   mipsle  = ELFCLASS32 (байт 4 = 1), e_machine = 8   (байты 18-19 = 08 00).
elf_arch() { # $1 = бинарь → печатает "класс:machine_hi:machine_lo"
  local c m1 m2
  c=$(od -A n -t u1 -j 4  -N 1 "$1" | tr -d ' ')
  m1=$(od -A n -t u1 -j 18 -N 1 "$1" | tr -d ' ')
  m2=$(od -A n -t u1 -j 19 -N 1 "$1" | tr -d ' ')
  echo "${c}:${m1}:${m2}"
}
expect_arch() { # $1 = ARCH, $2 = файл, $3 = роль
  local want=""
  case "$1" in
    aarch64-3.10) want="2:183:0" ;;
    mipsel-3.4)   want="1:8:0"   ;;
    *) echo "FATAL: ARCH \"$1\" вне whitelist {aarch64-3.10, mipsel-3.4} — INC-1712-гейт не сможет проверить архитектуру бинарей." >&2; exit 1 ;;
  esac
  local got; got=$(elf_arch "$2")
  [[ "$got" == "$want" ]] || {
    echo "FATAL: $3 ($2) не той архитектуры для $ARCH — got ELF($got), want $want. INC-1712-гейт: упаковка прервана." >&2
    exit 1
  }
}
[ -f "$KGATE_BIN" ] || { echo "FATAL: kgate-бинарь не найден: $KGATE_BIN" >&2; exit 1; }
[ -f "$SB" ]        || { echo "FATAL: sing-box-бинарь не найден: $SB" >&2; exit 1; }
expect_arch "$ARCH" "$KGATE_BIN" "kgate"
expect_arch "$ARCH" "$SB" "sing-box"

PKG="${OUT_DIR}/kgate_${VER}-1_${ARCH}.ipk"

T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/debian-binary" "$T/control" "$T/data/opt/sbin" "$T/data/opt/etc/init.d" \
         "$T/data/opt/etc/kgate" "$T/data/opt/etc/sing-box/rulesets"

# 1) debian-binary
printf '2.0\n' > "$T/debian-binary/debian-binary"

# 2) control
cat > "$T/control/control" <<EOF
Package: kgate
Version: ${VER}-1
Architecture: ${ARCH}
Maintainer: Korrnals
Depends: iptables, openssh-server
Description: VPN-stack supervisor for Netcraze/Keenetic (sing-box + tolerant socks relay + mTLS API)
EOF
cat > "$T/control/conffiles" <<'EOF'
EOF
cat > "$T/control/postinst" <<'EOF'
#!/bin/sh
# First install: seed live configs from the shipped templates. Files created
# here are NOT opkg-owned, so package remove/reinstall never clobbers them.
[ -f /opt/etc/kgate/kgate.yaml ] || cp /opt/etc/kgate/kgate.yaml.example /opt/etc/kgate/kgate.yaml
[ -f /opt/etc/sing-box/config.json ] || cp /opt/etc/sing-box/config.json.example /opt/etc/sing-box/config.json
echo "kgate: fill in the real server/password in /opt/etc/sing-box/config.json"
echo "kgate: (placeholders HY2_PASSWORD / hy2.example.com WILL NOT work),"
echo "kgate: then: /opt/etc/init.d/S99kgate start"
EOF

# ---- engine-guard (v1.19.4 P1-2): пин движка + бэкап + чужой-движок-детект ----
# Инцидент 25.12: релизный ipk 1.19.3 заменил полевой движок 1.14.11 (sha
# 64063d77…) на 1.14.10 — восстановлен вручную из бэкапа ДО рестарта. Гард:
#   - пин = установленная конфиг-точка /opt/etc/kgate/engine.pin с ОБЪЯВЛЕННЫМИ
#     сборкой значениями (Makefile SB_DECL_VER — $(SINGBOX_VER)/$(SB_MIPSLE_VER),
#     sha256 — фактический sha упакованного здесь бинаря): источник пина не
#     зависит от порядка мерджей ног поезда;
#   - бэкап /opt/etc/kgate/engine-backup/sing-box: write-once (preinst сеет ДО
#     распаковки, здесь — только если ещё нет), refresh демоном при совпадении
#     с пином; restore-источник при подмене движка чужим ipk;
#   - постинст сравнивает движок ipk с прежним пином поля: ipk с движком НЕ
#     строго НОВЕЕ пина (класс инцидента, включая равные версии с другими
#     байтами) не переписывает пин и восстанавливает полевой движок из бэкапа
#     ГРОМКО; легитимный апгрейд (объявленная версия строго НОВЕЕ пина)
#     принимает новый пин честно (F4, каскад-Е: прежняя проза инвертировала).
# Блок пишется отдельным файлом с плейсхолдерами + sed: heredoc-литерал без
# build-shell-расширений, подставляются ровно два значения.
EG_DECL_VER="${SB_DECL_VER:-}"
if [ -z "$EG_DECL_VER" ]; then
  echo "WARN: SB_DECL_VER не задан — engine.pin уйдёт без version-label (Makefile обязан передавать \$(SINGBOX_VER) / \$(SB_MIPSLE_VER))" >&2
fi
EG_DECL_SHA=$(sha256sum "$SB" | awk '{print $1}')
cat > "$T/eg-block.sh" <<'EGEOF'

# ---- engine-guard (v1.19.4 P1-2): пин движка + бэкап + чужой-движок-детект ----
# C10 P1 (поле 29.12, Netcraze): applet `timeout` ОТСУТСТВУЕТ в PATH роутера
# (`/opt/bin/sh: timeout: not found`). В deploy-пути зависание отсекает
# per-call бюджет транспорта (watchdog в не-PTY ветке sshRunner.exec,
# W7 design F-1 — НЕ ctx: у exec ctx не было и нет; атрибуция «Go-ctx рвёт
# ssh-вызов» была ложью и переписана), но postinst исполняется opkg
# СИНХРОННО и вообще без Go-бюджетов — зависший на FIFO sha256sum/cp повесил
# бы установку. Форма:
#   (a) бюджет timeout гейтится наличием applet (`command -v`): EG_T пуст —
#       sha256sum идёт напрямую;
#   (b) где sha пишется, вызов предваряется [ -f ] с ГРОМКОЙ skip-веткой.
#       Обоснование предиката: -f работает через stat() и ФАЙЛ НЕ ОТКРЫВАЕТ
#       — зависнуть на нём нельзя; для FIFO он ЛОЖЕН (S_ISREG false), ложны
#       и для симлинга на chardev (/dev/zero-ловушку) и для каталога.
#       Вариант `[ -s X ] && [ ! -d X ]` ОТВЕРГНУТ: -s на FIFO с набитым
#       буфером ИСТИННЕН — ловушка не снимается. Резидуум (осознанный,
#       root-класс KGATE/P11): TOCTOU между stat-тестом и чтением — при
#       наличии applet его добирает EG_T, без appleta — принятое зависание
#       возможного перехитрившего оператора root.
EG_PIN=/opt/etc/kgate/engine.pin
EG_BAK=/opt/etc/kgate/engine-backup/sing-box
EG_DECL_VER='@SB_DECL_VER@'
EG_DECL_SHA='@SB_DECL_SHA@'
mkdir -p /opt/etc/kgate/engine-backup 2>/dev/null
EG_T=""; command -v timeout >/dev/null 2>&1 && EG_T="timeout 20"
# C10 P3 (security P3-5, задача 4): уборка осиротевших .part — НАД всеми
# ветвями гейтов. Прежняя уборка жила внутри tamper-ветки: accept-путь и
# путь «бэкап отсутствует/не совпал» оставляли осколок оборванной публикации
# висеть до следующего sha-совпадения.
for p in /opt/etc/kgate/engine-backup/.ipk-sing-box-*.part; do if [ -e "$p" ]; then echo "engine-guard:   ГРОМКИЙ: предыдущая улика не опубликована до конца (остался .part): $p — снимается"; fi; done
rm -f /opt/etc/kgate/engine-backup/.ipk-sing-box-*.part 2>/dev/null
# W7 design F-7 (tmp-семейный свип, та же дисциплина над ветвлениями; Go-сторона —
# engine_pin.go tmpSweepLines, паритет W8 design D5): осколки tmp прошлого
# оборванного прогона — pin-write ($EG_PIN.tmp.$$), backup-seed/refresh
# (sing-box.tmp.* — свои имена; .seed./.refresh.* — семья deploy-пути, та же
# флешь). [ -e ]-гейт: busybox-глоб без совпадения остаётся литералом —
# ложной работы/ошибки нет. Текущий прогон исключён (*.$$ — инвариант
# tmp.$$ «имя unique на вызов»): свип не трёт свой же живой tmp.
for p in /opt/etc/kgate/engine.pin.tmp.* /opt/etc/kgate/engine-backup/sing-box.tmp.* /opt/etc/kgate/engine-backup/sing-box.refresh.* /opt/etc/kgate/engine-backup/sing-box.seed.*; do case "$p" in *.$$) continue;; esac; if [ -e "$p" ]; then rm -rf "$p" 2>/dev/null; fi; done
eg_p12() { echo "$1" | cut -c1-12; }
eg_ver_gt() { awk -v a="$1" -v b="$2" 'BEGIN{split(a,x,".");split(b,y,".");for(i=1;i<=3;i++){if((x[i]+0)>(y[i]+0))exit 0;if((x[i]+0)<(y[i]+0))exit 1}exit 1}'; }
EG_SHA=""; EG_MEASURED=1
if [ -f /opt/sbin/sing-box ]; then
  EG_SHA=$($EG_T sha256sum /opt/sbin/sing-box 2>/dev/null | awk '{print $1}')
else
  echo "engine-guard: ГРОМКИЙ: /opt/sbin/sing-box — НЕ regular-файл (FIFO/устройство/каталог?) — sha движка не замерен"
fi
# W7 design F-6 (EG_MEASURED): [ ! -f ] выше, ИЛИ нет sha256sum (rc127 →
# пустой stdout), ИЛИ EG_T отсек зависший замер — sha НЕ измерена. При
# неизмеренной sha детект чужого не работоспособен, а перезапись пина
# декларацией ipk — ровно тот слепой регресс, от которого пин защищает;
# deploy-путь (decideEnginePin S2) при неизмеренной держит пин — зеркало.
[ -n "$EG_SHA" ] || EG_MEASURED=0
# тот же класс (postinst без ctx): sed на FIFO-подставе пина завис бы на
# open() — stat-гейт дешёв и не открывает файл.
# W7 design F-8 (портативность): интервал \{8,\} в sed — вариативен на
# старых/busybox sed; форма без интервала + shell-проверка длины.
EG_OLD_SHA=""; [ -f "$EG_PIN" ] && EG_OLD_SHA=$(sed -n 's/.*sha256=\([0-9a-fA-F]*\).*/\1/p' "$EG_PIN" 2>/dev/null)
[ "${#EG_OLD_SHA}" -ge 8 ] || EG_OLD_SHA=""
EG_OLD_VER=""; [ -f "$EG_PIN" ] && EG_OLD_VER=$(sed -n 's/.*version=\([^ ]*\).*/\1/p' "$EG_PIN" 2>/dev/null)
if [ -n "$EG_OLD_SHA" ] && [ "$EG_MEASURED" != 1 ] && [ "$EG_OLD_SHA" != "$EG_DECL_SHA" ]; then
  # W7 design F-6: неизмеренная sha живого + живой пин с sha — keep: пин и
  # бэкап НЕ трогаются (декларация ipk не записывается поверх unverifiable).
  # W8 (security P3-4 + W8-D4, п.5б): порядок зеркалит decideEnginePin —
  # та же декларация (EG_OLD_SHA == EG_DECL_SHA) идёт в write-ветку БЕЗ
  # keep-warn: идемпотентный reinstall на немеряемом роутере пин не меняет,
  # «пин оставлен» звучал бы ложно-страшно (Go-зеркало: pinWriteSame стоит
  # раньше unmeasured-keep). Первая установка (пина нет/без sha) в эту ветку
  # не попадает — пин пишется (гард не должен слепнуть), ГРОМКАЯ строка
  # «не замерен» печатается в write-ветке над записью (W8 п.5а — с C12 ни
  # одна из трёх причин не молчит).
  echo "engine-guard: ГРОМКИЙ WARN: sha256 живого /opt/sbin/sing-box НЕ замерен ([ -f ] гейт / нет sha256sum / обрезка timeout) — детект чужого не работоспособен, пин поля НЕ перезаписан декларацией ipk (пин оставлен); сверь руками: sha256sum /opt/sbin/sing-box и cat $EG_PIN"
elif [ -n "$EG_OLD_SHA" ] && [ -n "$EG_SHA" ] && [ "$EG_OLD_SHA" != "$EG_SHA" ]; then
  # ЧУЖОЙ движок = ipk НЕ несёт версию СТРОГО НОВЕЕ пина поля (decl <= old,
  # включая равные версии с другими байтами — tamper-класс): fail-safe,
  # restore + громкий WARN, пин не переписываем. Легитимный апгрейд — только
  # строго новее (F4, каскад-Е: прежняя проза инвертировала).
  if [ -z "$EG_DECL_VER" ] || ! eg_ver_gt "$EG_DECL_VER" "$EG_OLD_VER"; then
    echo "engine-guard: ГРОМКИЙ WARN: ipk несёт движок sing-box ${EG_DECL_VER:-unknown} (sha $(eg_p12 "$EG_DECL_SHA")), объявленный пин поля — ${EG_OLD_VER:-unknown} (sha $(eg_p12 "$EG_OLD_SHA"))"
    EG_BAK_SHA=""; [ -f "$EG_BAK" ] && EG_BAK_SHA=$($EG_T sha256sum "$EG_BAK" 2>/dev/null | awk '{print $1}')
    if [ -n "$EG_BAK_SHA" ] && [ "$EG_BAK_SHA" = "$EG_OLD_SHA" ]; then
      # F-7 (design, каскад-Е C6): sha8 сталкивался у двух чужих (улики
      # затирали друг друга) — суффикс 12. P3-1 (security, колесо-5): форма
      # паритета с deploy-путём (engine_pin.go evidenceScript): cp → скрытый
      # .part, sha256sum-ре-сверка сохранённой копии, mv по итогу (совпало →
      # сверенное имя; иначе → -unverified с mtime/pid; mv-отказ ГРОМКИЙ с
      # остатком .part). Прежний прямой cp -f при TOCTOU давал молчащую
      # «улику без сверки» и не ротировался (семья росла без границ).
      # Ротация keep-1-предыдущий, построчный read — без word-split.
      EV=/opt/etc/kgate/engine-backup/ipk-sing-box-$(echo "$EG_SHA" | cut -c1-12)
      EGP=/opt/etc/kgate/engine-backup/.ipk-sing-box-$(printf %s "$EG_SHA" | tr -cd 0-9a-f | cut -c1-12).part
      ls -t /opt/etc/kgate/engine-backup/ipk-sing-box-* 2>/dev/null | tail -n +2 | while IFS= read -r f; do rm -f "$f" 2>/dev/null; done
      cp -f /opt/sbin/sing-box "$EGP" 2>/dev/null
      # C10 P3-5 (задача 4): .part-уборка (loud + rm) поднята к началу блока —
      # на все ветви, не только sha-match.
      EGCP=$($EG_T sha256sum "$EGP" 2>/dev/null | awk '{print $1}' | tr -cd 0-9a-f)
      # W7 design F-3 (тег исправлен W8 quality P3-1): mv rc0 ≠ публикация —
      # mv на КАТАЛОГ кладёт .part
      # ВНУТРЬ; [ -f ЦЕЛЬ ]-подтверждение, ложный успех — отдельная ГРОМКАЯ
      # строка + снятие осколка (${EGP##*/} — форма S99-cleanup).
      if [ "$EGCP" = "$EG_SHA" ]; then
        if mv -f "$EGP" "$EV" 2>/dev/null; then
          if [ -f "$EV" ]; then echo "engine-guard: сохранённый чужой бинарь — $EV (sha256 копии сверен с замером)"; else rm -rf "$EV/${EGP##*/}" 2>/dev/null; echo "engine-guard:   ГРОМКИЙ: цель улики — КАТАЛОГ (mv положил tmp внутрь, rc0 — ложный успех): снятие осколка запрошено (при read-only флешь проверь ls), улика НЕ опубликована по пути $EV"; fi
        else
          echo "engine-guard:   ГРОМКИЙ: улика не опубликована (mv отказал — ENOSPC?), остаётся $EGP"
        fi
      else
        EGU=/opt/etc/kgate/engine-backup/ipk-sing-box-$(printf %s "$EGCP" | cut -c1-12)-$(date +%s)-$$-unverified
        if mv -f "$EGP" "$EGU" 2>/dev/null; then
          if [ -f "$EGU" ]; then echo "engine-guard:   ГРОМКИЙ: sha256 сохранённой копии НЕ совпал с замером — движок менялся во время cp (улика помечена, sha копии в имени): $EGU"; else rm -rf "$EGU/${EGP##*/}" 2>/dev/null; echo "engine-guard:   ГРОМКИЙ: цель unverified-улики — КАТАЛОГ (mv положил tmp внутрь, rc0 — ложный успех): снятие осколка запрошено (при read-only флешь проверь ls), улика НЕ опубликована"; fi
        else
          echo "engine-guard:   ГРОМКИЙ: улика не опубликована (mv отказал — ENOSPC?), остаётся $EGP"
        fi
      fi
      if cp -f "$EG_BAK" /opt/sbin/sing-box; then
        echo "engine-guard: полевой движок ВОССТАНОВЛЕН из бэкапа kgate (движок цел; пин остался на ${EG_OLD_VER:-unknown}; чужой бинарь сохранён в engine-backup/ipk-sing-box-*)"
      else
        echo "engine-guard: restore НЕ удался — движок снесён ipk; restore руками: cp $EG_BAK /opt/sbin/sing-box && /opt/etc/init.d/S99kgate restart"
      fi
    else
      echo "engine-guard: бэкап отсутствует/не совпадает с пином — движок НЕ восстановлен; restore руками: cp $EG_BAK /opt/sbin/sing-box && /opt/etc/init.d/S99kgate restart"
    fi
    # пин НЕ переписываем: поле остаётся на объявленной версии; демон при
    # старте повторит WARN (engine-guard), если restore не удался.
  else
    echo "engine-guard: движок ipk принят как новый объявленный пин (version=${EG_DECL_VER:-unknown} sha256=$(eg_p12 "$EG_DECL_SHA")…)"
    # C10 P2 (design D2, задача 3): пин/бэкап — атомарно, форма как у
    # deploy-пинов (enginePinScript/backupRefreshLines): echo → tmp.$$, mv,
    # grep -qxF read-back; «записан» не заявляется, пока read-back не
    # подтверждён (pre-fix `echo > pin` неатомарен: наблюдатель ловит пустое
    # тело в окне перезаписи, ENOSPC даёт рваный пин).
    # W7 design F-4 (бриф п.4, зеркалирование + ассерт): четыре исхода вместо
    # «одна строка на все отказы», формулировки — побайтовое зеркало
    # enginePinScript с нормализацией $EG_PIN (гейт
    # TestBuildIpk_EvidenceParity_C9). mv на КАТАЛОГ даёт rc0 и кладёт tmp
    # ВНУТРЬ (W7 design F-3, тег правлен W8 quality P3-1) — [ -f ]-подтверждение + снятие осколка
    # (форма S99-cleanup с ${##*/}).
    EG_PT="$EG_PIN.tmp.$$"
    EG_PMV=0; EG_PDIR=0; EG_POK=0
    if echo "version=$EG_DECL_VER sha256=$EG_DECL_SHA" > "$EG_PT" 2>/dev/null && mv -f "$EG_PT" "$EG_PIN" 2>/dev/null; then if [ -f "$EG_PIN" ]; then EG_PMV=1; else EG_PDIR=1; rm -rf "$EG_PIN/${EG_PT##*/}" 2>/dev/null; fi; else rm -f "$EG_PT" 2>/dev/null; fi
    if [ "$EG_PMV" = 1 ] && grep -qxF "version=$EG_DECL_VER sha256=$EG_DECL_SHA" "$EG_PIN" 2>/dev/null; then EG_POK=1; fi
    if [ "$EG_POK" = 1 ]; then :; elif [ "$EG_PMV" = 1 ]; then echo "engine-guard: ГРОМКИЙ WARN: mv temp-пина прошёл, но read-back разошёлся — содержимое пина НЕ подтверждено (проверь cat $EG_PIN); прежняя декларация перезаписана неподтверждёнными байтами"; elif [ "$EG_PDIR" = 1 ]; then echo "engine-guard: ГРОМКИЙ WARN: путь $EG_PIN — КАТАЛОГ (mv temp-пина положил tmp внутрь, rc0 — ложный успех): снятие осколка запрошено (при read-only флешь проверь ls), пин НЕ опубликован, проверь ls -ld $EG_PIN"; else echo "engine-guard: ГРОМКИЙ WARN: пин НЕ записан (tmp или mv отказали — ENOSPC/flash read-only?) — дисковое значение не изменено, гард остаётся на прежнем пине"; fi
    # бэкап = объявленный движок; тот же ENOSPC-класс design-5: прямой
    # cp -f на полной флешь оставляет TRUNCATED backup как «хороший»
    # restore-источник — cp → tmp, mv по успеху. W7 design F-1/F-3 (тег
    # правлен W8 quality P3-1):
    # [ -f ]-гейт источника (stat не открывает — FIFO/chardev-ловушка cp
    # висячего open; симметрия с deploy backupRefreshLines) + [ -f ЦЕЛЬ ]
    # подтверждение публикации + снятие осколка mv-в-каталог.
    EG_BT="$EG_BAK.tmp.$$"
    if [ ! -f /opt/sbin/sing-box ]; then echo "engine-guard: ГРОМКИЙ: /opt/sbin/sing-box — НЕ regular-файл ([ -f ] гейт) — engine-backup НЕ обновлён (cp на FIFO/устройство завис бы на open) — restore-источник: $EG_BAK (если был)"; elif cp -f /opt/sbin/sing-box "$EG_BT" 2>/dev/null && mv -f "$EG_BT" "$EG_BAK" 2>/dev/null && [ -f "$EG_BAK" ]; then :; else rm -f "$EG_BT" 2>/dev/null; if [ -d "$EG_BAK" ]; then rm -rf "$EG_BAK/${EG_BT##*/}"; echo "engine-guard: ГРОМКИЙ: путь $EG_BAK — КАТАЛОГ (mv положил tmp внутрь, rc0 — ложный успех): снятие осколка запрошено (при read-only флешь проверь ls), бэкап НЕ обновлён"; else echo "engine-guard: ГРОМКИЙ: engine-backup НЕ обновлён (cp/mv не прошли — ENOSPC/чтение /opt/sbin/sing-box?) — restore-источник: $EG_BAK (если был)"; fi; fi
  fi
else
  # W8 (security P3-4 + W8-D4, п.5а): на WRITE-ветке причина НЕзамеренной
  # sha тоже не молчит: «НЕ regular-файл» печатает свой гейт выше, а причины
  # «нет applet sha256sum (rc127→пусто)» и «обрезка EG_T» раньше не печатали
  # НИЧЕГО, хотя комментарий ниже обещал оператору «ГРОМКАЯ строка уже
  # напечатана». Строка гасится только для идемпотентного reinstall
  # (декларация == живой пин, W8 п.5б): байты пина не меняются — тишина,
  # не ложно-страшная громкость.
  if [ "$EG_MEASURED" != 1 ] && [ "$EG_OLD_SHA" != "$EG_DECL_SHA" ]; then
    echo "engine-guard: ГРОМКИЙ: sha движка НЕ замерен ([ -f ] гейт / нет applet sha256sum / обрезка timeout) — детект чужого не работоспособен; пин пишется декларацией ipk, сверь руками: sha256sum /opt/sbin/sing-box и cat $EG_PIN"
  fi
  if [ ! -f "$EG_PIN" ] && [ -f "$EG_BAK" ]; then
    EG_PRE_SHA=""; [ -f "$EG_BAK" ] && EG_PRE_SHA=$($EG_T sha256sum "$EG_BAK" 2>/dev/null | awk '{print $1}')
    if [ -n "$EG_PRE_SHA" ] && [ -n "$EG_SHA" ] && [ "$EG_PRE_SHA" != "$EG_SHA" ]; then
      echo "engine-guard: ГРОМКИЙ WARN: на поле был движок sha $(eg_p12 "$EG_PRE_SHA") — ipk заменил его на объявленный ${EG_DECL_VER:-unknown} (sha $(eg_p12 "$EG_DECL_SHA")); прежний сохранён в $EG_BAK (restore: cp $EG_BAK /opt/sbin/sing-box && /opt/etc/init.d/S99kgate restart)"
    fi
  fi
  # W7 design F-4/F-3 (тег исправлен W8 quality P3-1): та же 4-исходная
  # форма pin-write, что в accept-ветке
  # и в deploy enginePinScript (зеркало с нормализацией $EG_PIN). Первая
  # установка при НЕзамеренной sha — пин пишется (декларация из сборки,
  # симметрия с deploy pinWriteFirst: без пина гард демона слеп; ГРОМКАЯ
  # строка причины «sha не замерена» напечатана выше — W8 п.5а закрыл молчание
  # причин «нет applet / обрезка timeout»), а ветка «живой пин с ДРУГОЙ
  # sha + неизмеренная sha» в этот блок не доходит — keep там (W7 design F-6).
  EG_PT="$EG_PIN.tmp.$$"
  EG_PMV=0; EG_PDIR=0; EG_POK=0
  if echo "version=$EG_DECL_VER sha256=$EG_DECL_SHA" > "$EG_PT" 2>/dev/null && mv -f "$EG_PT" "$EG_PIN" 2>/dev/null; then if [ -f "$EG_PIN" ]; then EG_PMV=1; else EG_PDIR=1; rm -rf "$EG_PIN/${EG_PT##*/}" 2>/dev/null; fi; else rm -f "$EG_PT" 2>/dev/null; fi
  if [ "$EG_PMV" = 1 ] && grep -qxF "version=$EG_DECL_VER sha256=$EG_DECL_SHA" "$EG_PIN" 2>/dev/null; then EG_POK=1; fi
  if [ "$EG_POK" = 1 ]; then :; elif [ "$EG_PMV" = 1 ]; then echo "engine-guard: ГРОМКИЙ WARN: mv temp-пина прошёл, но read-back разошёлся — содержимое пина НЕ подтверждено (проверь cat $EG_PIN); прежняя декларация перезаписана неподтверждёнными байтами"; elif [ "$EG_PDIR" = 1 ]; then echo "engine-guard: ГРОМКИЙ WARN: путь $EG_PIN — КАТАЛОГ (mv temp-пина положил tmp внутрь, rc0 — ложный успех): снятие осколка запрошено (при read-only флешь проверь ls), пин НЕ опубликован, проверь ls -ld $EG_PIN"; else echo "engine-guard: ГРОМКИЙ WARN: пин НЕ записан (tmp или mv отказали — ENOSPC/flash read-only?) — дисковое значение не изменено, гард остаётся на прежнем пине"; fi
  if [ ! -f "$EG_BAK" ]; then
    # W7 design F-1/F-3 (тег правлен W8 quality P3-1): seed — под [ -f ]-гейтом источника (этот блок —
    # как раз ветка «НЕ regular-файл»: прямой cp на FIFO висит на open,
    # postinst без ctx — opkg ложится; ГРОМКИЙ loud-skip) + [ -f ЦЕЛЬ ]
    # подтверждение + снятие осколка mv-в-каталог. Формулировки seed-отказа
    # выровнены с deploy backupSeedLines (W7 design F-4).
    EG_BT="$EG_BAK.tmp.$$"
    if [ ! -f /opt/sbin/sing-box ]; then echo "engine-guard: ГРОМКИЙ: /opt/sbin/sing-box — НЕ regular-файл ([ -f ] гейт) — engine-backup НЕ посеян (cp на FIFO/устройство завис бы на open) — у гарда нет restore-источника"; elif cp -f /opt/sbin/sing-box "$EG_BT" 2>/dev/null && mv -f "$EG_BT" "$EG_BAK" 2>/dev/null && [ -f "$EG_BAK" ]; then :; else rm -f "$EG_BT" 2>/dev/null; if [ -d "$EG_BAK" ]; then rm -rf "$EG_BAK/${EG_BT##*/}"; echo "engine-guard: ГРОМКИЙ: путь $EG_BAK — КАТАЛОГ (mv положил tmp внутрь, rc0 — ложный успех): снятие осколка запрошено (при read-only флешь проверь ls), бэкап НЕ посеян"; else echo "engine-guard: ГРОМКИЙ: engine-backup НЕ посеян (cp/mv не прошли — ENOSPC?) — у гарда нет restore-источника"; fi; fi
  fi
fi
EGEOF
sed -i "s|@SB_DECL_VER@|$EG_DECL_VER|; s|@SB_DECL_SHA@|$EG_DECL_SHA|" "$T/eg-block.sh"
cat "$T/eg-block.sh" >> "$T/control/postinst"

# ---- restart-required маркер (v1.19.5 волна B, B2): opkg НЕ рестартует ----
# демона (поле 26.12, ноги k8-F/G: после opkg install/upgrade прежний процесс
# продолжает обслуживать туннель СТАРЫМ кодом молча — в postinst были только
# echo-подсказки). Маркер громкий в ОБА канала: echo → stdout opkg (попадает
# в лог установки) + logger -t kgate-postinst → syslog/boot.log. Границы:
#   - рестарт САМ postinst НЕ делает (решение архком: рестарт вне postinst) —
#     только громкость и корректная ручка;
#   - pid/факт «старый образ» — best-effort (/proc/<pid>/exe → " (deleted)"
#     после замены бинаря ipk); версия установленного пакета подставляется
#     сборкой (@KGATE_VER@), версию ИСПОЛНЯЕМОГО кода сознательно не
#     добываем: это потребовало бы исполнить удалённый (возможно tamper-
#     класс) инод — ровно то, от чего гард защищает;
#   - НИКАКОЙ провал маркера (нет pidof/logger/readlink/proc) не валит
#     установку: opkg абортил install на rc!=0 postinst — последний шаг
#     блока всегда rc=0.
cat > "$T/rr-block.sh" <<'RREOF'

# ---- restart-required (v1.19.5 волна B, B2): opkg НЕ рестартует демона ----
kg_installed='@KGATE_VER@'
kg_pids=$(pidof kgate 2>/dev/null || true)
if [ -n "$kg_pids" ]; then
  kg_first=${kg_pids%% *}
  kg_stale=""
  kg_exe=$(readlink "/proc/$kg_first/exe" 2>/dev/null || true)
  case "$kg_exe" in
    *" (deleted)"*) kg_stale=" — процесс исполняет УДАЛЁННЫЙ старый образ (/proc/$kg_first/exe: deleted), новый код ещё НЕ работает" ;;
  esac
  kg_msg="RESTART REQUIRED — установлен kgate $kg_installed, работает прежний код (pid $(echo "$kg_pids" | tr ' ' ','))$kg_stale; рестарт: /opt/etc/init.d/S99kgate restart"
else
  kg_msg="RESTART REQUIRED — установлен kgate $kg_installed, демон не запущен; запуск: /opt/etc/init.d/S99kgate start"
fi
echo "kgate-postinst: $kg_msg"
logger -t kgate-postinst -p daemon.warning "$kg_msg" 2>/dev/null || true
RREOF
sed -i "s|@KGATE_VER@|$VER-1|" "$T/rr-block.sh"
cat "$T/rr-block.sh" >> "$T/control/postinst"

# preinst — write-once бэкап полевого движка ДО распаковки ipk (restore-
# источник для postinst-детекта). Best-effort: провал не блокирует установку
# (opkg абортил бы install на ненулевом rc preinst). C10 P2 (задача 3, тот же
# ENOSPC-класс design-5): посев — через tmp+mv, частичный файл не должен
# становиться «существующим» бэкапом (гейт [ -f ] засчитал бы трамвай).
cat > "$T/control/preinst" <<'EOF'
#!/bin/sh
# engine-guard (v1.19.4 P1-2): сеять бэкап полевого движка до распаковки.
# W7 design F-3 (тег правлен W8 quality P3-1): mv rc0 — не публикация (на КАТАЛОГ tmp ложится ВНУТРЬ,
# «существующий» бэкап — фикция): [ -f ЦЕЛЬ ]-подтверждение + снятие осколка
# (форма S99-cleanup с ${##*/}). Формулировка отказа — зеркало deploy
# backupSeedLines (W7 design F-4; канал preinst — stderr opkg).
if [ ! -f /opt/etc/kgate/engine-backup/sing-box ] && [ -f /opt/sbin/sing-box ]; then
  mkdir -p /opt/etc/kgate/engine-backup 2>/dev/null
  EG_BT=/opt/etc/kgate/engine-backup/sing-box.tmp.$$
  if cp -f /opt/sbin/sing-box "$EG_BT" 2>/dev/null && mv -f "$EG_BT" /opt/etc/kgate/engine-backup/sing-box 2>/dev/null && [ -f /opt/etc/kgate/engine-backup/sing-box ]; then :; else rm -f "$EG_BT" 2>/dev/null; if [ -d /opt/etc/kgate/engine-backup/sing-box ]; then rm -rf "/opt/etc/kgate/engine-backup/sing-box/${EG_BT##*/}" 2>/dev/null; echo "engine-guard preinst: ГРОМКИЙ: путь /opt/etc/kgate/engine-backup/sing-box — КАТАЛОГ (mv положил tmp внутрь, rc0 — ложный успех): снятие осколка запрошено (при read-only флешь проверь ls), бэкап НЕ посеян" >&2; else echo "engine-guard preinst: ГРОМКИЙ: engine-backup НЕ посеян (cp/mv не прошли — ENOSPC?) — у гарда нет restore-источника" >&2; fi; fi
fi
exit 0
EOF
chmod 0755 "$T/control/preinst"
chmod 0755 "$T/control/postinst"

# CA pool fallback: firmware normally ships /etc/ssl/certs, but Entware
# firmware variants without it still get working TLS (sing-box + kgate update)
# via SSL_CERT_FILE. Vendored by `make update-ca-bundle`, refreshed on release.
test -f assets/ca-bundle.crt || { echo "FATAL: assets/ca-bundle.crt missing (make update-ca-bundle)" >&2; exit 1; }
[ -s assets/ca-bundle.crt ] || { echo "FATAL: assets/ca-bundle.crt is empty" >&2; exit 1; }
cp assets/ca-bundle.crt "$T/data/opt/etc/kgate/ca-bundle.crt"

# 3) data — binaries + init + ndm script + TEMPLATES (as *.example) + rulesets.
# Live configs are never shipped as package files: postinst seeds them from the
# templates on first install, so remove/reinstall cannot destroy user configs.
cp "$KGATE_BIN" "$T/data/opt/sbin/kgate"
cp "$SB"      "$T/data/opt/sbin/sing-box"
# init script: REQUIRED, single source of truth = examples/ (deploy/S99kgate was
# an empty legacy placeholder — never ship it silently)
test -f examples/S99kgate || { echo "FATAL: examples/S99kgate missing" >&2; exit 1; }
[ -s examples/S99kgate ] || { echo "FATAL: examples/S99kgate is empty" >&2; exit 1; }
cp examples/S99kgate "$T/data/opt/etc/init.d/S99kgate" && chmod 0755 "$T/data/opt/etc/init.d/S99kgate"
# ndm config script: REQUIRED (Proxy0/pins/DNS/policies), applied via kgate apply
# or manually with KGATE_SERVER_IP=<ip> sh /opt/etc/ndm-commands.sh
test -f examples/ndm-commands.sh || { echo "FATAL: examples/ndm-commands.sh missing" >&2; exit 1; }
[ -s examples/ndm-commands.sh ] || { echo "FATAL: examples/ndm-commands.sh is empty" >&2; exit 1; }
cp examples/ndm-commands.sh "$T/data/opt/etc/ndm-commands.sh" && chmod 0755 "$T/data/opt/etc/ndm-commands.sh"
# sing-box config template (sanitized placeholders in a clean checkout).
# local/etc/sing-box/config.json carries REAL tunnel credentials — same gate as
# kgate.yaml above: it may reach the artifact ONLY with KGATE_INTERNAL_IPK=1
# (private-feed one-shot); the release train always ships the sanitized example
# (cascade 16.12 P1: dev-box builds silently embedded live creds).
if [ "${KGATE_INTERNAL_IPK:-0}" = "1" ] && [ -f local/etc/sing-box/config.json ]; then
  cp local/etc/sing-box/config.json "$T/data/opt/etc/sing-box/config.json.example"
elif [ -f local/etc/sing-box/config.json ]; then
  echo "WARN: local/etc/sing-box/config.json exists but KGATE_INTERNAL_IPK=1 is not set — embedding SANITIZED example, real tunnel credentials stay out of the artifact (one-shot: rebuild with the flag)" >&2
  test -f examples/etc/sing-box/config.json || { echo "FATAL: examples/etc/sing-box/config.json missing" >&2; exit 1; }
  cp examples/etc/sing-box/config.json "$T/data/opt/etc/sing-box/config.json.example"
elif [ -f examples/etc/sing-box/config.json ]; then
  cp examples/etc/sing-box/config.json "$T/data/opt/etc/sing-box/config.json.example"
else
  echo "FATAL: no sing-box config template found (local/etc or examples/etc)" >&2; exit 1
fi
# Post-build assert: the sanitized template MUST carry the placeholder — its
# absence means cred-bearing content leaked into a non-internal artifact.
if [ "${KGATE_INTERNAL_IPK:-0}" != "1" ]; then
  grep -q "HY2_PASSWORD" "$T/data/opt/etc/sing-box/config.json.example" || {
    echo "FATAL: sanitized config.json.example lost the HY2_PASSWORD placeholder — cred leak suspected, refusing to publish" >&2
    exit 1
  }
fi
# operator/daemon yaml template: real local/etc/kgate/kgate.yaml ONLY with the
# explicit internal flag (KGATE_INTERNAL_IPK=1): local/etc carries REAL tunnel
# credentials — a public release artifact must never embed them (field 16.12:
# the cred-embedded one-shot ipk is a PRIVATE-feed artifact built by hand, the
# release train always ships the sanitized examples). Without the flag —
# generic example (safe default; postinst asks the operator to fill in).
if [ "${KGATE_INTERNAL_IPK:-0}" = "1" ] && [ -f local/etc/kgate/kgate.yaml ]; then
  cp local/etc/kgate/kgate.yaml "$T/data/opt/etc/kgate/kgate.yaml.example"
elif [ -f local/etc/kgate/kgate.yaml ]; then
  echo "WARN: local/etc/kgate/kgate.yaml exists but KGATE_INTERNAL_IPK=1 is not set — embedding SANITIZED example, real tunnel credentials stay out of the artifact (one-shot: rebuild with the flag)" >&2
  test -f examples/kgate.yaml.example || { echo "FATAL: examples/kgate.yaml.example missing" >&2; exit 1; }
  cp examples/kgate.yaml.example "$T/data/opt/etc/kgate/kgate.yaml.example"
elif [ -f examples/kgate.yaml.example ]; then
  cp examples/kgate.yaml.example "$T/data/opt/etc/kgate/kgate.yaml.example"
else
  echo "FATAL: no kgate.yaml template found (local/etc or examples/etc)" >&2; exit 1
fi
# mTLS API certs: shipped REAL only with KGATE_INTERNAL_IPK=1 AND generated in
# local/etc/kgate (serve needs the ca/client pair at first start; deploy
# normally provisions them, a one-shot remote install cannot). Absent or
# non-internal = generic example install, operator generates with `kgate certs`.
if [ "${KGATE_INTERNAL_IPK:-0}" = "1" ]; then
  for f in ca.crt client.crt client.key; do
    [ -f "local/etc/kgate/$f" ] && cp "local/etc/kgate/$f" "$T/data/opt/etc/kgate/$f"
  done
fi
# rulesets: real local copies first, then RULESETS_DIR override, then vendored
if [ -d local/etc/sing-box/rulesets ]; then
  cp local/etc/sing-box/rulesets/*.srs "$T/data/opt/etc/sing-box/rulesets/" 2>/dev/null || true
elif [ -n "$RULESETS_DIR" ] && [ -d "$RULESETS_DIR" ]; then
  cp "$RULESETS_DIR"/*.srs "$T/data/opt/etc/sing-box/rulesets/" 2>/dev/null || true
elif [ -d examples/etc/sing-box/rulesets ]; then
  cp examples/etc/sing-box/rulesets/*.srs "$T/data/opt/etc/sing-box/rulesets/" 2>/dev/null || true
fi
chmod 0755 "$T/data/opt/sbin/kgate"

# 4) tar внутри tar: control.tar.gz, data.tar.gz
tar --format=ustar --owner=0 --group=0 -czf "$T/control.tar.gz" -C "$T/control" control conffiles postinst preinst
tar --format=ustar --owner=0 --group=0 -czf "$T/data.tar.gz" -C "$T/data" opt

# 5) внешний tar + gzip = итоговый .ipk
mkdir -p "$OUT_DIR"
tar --format=ustar --owner=0 --group=0 -czf "$PKG" -C "$T" ./debian-binary ./control.tar.gz ./data.tar.gz

# 6) контроль control-файла — читается ОБРАТНО из готового артефакта тем же
# способом, каким его читает opkg-фид (build-feed.sh): наш формат — tar.gz,
# Debian ar на нём не работает («file format not recognized»).
mkdir -p "$T/verify"
tar -xzOf "$PKG" ./control.tar.gz | tar -xz -C "$T/verify"
ctrl="$T/verify/control"
[ -f "$ctrl" ] || { echo "FATAL: control.tar.gz не читается из $PKG" >&2; exit 1; }
grep -q "^Package: kgate$"        "$ctrl" || { echo "FATAL: control: Package: kgate отсутствует" >&2; exit 1; }
grep -q "^Architecture: ${ARCH}$" "$ctrl" || { echo "FATAL: control: Architecture не равен ${ARCH}" >&2; exit 1; }
grep -q "^Version: ${VER}-1$"     "$ctrl" || { echo "FATAL: control: Version не равен ${VER}-1" >&2; exit 1; }
grep -q "^Depends: .\+"           "$ctrl" || { echo "FATAL: control: Depends пуст" >&2; exit 1; }
[ -x "$T/verify/postinst" ] || { echo "FATAL: postinst не исполняемый внутри control.tar.gz" >&2; exit 1; }
[ -x "$T/verify/preinst" ] || { echo "FATAL: preinst не исполняемый внутри control.tar.gz" >&2; exit 1; }
grep -q "EG_DECL_VER='$EG_DECL_VER'" "$T/verify/postinst" || { echo "FATAL: engine-pin декларации не дошли до postinst (EG_DECL_VER='$EG_DECL_VER')" >&2; exit 1; }
grep -q "EG_DECL_SHA='$EG_DECL_SHA'" "$T/verify/postinst" || { echo "FATAL: engine-pin sha-декларация не дошла до postinst" >&2; exit 1; }
grep -q "RESTART REQUIRED" "$T/verify/postinst" || { echo "FATAL: restart-required маркер (волна B, B2) не дошел до postinst" >&2; exit 1; }
grep -q "kg_installed='$VER-1'" "$T/verify/postinst" || { echo "FATAL: версия пакета не подставилась в restart-required маркер (@KGATE_VER@)" >&2; exit 1; }
# граница брифа B2: маркер ГРОМКИЙ, но рестарт postinst НЕ делает — путь
# S99kgate допустим ТОЛЬКО внутри текстов сообщений, не в командной позиции
if grep -E '^[[:space:]]*/opt/etc/init\.d/S99kgate' "$T/verify/postinst" | grep -q .; then
  echo "FATAL: postinst вызывает S99kgate — автоперезапуск запрещён границей B2 (только маркер)" >&2
  exit 1
fi

echo "IPK: $PKG ($(stat -c%s "$PKG") байт, arch: ${ARCH})"
