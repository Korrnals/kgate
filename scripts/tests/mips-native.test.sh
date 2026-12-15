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

# ---------- fixtures: фиктивные бинари ----------
printf '#!/bin/sh\necho fake-kgate\n' > "$T/kgate-bin"
printf '#!/bin/sh\necho fake-singbox\n' > "$T/sb-bin"
chmod +x "$T/kgate-bin" "$T/sb-bin"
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
IPK_DIR="$T/out" bash scripts/build-ipk.sh 0.0.0-test "$T/kgate-bin" "$T/sb-bin" mipsel-3.4 >/dev/null 2>&1 \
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
IPK_DIR="$T/out" ARCH=mipsel-3.4 bash scripts/build-ipk.sh 0.0.0-test "$T/kgate-bin" "$T/sb-bin" >/dev/null 2>&1 \
  || fail "build-ipk.sh (ARCH env mipsel-3.4) упал"
[ -f "$T/out/kgate_0.0.0-test-1_mipsel-3.4.ipk" ] || fail "ARCH env не применился"
ok "ARCH env-переменная работает"

# ---------- 3. Makefile-пины ----------
grep -q '^SB_MIPSLE_VER := ' Makefile || fail "Makefile: нет SB_MIPSLE_VER"
SB_SHA=$(sed -n 's/^SB_MIPSLE_SHA256 := \([0-9a-f]\{64\}\)$/\1/p' Makefile)
[ -n "$SB_SHA" ] || fail "Makefile: SB_MIPSLE_SHA256 не 64-hex pin"
grep -q 'sing-box-$(SB_MIPSLE_VER)-linux-mipsle-softfloat.tar.gz' Makefile \
  || fail "Makefile: SB_MIPSLE_URL не ссылается на linux-mipsle-softfloat ассет"
MAKE_SB=$(sed -n 's/^SINGBOX_VER := \([0-9.]*\)$/\1/p' Makefile)
MAKE_SB_M=$(sed -n 's/^SB_MIPSLE_VER := \([0-9.]*\)$/\1/p' Makefile)
INST_SB=$(sed -n 's/^SINGBOX_VER=\([0-9.]*\).*$/\1/p' scripts/install.sh)
[ -n "$MAKE_SB" ] && [ "$MAKE_SB" = "$MAKE_SB_M" ] && [ "$MAKE_SB" = "$INST_SB" ] \
  || fail "пины версии рассинхронизированы: Makefile SINGBOX_VER=$MAKE_SB SB_MIPSLE_VER=$MAKE_SB_M install.sh SINGBOX_VER=$INST_SB"
ok "пины: SB_MIPSLE_VER=$MAKE_SB_M, sha256 64-hex, версии синхронны (Makefile arm64/mipsle/install.sh)"

grep -q 'build-ipk-mipsel.sh' Makefile && fail "Makefile: sed-костыль build-ipk-mipsel.sh ещё жив"
grep -q 'scripts/build-ipk.sh $(VERSION)-mipsel build/kgate-mipsle build/sing-box-mipsle mipsel-3.4' Makefile \
  || fail "Makefile: ipk-mipsel не передаёт mipsel-3.4 в build-ipk.sh"
ok "ipk-mipsel: sed-костыль удалён, ARCH передаётся аргументом"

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
grep -q 'verify standby 0/0 via Proxy0' internal/deploy/deploy.go \
  || fail "deploy.go: нет presence-gate standby 0/0 Proxy0 (9c1071c)"
grep -q 'un-route stale' internal/deploy/deploy.go \
  && fail "deploy.go: старый un-route шаг вернулся (9c1071c заменил его presence-gate)"
grep -q 'dnsUpstreamsUnbindScript' internal/deploy/deploy.go \
  || fail "deploy.go: потерян kgate-015 dns-upstreams unbind (пересечение 9c1071c x main)"
ok "field-уроки 9c1071c закодированы; kgate-015 блок не задет"

# build-feed.sh: чтение control нашего tar-формата (ar на нём не работает)
tar -xzOf "$IPK_A" ./control.tar.gz | tar -xz -C "$T/cf" 2>/dev/null && grep -q '^Package: kgate' "$T/cf/control" \
  || fail "build-feed паттерн (tar-в-tar) не читает наш ipk"
grep -q 'ar p' scripts/build-feed.sh || fail "build-feed.sh: ar-fallback для чужих ipk удалён"
ok "build-feed.sh: tar-чтение control (наш формат) + ar-fallback"

echo "ALL PASS: mips-native tests"
