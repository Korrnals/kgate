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
VER_RE='^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?$' # 1.13.0 | 1.13.0-mipsel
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
expect_arch() { # $1 = ARCH, $5 = файл, $6 = роль (2-4 не используются — читаемость вызова)
  local want=""
  case "$1" in
    aarch64-3.10) want="2:183:0" ;;
    mipsel-3.4)   want="1:8:0"   ;;
    *) echo "FATAL: ARCH \"$1\" вне whitelist {aarch64-3.10, mipsel-3.4} — INC-1712-гейт не сможет проверить архитектуру бинарей." >&2; exit 1 ;;
  esac
  local got; got=$(elf_arch "$5")
  [[ "$got" == "$want" ]] || {
    echo "FATAL: $6 ($5) не той архитектуры для $ARCH — got ELF($got), want $want. INC-1712-гейт: упаковка прервана." >&2
    exit 1
  }
}
[ -f "$KGATE_BIN" ] || { echo "FATAL: kgate-бинарь не найден: $KGATE_BIN" >&2; exit 1; }
[ -f "$SB" ]        || { echo "FATAL: sing-box-бинарь не найден: $SB" >&2; exit 1; }
expect_arch "$ARCH" 2 183 0 "$KGATE_BIN" "kgate"
expect_arch "$ARCH" 2 183 0 "$SB" "sing-box"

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
tar --format=ustar --owner=0 --group=0 -czf "$T/control.tar.gz" -C "$T/control" control conffiles postinst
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

echo "IPK: $PKG ($(stat -c%s "$PKG") байт, arch: ${ARCH})"
