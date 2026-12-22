#!/usr/bin/env bash
# build-feed.sh — собирает opkg-фид (Packages-индекс + .ipk) из dist/.
# Формат индекса совместим с opkg (Entware): стanze Package/Version/Architecture/
# Depends/Filename/SHA256sum/Size/Description, файлы Packages и Packages.gz
# рядом с .ipk.
# Публикация: содержимое out-dir на любой HTTP-хостинг (gh-pages, web-server),
# на роутере: src/gz kgate https://<host>/<путь>/ && opkg update && opkg install kgate
set -euo pipefail
SRC=${1:-dist}
OUT=${2:-feed}
ARCH_FILTER=${ARCH_FILTER:-aarch64-3.10}
# Depends индекса — ЗЕРКАЛО control пакета (инцидент 22.12: хардкод
# «iptables, openssh-server, ca-bundle» обещал зависимость, которой в ipk нет —
# 22 записи индекса чинили вручную). Переменная — только дефолт для control
# БЕЗ Depends-строки (значение control v1.18.8); зависимости поверх зеркала
# не изобретаются.
FEED_DEPENDS_DEFAULT=${FEED_DEPENDS_DEFAULT:-iptables, openssh-server}

command -v tar >/dev/null || { echo "нужен tar"; exit 1; }
mkdir -p "$OUT"
rm -f "$OUT"/Packages "$OUT"/Packages.gz "$OUT"/.Packages.tmp "$OUT"/kgate_*.ipk

count=0
# битые ipk (каскад-2, QA P2-2): НЕ пропускаем молча при rc=0 — публикация
# фида без заявленного пакета (битый среди валидных) = тихий дефект релиза.
# Собираем перечень и падаем ПОСЛЕ разбора всех файлов.
broken=()
{
for ipk in "$SRC"/kgate_*_${ARCH_FILTER}.ipk; do
  [ -f "$ipk" ] || continue
  tmp=$(mktemp -d)
  # Формат kgate-ipk — tar.gz (Debian ar opkg Entware не читает); control
  # читается обратно из артефакта tar-в-tar. ar-вариант оставлен для чужих
  # ipk; если control не читается вовсе — БИТЫЙ ipk (fail-loud, не skip).
  tar -xzOf "$ipk" ./control.tar.gz 2>/dev/null | tar -xz -C "$tmp" 2>/dev/null \
    || ar p "$ipk" control.tar.gz 2>/dev/null | tar -xz -C "$tmp" 2>/dev/null \
    || { echo "build-feed: control не читается из $ipk" >&2; rm -rf "$tmp"; broken+=("$ipk"); continue; }
  [ -f "$tmp/control" ] || { echo "build-feed: control пуст из $ipk" >&2; rm -rf "$tmp"; broken+=("$ipk"); continue; }
  pkg=$(grep -E '^Package:'    "$tmp/control" | cut -d' ' -f2-)
  ver=$(grep -E '^Version:'    "$tmp/control" | cut -d' ' -f2-)
  arch=$(grep -E '^Architecture:' "$tmp/control" | cut -d' ' -f2-)
  desc=$(grep -E '^Description:' "$tmp/control" | cut -d' ' -f2-)
  # Depends в control МОЖЕТ отсутствовать (легитимно) — grep под pipefail
  # вернёт 1 на пустом результате, поэтому || true; дефолт ниже
  depends=$(grep -E '^Depends:' "$tmp/control" | cut -d' ' -f2- || true)
  depends=${depends:-$FEED_DEPENDS_DEFAULT}
  size=$(stat -c%s "$ipk")
  sha=$(sha256sum "$ipk" | awk '{print $1}')
  fn="./$(basename "$ipk")"
  cp -f "$ipk" "$OUT/"
  cat <<EOF
Package: $pkg
Version: $ver
Architecture: $arch
Maintainer: Korrnals
Depends: $depends
Filename: $fn
SHA256sum: $sha
Size: $size
Description: $desc

EOF
  rm -rf "$tmp"
  count=$((count+1))
done
# индекс пишется во временный файл и переименовывается ТОЛЬКО при полном
# успехе: частичный Packages на диске при rc=1 = «опубликованный» битый фид
} > "$OUT/.Packages.tmp"

if [ "${#broken[@]}" -gt 0 ]; then
  echo "build-feed: БИТЫЕ ipk (${#broken[@]}) — фид НЕ публикуется:" >&2
  printf '  %s\n' "${broken[@]}" >&2
  rm -f "$OUT/.Packages.tmp"
  exit 1
fi
if [ "$count" -eq 0 ]; then
  echo "нет .ipk для архитектуры $ARCH_FILTER в $SRC" >&2
  rm -f "$OUT/.Packages.tmp"
  exit 1
fi
mv -f "$OUT/.Packages.tmp" "$OUT/Packages"
gzip -kf "$OUT/Packages"
echo "feed: $OUT — Packages, Packages.gz, ipk: $count (arch: $ARCH_FILTER)"
