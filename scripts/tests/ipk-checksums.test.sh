#!/usr/bin/env bash
# ipk-checksums.test.sh — KGATE/P32 (волна G, нога E): ipk-пакеты обеих
# архитектур обязаны попадать в релизную checksum-сводку checksums-sha256.txt
# (goreleaser checksum.extra_files). До фикса сводка накрывала только
# goreleaser-архивы; приёмка вала sha ipk вручную (ночной цикл v1.19.6).
#
# Риг меряет КОНФИГУРАЦИОННУЮ СВЯЗНОСТЬ (полный релизный прогон — кластер/GWS):
#   1) checksum.extra_files несёт glob .goreleaser-ipk/*.ipk;
#   2) оба before-хука ipk складывают артефакты В ТОТ ЖЕ слот .goreleaser-ipk/
#      (иначе glob.match пуст = тихий пропуск), и release.extra_files (шиппинг)
#      смотрит в тот же слот — сводка и релиз по одному набору файлов;
#   3) имя-шаблон build-ipk.sh всё ещё резолвится glob'ом (rename без правки
#      конфигa красит здесь, а не на поезде);
#   4) формат строки "<hex>  <basename>" читается потребителем install.sh
#      (grep " $ARCHIVE\$ … sha256sum -c") на фейковых ipk в tmp;
#   5) self-validation: вырезанный extra_files обязан красить экстрактор
#      (анти-вакуум, прецедент helpdiff F2 / verbs-parity §5).
# Формат вывода goreleaser (basename, два пробела) зафиксирован реальным
# прогоном checksum-шага v2.20.7 на фейковых ipk 2026-12-30 (нога E);
# парсер-side пин — internal/update/ipk_checksums_test.go.
set -euo pipefail
cd "$(dirname "$0")/../.."
REPO=$(pwd)
fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "ok: $*"; }

GR=.goreleaser.yaml
[ -f "$GR" ] || fail "$GR не найден"
BIPK=scripts/build-ipk.sh
[ -f "$BIPK" ] || fail "$BIPK не найден"

D=$(mktemp -d); trap 'rm -rf "$D"' EXIT

# checksum-блок: от "^checksum:" до следующего top-level ключа;
# нормализуем glob-строку extra_files.
checksum_glob() { # $1 = файл .goreleaser.yaml-подобный → glob-строки секции checksum
  awk '/^checksum:/{f=1; next} f && /^[^[:space:]#]/{f=0} f' "$1" \
    | sed -n 's/^[[:space:]]*-[[:space:]]*glob:[[:space:]]*//p' \
    | grep -E '\.ipk$' || true
}

# ---------- 1. extra_files glob ----------
globs=$(checksum_glob "$GR")
[ "$globs" = ".goreleaser-ipk/*.ipk" ] \
  || fail "checksum.extra_files не даёт единственный glob .goreleaser-ipk/*.ipk (got: '${globs}') — сводка не накроет ipk (P32)"
ok "checksum.extra_files glob: $globs"

# ---------- 2. общий слот хуков и шиппинга ----------
grep -q 'make -s ipk VERSION={{.Version}} DIST_DIR=\.goreleaser-ipk IPK_DIR=\.goreleaser-ipk' "$GR" \
  || fail "before-hook aarch64-ipk не пишет в .goreleaser-ipk (DIST_DIR+IPK_DIR) — glob пустой на поезде (P32)"
grep -q 'make -s ipk-mipsel VERSION={{.Version}} DIST_DIR=\.goreleaser-ipk' "$GR" \
  || fail "before-hook ipk-mipsel не пишет в .goreleaser-ipk (DIST_DIR) — mipsel выпадет из сводки (P32)"
# mipsel-цель Makefile обязана брать IPK_DIR из DIST_DIR (иначе ipk уедет в dist/)
awk '/^ipk-mipsel:/{f=1} f && /^ipk-mipsel:/,/^$/' Makefile | grep -q 'IPK_DIR=$(DIST_DIR)' \
  || fail "Makefile ipk-mipsel не прокидывает IPK_DIR=\$(DIST_DIR) — mipsel-ипк не ляжет в слот goreleaser-хука (P32)"
grep -q 'glob: \.goreleaser-ipk/\*\.ipk' "$GR" \
  || fail "release.extra_files не шиппит .goreleaser-ipk/*.ipk — сводка и релиз по разным наборам (P32)"
ok "слот .goreleaser-ipk/ общий: хуки, Makefile-цель, шиппинг, сводка"

# ---------- 3. имя-шаблон build-ipk.sh резолвится glob ----------
grep -q 'OUT_DIR=${IPK_DIR:-dist}' "$BIPK" \
  || fail "build-ipk.sh: OUT_DIR больше не \${IPK_DIR:-dist} — слот разъехался, обнови риг осознанно (P32)"
grep -q 'PKG="${OUT_DIR}/kgate_${VER}-1_${ARCH}.ipk"' "$BIPK" \
  || fail "build-ipk.sh: имя пакета не формы kgate_<ver>-1_<arch>.ipk — сверь с glob и обнови риг (P32)"
# синтетика обеих архитектур (как их зовут хуки) должна матчиться glob по базе пути
for name in kgate_9.9.9-1_aarch64-3.10.ipk kgate_9.9.9-mipsel-1_mipsel-3.4.ipk; do
  case ".goreleaser-ipk/$name" in
    .goreleaser-ipk/*.ipk) : ;;
    *) fail "имя $name не матчится glob сводки — rename без правки конфига (P32)" ;;
  esac
done
ok "имена ipk обеих архитектур матчатся glob"

# ---------- 4. потребитель читает формат ----------
mkdir -p "$D/rel" && cd "$D/rel"
head -c 512 /dev/urandom > kgate_9.9.9-1_aarch64-3.10.ipk
head -c 512 /dev/urandom > kgate_9.9.9-mipsel-1_mipsel-3.4.ipk
# goreleaser-эквивалент строки: два пробела + basename (замер реального прогона)
for f in kgate_9.9.9-1_aarch64-3.10.ipk kgate_9.9.9-mipsel-1_mipsel-3.4.ipk; do
  printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f" >> checksums
done
for ARCH in kgate_9.9.9-1_aarch64-3.10.ipk kgate_9.9.9-mipsel-1_mipsel-3.4.ipk; do
  grep " $ARCH\$" checksums | sha256sum -c - >/dev/null \
    || fail "install.sh-стиль проверки (grep \" \$ARCH\$ … sha256sum -c) не читает ipk-строку $ARCH (P32)"
done
ok "формат '<hex>  <basename>' читается consumer'ом install.sh:146 для обеих архитектур"
cd "$REPO"

# ---------- 5. self-validation (анти-вакуум) ----------
sed '/^checksum:/,/^[^[:space:]#]/{/glob: \.goreleaser-ipk\/\*\.ipk/d}' "$GR" > "$D/broken.yaml"
poisoned=$(checksum_glob "$D/broken.yaml")
[ -z "$poisoned" ] \
  || fail "self-validation: экстрактор green при вырезанном extra_files — мера мертва (P32)"
ok "self-validation: конфигурация без extra_files ловится (мера жива)"

echo "ALL PASS: ipk-checksums tests"
