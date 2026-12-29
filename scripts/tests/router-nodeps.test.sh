#!/usr/bin/env bash
# router-nodeps.test.sh — волна F F4 (ADR-0006 Phase 4, KGATE/P9 комбо В→А):
# конвейерный гейт инварианта «РОУТЕРНЫЙ артефакт не линкует внешний модуль
# golang.org/x/crypto» + пин go-директивы корневого модуля + целостность
# сплита (deployer остаётся ≥1.26 со ssh).
#
# Почему конвейер, а не структура: после F3 свойство держится тем, что
# ssh-семья живёт в модуле kgate/deployer. Один забытый импорт в root-графе
# (или require-строка «на всякий случай») молча возвращает x/crypto в
# роутер-бинарь и ломает mipsel-линию: рантайм go1.25+ замерзает в serve на
# ядре 4.9-ndm-5 (поле 2026-11-30), а x/crypto ≥v0.42 требует go ≥1.25 —
# сборка на замороженном GOTOOLCHAIN=go1.24.13 становится невозможна.
#
# ВАЖНО про якорь: «golang.org/x/crypto» как ПОДстрока красит и легальные
# внутренние копии стандартной библиотеки (vendor/golang.org/x/crypto/{chacha20,
# cryptobyte,poly1305,internal/*} — их тащит crypto/tls; это НЕ CVE-поверхность
# внешнего модуля и не модульная зависимость, см. ADR-0006). Внешний модуль
# ловится ЯКОРЕМ ^golang.org/x/crypto (строка начинается с пути модуля);
# vendor-копии начинаются с vendor/ и остаются в графе.
set -euo pipefail
cd "$(dirname "$0")/../.."
fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "ok: $*"; }

# внешний счётчик модуля по списку зависимостей (rc устойчив к нулевому
# совпадению при set -e)
external_hits() { grep -cE '^golang.org/x/crypto' "$1" 2>/dev/null || true; }
vendor_hits()   { grep -cE '^vendor/golang.org/x/crypto' "$1" 2>/dev/null || true; }

D=$(mktemp -d); trap 'rm -rf "$D"' EXIT

# ---------- 1. deps-гейт: роутерная цель и весь root-модуль ----------
go list -deps . > "$D/deps-main.txt" 2>"$D/list-err" \
  || fail "go list -deps . не резолвится (граф root-модуля сломан): $(head -n 2 "$D/list-err")"
go list -deps ./... > "$D/deps-all.txt" 2>>"$D/list-err" \
  || fail "go list -deps ./... не резолвится: $(head -n 2 "$D/list-err")"

n=$(wc -l < "$D/deps-main.txt")
[ "$n" -ge 150 ] || fail "список deps цели пуст/обрезан ($n строк) — гейт деградирует в вакуум-грин"
vh=$(vendor_hits "$D/deps-main.txt")
[ "$vh" -ge 1 ] || fail "в deps нет ни одной vendor-копии stdlib (^vendor/golang.org/x/crypto) — список подозрительно пуст, проверка неинформативна"
bad=$(external_hits "$D/deps-main.txt")
[ "$bad" -eq 0 ] || { echo "внешние хиты:"; grep -E '^golang.org/x/crypto' "$D/deps-main.txt" | head -n 5 >&2; fail "роутерная цель линкует внешний модуль golang.org/x/crypto ($bad строк deps) — mipsel/go1.24.13 ломается (KGATE/P9)"; }
ok "deps(.): $n строк, vendor stdlib-копий $vh (легально), внешнего x/crypto 0"

badall=$(external_hits "$D/deps-all.txt")
[ "$badall" -eq 0 ] || fail "root-модуль (./...) содержит golang.org/x/crypto во внешнем графе ($badall) — сплит F3 регрессировал"
ok "deps(./...): внешнего x/crypto 0 (ни в одной достижимой цели root-модуля)"

# ---------- 2. пин go-директивы root (≤1.24) + hygiene ----------
godir=$(awk '/^go /{print $2; exit}' go.mod)
[ -n "$godir" ] || fail "go.mod: нет go-директивы"
major=${godir%%.*}; minor=${godir#*.}; minor=${minor%%.*}
[ "$major" = "1" ] && [ "$minor" -le 24 ] 2>/dev/null \
  || fail "go.mod: go $godir > 1.24 — root обязан оставаться ≤1.24 (заморозка mipsel-тулчейна go1.24.13, KGATE/P9 комбо В→А): скачок директивы тянит x/crypto/ssh-несовместимость и выводит KN-1810 из цикла"
grep -qE '^toolchain ' go.mod \
  && fail "go.mod: toolchain-директива в root запрещена — она молча переопределяет тулчейн сборки (1.26 из репозитория = обход пина); фиксация тулчейна — только GOTOOLCHAIN в сборочных командах (Makefile)"
ok "go-директива root: $godir (≤1.24), toolchain-директивы нет"

grep -qE 'golang.org/x/crypto' go.mod \
  && fail "go.mod root содержит golang.org/x/crypto (require/indirect) — модуль должен жить ТОЛЬКО в deployer/go.mod (ADR-0006 Phase 3)"
ok "go.mod root: x/crypto отсутствует на уровне require"

# ---------- 3. целостность сплита (обратная регрессия не легальна) ----------
dgo=$(awk '/^go /{print $2; exit}' deployer/go.mod)
dmajor=${dgo%%.*}; dminor=${dgo#*.}; dminor=${dminor%%.*}
[ "$dmajor" = "1" ] && [ "$dminor" -ge 26 ] 2>/dev/null \
  || fail "deployer/go.mod: go $dgo < 1.26 — сплит регрессировал: ssh-стек (x/crypto ≥v0.56) не собирается под ≤1.24, а единый модуль снова вяжет роутер с mipsel-заморозкой"
grep -qE 'golang.org/x/crypto v' deployer/go.mod || fail "deployer/go.mod: нет require golang.org/x/crypto — ноутбучный ssh переехал обратно в root?"
grep -qE '^replace kgate => \.\./' deployer/go.mod || fail "deployer/go.mod: потерян replace kgate => ../ (модуль должен потреблять корневой модуль с места)"
grep -q 'dir: ./deployer' .goreleaser.yaml || fail ".goreleaser.yaml: builds.main не указывает ./deployer — релизный kgate соберётся урезанным роутерным main"
ok "сплит: deployer go $dgo + x/crypto + replace ../; goreleaser dir ./deployer"

# ---------- 4. mipsel-рецепт: замороженный тулчейн на root-цели ----------
grep -E '^build/kgate-mipsle:' -A 3 Makefile | grep -q 'GOTOOLCHAIN=go1\.24\.13 .*go build.* \.$' \
  || fail "Makefile: цель build/kgate-mipsle больше не собирает root-цель '.' на GOTOOLCHAIN=go1.24.13 — якорь mipsel-линии утрачен"
ok "Makefile: build/kgate-mipsle = root '.' @ go1.24.13"

# ---------- 5. self-validation матчера (анти-вакуум, прецедент helpdiff F2) ----------
cat > "$D/fake-clean.txt" <<'LIST'
kgate/internal/cli
vendor/golang.org/x/crypto/chacha20
vendor/golang.org/x/crypto/poly1305
golang.org/x/sys/unix
LIST
naive=$(grep -c 'golang.org/x/crypto' "$D/fake-clean.txt")
anch=$(external_hits "$D/fake-clean.txt")
[ "$naive" -ge 1 ] && [ "$anch" -eq 0 ] \
  || fail "self-validation: якорь не отличает vendor-копии от внешнего модуля (naive=$naive, anchored=$anch) — правило вырождается в ложный red или в мёртвую иглу"
cat > "$D/fake-poison.txt" <<'LIST'
kgate/internal/cli
vendor/golang.org/x/crypto/chacha20
golang.org/x/crypto/ssh
golang.org/x/crypto/chacha20poly1305
LIST
poison=$(external_hits "$D/fake-poison.txt")
[ "$poison" -eq 2 ] \
  || fail "self-validation: синтетический x/crypto/ssh+chacha20poly1305 не пойман якорем (got=$poison, want=2) — гейт слеп к целевому мутанту"
ok "self-validation: vendor легален, внешний модуль ловится (2/2)"

echo "ALL PASS: router-nodeps tests"
