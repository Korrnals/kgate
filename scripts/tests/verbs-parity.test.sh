#!/usr/bin/env bash
# verbs-parity.test.sh — R16 D6 (checklist S6, design P2-2/D6): механическая
# парити состава деплой-глаголов между тремя домами:
#   1) роутерные заглушки   — root main.go, таблица deployFamily (use+alias);
#   2) ноутбучный реестр    — deployer/internal/deployer/deployer.go,
#      RegisterCommands: переменные, добавленные напрямую root.AddCommand(...);
#   3) тест-реестр pin      — root main_test.go, wantDeployVerbs.
# До фикса три копии жили без единого механизма: новый глагол в RegisterCommands
# = «unknown command» на роутере при зелёных тестах. Субкоманды (subscribe add/
# update/remove/status) в сравнение НЕ входят — скоуп сравнения ровно
# root-поверхность. Plant: удаление строки-заглушки из main.go в копии → red.
set -euo pipefail
cd "$(dirname "$0")/../.."
fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "ok: $*"; }

DEPLOYER=deployer/internal/deployer/deployer.go
[ -f "$DEPLOYER" ] || fail "$DEPLOYER не найден — деплой-семья переехала, обнови риг осознанно (D6)"
for f in main.go main_test.go; do
  [ -f "$f" ] || fail "$f не найден — структура root-модуля изменилась, обнови риг (D6)"
done

D=$(mktemp -d); trap 'rm -rf "$D"' EXIT

# нормализатор: вход «use alias» (пустой alias допустим) → строки "use:" и
# "use:alias" (по одной на глагол и на алиас), отсортированный уникаль-список.
norm() { awk 'NF>=1 {print $1 ":"; if ($2 != "") print $1 ":" $2}' | sort -u; }

# ---------- 1. роутерные заглушки (main.go deployFamily) ----------
sed -n 's/^[[:space:]]*{"\([a-z-]*\)", "\([a-z-]*\)", .*/\1 \2/p' main.go | norm > "$D/router.txt"
[ "$(wc -l < "$D/router.txt")" -ge 8 ] \
  || fail "заглушек распарсилось <8 строк ($(wc -l < "$D/router.txt")) — таблица main.go/deployFamily разъехалась с парсером (D6 self-validation)"
ok "main.go deployFamily: $(wc -l < "$D/router.txt") строк пара"

# ---------- 2. тест-реестр (main_test.go wantDeployVerbs) ----------
sed -n 's/^[[:space:]]*"\([a-z-]*\)":[[:space:]]*"\([a-z-]*\)",.*/\1 \2/p' main_test.go | norm > "$D/testreg.txt"
[ "$(wc -l < "$D/testreg.txt")" -ge 8 ] \
  || fail "записей wantDeployVerbs распарсилось <8 ($(wc -l < "$D/testreg.txt")) — карта main_test.go разъехалась с парсером (coupling D10/D6)"
ok "main_test.go wantDeployVerbs: $(wc -l < "$D/testreg.txt") строк пара"

# ---------- 3. deployer RegisterCommands (top-level root.AddCommand) ----------
rootvars=$(grep -oE 'root\.AddCommand\([A-Za-z0-9_]+\)' "$DEPLOYER" | sed -E 's/root\.AddCommand\((.*)\)/\1/' | sort -u)
[ -n "$rootvars" ] || fail "RegisterCommands не содержит ни одного root.AddCommand(...) — парсер деградировал в вакуум-грин (D6)"
: > "$D/deployer.txt"
for v in $rootvars; do
  # Окно парсера — от объявления переменной до СЛЕДУЮЩЕЙ строки присваивания:
  # иначе Aliases соседней команды просачивается в глагол без алиасов
  # (воспроизведено на HEAD: setup подхватывал undeploy от destroy).
  fields=$(awk -v v="$v" '
    $0 ~ "^[[:space:]]*" v " := &cobra\\.Command\\{" {f=1; next}
    f && /^[[:space:]]*Use:/ {u=$0; sub(/^[[:space:]]*Use:[[:space:]]*/,"",u); gsub(/[",]/,"",u)}
    f && /^[[:space:]]*Aliases:/ {s=$0; a=""; while (match(s, /"[^"]*"/)) {r=substr(s,RSTART+1,RLENGTH-2); s=substr(s,RSTART+RLENGTH); a=(a=="" ? r : a "," r)}}
    f && /^[[:space:]]*[A-Za-z0-9_-]+ := / {exit}
    END {print u "|" a}
  ' "$DEPLOYER")
  use=${fields%%|*}
  aliases=${fields##*|}
  # Если Use уехал в строку объявления или в другой формат — красним, не
  # угадываем.
  [ -n "$use" ] || fail "у переменной $v (root.AddCommand) не найден Use: в литерале cobra.Command — парсер разъехался с форматом (D6 self-validation)"
  if [ -z "$aliases" ]; then
    echo "$use" >> "$D/deployer.raw"
  else
    echo "$aliases" | tr ',' '\n' | while IFS= read -r a; do [ -n "$a" ] && echo "$use $a"; done >> "$D/deployer.raw"
  fi
done
[ -f "$D/deployer.raw" ] || : > "$D/deployer.raw"
# norm разворачивает и однополевые строки (глагол без алиаса → «use:»), и пары
# «use alias» (→ «use:» + «use:alias»): множество глаголов не теряется.
norm < "$D/deployer.raw" > "$D/deployer.txt"
[ "$(wc -l < "$D/deployer.txt")" -ge 8 ] \
  || fail "глаголов RegisterCommands распарсилось <8 ($(wc -l < "$D/deployer.txt")) — таблица deployer.go разъехалась с парсером (D6)"
ok "deployer RegisterCommands: $(wc -l < "$D/deployer.txt") строк пара ($(grep -cE '^[a-z-]+:$' "$D/deployer.txt") глаголов)"

# ---------- 4. парити 1:1 (все три дома) ----------
d1=$(comm -3 "$D/router.txt" "$D/deployer.txt" | sed 's/^/  /')
[ -z "$d1" ] || fail "состав глаголов рассинхронизирован: роутерные заглушки (main.go) != deployer RegisterCommands:
$d1
(левое — только в роутере, правое — только в deployer; новый глагол без заглушки = unknown command на роутере, D6)"
d2=$(comm -3 "$D/testreg.txt" "$D/deployer.txt" | sed 's/^/  /')
[ -z "$d2" ] || fail "тест-реестр main_test.go wantDeployVerbs != deployer RegisterCommands:
$d2
(pin глагольной поверхности рассинхронизирован — обновляй все три дома одним актом, D6/D10 coupling)"
ok "парити: роутерные заглушки == тест-реестр == RegisterCommands (1:1 по глаголам и алиасам)"

# ---------- 5. self-validation (анти-вакуум матчера, прецедент helpdiff F2) ----------
printf '%s\n' "zznew:" "zznew:zzalias" | sort -u > "$D/fake-extra.txt"
cat "$D/router.txt" "$D/fake-extra.txt" | sort -u > "$D/fake-poison.txt"
p=$(comm -3 "$D/fake-poison.txt" "$D/router.txt")
[ -n "$p" ] || fail "self-validation: добавленный синтетический глагол не рассинхронил comm — парити-мера вырождена (мертвая игла)"
ok "self-validation: синтетический новый глагол ловится comm (мера жива)"

echo "ALL PASS: verbs-parity tests"
