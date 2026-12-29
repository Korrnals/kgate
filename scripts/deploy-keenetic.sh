#!/usr/bin/env bash
# kgate deploy automation — Keenetic mipsel legacy target (KN-1810 и др.).
#
# Сборка mipsle-стека (kgate go1.24.13 + sing-box без QUIC) и деплой на роутер
# штатным CLI-deploy (стадии preflight/files/migrate/config+certs/ndm/services,
# включая верификацию Proxy0 и best-effort установку ndm-компонента).
#
# Использование:
#   ./scripts/deploy-keenetic.sh [--dry-run] [--skip-build] [--only build|deploy|verify]
# Переменные:
#   KGATE_SSH_PASSWORD — одноразовый пароль root@роутер:222 для бутстрапа ssh-ключа
#                        (первый деплой; дальше — ключ ~/.kgate/id_ed25519)
#   KGATE_CONFIG       — путь kgate.yaml (default: ~/.kgate/kgate.yaml)
#   SB_SRC             — (опционально) исходники sing-box для offline-source-сборки
#                        без QUIC; штатный путь — запиненный релиз
#                        sing-box-linux-mipsle-softfloat (пины в Makefile);
#                        проверенный бинарь можно положить в build/sing-box-mipsle.local
#                        (приоритет выше скачивания)
set -euo pipefail

ONLY="all"; DRY=""; SKIP_BUILD=""
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY="--dry-run" ;;
    --skip-build) SKIP_BUILD=1 ;;
    --only) ONLY="$2"; shift ;;
    *) echo "неизвестный аргумент: $1"; exit 2 ;;
  esac
  shift
done

CFG="${KGATE_CONFIG:-$HOME/.kgate/kgate.yaml}"
[ -f "$CFG" ] || { echo "нет конфига $CFG — сделай kgate config create"; exit 1; }

if [ "$SKIP_BUILD" != "1" ] && { [ "$ONLY" = "all" ] || [ "$ONLY" = "build" ]; }; then
  # KGATE/P9 (архком 2026-12-29; с волны F Phase 3 — ТРИПВАЙР, mipsel возвращён:
  # root-модуль держит go ≤1.24, ssh живёт в ./deployer). Если go-директива
  # КОРНЕВОГО go.mod снова вырастет выше замороженного mipsle-тулчейна
  # (go1.24.13, Makefile) — это регресс разнесения модулей; выходим с причиной
  # вместо падения посреди рецепта.
  # P3-6 (design, колесо-5): sed под set -euo pipefail убивал скрипт при
  # нечитаемом go.mod (rc присваивания = rc команды; «нет причины в
  # сообщении»). Честная семантика гарда — ОТКАЗ по доказанному P9-нарушению,
  # а не по невозможности проверить: не читается → громкий пропуск гарда
  # (WARN в stderr), сборка продолжается и fall'ит уже на реальной причине
  # (make/go скажут точнее). P9-выход с прежним текстом сохранён.
  gominor=$(sed -n 's/^go 1\.\([0-9][0-9]*\).*/\1/p' go.mod 2>/dev/null || true)
  if [ -z "$gominor" ]; then
    echo "WARN: go.mod не читается или без директивы «go 1.NN» — P9-гард mipsel не применён (проверка невозможна ≠ нарушение); продолжение сборки, реальный сбой сообщит make" >&2
  elif [ "$gominor" -ge 25 ]; then
    echo "mipsel-сборка недоступна на этом дереве: go.mod требует go >= 1.$gominor, mipsle-тулчейн заморожен на go1.24.13 (KGATE/P9, архком 29.12; возврат — волна F, ADR-0006). Готовые пре-C6 артефакты — --skip-build." >&2
    exit 1
  fi
  echo "=== [1/3] сборка mipsle-стека ==="
  make -s build-mipsel
  echo "=== артефакты ==="
  ls -la build/kgate-mipsle build/sing-box-mipsle kgate-deployer deployer/internal/deploy/payload.tgz
fi

if [ "$ONLY" = "all" ] || [ "$ONLY" = "deploy" ]; then
  echo "=== [2/3] деплой на роутер (стадии CLI) ==="
  if [ "${KGATE_SSH_PASSWORD:-}" = "" ] && [ "${CI:-}" != "" ]; then
    echo "WARN: KGATE_SSH_PASSWORD не задан — предполагаю, что ssh-ключ уже установлен"
  fi
  ./kgate-deployer deploy -c "$CFG" $DRY
fi

if [ "$ONLY" = "all" ] || [ "$ONLY" = "verify" ]; then
  echo "=== [3/3] верификация ==="
  if [ -f ./kgate-deployer ]; then
    ./kgate-deployer verify -c "$CFG" || echo "verify: см. вывод выше (ноды подписки/туннеля могли быть не настроены)"
  fi
  echo "Готово. Статус стека: ssh root@router '/opt/sbin/kgate status -c /opt/etc/kgate/kgate.yaml'"
  echo "Поле stack в status: proxy0 | fallback (fallback = компонент ndm «Клиент прокси» не доставлен, tcp выбранных устройств → REDIRECT :1081)"
fi
