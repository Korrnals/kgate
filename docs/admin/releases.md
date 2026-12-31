# Администрирование · Обновление, релизы, откат

## ⬆️ Обновление: `kgate update` (основной путь)

На ноутбуке и на роутере — самобновление из GitHub Releases:

```bash
kgate update
```

Что делает: запрос Releases API → сравнение версий → скачивание архива для
платформы → проверка sha256 по `checksums-sha256.txt` → атомарная замена
бинарника (tmp + rename). На роутере дополнительно перезапускает `S99kgate` —
туннель опустится на ~30-60 с и поднимется сам (boot_autoup).

Скачивание рассчитано на медленный/флапающий канал: прогресс в stderr
(раз в 2 с или каждые 5%), до 3 попыток с бэкоффом 2 с/4 с, Range-resume
(докачка в тот же временный файл), stall-watchdog 20 с без байт; общий
бюджет — до 30 минут.

## ⬆️ Обновление пакетное (.ipk из Releases)

Скачайте новый `.ipk` и поставьте его поверх установленной версии:

```sh
cd /tmp
wget https://github.com/Korrnals/kgate/releases/download/v<ver>/kgate_<ver>-1_aarch64-3.10.ipk
opkg install ./kgate_<ver>-1_aarch64-3.10.ipk
/opt/etc/init.d/S99kgate status
```

Откат: установка предыдущей версии тем же способом — `kgate update` и
пакетная установка **не хранят** старый бинарь (атомарная замена без бэкапа),
предыдущий `.ipk` всегда берётся из Releases (P3-ревью 17.12; при деплое
некорректного пакета — см. инцидент 17.12: ELF-архитектура бинаря обязана
совпадать с целевой платформой, `od -A d -t x1 -N 20` байты 4/18-19).

> [!CAUTION]
> Перед пакетными операциями — **бэкап конфигов**. Пакеты **≤ 1.1.1**
> содержали конфиги как conffiles: переустановка той же версии могла заменить
> отредактированные конфиги шаблонами. В ipk **≥ 1.1.2** конфигов в пакете
> нет вовсе (`postinst` создаёт их из `.example` только при первом запуске),
> но правило бэкапа — всегда первое. Подробности — [install.md](install.md).

## ⬆️ Обновление из исходников (ноутбук)

```bash
git pull && make build             # в каталоге клона репозитория
./kgate deploy                     # идемпотентно; миграции выполняются автоматически
./kgate verify
```

Точечные стадии: `./kgate deploy --only files|config|ndm|services`.

## 📦 Релизные артефакты

| Артефакт | Для чего |
|---|---|
| `kgate_<ver>_linux_arm64.tar.gz` | лэптопный комплект оператора (внутри — бинарь `kgate` + `kgate.1`, man-исходник); с волны F (срез F3) архив собирается из модуля `./deployer` — полное меню деплой-глаголов (ADR-0006 п.4). Роутерный путь установки — ipk-пакеты ниже |
| `kgate_<ver>_linux_amd64.tar.gz` | то же для x86_64 — CLI оператора. Срез F3 снял amd64-слот из `make release-binaries` (в make-матрице остался только роутерный aarch64-слот для ipk/feed); сам архив выпускает goreleaser |
| `kgate_<ver>-1_aarch64-3.10.ipk` | установка через `opkg install`; самодостаточен: `kgate` + `sing-box` + init/ndm-скрипты + шаблоны конфигов + rulesets + CA-пул |
| `kgate_<ver>-mipsel-1_mipsel-3.4.ipk` | то же для legacy mipsel (KN-1810 / MT7621, Entware mipselsf-k3.4); **в составе v1.19.6** — платформа возвращена волной F (срез F3, ADR-0006, KGATE/P9): роутерный root-модуль на go ≤1.24 собирается замороженным go1.24.13, before-hook `ipk-mipsel` жив. **FIELD-TEST REQUIRED** (KN-1810, окно M1 владельца): до закрытия KGATE/P9 и прогона M1 в поле mipsel-артефакты не выпускать |
| `checksums-sha256.txt` | sha256 всех артефактов, **включая оба ipk-пакета** (goreleaser `checksum.extra_files` по слоту `.goreleaser-ipk/*.ipk`, KGATE/P32 — срез волны G нога E; до этого ipk в сводку не попадали, их sha сверялся вручную на приёмке); `kgate update` проверяет по нему и отказывается ставить несовпавший архив; тот же формат строки (`<hex>  <basename>`) читается `scripts/install.sh` |
| `sbom.spdx.json` | SBOM релиза (SPDX) |
| `<архив>.sig`, `<архив>.asc` | подписи конвейера для каждого архива |
| `cosign.pub` | публичный cosign-ключ подписи этого поезда — потребитель проверяет `.sig` без мейнтейнера (с ≥ 1.17.0) |

С 1.2.0 релизы собираются goreleaser'ом (репо-конфиг `.goreleaser.yaml`):
архивы `kgate_<ver>_linux_<arch>.tar.gz` (+ подписи `.sig`/`.asc` от
конвейера), индекс `checksums-sha256.txt`, ipk прикладывается к релизу
автоматически. В релизах ≤ 1.1.1 схема была другой: голые бинари
`kgate-<ver>-linux-<arch>` + `SHA256SUMS` + `cosign.pub` +
`gpg-release.pub.asc`; до v1.17.0 эти имена не выпускались — с v1.17.0
`cosign.pub` возвращается как ассет релиза (таблица ключей ниже).

### Особенности версий

- **1.19.9** (2026-12-31) — хотфикс волны H «выравнивание verb-контракта
  purge»: деплойер больше не рендерит dead-флаг `--for-purge`, которого
  никогда не было в роутерном verb `routes purge-kernel` (полевой инцидент
  31.12 — purge abort mid-run, fail-loud, роутер цел); purge лечится
  пересборкой ноутбучного CLI против установленного ipk, контракт теперь
  стражится парите-тестом рендер↔verb. Состав артефактов — как v1.19.8
  (aarch64 + mipsel, 11 ассетов). Детали — [CHANGELOG](../../CHANGELOG.md).
- **1.19.8** (2026-12-31) — волна H «безопасная установка/удаление + честный
  дефолт + mipsel»: страховка rollback-or-revert на связи-рвущих операциях
  (H14); гейты деплоя «never-placeholder» и «default=ISP» (H1/H2); живой
  гард ru-exit против перебивания NO-VPN-политики (H8); рантайм-контур
  dead-egress демона (H3/H4); purge «как будто утилиты не было» + гейты
  чёрной дыры (H5/H10–H13); штатный `kgate update`/deploy на mipsel (H6)
  и **релизный деплойер несёт обе payload-ветки** (arm64 + mipsle embed,
  выбор по arch цели) — деплой на KN-1810 без ручной сборки. Состав
  артефактов — как v1.19.7 (aarch64 + mipsel, 11 ассетов). Детали —
  [CHANGELOG](../../CHANGELOG.md).
- **1.19.7** (2026-12-30) — волна G «полевая доводка»: лог-гигиена G5
  (свёртка тик-повторов «повторено ×M», классификация ERROR sing-box +
  секция «Гигиена логов» в doctor, фикс `supervisor: <nil>` в verify);
  субсекундный `ks_watch` с форс-свипом после деплоя (P33); CLI-гейты
  P34–P36 (destroy-gate у `subscribe remove`, живой список `ru devices
  list`, маскировка feed-токена в stdout); усиление релиза (P32):
  freeze-снимок дерева команд роутерного артефакта и **оба ipk теперь
  в `checksums-sha256.txt`**. Состав артефактов — как v1.19.6
  (aarch64 + mipsel, 11 ассетов). Детали —
  [CHANGELOG](../../CHANGELOG.md).
- **1.19.6** (2026-12-30) — волны D+F «интеграционная броня» и сплит сборки:
  `kgate reinstall` без разрыва туннеля (survivor-гард на роутере,
  персистентный бэкап-тар с digest-чеком, громкий баннер purge — ADR-0005
  P0–P4); двухмодульная топология (ADR-0006): роутерный артефакт без
  деплой-семьи — 8 деплой-глаголов переехали в `kgate-deployer`
  (`./deployer`), на роутере они красят направительный отказ; mipsel
  возвращён в состав (go1.24.13, KN-1810) — **FIELD-TEST REQUIRED**
  до прогона M1 владельцем. Детали —
  [CHANGELOG](../../CHANGELOG.md).
- **1.19.5** (2026-12-27) — волна C «полный жизненный цикл»: `kgate setup`
  (учётка born-locked + выделенный канал :2222), `setup --rotate`,
  `kgate purge`, `kgate rollback`, наблюдаемость dns/relay/logs, доктрина
  U4; деплой-контур — три полевых фикса (оси-окно API-first, конверт
  health-snapshot, биндинги на проводе). Детали —
  [CHANGELOG](../../CHANGELOG.md).
- **1.19.4** (2026-12-26) — К8-волна «полевая броня»: движок-гард
  (пин/бэкап/WARN+restore) + автогейт «туннель поднят» (лестница дожития) +
  пин sing-box 1.14.11 + `exit_ip` в status. Детали —
  [CHANGELOG](../../CHANGELOG.md).
- **1.19.3** (2026-12-25) — К7-волна: rollback full-stack verification +
  единый авторитет декларации + P3-hardening батч. Детали —
  [CHANGELOG](../../CHANGELOG.md).
- **≥ 1.4.1** — релизные бинари несут **санитизированный стек** (плейсхолдеры
  `examples/etc` вместо реальных конфигов): `kgate deploy` из релиза работает
  из коробки и ставит стек с шаблонным конфигом; реальные креды по-прежнему
  не попадают в релизы by construction. Локальный деплой с реальными кредами —
  `make payload && make build`, как и раньше.
- **1.3.2–1.4.0** — релизные бинари собраны без payload: `kgate deploy`
  отказывает до касания роутера («собери локально: make payload»); рабочий
  путь из релиза — пакетный (opkg) либо локальная сборка.
- **v1.3.1** — оригинальные артефакты были отозваны через минуты после
  публикации (утечка payload с реальными кредами; история переписана).
  Текущие артефакты тега v1.3.1 — чистая пересборка (только 45-байтная
  заглушка); у кого остались оригинальные — считает креды скомпрометированными
  и ротирует серверную сторону. Подробности — v1.3.2 в [CHANGELOG](../../CHANGELOG.md).

## 🔏 Верификация артефактов (потребитель)

Обязательный минимум — суммы (именно их проверяет и `kgate update`):

```bash
curl -sSLO <release-url>/checksums-sha256.txt
sha256sum -c --ignore-missing checksums-sha256.txt
```

К каждому архиву конвейер прикладывает подписи (файлы `.sig` и `.asc` в
ассетах релиза); публичный cosign-ключ подписи публикуется ассетом
`cosign.pub` того же релиза (с ≥ 1.17.0). Проверка подписи:

```bash
# GPG-подпись архива (detached)
gpg --verify kgate_1.17.0_linux_arm64.tar.gz.asc kgate_1.17.0_linux_arm64.tar.gz
# cosign-bundle (ключ публикации — ассет cosign.pub этого же релиза)
cosign verify-blob --key cosign.pub --bundle kgate_1.17.0_linux_arm64.tar.gz.sig kgate_1.17.0_linux_arm64.tar.gz
```

### Ключи подписи по поездам

| Поезд | cosign `cosign.pub` (fpr = sha256 DER публичной части) | gpg (fpr, uid) |
|---|---|---|
| **v1.19.9** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.19.8** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.19.6** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.19.5** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.19.4** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.19.3** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.19.2** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.19.1** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.19.0** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.18.11** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.18.10** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.18.9** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.18.8** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.18.6** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.18.5** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.18.4** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.18.3** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.18.1** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.18.0** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.17.3** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.17.2** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.17.1** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| **v1.17.0** | `08ca4ea004ae77f1a0d80355b39ab975bf5c9ed9fe91deb93daf443c25861d59` | `7382EC253AF12383F96BD36877C8248669A15145` (`release-pipeline`, K3s abyss-ai-agent) |
| ≤ v1.16.x | не публиковался. v1.16.x — аварийные ручные релизы без `.sig`/`.asc`; `.sig` v1.15.0 исполнен ключом `4ce385d0…09b9c7`, публичная часть которого не сохранялась — проверить нечем (суммы остаются рабочим минимумом) | тот же `7382EC25…A15145` (подписывал `.asc` v1.14.0 и v1.15.0) |

Cosign-ключ поезда v1.17.0 — тот же, что подписывал v1.14.0
(верифицирован 19.12). Контроль при каждом поезде: фингерпринт живого
ключа конвейера снимается из кластерного Secret и сверяется с этой
таблицей ДО сборки (fail-loud, несовпадение = поезд не выходит).

## ⏪ Откат версии

```bash
git checkout vX.Y.Z && make build && ./kgate deploy
```

Для пакетной установки — скачайте артефакт нужной версии (например,
`kgate_1.1.1-1_aarch64-3.10.ipk`) и поставьте его:
`opkg install ./kgate_1.1.1-1_aarch64-3.10.ipk`.

Аварийное отключение VPN без отката кода — тумблер Proxy0 off (`kgate toggle off`).

## 📏 Правила релизного цикла

- SemVer; несовместимые изменения конфига — только через заметки в релизе
- артефакты всегда сопровождаются: `checksums-sha256.txt` + подписи архивов
  (`.sig` cosign + `.asc` gpg); pub-ключ cosign публикуется ассетом
  `cosign.pub`, фингерпринт ключа поезда фиксируется в разделе
  «Верификация артефактов» до сборки поезда
- релизы публикуются через релизный конвейер (сборка → подпись → GitHub Release)

## 👉 См. также

- [install.md](install.md) — первая установка стеком
- [architecture/overview.md](../architecture/overview.md) — состав релиза и платформы
- [glossary.md](../glossary.md)
