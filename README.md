<div align="center">

<img src="assets/banner.svg" alt="KGATE — Home VPN Gateway Supervisor" width="100%">

**KGATE** — единая утилита для VPN-стека на роутерах **Netcraze / Keenetic**:
демон-супервизор на роутере + mTLS-клиент + деплойер «с нуля до рабочего состояния».
Политики трафика policy-v2: честный дефолт = провайдер, туннель — по явной привязке
(`kgate policy`), политики VPN/NO-VPN создаёт деплой.

[![release](https://img.shields.io/badge/release-v1.15.0-4fc3f7)](https://github.com/Korrnals/kgate/releases)
[![platform](https://img.shields.io/badge/platform-Netcraze%20%2F%20Keenetic-7c8cff)](#поддерживаемые-роутеры)
[![openwrt](https://img.shields.io/badge/OpenWrt-23.05%2B%20beta-orange)](#поддерживаемые-роутеры)
[![arch](https://img.shields.io/badge/arch-aarch64%20%7C%20amd64-9fc0e8)](#артефакты)
[![api](https://img.shields.io/badge/API-mTLS%20%3A9443-2e7d32)](docs/api/authentication.md)
[![docs](https://img.shields.io/badge/docs-полный%20комплект-blue)](#-документация)

`kgate serve` · `kgate deploy` · `kgate config create` · `kgate config lint` · `kgate status` · `kgate doctor` · `kgate policy` · `kgate subscribe` · `kgate update` · `kgate destroy` · `kgate ruexit on`

</div>

---

## 📋 Требования и совместимость — подходит ли мне?

| Что | Требование |
|---|---|
| Роутер | **Netcraze / Keenetic** (production) или **OpenWrt 23.05+/24.10, aarch64** (beta, ndm-shim) — архитектура **aarch64** (mipsel/legacy KN вне поддержки; экспериментальный mipsle-путь — [alternatives-install.md, раздел mipsel](docs/admin/alternatives-install.md)) |
| ОС | KeeneticOS / NetcrazeOS **4.x–5.x** + Entware в `/opt` (проверено: 5.01.C.7.0-4, Netcraze Ultra); OpenWrt — без Entware, shim-слой `platform/openwrt/` |
| Место | **≥ 120 МБ** свободного под стек (рекомендуется USB; встроенная память Ultra — впритык) |
| Ноутбук | Linux amd64/arm64 + ssh-ключ до роутера (ssh-бинарник **не нужен** — транспорт на Go) |
| Туннель | **hysteria2** (± obfs salamander) до своего/предоставленного сервера, **или подписка провайдера** (vless/Reality, hysteria2, trojan, ss — `kgate subscribe add <url>`) |
| Локально | SOCKS5 `:1080`/`1090`, redirect `:1081`; RU-сплит (geosite/geoip в комплекте); тумблер Proxy0 + per-device политики; DNS-resilience (1.12.0): управляемые апстримы `dns.upstreams` с health-монитором и self-healing ([dns.md](docs/admin/dns.md)) |

**Поддерживается:** hysteria2 и подписки (vless/hysteria2/trojan/ss, sing-box JSON). **Нет из коробки:** wireguard/tuic/vmess-парсинг, режим сервера, нативная карточка в веб-UI.

Полная матрица и self-check — [docs/admin/requirements.md](docs/admin/requirements.md).

---

## ⚡ Быстрый старт

Ноутбук оператора — три команды и один редактор:

```bash
curl -fsSL https://raw.githubusercontent.com/Korrnals/kgate/main/scripts/install.sh | sh
kgate config create      # шаблон конфига + редактор ($VISUAL/$EDITOR)
kgate deploy             # стек на роутер: бинари, конфиги, ndm-правила, сервис
```

> [!NOTE]
> Репозиторий и релизы публичные — токены не нужны. Инсталлер кладёт CLI в
> `~/.local/bin`; `config create` — `~/.kgate/kgate.yaml` и печатает путь.

Пошагово — [docs/admin/install.md](docs/admin/install.md). Другие пути
(вручную из Releases, из исходников) —
[docs/admin/alternatives-install.md](docs/admin/alternatives-install.md);
подготовка роутера и носителя — [docs/admin/preparation.md](docs/admin/preparation.md).

---

## 📚 Документация · дерево навигации

```
docs/
├── 🏗 architecture/                 — как это устроено
│   ├── overview.md                  — назначение, роли бинаря, принципы
│   ├── components.md                — компоненты, схемы демона, интеграция с ndm
│   ├── data-flow.md                 — потоки трафика и сценариев (ON / OFF / RU-exit)
│   └── data-model.md                — конфиг-модель, payload, объекты API
│
├── 🛠 admin/                        — администрирование
│   ├── preparation.md               — 🧰 подготовка роутера и носителя Entware
│   ├── requirements.md              — 📋 требования и совместимость
│   ├── install.md                   — установка: основной путь (CLI → config create → deploy)
│   ├── alternatives-install.md      — альтернативы: вручную из Releases, из исходников
│   ├── configuration.md             — kgate.yaml + критичные поля sing-box
│   ├── segments-and-policies.md     — ⚠️ сегменты ndm: грабли №1
│   ├── operations.md                — эксплуатация и диагностика
│   ├── releases.md                  — обновление, откат, верификация артефактов
│   ├── uninstall.md                 — 🔴 удаление и очищение
│   └── alternatives-uninstall.md    — удаление без CLI, полное очищение
│
├── 👤 user/                         — пользователю
│   ├── getting-started.md           — начало работы
│   ├── day-to-day.md                — повседневное управление
│   ├── ru-exit.md                   — 🕶 RU-анонимизация
│   └── faq.md                       — частые вопросы
│
├── 🔌 api/                          — интеграция
│   ├── authentication.md            — mTLS, сертификаты, конвенции
│   ├── endpoints.md                 — карта эндпоинтов, легенда методов
│   ├── endpoints-status-verify.md   — 🟢 status · verify
│   ├── endpoints-toggle.md          — 🔵 toggle (тумблер VPN)
│   ├── endpoints-ruexit.md          — 🔵 ruexit (RU-exit)
│   └── endpoints-logs-reboot.md     — 🟢 logs · 🔴 reboot
│
├── 📊 reports/                      — архив отчётов приёмки/валидации (индекс в README раздела)
│   └── kgate-v1196-validation-20261230.html/.pdf — полный отчёт валидации v1.19.6
│
├── 📖 glossary.md                   — глоссарий терминов
└── 🌐 v6-enablement.md              — IPv6 на WAN: включение (мануал владельца)
```

| Хочу… | Открой |
|---|---|
| понять, как устроено | [architecture/overview](docs/architecture/overview.md) → [components](docs/architecture/components.md) |
| подготовить роутер к установке | [admin/preparation](docs/admin/preparation.md) |
| проверить, подходит ли моё железо/сервер | [admin/requirements](docs/admin/requirements.md) |
| установить/обновить | [admin/install](docs/admin/install.md) → [admin/releases](docs/admin/releases.md) |
| настроить конфиги | [admin/configuration](docs/admin/configuration.md) |
| разобраться, «почему трафик прямой» | [admin/segments-and-policies](docs/admin/segments-and-policies.md) |
| включить RU-анонимизацию | [user/ru-exit](docs/user/ru-exit.md) |
| включить IPv6 на WAN (мануал владельца) | [v6-enablement](docs/v6-enablement.md) |
| интегрироваться по API | [api/authentication](docs/api/authentication.md) → [карта эндпоинтов](docs/api/endpoints.md) |
| свериться с терминами | [glossary](docs/glossary.md) |
| посмотреть отчёт приёмки релиза | [reports/](docs/reports/README.md) |
| удалить всё | [admin/uninstall](docs/admin/uninstall.md) |

---

## Что это

Один статический Go-бинарь, три роли:

| Роль | Команда | Где | Ответственность |
|---|---|---|---|
| 🧠 **Демон** | `kgate serve` | роутер (Entware, init-скрипт) | супервизор sing-box, DNS-правила, авто-подъём туннеля, толерантный SOCKS-relay для ndm, mTLS API |
| 🎛 **Клиент** | `kgate status / verify / doctor / toggle / ruexit / policy / subscribe / update / logs / reboot` | ноутбук | управление и диагностика через mTLS |
| 🚀 **Деплойер** | `kgate deploy` / `kgate destroy` | ноутбук, по ssh (чистый Go-транспорт, без ssh-бинарника) | установка/снятие стека, идемпотентные стадии; подтверждение на дестрое |

## Архитектура (кратко)

```mermaid
flowchart LR
    U["Устройства дома"] -->|"TCP"| P["политика ndm (Proxy0)"]
    P --> T["tun2socks (t2s0)"]
    T -->|"любые SOCKS-вербы"| R["kgate relay :1090"]
    R -->|"CONNECT"| S["sing-box :1080"]
    S -->|"RU"| DIR["direct (bind eth3)"]
    S -->|"foreign + RU-media"| H["hy2 → RU front → exit"]
    U -->|"DNS :53"| SBR["SBREDIRECT: deny → REDIRECT фильтр AAAA :5399 / allow → DNAT wanDNS"]
```

Подробные схемы и описания — [docs/architecture/](docs/architecture/overview.md).

## Поддерживаемые роутеры

**Netcraze / Keenetic** (ndm OS 4.x–5.x, Entware, aarch64) — production. Интеграция
с ndm — суть утилиты: тумблер Proxy0, route-pins, сегменты/политики, переживание
пересборок netfilter.

| Платформа | Статус | Слой адаптации |
|---|---|---|
| KeeneticOS / NetcrazeOS 4.x–5.x (aarch64) | **production** (v1.3+) | ndm: интерфейс Proxy0, route-pins, политики-сценарии |
| OpenWrt 23.05+ / 24.10 (aarch64) | **beta** — shim-based, поле-необкатано: E2E на железе впереди | ndmc-shim (`platform/openwrt/`): те же ndm-вербы → uci/ip/nft; демон и деплойер Go не менялись |
| TP-Link Broadcom-класс | **невозможно** | OpenWrt не поддерживает Broadcom-чипы (mainline), OEM-прошивка закрыта — ни ndm, ни shell+nft: слою адаптации не за что зацепиться (почему — [operations.md](docs/admin/operations.md)) |

OpenWrt Phase 1 (честный охват): демон-супервизор, route-pins (uci/netifd
 persistence + reapply на WAN ifup), self-heal, тумблер/state через nft-таблицу
`inet kgate`, procd-сервис, hotplug. Transparent client redirect (tproxy/marks
для LAN-клиентов) и per-device политики — **Phase 2**, требуется реальное
устройство под рукой. Установка: `install.sh --platform=openwrt` —
[install.md](docs/admin/install.md); матрица — [requirements.md](docs/admin/requirements.md).

## Сборка

```bash
make build             # payload (sing-box + kgate arm64) + хостовый CLI
make release-binaries  # релизные бинари в dist/
make ipk               # Entware .ipk
make install-cli       # CLI в ~/.local/bin
```

## 🗂 Структура репозитория

```
├── internal/                  — исходники Go (демон, клиент, деплойер, конфиг)
├── platform/                  — платформенные слои адаптации:
│   └── openwrt/               — ndmc-shim, procd-init, hotplug (OpenWrt beta, Phase 1)
├── main.go                    — единая точка входа (serve + client + deployer)
├── scripts/
│   ├── build-ipk.sh           — сборка самодостаточного Entware .ipk
│   ├── build-feed.sh          — индекс пакетов для opkg (Packages / Packages.gz)
│   └── install.sh             — one-liner установка CLI с ноутбука
├── examples/                  — вендоренные материалы для пакета:
│   ├── S99kgate               — init-скрипт демона
│   ├── ndm-commands.sh        — ndm-конфигурация (Proxy0, pins, DNS, политики)
│   ├── kgate.yaml.example     — шаблон kgate.yaml
│   └── etc/sing-box/          — config.json + rulesets/*.srs (входят в ipk)
├── docs/                      — документация (дерево выше)
├── local/                     — реальные материалы стека (gitignored)
└── dist/, build/              — артефакты сборки
```

Легаси-каталога `deploy/` больше нет: единственный источник init- и
ndm-скриптов — `examples/` (проверяется на этапе сборки ipk).

## Безопасность

- mTLS: клиентский сертификат обязателен; ключи сервера — только на роутере
- API не экспонируется в интернет (LAN + файрвол)
- секреты стека не входят в репозиторий: `examples/` — шаблоны, `local/` — реальные (gitignored)
- деплой — по ssh ключом (чистый Go-транспорт x/crypto/ssh, host-ключи TOFU в `~/.ssh/known_hosts`); интерактивных паролей нет

## Roadmap

- [ ] ADR-0002: активация tun data-path (фазы M1→M3, гейты G1–G7) — dual-stack v6, весь трафик и пятиосевая матрица в бою
- [ ] `dns.aaaa: auto` — v6-пробник сквозь туннель (окно обслуживания M1)
- [ ] Field-test M1: mipsle-пин go1.24.13 на KN-1810 (**FIELD-TEST REQUIRED**, [requirements.md](docs/admin/requirements.md)) — до прогона mipsle-артефакты в поле не выпускать
- [ ] OpenWrt Phase 2: LAN-redirect (tproxy) и per-device политики на реальном железе (Phase 1 — beta уже в релизах)
