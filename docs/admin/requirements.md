# Администрирование · Требования и совместимость

> Страница-фильтр: проверь, подходит ли kgate под твоё железо, ОС и сервер,
> прежде чем ставить. Всё, чего у kgate **нет**, здесь перечислено явно —
> чтобы не было сюрпризов после установки.

## 🖥 Роутер

| Требование | Детали | Как проверить |
|---|---|---|
| Платформа **Netcraze / Keenetic** (production) **или OpenWrt 23.05+/24.10** (beta) | production-путь глубоко завязан на ndm (Proxy-подключения, `ndmc`, политики); OpenWrt — через shim-слой `platform/openwrt/` (те же ndm-вербы → uci/ip/nft, Go-код не меняется); прочие прошивки не поддерживаются | бренд устройства / `/etc/openwrt_release` |
| Архитектура **aarch64** | релизные бинари kgate и sing-box собраны под arm64; MIPS-роутеры (legacy KN-класс) вне официальной поддержки — экспериментальный mipsle-путь: раздел mipsel ниже и [alternatives-install.md](alternatives-install.md); x86_64 OpenWrt-боксы — архив `linux_amd64` | `uname -m` → `aarch64` |
| **KeeneticOS / NetcrazeOS 4.x–5.x** (для Keenetic) | проверено на 5.01.C.7.0-4 (Netcraze Ultra); ожидаемая совместимость — семейство 4.2+ (ndmc-команды стабильны), но каждой версии ОС требуется контроль после обновления | `ndmc -c "show version"` |
| **OpenWrt 23.05+ / 24.10** (для OpenWrt, beta) | shim-based: `nft` + `uci` (ядро), рекомендованы `iptables-nft ip6tables-nft ca-bundle` (LAN-DNS bypass, TLS); `kmod-nft-tproxy` — Phase 2; Entware НЕ нужен | `cat /etc/openwrt_release && nft --version` |
| **Entware (opkg) в `/opt`** (только Keenetic) | стек живёт в Entware: бинари, init-скрипт, зависимости (`iptables`, `openssh-server`); на OpenWrt стек живёт в `/usr/bin` + `/etc/kgate` | `[ -d /opt/etc/init.d ] && echo OK` |
| **route-engine — без `/opt/sbin/ip`** (kgate-017, поле 16.12) | Entware busybox ip НЕ поддерживает table-семантику вовсе: `ip rule add … lookup 5401` → invalid argument '5401' to 'table ID'; `ip route add … table 5401` / ip6 / unreachable — то же; iproute2 в фиде нет (Unknown package). При этом rule `lookup main` применялся, и ndm-таблицы kernel-side живы (16387; 4096/4098/4100 с fwmark 0xffffaaa/0xffffaab/0xffffaac). Поэтому транспорт route-engine и rollback-очистка маршрутов — **github.com/vishvananda/netlink** напрямую (pure Go, CGO_ENABLED=0, таблицы числами — rt_tables не нужен; один нативный путь на arm64 и mipsle). Легаси sh-путь ip-вербов — только лаба: `KGATE_DAEMON_TRANSPORT=sh` + `KGATE_DAEMON_IP_BIN` | `kgate routes rollback` на роутере (netlink-очистка маршрутов без ip-бинаря); live-проба netlink-транспорта: `sudo KGATE_NETLINK_LIVE=1 go test ./internal/daemon/ -run Live -v` |
| Свободное место **≥ 120 МБ** | распакованный стек ~50–85 МБ (`kgate` ~10 МБ + `sing-box` ~31 МБ + rulesets + CA-пул); рекомендуемый носитель — USB; на OpenWrt — место на overlay (`/usr`, `/etc`), extroot/USB опционально | `df -h /opt` (Keenetic) / `df -h /` (OpenWrt) |

Подготовка роутера пошагово — [preparation.md](preparation.md).

## 💻 Ноутбук оператора (CLI)

| Требование | Детали |
|---|---|
| ОС | Linux amd64/arm64 (инсталлер и релизные архивы — под Linux; Windows-пользователи: скачайте архив вручную и положите `kgate` в PATH) |
| ssh-ключ до роутера | клиентский ssh-транспорт — чистый Go (x/crypto/ssh), бинарник ssh на ноутбуке **не нужен**; host-ключи пишутся TOFU в `~/.ssh/known_hosts` |
| Редактор для `config create` | любой (`$VISUAL`/`$EDITOR`) |
| curl | только для однострочника-инсталлера; сам kgate ходит в сеть чистым Go (net/http) |

## 🔐 Туннель: с чем работает kgate

| Компонент | Что поддерживается |
|---|---|
| **Протокол туннеля** | **hysteria2 (hy2)** — единственный протокол, который kgate конфигурирует и сопровождает из коробки: шаблон `config.json`, обфускация salamander (опционально), TLS с SNI |
| **Сервер** | свой или предоставленный hysteria2-эндпоинт (sing-box ≥ 1.11 или официальный hysteria2); TLS-сертификат на домен (Let's Encrypt) либо self-signed + `insecure` |
| **Учётные данные** | логин-пароль hy2 (один пользователь на роутер) **или подписка** (см. ниже) |
| **Локальная выдача на роутере** | SOCKS5/mixed `:1080`, redirect `:1081`, толерантный SOCKS-relay `:1090` (для ndm tun2socks — принимает любые SOCKS-вербы) |
| **Маршрутизация** | RU-сплит из коробки: geosite/geoip rulesets в комплекте (RU-direct, зарубежное — через туннель), режимы rule/global (`kgate ruexit`) |
| **DNS** | перехват клиентского DNS (iptables SBREDIRECT → чистый резолвер) + анти-утечка IPv6 DNS |

### Подписки и протоколы — подробно

**Два пути получить туннель:**

| Путь | Что нужно | Пароль |
|---|---|---|
| **Статический** (по умолчанию) | свой hysteria2-сервер (sing-box/hysteria2, TLS на домен) | задаёшь ты в `kgate config create` → в конфиг sing-box |
| **Подписка провайдера** | URL подписки — сервер/узлы/пароли приезжают из неё | руками не задаётся |

Форматы подписки (`kgate subscribe add <url>`): base64 URI-лист — **vless** (Reality: pbk/sid, flow xtls-rprx-vision, utls, ws/grpc), **hysteria2** (± obfs salamander), **trojan**, **shadowsocks** — и готовый **sing-box JSON** (какой рендерит инфраструктура Korrnals).

Подписка применяется одной командой (до или после `deploy` — оба порядка), обновление — `kgate subscribe update`. RU-split и правила kgate сохраняются: узлы подписки = пул выходов, маршрутизация остаётся kgate'овской.

**Passthrough операторских аутбаундов (design-P2 17.12).** Гарантируется: операторские аутбаунды живого конфига роутера (всё, что не принадлежит kgate — не скелетные `hy2-out`/`sub-proxy`/`direct` и не узлы прошлой подписки) переживают `subscribe add/update/apply` и деплой подписочного дома без изменений — ручной `reality-out` не стирается и заново не заливается; проба fallback находит его по живому конфигу. Запрещается: тихие перезаписи и тихие выкидывания — коллизия тега операторского аутбаунда с тегом свежей подписки/скелета = fail-loud («переименуйте аутбаунд и повторите»), замена отменяется до записи на роутер; исключение — идемпотент-Kept (мр-10): если тело живого аутбаунда ГЛУБОКО идентично телу в merged-копии (порядок JSON-ключей не важен), коллизия не считается конфликтом — идемпотентный no-op keep с громкой строкой «идемпотентно», замена не требуется и не отменяется (потери контента нет — это повторный деплой того же аутбаунда поверх apply-копии или живой конфиг поверх свежего apply); безтеговый аутбаунд и дубль тега в живом конфиге = fail-loud (владение не классифицировать / файл не похож на валидный конфиг движка); висячий detour (ссылка на убывший тег) сносится только с WARN в консоль; member-списки selector/urltest чистятся только с WARN, а список, опустевший целиком, = fail-loud («пересоберите список руками и повторите»); kgate-owned тег живого конфига не переносится (заменяется свежим парсом/скелетом) — но только с WARN: ручная правка оператора по такому тегу теряется молча нельзя; пустой или нечитаемый живой конфиг — это НЕ «чистый роутер», замена отменяется; отказ чтения живого конфига или битого состояния = отмена операции, а не «продолжим как есть». Гарантируется и валидация перед заменой: apply и деплой подписочного дома валидируют конфиг на роутере (upload в `config.json.new` → `sing-box check`), провал проверки оставляет живой конфиг нетронутым. `deploy --dry-run` passthrough не выполняет (dry показывает байты без passthrough). `subscribe remove` трогает только локальные артефакты; чистый возврат в статический дом = `subscribe remove` + `rm /opt/etc/sing-box/config.json` + `deploy --only files` (deploy существующий config.json не перетирает).

**Автообновление подписки демоном (1.17.0, директива владельца 19.12).** Роутер сам подтягивает обновлённый конфиг из подписки — как клиенты-подписки на телефоне, без ноутбука. Гарантируется: `subscription.auto_refresh.enabled: true` включает плановый цикл демона (интервал 30m + jitter до 5m, поля настраиваются); фетч идёт direct (локальный трафик демона в туннель не попадает — работает и при мёртвом туннеле), URL — только декларированный (state → yaml), https-only с same-host redirect; merge — тот же код, что CLI apply, с НЕОСЛАБЛЕННЫМИ fail-loud гейтами: коллизия тега / безтеговый / дубль / опустевший member-список = цикл ОТЛОЖЕН (громкий лог, fail_streak++), частичного применения нет по построению; применение — та же дисциплина, что CLI apply (бэкап `config.json.pre-refresh` → `.new` → `sing-box check` на роутере → атомарный своп → верифицированный рестарт), идентичный фид (тот же хэш контента узлов) = ноль рестартов; после свопа — проба egress (clash delay по `route.final`) с матрицей было/стало: **было живо → стало мертво = немедленный откат** (байт-в-байт прежний конфиг, рестарт, громкий лог); **было мертво → стало мертво = сохранить новый конфиг** (кейс ротации: старый конфиг и есть причина красной пробы — откат возвращал бы её); **канал наблюдения не ответил за окно (~1 мин) = сохранить с громким логом**. Подтверждение (adopt) — 2 зелёные пробы подряд; после adopt пишется `/opt/etc/kgate/subscribe-state.json` (0600: URL, владельческие теги узлов, хэш фида, исходы циклов). Туннель деградировал по порогу entry-failover (3 красных пробы) = внеплановый refresh (не чаще раза в 15m) — окно ротации кредов (reissue hysteria) сжимается до минут, нулевое ручное касание. Подряд неудачные циклы → backoff interval × 2^streak, cap 24h, сброс по успеху; переживает рестарт демона. Отсутствие state-файла = degraded-режим: фетч/парс идут, apply откладывается с громкой подсказкой выполнить `kgate subscribe apply` один раз (владельческий список узлов нельзя выдумывать — эвристик нет). Секция отсутствует / `enabled: false` = легаси: ни одной горутины, ни одного файла, ни одного фетча.

**Hostname-узлы и ротация при мёртвом DNS роутера (bootstrap-пины).** Гарантируется: узлы фида с `server = hostname` резолвятся при `subscribe add/update/apply` на ноутбуке (system-DNS — при кризисе ротации доступен через hotspot телефона), IP подставляется в outbound, а пара hostname→IP записывается в роутерное состояние (`resolved` в subscribe-state.json). Демон при refresh на роутере НЕ резолвит никогда: приоритет — пин из state (ротация HYST-058 = тот же hostname с новыми кредами применяет своп без единого DNS-запроса, пин переживает adopt), резерв — `subscription.bootstrap_dns` (только голые IP, Validate; результат уходит в state при adopt/keep), без обоих — hostname остаётся как есть под health-gate/rollback. Отказ чтения роутерного состояния при apply = отмена до замены конфига, а не «продолжим без пинов». Фид-хэш считается по сырым узлам до пинов — вариативность резолва не порождает ложных рестартов. Последствия задокументированы: hostname-фиды после обновления пере-применяются ОДИН раз (добавление `server_host` изменило канонический JSON узлов), IP-фиды байт-в-байт прежние.

**Health-gate CLI apply (гарантия «применено» = «работает»).** Гарантируется: `subscribe add/update/apply` после swap+рестарта подтверждает здоровье применённого конфига — ожидание подъёма (mTLS API, ≤90s; недоступность API вердиктом НЕ является) и egress-проба через роутерный socks5 (2 зелёных подряд, окно 4 попыток — зеркало гейта daemon-refresh). Перед рестартом apply ставит deploy-маркер `deploy.epoch`: супервизор и daemon-refresh молчат в окне apply/гейта (≤3 мин) — демон не может свапнуть конфиг посреди чужого apply и гейт не ловит чужие вердикты (окно покрывает гейт ~110–130s). Туннель мёртв → автоматический откат: `config.json.bak` (оставляет PushConfig) возвращается атомарно (`cp` в `.rollback` + `mv`), движок перезапускается той же верифицированной S99-цепочкой, состояние подписки (роутерное и локальное) НЕ записывается, ошибка наружу с remedy «если туннель не поднялся — `kgate toggle on`» (супервизор уважает intent=down) — «готово» означает подтверждённый egress, а не просто своп. Пин hostname→IP с не-IP значением в state (root-подмена) отбрасывается громко: узел остаётся hostname, яд в state не пере-persistится. Возврат бэкапа не подтверждён / бэкапа нет (первый конфиг на чистом роутере) = fail-loud без рестарта: маскировать битый конфиг под откат запрещено.

Чего в подписках пока нет: vmess, wireguard, tuic (движок умеет — парсер ещё нет).

**Redirect-политика подписок:** URL фида и все переходы — только https (credentials вшиты в URL подписки; plaintext = утечка). Редиректы допускаются только на тот же host, до 10 переходов; кросс-доменные редиректы (например, CDN-балансировщики) отклоняются с ошибкой. Если провайдер раздаёт фид через редирект на другой домен — укажите финальный URL прямо в конфиге (`kgate subscribe add <финальный-url>`).
- **Другие протоколы** (wireguard, tuic, vmess) — движок sing-box их умеет, но парсер подписки их пока не разбирает.
- **Режим сервера** — kgate только клиент: сервер hysteria2/vless нужно поднять отдельно (VPS) или использовать предоставленный
- **Нативной карточки в веб-интерфейсе роутера** — реестр компонентов KeeneticOS закрыт; управление: тумблер Proxy0 в вебе + CLI/mTLS API
- **Не-aarch64 роутеров** и сторонних прошивок (кроме OpenWrt 23.05+/24.10 — beta, см. выше; TP-Link Broadcom-класс — невозможно: см. [operations.md](operations.md))

## ✅ Быстрая проверка «подходит ли мне»

```bash
uname -m                                  # aarch64 (или x86_64 для OpenWrt-бокса)
ndmc -c "show version" | head -3          # KeeneticOS 4.x/5.x (для OpenWrt — нет ndmc)
[ -d /opt/etc/init.d ] && echo Entware-OK # путь Keenetic
[ -f /etc/openwrt_release ] && nft --version   # путь OpenWrt (beta, 23.05+)
df -h /opt                                # ≥ 120MB (Keenetic) / df -h / (OpenWrt)
```

Все четыре пункта зелёные → [install.md](install.md). Что-то не сходится —
см. «Чего у kgate НЕТ» выше и [faq.md](../user/faq.md).

## 👉 См. также

- [preparation.md](preparation.md) — подготовка носителя и ssh
- [install.md](install.md) — установка
- [configuration.md](configuration.md) — плейсхолдеры и критичные поля sing-box
- [glossary.md](../glossary.md) — hy2, tun2socks, RU-сплит

## 🦕 mipsel legacy (KN-1810 и др. MT7621-поколение) — field-verified 2026-12

Официально платформа не поддерживается (см. таблицу выше), но собранный
под mipsle стек живёт на KN-1810 (EAEU, KeeneticOS 5.01.C, Archive-канал).
Жёсткие условия поля:

| Условие | Детали |
|---|---|
| Тулчейн kgate **go1.24.13** | FIELD-TEST REQUIRED на KN-1810 (M1): go1.25+ замерзает в serve на ядре 4.9-ndm-5 (futex_wait, весь стек встаёт за минуту); go1.27 — SIGSEGV на runtime init; go1.24 сам в поле не тестирован — до прогона M1 mipsle-артефакты в поле не выпускать, fallback при замерзании — documented known-limitation (LAN-only posture). Пинует GOTOOLCHAIN таргет `make build/kgate-mipsle` (деплойер `build-mipsel` — хостовый бинарь, идёт на глобальном go1.27.5) |
| Зависимости, совместимые с **go 1.24** | mipsle-пин ограничивает модули go-directive'ом: x/crypto **v0.48.0** — максимум с go-directive 1.24.0 (v0.49+ требуют go 1.25.0, v0.56+ — go 1.26.0). 9 called-CVE x/crypto на v0.48.0 НЕ закрыты: GO-2026-5013/5015/5017/5018/5019/5020/5021 фиксятся в v0.52.0, GO-2026-6354/6355 — в v0.56.0 → security-гейт остаётся красным по x/crypto до field-test M1; после успешного прогона поднять go.mod и x/crypto до v0.56.0+ |
| sing-box **движок mipsle** | с 1.12: запиненный официальный релиз `sing-box-1.14.10-linux-mipsle-softfloat.tar.gz` — статический ELF32 (без INTERP, readelf), пины `SB_MIPSLE_VER`/`SB_MIPSLE_SHA256` в Makefile (sha256 сверены с GitHub-API digest 2026-12-20 и реальным скачиванием; bump 1.14.4→1.14.10 — совместимость конфига подтверждена check'ом 1.14.10 на живом конфиге роутера). Override-пути: `build/sing-box-mipsle.local` (проверенный движок, приоритет) и `SB_SRC=<dir>` (source-сборка **без QUIC**, offline-fallback). Официальный бинарь несёт полный набор тегов (включая QUIC): на KN-1810 live-поведение quic-go на mips32 не подтверждено — правило ниже остаётся |
| sing-box **без QUIC** (правило подписки) | quic-go не заявлен на 32-bit mips → hysteria2/tuic не считать рабочими; только vless/trojan/ss (TCP). Подписке задай `subscription.drop_protocols: ["hysteria2","tuic"]` |
| ipk **mipsel-3.4** | `make ipk-mipsel` → `dist/kgate_<ver>-1_mipsel-3.4.ipk`; ARCH-токен `mipsel-3.4` — конвенция Entware-репо mipselsf-k3.4 (сверено с Packages-индексом bin.entware.net). Контроль control-файла встроен в `scripts/build-ipk.sh` (обратное чтение из артефакта) |
| ndm-компонент «Клиент прокси» | нужен для Proxy0 (политики VPN/NO-VPN). На EAEU-провайдерах с DNS-подменой (ТСПУ) докачка компонента может быть закрыта — деплой честно верифицирует Proxy0 и включает fallback-режим (iptables REDIRECT :1081, `kgate status → stack: fallback`) |
| DNS роутера | sing-box DNS → системный путь (шаблон 192.168.1.1); внешний 77.88.8.8 блокируется провайдером (ТСПУ режет внешний UDP:53, подтверждено полем 2026-12-05) — pin/name-server 77.88.8.8 убраны из ndm-commands.sh; detour-схема из старого шаблона валила движок (FATAL «detour to an empty direct outbound») |
| Маршруты ndm (поле 2026-12-05) | route-pins через шлюз дефолтного маршрута (on-link `ip route <ip> ISP` = чёрная дыра за NAT'd-аплинком, EHOSTUNREACH); Proxy0 поднимается ДО policy-permit'ов (policy-таблицы строятся в момент permit); standby `ip route 0.0.0.0/0 Proxy0` (priority 1200, активный дефолт = ISP) — всё уже в ndm-commands.sh для всех платформ |
| Шаблон sing-box | `route.auto_detect_interface: false` — сетевой монитор ndm-ядер не резолвит default interface («missing default interface»), vless умирает EHOSTUNREACH; системная маршрутизация работает |
| Логи UTC | /etc/localtime на Keenetic нет → задай `daemon.log_tz: MSK-3` в yaml |

Установка: [alternatives-install.md, раздел mipsel](alternatives-install.md) —
opkg-пакет `*_mipsel-3.4.ipk`, фид `ARCH_FILTER=mipsel-3.4` или деплойер
`scripts/deploy-keenetic.sh` (сборка mipsle-стека + штатный CLI-deploy).
