# Администрирование · Конфигурация

## 📄 `kgate.yaml` — единый файл

Одинаковый на ноутбуке и роутере; секции изолированы. Полная модель —
[architecture/data-model.md](../architecture/data-model.md).

| Секция | Кто читает | Ключевое |
|---|---|---|
| `host`, `ssh_*` | деплойер | адрес/порт/ключ для `deploy` (ssh-транспорт — чистый Go x/crypto/ssh: ключ из `ssh_key`, host-ключи TOFU в `~/.ssh/known_hosts`). В DNS-TUN detour-режиме `host` — ещё и адрес LAN-моста ndnproxy→dns-in (верб `ip name-server <host>:5354`): обязан быть IPv4-литералом LAN-адреса роутера (не loopback/0.0.0.0/hostname — ndm loopback отвергает, error[22544486]; `::ffff:`-форма принимается и канонизируется в dotted-quad; локальность адреса не валидируется — чужой routable-литерал ловится bind'ом dns-in на старте (громкий отказ), декларированный собственный WAN-литерал роутера забиндится молча — см. WAN-оговорку в [dns](dns.md#dns-tun-апстримы-через-туннель-detour-1180)), иначе fail-loud в `Config.Validate`/deploy; детали — [dns](dns.md#dns-tun-апстримы-через-туннель-detour-1180) |
| `api` | клиент + демон | порт mTLS API, пути сертификатов (`~/.kgate/`) |
| `daemon` | демон на роутере | пути, `rlimit_nofile`, `supervisor_interval`, `boot_autoup`, `api_listen`, `web_root`, `log`, `log_tz` (таймзона логов; без неё Keenetic пишет UTC), `log_max_mb` (порог bounded-ротации собственных логов продукта — `log` И движкового `singbox_log`, дефолт 50, кламп снизу 12: на тике супервизора хвост последних 10MB переезжает в цепь поколений `path.1`/`path.2` (старейшее сносится), текущий файл усекается до нуля с сохранением inode; legacy `*.log.old`, снятые руками на поле, продукт не трогает; отрицательное значение выключает ротацию; потолок sink'а при дефолтах ≈ 70MB), `dns_filter_listen` (адрес AAAA-фильтра, по умолчанию `:5399`) |
| `policies` | деплойер (apply) + destroy | декларативные hotspot-привязки: `segments` (ndm-имя → политика VPN\|NO-VPN\|none — строкой или объектом с осями `ipv6`/`protocols`/`split`/`ru`), `devices` (mac+policy+оверрайды `protocols`/`split`/`ru`; оси `ipv6` на устройстве нет — минимальная единица v6-семантики сегмент), глобальный `policies.ipv6.mode: block\|tunnel`; идемпотентный apply, см. [segments-and-policies](segments-and-policies.md) |
| `tun` | демон (route-engine + config-gen sing-box) | tun data-path (ADR-0002, семантика спит до активации): `segments` — ndm-имена сегментов, включаемых в tun; `kill_switch: strict\|backup` (дефолт strict, fail-closed); `mtu` (1.15.0) — MTU tun-интерфейса utkg, дефолт 1500 (= прежнее поведение), диапазон 68..65535; `entry_failover` (1.15.0) — приоритетный список hy2-входов для авто-фейловера демона: clash-проба текущего входа, 3 неудачи подряд → атомарная правка `server` в живом конфиге + рестарт движка (stick-to-working, авто-возврата нет; пусто = фича выключена); `private_throws` (v1.19.x, нога route-loop) — CIDR private-пулов (RFC1918/ULA), которые ЗАПРЕЩЕНО ре-инжектить в direct по catch-all скелета `ip_is_private→direct`: рендер ставит явный throw (`action: reject`) строго перед catch-all + собственные utkg-ноги движка (mesh-пулы провайдера вроде 192.168.4.0/24 / 10.1.10.0/24 — среда владельца, продукт не угадывает; петля t2s0×direct 866b7a56). Коллизия с подсетью сегмента из `tun.segments` = fail-closed отказ генерации; счётчик guard'а — `kgate status` поле `route_guard` («throw=N pin=M iface=X»; `pin=n/a` — приватных литералов нет, pin неприменим; маркер `apply=…` — рендер не смог примениться: write-failed/check-rejected/swap-failed). Пусто = нога спит (легаси golden байт-в-байт; uplink-pin — отдельная auto-нога: литеральные private-IP в `server` outbounds фида пинуются `bind_interface` на живой не-VPN интерфейс, см. [segments-and-policies](segments-and-policies.md)). Секции нет — поведение байт-в-байт как раньше |
| `dns` | деплойер (apply) + destroy | декларативные статические dns-записи: `hosts` (fqdn → IPv4); идемпотентный apply, см. [dns](dns.md). `aaaa: allow\|deny\|auto` (1.12.0) — `deny` фильтрует AAAA-ответы для LAN: REDIRECT 53 на локальный листенер демона (dns_filter_listen), пустой NOERROR на AAAA, остальное — ретрансляция на upstream; `auto` спит как deny до v6-пробника (окно M1). `upstreams`/`health` (1.12.0, kgate-015) — управляемые апстримы ndnproxy: `[{server, proto udp\|dot\|doh, priority, port, sni, spki, on, format}]` + пробник `health` (probe_interval 60s, timeout 750ms, degraded_ms 1500); health-монитор сводит running-config к здоровому подмножеству (runtime-only, flash не save) — см. [dns](dns.md) |
| `subscription` | CLI (add/update) + демон (автообновление, 1.17.0) | URL провайдера подписки (`url`; env `KGATE_SUBSCRIBE_URL`); **приоритет фетча демона: state-файл (`subscribe-state.json`, применённая подписка) → `url` из yaml (фолбэк bootstrap)** — правка yaml без `subscribe add <новый-url>` фетч не меняет; `drop_protocols` — вырезание протоколов до применения (mipsle без QUIC: `["hysteria2","tuic"]`); `auto_refresh` (1.17.0) — самообновление подписки ДЕМОНОМ на роутере, без ноутбука: `enabled` (секции нет / false = легаси, ноль активности), `interval` (дефолт 30m — плановый фетч), `jitter` (дефолт 5m — добавка 0..jitter). Цикл: фетч direct (локальный трафик демона в туннель не попадает — работает и при мёртвом туннеле) → merge тем же кодом, что CLI apply, с НЕОСЛАБЛЕННЫМИ fail-loud гейтами (коллизия/безтеговый/дубль = отложить цикл, не применять частично) → sing-box check → атомарный своп с бэкапом `config.json.pre-refresh` → рестарт → проба egress (clash delay по `route.final`): **было живо → стало мертво = откат**; **было мертво → стало мертво = сохранить** (кейс ротации кредов: старый конфиг и есть причина); туннель деградировал по порогу entry-failover = внеплановый refresh (не чаще раза в 15m). Backoff неудач: interval × 2^streak, cap 24h. Состояние — `/opt/etc/kgate/subscribe-state.json` (0600; пишут `kgate subscribe add/update` и демон; нет файла = автообновление в degraded-режиме до первого `kgate subscribe update`). Секция рендерится деплоем на роутер вместе с остальным yaml. Блок `ru_exit` (1.18.5): режим и фронты российского выхода; `exit_devices` (1.18.8) — opt-in список имён устройств, чей RU-трафик идёт через российский узел (по умолчанию пуст = ВСЕ устройства RU напрямую; `kgate ru` показывает список). Deploy-merge блока (MergeRUExitFrom): деплой до-мерджит блок из роутерного yaml только при ОТСУТСТВИИ блока в yaml ноутбука — задекларированный на ноутбуке блок (даже с пустым/старым списком) перетирает роутерный; список задаётся в yaml-источнике истины деплоя |
| `limits` | демон на роутере (v1.18.8) | кнопка памяти: `memory_mb` — мягкий лимит Go-кучи НА ПРОЦЕСС в MiB (GOMEMLIMIT-семантика) для демона и sing-box; 0 / секция нет = не лимитировать (легаси, обратимость); границы 128–512 (вне границ — громкий отказ на старте); точки приложения и рекомендации для 1ГБ-коробки — [operations.md](operations.md#capacity-лимит-памяти-limitsmemory_mb-v1188) |

> [!IMPORTANT]
> Секретов в `kgate.yaml` нет. Секреты hy2 живут в `sing-box` конфиге
> (`local/etc/sing-box/config.json` → payload → `/opt/etc/sing-box/config.json`).

## 🏗 Шаблоны и плейсхолдеры

Пакет создаёт живые конфиги из шаблонов `.example` (это делает `postinst`
при первом запуске — правки не затираются при переустановке). Шаблоны
содержат маркерные значения — **плейсхолдеры**:

| Плейсхолдер | Файл | Поле | Заменить на |
|---|---|---|---|
| `203.0.113.10` | `/opt/etc/kgate/kgate.yaml` | `server_ip` | реальный IP exit-сервера |
| `hy2.example.com` | `/opt/etc/sing-box/config.json` | `outbounds[hy2-out].server`, `tls.server_name` | хост вашего hysteria2-сервера |
| `HY2_PASSWORD` | `/opt/etc/sing-box/config.json` | `password`, `obfs.password` | пароль вашего hysteria2-сервера |

Демон при старте сканирует sing-box конфиг на `HY2_PASSWORD` и
`hy2.example.com`. Если находит — пишет в boot-лог **«КОНФИГ НЕ НАСТРОЕН»**,
опускает Proxy0 и пропускает автоподъём: заведомо мёртвый туннель не
поднимается, интернет дома остаётся прямым. Реальные значения — параметры
вашего hysteria2-сервера; после замены выполните
`/opt/etc/init.d/S99kgate restart` (шаги — [install.md](install.md)).

## ⚙️ Конфиг sing-box — критичные для kgate поля

| Поле | Зачем | Слом при ошибке |
|---|---|---|
| `outbounds[direct].bind_interface: "eth3"` | RU-direct не попадает в политику ndm (иначе петля через tun2socks → таймауты RU) | RU-сайты таймаутят при ON |
| `dns.servers[].{address: udp://<dns>, detour: direct}` | резолв движка мимо ndm-резолвера (тот умирает при ON) | зарубежные домены не резолвятся |
| `route.rules[0] {clash_mode: Global → hy2-out}` | включение RU-exit через режим Global | ruexit не переключает routing |
| route-pins ndm (`/32 → ISP`) | hy2 и DNS не захватываются политикой | туннель/DNS умирают при ON |

Проверка конфига перед рестартом: `sing-box check -c /opt/etc/sing-box/config.json`.

## 🔍 config lint — roundtrip-проверка рендера (1.18.9)

Рендер sing-box-конфига — цепочка rebuild-степов над скелетом; исторически
он дважды терял yaml-декларации молча (`detour` — DNS-апстримы рендерились
direct мимо туннеля, `mtu` — откат tun-интерфейса на 1500). `kgate config
lint` — автоловушка этого класса: parse текущего yaml → **тот же
прод-конвейер рендера, что тик демона на роутере** (блоклист-аугмент →
генерация → dns-инвариант poison-санитайзера), исполненный офлайн → diff →
репорт потерянных/изменённых полей.

| Находка | Значение |
|---|---|
| `ПОТЕРЯНО` | поле декларации не доехало до конфига движка — или лист скелета снёс rebuild-степ |
| `ИЗМЕНЕНО` | доехало, но значение отличается от декларации/скелета |

Проверяются: декларационное покрытие — `tun.mtu`, `dns.upstreams[]`
(server/server_port/sni/spki/detour), `dns.blocklist.domains`; и обход
листьев скелета вне зон собственности рендера (`outbounds`, `experimental`,
…) — каждый лист обязан дожить до выхода байт-в-байт.

Скелет (вход рендера): `--skeleton <path>` или путь `daemon.singbox_config`
с диска — на роутере это живой конфиг. На ноутбуке файла нет — **громкая
подсказка, а не молчаливая подмена**: скопируйте живой конфиг и укажите
явно:

```bash
ssh <router> 'cat /opt/etc/sing-box/config.json' > /tmp/config.json
kgate config lint --skeleton /tmp/config.json
```

Матрица tun — синтетический lint-сегмент: нужна, чтобы rebuild-степы
исполнялись ровно как в проде; политики устройств/сегментов требуют живой
таблицы ndm и проверяются демоном на роутере — вне scope lint.

Код возврата **1** = есть находки — пре-деплой-гейт для скриптов/CI;
`--json` — машиночитаемый репорт. Отказ рендера (fail-closed: detour-режим
без моста `host`, …) — громкий отказ, а не находка: семантика прод-рендера
сохранена.

## 🗂 Rulesets

Локальные rule-sets (`.srs`) живут в `/opt/etc/sing-box/rulesets/`. С версии
1.1.2 набор **вендорен** в репозитории (`examples/etc/sing-box/rulesets/`) и
входит в `.ipk` самодостаточно — скачивать правила при установке не нужно.
При собственной payload-сборке из `local/` ваши наборы копируются из
`local/etc/sing-box/rulesets/`.

## 🛡 mTLS-сертификаты

- генерируются автоматически при `kgate deploy` (ECDSA P-256, 10 лет):
  полный набор (`ca`, `server`, `client`) — локально в `~/.kgate/`, затем
  `ca.crt` + `server.crt` + `server.key` загружаются на роутер в `web_root`;
- перегенерация вручную: удалить `~/.kgate/*` и `web_root` на роутере → повторный `deploy`
  (перевыдача разорвёт доверие старых клиентов — обновите их наборы);
- серверный ключ: `0600`; используйте его только на роутере
  (`<web_root>/server.key`), с ноутбука он нужен лишь как источник деплоя.

## 📜 Логи

| Лог | Что содержит |
|---|---|
| `/opt/var/log/kgate-boot.log` | старт демона, супервизор, relay |
| `/opt/var/log/kgate.log` | записи relay/супервизора |
| `/opt/var/log/singbox.log` | stderr sing-box |
| `kgate logs` | агрегированный хвост через mTLS |

## 👉 См. также

- [operations.md](operations.md) — диагностика и типовые неисправности
- [panel.md](panel.md) — встроенная веб-панель (:8443, пароль, PWA)
- [architecture/data-model.md](../architecture/data-model.md) — полная модель конфига и payload
- [api/authentication.md](../api/authentication.md) — сертификаты в действии

## 🔧 Переменные окружения (поверх yaml)

Приоритет: **env `KGATE_*` > yaml > дефолты**. Удобно для контейнеров/сервисов,
когда не хочется править файл. Список зеркалит yaml-пути и читается из
`internal/model/config.go`.

| Переменная | Поле |
|---|---|
| `KGATE_HOST` | host |
| `KGATE_SERVER_IP` | server_ip (ndm route-pin) |
| `KGATE_SSH_PORT` / `KGATE_SSH_USER` / `KGATE_SSH_KEY` | ssh_* |
| `KGATE_API_PORT` | api.port |
| `KGATE_API_CA` / `KGATE_API_CERT` / `KGATE_API_KEY` | пути сертификатов клиента |
| `KGATE_PANEL_PASSWORD` / `KGATE_PANEL_PORT` / `KGATE_PANEL_RETURN_URL` | panel.* (веб-панель) |
| `KGATE_DAEMON_SINGBOX_BIN` / `_SINGBOX_CONFIG` / `_SINGBOX_LOG` | пути движка |
| `KGATE_DAEMON_RELAY_LISTEN` / `_RELAY_UPSTREAM` | socks-relay |
| `KGATE_DAEMON_DNSFILTER_LISTEN` | daemon.dns_filter_listen (адрес фильтра AAAA) |
| `KGATE_DNS_AAAA` | dns.aaaa (allow\|deny\|auto) |
| `KGATE_DAEMON_API_LISTEN` | адрес mTLS API |
| `KGATE_DAEMON_WEB_ROOT` / `_LOG` | каталог сертов / лог |
| `KGATE_DAEMON_RLIMIT_NOFILE` | FD-лимит sing-box |
| `KGATE_DAEMON_BOOT_AUTOUP` | `1`/`true`/`yes` — авто-подъём туннеля |

Пример: `KGATE_API_PORT=9443 KGATE_DAEMON_LOG=/tmp/kgate.log kgate serve -c kgate.yaml`
