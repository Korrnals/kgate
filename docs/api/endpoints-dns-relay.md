# API · DNS и релей

> 🟢 Наблюдаемость DNS-цепи и 🔵 ручной цикл релея — волна C: аналоги
> `kgate status dns` / `kgate dns …` / `kgate relay …`. Пробы DNS —
> явные (только `/dns/probe`); наблюдение (`/dns`, `/status`) читает
> только кэш мониторов.

## 🔎 На этой странице

- 🟢 [GET /api/v1/dns](#get-apiv1dns) — chain-view DNS + пины декларации
- 🟢 [GET /api/v1/dns/probe](#get-apiv1dnsprobe) — проба домена через текущую цепь
- 🔵 [POST /api/v1/dns/hosts](#post-apiv1dnshosts) — pin/unpin static A-записи
- 🔵 [POST /api/v1/relay/restart](#post-apiv1relayrestart) — рестарт слушателя релея без рестарта демона

---

## GET /api/v1/dns

![GET](https://img.shields.io/badge/GET-2ea44f) `/api/v1/dns`

### 📖 Описание

Вся DNS-цепь одним блоком: первичная строка `dns_state`, chain-view
(`dns_chain` — тот же объект, что в `/api/v1/status`) и статические
A-записи декларации (`hosts`). Аналоги CLI: `kgate status dns`,
`kgate dns list`, `kgate dns status`.

> [!NOTE]
> Наблюдение читает ТОЛЬКО кэш мониторов и декларацию — ноль живых
> iptables/ndm/socket-проб в момент вызова. Протухший кэш честно помечен
> `stale Ns` в `dns_chain.stale`, не ретушируется живой пробой.
> Явная проба — отдельный эндпоинт [`/dns/probe`](#get-apiv1dnsprobe).

### 📮 Ответы

| Код | Формат | Описание |
|---|---|---|
| `200` | JSON | `dns_state` + `dns_chain` + `hosts`; состав — ниже |

### 🧪 Пример запроса

```bash
curl --cacert ~/.kgate/ca.crt --cert ~/.kgate/client.crt --key ~/.kgate/client.key \
     https://192.168.1.1:9443/api/v1/dns
```

### 📥 Пример ответа

```json
{
  "dns_state": "healthy",
  "dns_chain": {
    "tick_at": "2026-12-26T10:00:00Z", "stale": "ok",
    "dns_in": {"addr": "192.168.1.1:5354", "mode": "detour", "answers": "yes", "at": "2026-12-26T10:00:00Z", "listen": "yes"},
    "detour": "tunnel через dns-in 192.168.1.1:5354",
    "upstreams": [
      {"id": "dot:1.1.1.1:853", "proto": "dot", "server": "1.1.1.1", "detour": "tunnel",
       "state": "healthy", "since": "2026-12-26T09:58:00Z", "last_probe": "2026-12-26T10:00:00Z",
       "last_ms": 45, "p50_ms": 50, "loss": "ok ok ok", "backoff_rounds": 0}
    ],
    "ndn": {"state": "healthy", "since": "", "p50_ms": 8, "streak_fails": 0},
    "failover": {"monitor": true, "on": false, "since": "", "pending": "", "last_probe": "2026-12-26T10:00:00Z", "stale": "ok"},
    "cache": {"mode": "optimistic", "capacity": 4096, "serve_stale": "yes", "strategy": "ipv4_only"}
  },
  "hosts": {"nas.lan": "192.168.1.10"}
}
```

- `dns_state`, `dns_chain` — словарь значений в
  [Диагностике: status](endpoints-status-verify.md#get-apiv1status);
  ключ `dns_chain` отсутствует при `unmanaged`.
- `dns_chain.dns_in.listen` — «слушает ли dns-in» из tracked-живости
  движка (не socket-проба): `yes` — процесс движка жив и dns-in в
  конфиге; `no` — detour-конфиг есть, движок мёртв; `unknown` — dns-in
  нет в конфиге/живость неизвестна. Процесс жив ≠ порт принял
  соединение — финальное доказательство несут свежие пробы `answers`.
- `dns_chain.cache` — отрендеренные параметры кэша движка (kgate владеет
  рендером в detour-режиме; hit/miss-счётчики движок наружу не несёт):
  `mode: optimistic` (serve-stale до 3d включён рендером) | `legacy`
  (детур-режима нет — кэш скелета не тронут); `capacity`/`strategy` —
  только в detour-режиме.
- `hosts` — пины `dns.hosts` из декларации (может быть пустым объектом).

### 🚫 Ошибки

| Код | Причина |
|---|---|
| `404` | опечатка в пути |
| handshake failure | нет/чужой клиентский сертификат — TLS-уровень, до HTTP (см. [Ошибки handshake](authentication.md#-ошибки-handshake)) |

---

## GET /api/v1/dns/probe

![GET](https://img.shields.io/badge/GET-2ea44f) `/api/v1/dns/probe`

### 📖 Описание

Явная проба РЕАЛЬНОГО домена через текущую цепь (аналог `kgate dns probe`).
Две независимые ноги:

| Нога | Адрес | Что доказывает |
|---|---|---|
| `ndn` | `127.0.0.1:53` | весь LAN-путь: перехват → фильтр → апстримы |
| `dns_in` | `<bridge>:5354` | туннельное плечо DNS-TUN: dns-in → туннель → апстрим |

Нога `ndn` пробуется всегда; `dns_in` — только в detour-режиме
(ключ опущен, если плеча не существует). Потолок каждой ноги — 5с.

> [!IMPORTANT]
> Частичный отказ ноги — это `200` с `ok: false` и `err` (это и есть
> диагноз), не `500`. `500` — только транспорт/валидация.

### 📮 Параметры

| Параметр | Где | Описание |
|---|---|---|
| `domain` | query | обязателен; hostname-токен (буквы/цифры/`.`/`-`, ≤253) |

### 📮 Ответы

| Код | Формат | Описание |
|---|---|---|
| `200` | JSON | результат обеих ног (ok/err — на каждой) |

### 🧪 Пример запроса

```bash
curl --cacert ~/.kgate/ca.crt --cert ~/.kgate/client.crt --key ~/.kgate/client.key \
     "https://192.168.1.1:9443/api/v1/dns/probe?domain=ya.ru"
```

### 📥 Пример ответа

```json
{
  "domain": "ya.ru",
  "detour_mode": true,
  "ndn": {"ok": true, "ms": 12, "ips": ["77.88.8.8", "77.88.8.1"]},
  "dns_in": {"ok": false, "ms": 5000, "ips": [], "err": "timeout"}
}
```

`ips` — разобранные A-ответы ноги. `dns_in` опущен вне detour-режима.

### 🚫 Ошибки

| Код | Причина |
|---|---|
| `400` | `domain` пуст или вне hostname-токен-барьера |
| `404` | опечатка в пути |
| handshake failure | нет/чужой клиентский сертификат — TLS-уровень, до HTTP |

---

## POST /api/v1/dns/hosts

![POST](https://img.shields.io/badge/POST-0969da) `/api/v1/dns/hosts`

### 📖 Описание

Pin/unpin статической A-записи (аналог `kgate dns pin` / `kgate dns unpin`).
Круг одной мутации: живое чтение running-config → идемпотентность →
ndm-верб `ip host <fqdn> <ip4>` / `no ip host <fqdn>` → ndm `save` →
фиксация в декларации `dns.hosts` (роутерный kgate.yaml, диск до памяти).

> [!NOTE]
> Идемпотентность: pin уже-той-же записи / unpin отсутствующей — `200` с
> `"already": true` и без ndm-вербов. Отказ фиксации декларации НЕ
> откатывает применённый верб — живая запись уже работает; в ответе
> громкий `persist_error`.

### 📮 Тело запроса

```json
{ "host": "nas.lan", "ip": "192.168.1.10" }
```

| Поле | Тип | Описание |
|---|---|---|
| `host` | string | обязателен; hostname-токен (буквы/цифры/`.`/`-`, ≤253) |
| `ip` | string | IPv4-литерал для pin; `""` = unpin |
| `remove` | bool | `true` = unpin (эквивалент пустого `ip`) |

### 📮 Ответы

| Код | Формат | Описание |
|---|---|---|
| `200` | JSON | отчёт мутации — ниже |
| `400` | plain text | невалидный `host`/`ip` (не токен / не IPv4-литерал) |
| `405` | plain text | метод не POST (`Allow: POST`) |
| `500` | plain text | ndmc не ответил (breaker/budget), ndm отклонил верб, открыт другой круг мутации |

### 🧪 Пример запроса

```bash
curl --cacert ~/.kgate/ca.crt --cert ~/.kgate/client.crt --key ~/.kgate/client.key \
     -X POST -d '{"host":"nas.lan","ip":"192.168.1.10"}' \
     https://192.168.1.1:9443/api/v1/dns/hosts
```

### 📥 Пример ответа

```json
{
  "host": "nas.lan",
  "op": "pin",
  "ip": "192.168.1.10",
  "verb": "ip host nas.lan 192.168.1.10",
  "ndmc": "принят",
  "save": "config saved",
  "declaration": "kgate.yaml: dns.hosts nas.lan → 192.168.1.10"
}
```

Ключи `verb`/`save` отсутствуют у идемпотентного ответа (`already: true`,
`ndmc` объясняет, что вербов не было); `persist_error` добавляется при
неудавшейся фиксации декларации.

---

## POST /api/v1/relay/restart

![POST](https://img.shields.io/badge/POST-0969da) `/api/v1/relay/restart`

### 📖 Описание

Ручной цикл tolerant-SOCKS релея (127.0.0.1:1090): закрыть
accept-листенер и переподнять БЕЗ рестарта демона (аналог
`kgate relay restart`). Живые сессии не рвутся — закрывается только
листенер, pipe-горутины продолжают качать.

> [!CAUTION]
> Мутация поверхности релея: гвард круга мутации общий с
> deploy/toggle/policy set — при открытом круге запрос отклоняется
> ДО мутаций (`500`).

### 📮 Ответы

| Код | Формат | Описание |
|---|---|---|
| `200` | JSON | слушатель переподнят |
| `405` | plain text | метод не POST (`Allow: POST`) |
| `500` | plain text | отказ — словарь причин ниже |

Причины `500` (все громкие, до/без мутации):

| Причина | Смысл |
|---|---|
| открыт другой круг мутации | deploy-окно или незавершённый toggle/policy set/dns pin; повторить после завершения |
| релея нет в этом поколении | старт-бинд отклонён или секция `daemon` без релея — конфиг-дефект переподнятием не лечится |
| слушатель уже мёртв | `relayHealthTick` переподнял(ет) его на ближайшем тике — ручной рестарт ни к чему |
| accept-горутина не вышла за 3с | рестарт отменён (переподнятие при живом акцепторе дало бы «address already in use»); слушатель остался прежним |
| переподнятие не удалось | bind-отказ; `relayHealthTick` повторит на ближайшем тике |

### 🧪 Пример запроса

```bash
curl --cacert ~/.kgate/ca.crt --cert ~/.kgate/client.crt --key ~/.kgate/client.key \
     -X POST https://192.168.1.1:9443/api/v1/relay/restart
```

### 📥 Пример ответа

```json
{
  "ndmc": "(релей in-process — ndmc не задействован)",
  "listen": "127.0.0.1:1090",
  "upstream": "127.0.0.1:1080",
  "relay": "да",
  "sessions": 4,
  "note": "живые сессии не рвались: закрыт только accept-листенер"
}
```

### Наблюдение релея — без отдельного GET

Состояние релея читается из [`GET /api/v1/status`](endpoints-status-verify.md#get-apiv1status)
(тот же кэш, ноль живых проб): поля `relay` (listening), `relay_stats`
(TCP/UDP-сессии и причины закрытий), `relay_guard` (сводка
rebirth/quiet guard'ов). Так читает и `kgate relay` / `kgate relay status`.

## 👉 См. также

- [Диагностика: status и verify](endpoints-status-verify.md) — `dns_state`/`dns_chain`, `relay_guard` в Status
- [Эксплуатация: logs и reboot](endpoints-logs-reboot.md) — соседние команды обслуживания
- [Глоссарий](../glossary.md)
