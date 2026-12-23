# API · Диагностика: status и verify

> 🟢 Чтение состояния стека. Оба эндпоинта соответствуют командам
> `kgate status` и `kgate verify`; нюанс — `verify` заодно перезапускает упавшие процессы.

## 🔎 На этой странице

- 🟢 [GET /api/v1/status](#get-apiv1status) — состояние стека одним объектом
- 🟢 [GET /api/v1/verify](#get-apiv1verify) — батарея проверок супервизора

---

## GET /api/v1/status

![GET](https://img.shields.io/badge/GET-2ea44f) `/api/v1/status`

### 📖 Описание

Состояние всего VPN-стека одним JSON-объектом. Параметров нет; вызов можно
повторять в любой момент — состояние только читается.

### 📮 Ответы

| Код | Формат | Описание |
|---|---|---|
| `200` | JSON · `Status` | стек опрошен; состав полей — ниже |

### 🧪 Пример запроса

```bash
curl --cacert ~/.kgate/ca.crt --cert ~/.kgate/client.crt --key ~/.kgate/client.key \
     https://192.168.1.1:9443/api/v1/status
```

### 📥 Пример ответа

```json
{
  "version": "1.12.0",
  "singbox": "running",
  "relay": "running",
  "fd_limit": "16383 16384",
  "proxy0": "state: up",
  "stack": "proxy0",
  "pins": "pins: 2",
  "dns_rules": "dns rules: 2",
  "aaaa": "deny (filter running)",
  "mode": "Rule",
  "uptime": "8628s",
  "debug": "raw=\"...\"",
  "tun": "absent",
  "kill_switch": "strict",
  "dns": "healthy",
  "failover": "off",
  "ru_mode": "direct",
  "memory_limit": "256MiB",
  "heap_mb": 42,
  "mem": "ok"
}
```

Порядок ключей в JSON = порядок полей структуры демона; новые поля
(`aaaa`, `tun`, `kill_switch`, `dns`, `failover`, `ru_mode`, `memory_limit`,
`heap_mb`, `mem`) добавлены В КОНЕЦ — клиенты, читающие JSON как есть,
остаются совместимы.

| Поле | Значение |
|---|---|
| `version` | версия работающего демона (`kgate doctor` сверяет с бинарником) |
| `singbox` / `relay` | `running` / `DEAD` — процессы движка и socks-relay |
| `fd_limit` | FD-лимит sing-box: soft/hard (`16383 16384`) |
| `proxy0` | состояние туннельного интерфейса ndm: `state: up` / `state: down` |
| `stack` | активный стек: `proxy0` / `fallback` (ndm Proxy0 недоступен — iptables REDIRECT, mipsel-платформа) |
| `pins` | route-pins: ожидаются `pins: 2` или больше |
| `dns_rules` | счётчик правил `dpt:53` в цепочке SBREDIRECT (универсален для обеих форм — DNAT и REDIRECT-фильтр) |
| `aaaa` | режим dns.aaaa: `allow` \| `deny (filter running)` \| `deny (filter DEAD)` \| `deny (auto: probe down)` — v6-пробника ещё нет, auto фактически = deny (окно M1) |
| `mode` | режим движка: `Rule` / `Global` / `unknown` |
| `uptime` | аптайм роутера в секундах |
| `debug` | сырой дамп интерфейса Proxy0 — прикладывайте к отчёту об ошибке |
| `tun` | data-path интерфейса utkg (ADR-0002, спит до активации): `up` \| `down` (секция tun задана, интерфейса нет) \| `absent` (секции tun нет в конфиге) |
| `kill_switch` | значение `tun.kill_switch`: `strict` (дефолт, fail-closed) \| `backup`; на живом демоне всегда заполнено — `Load` ставит strict на пустую секцию |
| `dns` | поле health-монитора `dns.upstreams` (1.12.0, kgate-015): `healthy` \| `degraded (<proto> <server> dead)` — первый dead по порядку декларации \| `degraded (<proto> <server> <latency>)` — худший degraded \| `degraded (ndnproxy <lat>)` — p50 ndnproxy выше порога \| `degraded (ndnproxy dead)` — проба 127.0.0.1:53 не отвечает 2 подряд, локальный резолв LAN под вопросом \| `dead (all upstreams)` \| `unmanaged` (секция `dns.upstreams` пуста) \| `starting` (проб ещё не было); к любой форме добавляется суффикс `(manage unsupported: ndm отклонил верб [...])` при syntax-отказе ndm-вербов |
| `failover` | состояние фейловера hy2-входа (`tun.entry_failover`, тикет 4697e8f6): `off` — список `tun.entry_failover` пуст, фича выключена \| `hy2-out` — канонический тег на месте, проблем нет \| `remap: <тег>` — канонический outbound переименован merge-ом подписки, фейловер громко работает по фактическому тегу \| `blocked: <причина>` — фейловер громко остановлен (ноль или несколько кандидатов с `server`, живой конфиг нечитаем) \| `off: single` — в декларации `tun.entry_failover` единственный вход, переключаться не на что — честное off с причиной |
| `ru_mode` | эффективная RU-ось (v1.18.10, ru_failover.go): `direct` \| `ru-node` \| `failover-tunnel` \| `—` (RU-поверхности нет) |
| `memory_limit` | софт-лимит Go-кучи на процесс из `limits.memory_mb` (capacity v1.18.8): `NMiB` \| `off` |
| `heap_mb` | HeapInuse кучи демона kgate в MiB последнего тика anti-thrash guard'а (v1.19.0, п.4a): `0` — лимит выключен либо замер ещё не случился. Куча sing-box не видна (у демона нет её MemStats) |
| `mem` | словарь guard'а (v1.19.0, п.4a, батч-протокол acf5144d/5ead0d7f): `ok` — HeapInuse ниже границы давления \| `pressure` — HeapInuse строго больше 90 % лимита (GOMEMLIMIT ниже живой кучи, режим GC-thrash; в `kgate.log` — WARN log-once на эпизод, сброс latch ниже 70 %) \| `n/a` — `limits.memory_mb` выключен, сравнивать не с чем |

### 🚫 Ошибки

| Код | Причина |
|---|---|
| `404` | опечатка в пути (неизвестный путь всегда даёт `404`) |
| handshake failure | нет/чужой клиентский сертификат — TLS-уровень, до HTTP (см. [Ошибки handshake](authentication.md#-ошибки-handshake)) |

---

## GET /api/v1/verify

![GET](https://img.shields.io/badge/GET-2ea44f) `/api/v1/verify`

### 📖 Описание

Батарея проверок супервизора плюс полный статус: упавшие дочерние процессы
перезапускаются на месте, отчёт о каждом — в ответе.

> [!IMPORTANT]
> `verify` — не «чистое чтение»: вызов может перезапустить движок или relay.
> Для пассивного опроса используйте `/status`.

### 📮 Ответы

| Код | Формат | Описание |
|---|---|---|
| `200` | JSON · `status` + `supervisor` | статус стека и отчёт супервизора |

### 🧪 Пример запроса

```bash
curl --cacert ~/.kgate/ca.crt --cert ~/.kgate/client.crt --key ~/.kgate/client.key \
     https://192.168.1.1:9443/api/v1/verify
```

### 📥 Пример ответа

```json
{
  "status": {
    "singbox": "running",
    "relay": "running",
    "proxy0": "state: up",
    "mode": "Rule"
  },
  "supervisor": ["xray: running", "sing-box: running"]
}
```

Объект `status` — полный `Status`, см. [/status](#get-apiv1status).

### 🚫 Ошибки

| Код | Причина |
|---|---|
| `404` | опечатка в пути |
| handshake failure | нет/чужой клиентский сертификат — TLS-уровень, до HTTP |

## 👉 См. также

- [Эксплуатация: logs и reboot](endpoints-logs-reboot.md) — соседние команды обслуживания
- [Admin · Эксплуатация и диагностика](../admin/operations.md) — как читать результаты проверок
- [Глоссарий](../glossary.md)
