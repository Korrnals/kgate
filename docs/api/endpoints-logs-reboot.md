# API · Эксплуатация: logs и reboot

> 🟢 Логи всех sink'ов стека и 🔴 перезагрузка роутера — команды
> обслуживания, аналоги `kgate logs` и `kgate reboot`.

## 🔎 На этой странице

- 🟢 [GET /api/v1/logs](#get-apiv1logs) — хвост логов (plain text) + follow-протокол
- 🔴 [POST /api/v1/reboot](#post-apiv1reboot) — перезагрузка роутера

---

## GET /api/v1/logs

![GET](https://img.shields.io/badge/GET-2ea44f) `/api/v1/logs`

### 📖 Описание

Хвосты логов стека. Без параметров — прежний вывод байт-в-байт:
runtime-лог (`kgate.log`, последние 40 строк) и boot-лог
(`kgate-boot.log`, последние 10 строк), разделённые маркером `--- boot ---`
(панель и старые клиенты разницы не видят). С параметрами — выбор
sink'ов, размер хвоста и дельта-follow. Формат — plain text, готов к
`grep`/`tail`.

### 📮 Параметры

| Параметр | Значение | Описание |
|---|---|---|
| `file` | `kgate` \| `singbox` \| `boot` \| `all` | выбор sink'ов; пусто = `kgate` (совместимость), `all` = все три |
| `lines` | 1..500 (дефолт 40) | хвост каждого выбранного sink'а |
| `offset` | байтовое смещение > 0 | дельта-режим: только при РОВНО ОДНОМ sink — байты файла от `offset`; размер файла приходит в заголовке `X-Kgate-Log-Size` |

> [!IMPORTANT]
> Follow-протокол (для `kgate logs --follow` и своих скриптов): первый
> запрос — `file=<sink>&lines=N`; дальше опрос с `&offset=<X-Kgate-Log-Size
> из прошлого ответа>`. Заголовок приходит с КАЖДЫМ ответом — ротация .log
> на лету исключена (размер всегда свежий). `offset` ≥ размера файла —
> пустое тело (новых байт нет). Старый демон без заголовка — follow
> недоступен, клиенту остаётся хвост.

### 📮 Ответы

| Код | Формат | Описание |
|---|---|---|
| `200` | `text/plain` | блоки `=== <sink> (<путь>) ===` с хвостами; follow-дельта — сырые байты файла |

Заголовок `X-Kgate-Log-Size` — размер файла sink'а в байтах; ставится
только в follow-дельта-режиме (`offset` > 0 + один sink).

### 🧪 Пример запроса

```bash
# легаси-вызов без параметров (kgate.log 40 + boot 10)
curl --cacert ~/.kgate/ca.crt --cert ~/.kgate/client.crt --key ~/.kgate/client.key \
     https://192.168.1.1:9443/api/v1/logs

# хвост singbox.log на 200 строк
curl --cacert ~/.kgate/ca.crt --cert ~/.kgate/client.crt --key ~/.kgate/client.key \
     "https://192.168.1.1:9443/api/v1/logs?file=singbox&lines=200"
```

### 📥 Пример ответа

```text
=== singbox (/opt/var/log/singbox.log) ===
2026-11-04 12:00:01 inbound: mixed[0]: tcp connection from 127.0.0.1
2026-11-04 12:00:03 outbound: hyst-exit: connection opened
```

Многосинковый ответ печатает по блоку на sink; отсутствующий файл —
строка `(файла нет — sink ещё не писал)`; неизвестное значение `file` —
`(неизвестный sink "..." — file=kgate|singbox|boot|all)` при `200`.

### 🚫 Ошибки

| Код | Причина |
|---|---|
| `404` | опечатка в пути |
| handshake failure | нет/чужой клиентский сертификат — TLS-уровень, до HTTP |

> [!NOTE]
> CLI-клиент `kgate logs` читает до 16 МБ тела (ротационный хвост
> крупного `singbox.log`) и вычищает ANSI/CR/NUL до печати и фильтра
> `--grep` — полевые логи несут escape-последовательности, grep по сырым
> байтам молча матчит «binary file».

---

## POST /api/v1/reboot

![POST](https://img.shields.io/badge/POST-0969da) `/api/v1/reboot` ![DESTRUCTIVE](https://img.shields.io/badge/DESTRUCTIVE-cf222e)

### 📖 Описание

Перезагрузка роутера через `ndmc system reboot`. Ответ приходит, затем демон
завершается и соединение закрывается — обрыв после ответа ожидаем.
Роутер снова доступен примерно через 2 минуты; стек и туннель поднимутся
автоматически (см. [Admin · Эксплуатация · Ребут](../admin/operations.md)).

### 📮 Ответы

| Код | Формат | Описание |
|---|---|---|
| `200` | JSON | команда перезагрузки принята ndm; после ответа соединение закрывается |

### 🧪 Пример запроса

```bash
curl --cacert ~/.kgate/ca.crt --cert ~/.kgate/client.crt --key ~/.kgate/client.key \
     -X POST https://192.168.1.1:9443/api/v1/reboot
```

### 📥 Пример ответа

```json
{ "ndmc": "..." }
```

Содержимое `ndmc` — эхо команды перезагрузки; зависит от прошивки.

### 🚫 Ошибки

| Код | Причина |
|---|---|
| handshake failure | нет/чужой клиентский сертификат — TLS-уровень, до HTTP |

> [!CAUTION]
> `/reboot` обрывает все сессии в доме — туннель, интерфейсы, Wi-Fi.
> Не путать с `toggle off`: тумблер лишь уводит трафик напрямую, ребут
> перезагружает весь роутер.

## 👉 См. также

- [Диагностика: status и verify](endpoints-status-verify.md) — проверка стека до и после ребута
- [User · Повседневное управление](../user/day-to-day.md) — то же через CLI
- [Admin · Эксплуатация и диагностика](../admin/operations.md)
