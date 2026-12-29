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
  "dns_state": "healthy",
  "dns_chain": {
    "tick_at": "2026-12-23T17:42:03Z", "stale": "ok",
    "dns_in": {"addr": "192.168.1.1:5354", "mode": "detour", "answers": "yes", "at": "2026-12-23T17:42:03Z", "listen": "yes"},
    "detour": "tunnel через dns-in 192.168.1.1:5354",
    "upstreams": [
      {"id": "dot:1.1.1.1:853", "proto": "dot", "server": "1.1.1.1", "detour": "tunnel",
       "state": "degraded", "since": "2026-12-23T17:40:03Z", "last_probe": "2026-12-23T17:42:03Z",
       "last_ms": 0, "p50_ms": 190, "loss": "ok ok LOSS", "backoff_rounds": 0}
    ],
    "ndn": {"state": "healthy", "since": "", "p50_ms": 10, "streak_fails": 0},
    "failover": {"monitor": true, "on": false, "since": "", "pending": "2/3 to ON",
                 "last_probe": "2026-12-23T17:42:05Z", "stale": "ok"},
    "cache": {"mode": "optimistic", "capacity": 4096, "serve_stale": "yes", "strategy": "ipv4_only"}
  },
  "conntrack": "count=525/max=32768 (1%) recyc=2",
  "heap_mb": 42,
  "mem": "ok",
  "relay_stats": {"active": 0, "close_idle": 0, "close_eof": 12, "close_reset": 1, "udp_active": 3, "close_udp_idle": 0, "close_udp_timeout": 2, "close_udp_eof": 41},
  "relay_guard": "quiet (нет активных эпизодов)",
  "kill_switch_observed": "present (сверка 4s назад)"
}
```

Порядок ключей в JSON = порядок полей структуры демона; новые поля
(`aaaa`, `tun`, `kill_switch`, `dns`, `failover`, `ru_mode`, `memory_limit`,
`autoup`, `dns_state`, `dns_chain`, `conntrack`, `heap_mb`, `mem`, `relay_stats`,
`relay_guard`, `kill_switch_observed`, `route_guard`, `osc`, `osc_taken_at`,
`stack_since`, `osc_budget`, `exit_ip`) добавлены
В КОНЕЦ — клиенты, читающие JSON как есть, остаются совместимы
(≤1.18.11 читают прежние словари `dns`/`dns_rules`/`failover` без изменений;
`dns_state`/`dns_chain` — дериват первичной машины, 1.19.0).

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
| `uptime` | аптайм роутера в секундах либо `err` на нечитаемый рендер `cat /proc/uptime` (таймаут/отказ ssh-шага; guard непаникующего status, 1.19.6 — раньше пустой рендер ронял обработчики `/api/v1/status`/`/api/v1/verify`) |
| `debug` | сырой дамп интерфейса Proxy0 — прикладывайте к отчёту об ошибке |
| `tun` | data-path интерфейса utkg (ADR-0002, спит до активации): `up` \| `down` (секция tun задана, интерфейса нет) \| `absent` (секции tun нет в конфиге) |
| `kill_switch` | значение `tun.kill_switch`: `strict` (дефолт, fail-closed) \| `backup`; на живом демоне всегда заполнено — `Load` ставит strict на пустую секцию |
| `kill_switch_observed` | (волна-Е E1, 1.19.6; формы C4) наблюдаемый ФАКТ kill-гарда из тиковой свёрки filter-таблиц — парное к намерению `kill_switch`: `present (сверка Ns назад)` \| `KILLSWITCH4=absent KILLSWITCH6=present — снос/дрейф Ns, сверка Ms назад` (пер-фэмили факты present/absent/unreadable; drift(bits)/missing[…] — цепочка цела, съехал FORWARD-jump/INPUT-accept/kill-REJECT или контент вербов относительно desired; возраст Ns — от ЧИТАЕМОГО перехода в bad, с C4/W2-5 ведётся ПО СЕМЬЯМ (ksBadSince4/6, печатается старейший живой эпизод; нечитаемый тик семьи её эпизод не трогает, сброс — только читаемой зелёной семьёй) \| `KILLSWITCH4=present KILLSWITCH6=unreadable — unknown (проба не читается, последний факт Ms назад)` (4-я форма, C1 F-3: нечитаемая семья — KN без ip6tables, транзиентный рендер — это НЕ снос и НЕ дрейф; badSince не двигается, возраст неизвестности не считается; «последний факт» — возраст последней свёрки, давшей ХОТЬ ОДНУ читаемую семью, «не читалась ни разу» если её не было) \| `present (v4; v6 off/undeclared, сверка Ns назад)` (5-я форма, C4 design F-7 / C5 effective-ось / C9 OR источников, tun_apply.go:565: v4 читаема и зелена, v6 нечитаема И вне обязанности; обязанность — OR двух независимых источников: намерение — глобальный `policies.ipv6.mode = tunnel` ИЛИ хоть один сегмент в разрешённом `EffectiveIPv6 = tunnel` (config.go, ADR-0002 п.1) — ИЛИ хоть один сегмент снимка в tunnel (факт-источник, C9); 5-я форма печатается только когда оба источника отрицательны сразу (fail-toward-applicable: ни stale-снимок, ни одиночный off-cfg больше не снимают обязанность — до C9 непустой снимок перекрывал намерение, и scope-форма могла показывать гард, обязательный по декларации); гард зелёный в применимой области, вечный unknown врал бы дырой; та же логика глушит sig-unknown предупреждающую строку) \| `unknown (первый tun-тик не был)`; ключ отсутствует (omit) в легаси (tun.segments пуст) и у демонов до E1. Живых iptables-проб в момент status — ноль (кэш тика, класс b83f0d40) |
| `dns` | поле health-монитора `dns.upstreams` (1.12.0, kgate-015): `healthy` \| `degraded (<proto> <server> dead)` — первый dead по порядку декларации \| `degraded (<proto> <server> <latency>)` — худший degraded \| `degraded (ndnproxy <lat>)` — p50 ndnproxy выше порога \| `degraded (ndnproxy dead)` — проба 127.0.0.1:53 не отвечает 2 подряд, локальный резолв LAN под вопросом \| `dead (all upstreams)` \| `unmanaged` (секция `dns.upstreams` пуста) \| `starting` (проб ещё не было); к любой форме добавляется суффикс `(manage unsupported: ndm отклонил верб [...])` при syntax-отказе ndm-вербов. Словарь значений НЕ изменён и в 1.19.0 (аддитивность ≤1.18.11); изменился только ВЫХОД degraded→healthy: recoverStreak=2 + dwell ≥2 probe-раунда (одиночный транзиент = один ~2-мин эпизод вместо строба; вход 1/3 — не тронут) |
| `dns_state` | 1.19.0 (archcom п.5, task:dns-dwell-v1190) — ПЕРВИЧНАЯ строка dns state-машины, одна на весь dns-блок: `healthy` \| `degraded(since <RFC3339>)` \| `dead(all,since <RFC3339>)` \| `failover-ON(since <RFC3339>[, pending <n>/10 to OFF])` \| `<base> \| failover-pending(<n>/3 to ON)` \| `unmanaged` \| `starting (проб не было)`. since — РАНЕЕ начало активного эпизода (по апстримам и ndn-плечу). Собрана из того же кэшированного состояния, что и дериват `dns` — рассинхрон двух полей (флап degraded↔failover, 3bd9fe18) убивается как класс |
| `dns_chain` | 1.19.0 — chain-view вишлиста №4 (68a885ef): `{tick_at, stale: ok\|stale Ns\|never, dns_in: {addr, mode detour\|absent, answers yes\|no\|unknown\|n/a, at, listen}, detour, upstreams: [{id, proto, server, detour, state, since, last_probe, last_ms, p50_ms, loss: «ok ok LOSS» стар→нов, backoff_rounds}], ndn: {state, since, p50_ms, streak_fails}, failover?: {monitor, on, since, pending «2/3 to ON», last_probe, stale}, cache}`. ВСЕ поля — из кэшированного валидированного tick-состояния мониторов; живых iptables/ndm-проб в момент status нет (класс b83f0d40), протухший кэш честно помечен `stale Ns`. Ключ отсутствует при `unmanaged` (omit). Волна C: `dns_in.listen` — «слушает ли dns-in» из tracked-живости движка (не socket-проба): `yes` \| `no` (detour-конфиг есть, движок мёртв) \| `unknown` (dns-in нет в конфиге/живость неизвестна); процесс жив ≠ порт принял соединение — финальное доказательство несут свежие пробы `answers`. `cache` — отрендеренные параметры кэша движка (kgate владеет рендером в detour-режиме; hit/miss-счётчики движок наружу не несёт): `mode: optimistic` (serve-stale до 3d включён рендером) \| `legacy` (детур-режима нет — кэш скелета не тронут); `capacity` (4096) и `strategy` (`ipv4_only`) — только в detour-режиме; `serve_stale: yes\|no` |
| `failover` | состояние фейловера hy2-входа (`tun.entry_failover`, тикет 4697e8f6; волна-Е E5 — ОДИН источник: заметка резолвера, префиксный словарь сохранён): `off` — список `tun.entry_failover` пуст, фича выключена \| `off: single` — в декларации единственный вход, переключаться не на что — честное off с причиной \| `pending: …` — резолвер ещё не выполнялся (старт/рестарт демона, первый пробный тик ~2× эффективный супервизорный интервал (при дефолте ~30с) — хелпер `entryProbeETASeconds` с C4 считает тик-базу от ЭФФЕКТИВНОГО `daemon.interval` (тот же `model.Dur` с фолбэком `supervisorTickDefault` 15с, что у Run-тиккера), а не от константного произведения ×15: правка интервала в конфиге больше не оставляет строку врать; раньше на этом месте печатался ложный канон `hy2-out` — мигание blocked↔hy2-out поля 28.12 убран) \| `hy2-out` — канонический тег доказан резолвером, проблем нет \| `remap: <тег>` — канонический outbound переименован merge-ом подписки, фейловер громко работает по фактическому тегу; с E5 выбор детеминирован (лестница от сильнейшего признака: owned-фильтр — служебные теги `reality-out`/`ru-exit` отсеяны → путь `route.final`/участие в селекторе → единственный не-служебный кандидат → tie-break типом `hysteria2`; угадывание запрещено), поле не мигает между ре-деривами \| `blocked: <причина>` — фейловер громко остановлен (ноль кандидатов с `server`, неразличимый пул — в причине СПИСОК тегов, только служебные теги, живой конфиг нечитаем); в формах про кандидатов remedy-команда `kgate subscribe update` в причине, форма «живой конфиг нечитаем» remedy НЕ несёт (причина — чтение файла/транспорт, не пул) |
| `ru_mode` | эффективная RU-ось (v1.18.10, ru_failover.go): `direct` \| `ru-node` \| `failover-tunnel` \| `—` (RU-поверхности нет) |
| `memory_limit` | софт-лимит Go-кучи на процесс из `limits.memory_mb` (capacity v1.18.8): `NMiB` \| `off` |
| `autoup` | (1.19.0, батч п.6) результат стартового автоподъёма туннеля: `pending` — подъём идёт или живёт лестница ретраев (≤38 мин) \| `ok` — Proxy0 поднимался с момента бута \| `failed(<reason>,<RFC3339 ts>)` — авто-восстановление исчерпано, туннель не поднят (на сегодня причина одна: `ndm-rejected`; `engine-down-60s` — движок не поднялся); ключа нет — autoup не запускался (скип: `boot_autoup: false`, `intent=down`, шаблонный конфиг) или оператор взял `kgate toggle off`. Дискриминатор приёмки AL M6.2: «оператор выключил» = `proxy0: state: down` при `autoup: ok`; «отказ autoup» = `failed(...)` + маркер `/opt/etc/kgate/autoup-failed` |
| `conntrack` | observability ядерной таблицы conntrack (1.19.0, п.2 протокола архкома; только чтение /proc — кап/флаш продукта запрещены инвариантом ADR-0002.8 M1-manual): `count=<n>/max=<m> (<p>%) recyc=<k>` — снапшот последнего тика + счётчик подтверждённых recycle-окон; суффикс `TRIG>10000≥30m` — count выше 10000 держится ≥30 мин (профиль осадка мёртвых relay-сессий, loud CRITICAL в логе); `n/a` — модуль выключен (файлов нет) или тик ещё не делал снапшота |
| `heap_mb` | HeapInuse кучи демона kgate в MiB последнего тика anti-thrash guard'а (v1.19.0, п.4a): `0` — лимит выключен либо замер ещё не случился. Куча sing-box не видна (у демона нет её MemStats) |
| `mem` | словарь guard'а (v1.19.0, п.4a, батч-протокол acf5144d/5ead0d7f): `ok` — HeapInuse ниже границы давления \| `pressure` — HeapInuse строго больше 90 % лимита (GOMEMLIMIT ниже живой кучи, режим GC-thrash; в `kgate.log` — WARN log-once на эпизод, сброс latch ниже 70 %) \| `n/a` — `limits.memory_mb` выключен, сравнивать не с чем |
| `relay_stats` | блок relay-TCP (v1.19.0, архком 23.12 п.1): `active` — живые pipe-сессии релея сейчас; `close_idle` — закрыто по смерти транспортного keepalive (half-open без FIN, ka-dead); `close_eof` — закрыто после чистого FIN/EOF (норма); `close_reset` — закрыто ошибкой (RST/EPIPE/прочее). Счётчики — за жизнь демона (сброс на рестарте); панельный payload поля не несёт. UDP-ассоциации (v1.19.x, board 81a8ce16 — поле v1.19.0: reap жив, «close_idle=0 всегда» был слепотой TCP-only gauge): `udp_active` — живые ассоциации сейчас; `close_udp_idle` — reap `udpIdleTimeout` при живой control-ноге; `close_udp_eof` — чистый EOF control-ноги + истёкший grace (штатное сворачивание); `close_udp_timeout` — обрыв/ошибка control-ноги либо принудительное закрытие сокета (рассинхрон ndm-потока, отказ моста) |
| `relay_guard` | волна C — сводка guard-таблиц релея под их мьютексами (ин-мемори состояние, ноль живых проб): `rebirth: <N> tracked / <M> в backoff; quiet: <K> ключей с событиями в окне` — полевой шторм ретраев виден в статусе, не только в логе; `quiet (нет активных эпизодов)` — guard'ов без эпизодов. Чтение не материализует guard. Ручной цикл слушателя — [POST /relay/restart](endpoints-dns-relay.md#post-apiv1relayrestart) |
| `route_guard` | волна route-loop (v1.19.x, петли 866b7a56/81a8ce16) — loud-счётчик anti-loop guard'а последнего рендера: `throw=<N пулов> pin=<M uplink-нод> iface=<живой не-VPN интерфейс>` (`iface=none` — живой интерфейс не разрешён, пин не едет) \| `off` — guard спит или первый тик не был. Только в конце структуры; приёмка спада conntrack/fd — по этому полю против базы петли |
| `osc` | состояние последнего OSC-круга `kgate toggle` (фаза-1 К2, К5-hardening п.4): `running` — круг ИДЁТ (от guard'а мутации до замены вердиктом; весь круг длится до `osc_budget`) \| вердикт последнего ЗАВЕРШЁННОГО круга: `green` \| `rolled_back` \| `rollback_failed` \| `kept` (громкий keep OSC-6, причина не в мутации) \| `""` — кругов не было. Прерванный круг (pre-flight отказ / ndmc отклонил) восстанавливает прежнее значение — `running` не залипает. Полный рендер конверта — в логе демона и `osc_report` ответа toggle |
| `osc_taken_at` | момент последней смены `osc` (RFC3339 UTC): для `running` — начало круга (свежий круг отличим от залипшего), для вердикта — момент завершения; `""` при пустом `osc` |
| `stack_since` | момент вступления в ТЕКУЩИЙ режим `stack` (RFC3339 UTC, К7-A лег A-1: fallback-вступление громкое); пара с `stack`: `fallback` + `stack_since` = живая деградация с известным моментом; `""` — режим ещё не замерялся |
| `osc_budget` | честный бюджет OSC-круга toggle до вердикта (duration; К7-A лег A-2в, полевой rc=143: клиент умирал на 120с при круге 120–130с): сумма двух PV × осей × PVWindow + запас на вербы отката; клиент ждёт budget+запас и при истечении ведёт в поле `osc` (вердикт доедет по завершении круга) |
| `exit_ip` | текущий публичный egress-IP туннеля (v1.19.4): проба через relay-upstream (socks5), кэш 60с, потолок 5с на опрос; ключ отсутствует (omit), пока проба не удалась или `relay_upstream` не декларирован — отсутствие честнее выдуманного значения |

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
