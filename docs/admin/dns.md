# Декларативный DNS (`dns.hosts`, `dns.aaaa`, `dns.upstreams`)

Секция `dns.hosts` в `kgate.yaml` — статические host-записи роутера
(fqdn → IPv4), применяемые `kgate apply` идемпотентно. Структурный близнец
слоя [policies](segments-and-policies.md): дельта считается в Go по живому
running-config, исполняются только недостающие вербы, затем один save —
повторный apply на сошедшемся состоянии не трогает flash.

## Как это работает

- **BIND**: `ip host <fqdn> <ip>` — запись появляется в running-config
  top-level строкой `ip host <fqdn> <ip>`.
- **UNBIND**: `no ip host <fqdn>` — снимает запись (используется только
  в `kgate destroy`, до снятия policies-привязок).
- fqdn есть, ip отличается от декларации → re-bind той же формой
  (ndm перезапишет запись).

```yaml
dns:
  hosts:
    nas.abyss.lab: 192.168.1.10
    vpn.abyss.lab: 203.0.113.10
```

## Валидация

- fqdn — только `[a-z0-9.-]`, минимум одна точка, метки без ведущего/хвостового
  дефиса; кавычки, shell-метасимволы и underscore отсечены charset'ом
  (ndm-безопасность — вербы интерполируются в `ndmc -c`);
- ip — строгая IPv4-форма (`net.ParseIP` + требование v4).

## Стадия apply

`DNSHosts` выполняется сразу после `Policies`:

1. чтение живого `show running-config` (PTY, до 3 попыток с бэкоффом 2s/4s —
   полевой кейс: ndm после тяжёлых стадий кратко отдаёт пустой вывод);
2. парсинг top-level строк `ip host <fqdn> <ip>` после `StripANSI`
   (PTY-вывод ndmc несёт `\x1b[K` и `\r`);
3. исполнение только расходящихся bind-вербов (детерминированный порядок —
   отсортированные fqdn), вербальная поверхность отказа ndmc проверяется
   на каждом вербе;
4. один `system configuration save`, если было что писать.

Пустая/отсутствующая секция = стадия честно рапортует «не декларировано»
и ничего не делает (fail-safe: штатный dhcp-dns роутера сохраняется).

## Destroy

`kgate destroy` снимает ровно декларированные записи (`no ip host <fqdn>`)
до снятия policies-привязок и удаления политик; пункт отражён в плане
destroy.

## Управляемые апстримы (`dns.upstreams` / `dns.health`, 1.12.0)

kgate-015, DNS resilience: декларативный список апстримов, которыми kgate
УПРАВЛЯЕТ через health-монитор демона. Пустая/отсутствующая секция = легаси
(kgate DNS-вербов не пишет, поведение байт-в-байт); НЕПУСТАЯ = kgate владеет
всей поверхностью DNS-апстримов ndnproxy — недекларированные записи снимаются.

```yaml
dns:
  upstreams:
    - server: 1.1.1.1
      proto: udp          # udp | dot | doh
      priority: 2         # больший = раньше в списке healthy
    - server: 1.1.1.1
      proto: dot
      port: 853           # дефолт 853
      sni: cloudflare-dns.com
      # spki: <base64 SHA-256>   # опциональный пин SPKI
      on: eth3            # привязка к WAN-интерфейсу
  health:
    probe_interval: 60s   # период раунда проб (дефолт 60s)
    timeout: 750ms        # таймаут одной пробы (дефолт 750ms)
    degraded_ms: 1500     # порог p50-латентности degraded (дефолт 1500)
```

Поля апстрима: `server` (udp — IPv4-литерал; dot — адрес; doh — `https://`-URL),
`proto` (`udp|dot|doh` — отдельного `tcp` нет: ndm не документирует TCP:53 как
upstream, TCP-транспорт живёт в DoT), `priority`, `port` (dot), `sni`/`spki`
(dot/doh), `on`, `format` (doh: `dnsm|json`).

### Health-монитор и self-healing

Каждый тик `probe_interval` монитор (`internal/daemon/dnshealth.go`):

- пробует КАЖДЫЙ апстрим независимым canary-запросом — ndnproxy это
  параллельная гонка, плечи меряются по отдельности (не sequential-fallback);
- ведёт state-машину per-апстрим: healthy → degraded (p50 выше порога или
  ≥1 потеря из 3) → dead (3 провала подряд) → восстановление (2 успеха
  подряд); отдельно меряется латентность ndnproxy (127.0.0.1);
- идемпотентно сводит running-config к здоровому подмножеству (порядок по
  `priority`): дрейф → добавление/снятие вербов.

Железные инварианты (урок инцидента 15.12: удаление единственного апстрима =
смерть всей сети):

- **replace-before-remove** — все добавления исполняются и подтверждаются
  ndmc-результатом ДО первого снятия; неуспешный add откладывает снятия
  (лишний апстрим безвреден, пустой список смертелен);
- **last-healthy через все протоколы** — снятие записи допустимо, только пока
  суммарно ≥1 healthy-апстрим любого протокола остаётся;
- **all-dead → fail-current** — все нездоровы: ничего не удаляется
  (fail-current важнее fail-empty), статус `dead (all upstreams)`;
- **fail-loud** — syntax-отказ верба (argument parse error) = громкий
  log-once + пометка `manage unsupported` в статусе, не молчаливый пропуск;
- **spki-гейт (probe-only)** — dot/doh-плечо без `spki`-пина не управляется
  ndm-вербами ни в одну сторону: не добавляется в running-config и не
  снимается из него (пробы и статус живут). Запись декларированного плеча без пина, попавшая в running-config вне
  remediation, автономно не вычищается — снятие идёт только по
  managed-поверхности. Запись ВНЕ декларации снимается drift-реконсилиацией;
  управление плечом начинается с задания пина.

### Remediation: два семейства вербов

| proto | add | remove |
|---|---|---|
| udp | `ip name-server <ip>` | `no ip name-server <ip>` |
| dot | `dns-proxy tls upstream <addr> <port> [sni] [spki]` | `no dns-proxy tls upstream <addr> <port>` |
| doh | `dns-proxy https upstream <url> [dnsm|json] [spki <hash>]` | `no dns-proxy https upstream <url>` |

Ключ `on <iface>` в глобальные `dns-proxy tls/https upstream` НЕ
рендерится: живой ndm 5.01.C отвергает такую форму (argument parse
error[7405602]; тот же верб без on принимается — полевая проба 16.12).
Поле `on:` в декларации парсится и валидируется как probe-hint (интент
привязки плеча), в верб не идёт.

Токена `sni` у глобального `dns-proxy https upstream` НЕТ: SNI DoH ndm
выводит из host'а URL. Официальный CLI-синтаксис (KeeneticOS 3.8, NDM-2040;
Command Reference 4.1, разд. 3.21.12): `https upstream <url> {json|dnsm}
[spki <hash>] [on <iface>] [domain <dom>]` — `format` позиционный (значение
`dnsm`/`json`, без ключевого слова). Живой ndm 5.01.C подтверждает:
`… <url> sni cloudflare-dns.com spki <pin>` отвергнут (argument parse
error[7405602]), тот же URL без sni принят и отрендерился
`https upstream <url> dnsm` (полевая проба 27.12, KN-1810). Поле `sni:`
doh-плеча — probe-hint для проб монитора и dns-блока sing-box, в ndm-верб
не идёт (у dot-плеча sni в верб переносится — дословно принят полем 16.12).
Управление doh-плечом по-прежнему начинается с задания `spki`-пина
(spki-гейт не изменён): без пина doh probe-only, с пином — ставится
документированной формой `<url> [dnsm|json] spki <hash>`.

При активном Internet Filter (`dns-proxy filter engine …` / назначенный
filter-профиль хосту) ndm игнорирует DoH-именные серверы («DoH name server
is disregarded while Internet Filter is active» — предупреждение ndm, поле
27.12): на такой конфигурации doh-плечо в ndm для фильтруемых хостов эффекта
не даёт, шифрованный путь держит DoT.

Дрейф-сверка (монитор и bind-стадия deploy) читает ОБЕ формы рендера
`show running-config`: плоскую (`dns-proxy tls/https upstream …`, старые
прошивки и тестовые фикстуры) и блочную секцию `dns-proxy` с
индентированными `tls/https upstream …` до `!` (ndm 5.01.C, поле 27.12).

### Runtime-only: flash не сохраняется

Health-свертки идут через ndmc в режиме read-modify-verify БЕЗ
`system configuration save` — никакого износа flash и никакой окаменевшей
деградации. На SIGTERM name-servers не откатываются: последний healthy-набор
продолжает резолвить. При ребуте роутер возвращается к deploy-базе из
ndm-commands.sh, а послемодемный DNS определяет последний health-раунд
монитора (идемпотентная сгонка running-config к healthy-подмножеству).

### Наблюдаемость

- `kgate status` / `GET /api/v1/status` — поле `dns` (словарь значений —
  [endpoints-status-verify](../api/endpoints-status-verify.md#get-apiv1status));
- `kgate doctor` — блок «DNS / резолверы» (read-only): canary ndnproxy плюс
  каждый декларативный апстрим теми же пробами, что у монитора.

Полные внутренние инварианты и truth-table вербов —
`internal/daemon/dnshealth.go` и `internal/model/config.go` (kgate-015).

## DNS-TUN: апстримы через туннель (`detour`, 1.18.0)

Тикет 0a756639, дизайн B (ратифицирован TL по ресёрчу sing-box v1.14.4).
Хоть один апстрим с `detour: tunnel` включает детур-режим: DNS-запросы LAN
идут через sing-box, а sing-box несёт их к апстриму СКВОЗЬ ТУННЕЛЬ. Для
сетей, где провайдер давит прямой DNS (проба 15.12: direct-апстримы мертвы,
DoT сквозь туннель жив — socks CONNECT→TLS1.3→wireformat), это единственная
честная схема: kgate остаётся управляющим слоем, резолвинг — движок.

```yaml
dns:
  upstreams:
    - server: 1.1.1.1
      proto: dot
      detour: tunnel       # запросы идут через туннельный outbound
      sni: cloudflare-dns.com
    - server: https://9.9.9.9/dns-query
      proto: doh
      detour: tunnel
      sni: dns.quad9.net
  health: …                # проба цепи — см. ниже
```

### Как это работает

Генератор sing-box (`internal/daemon/configgen.go`, `rebuildDNSBlock`) в
детур-режиме:

- рендерит апстримы dns-серверами с `detour: <route.final скелета>` (hy2-out /
  sub-proxy) — Dial Fields sing-box ведут запросы через туннельный outbound;
- добавляет **LAN-мост**: direct-inbound `dns-in` (`<host>:5354`, host —
  LAN-адрес роутера из декларации `host:`) + route-правило
  `{"inbound": "dns-in", "action": "hijack-dns"}` СТРОГО первым правилом
  (назначение 127.0.0.1 иначе ловит catch-all `ip_is_private → direct` — DNS
  ушёл бы direct-ом в самого себя; отсутствие hijack-правила — известный
  полевой OOM-кейс);
- выставляет `cache_capacity: 4096`, `optimistic: true`, `strategy:
  ipv4_only` (консистентно с AAAA-фильтром) и вычищает deprecated
  `independent_cache` (1.14). Optimistic cache: живой ответ мгновенно,
  фоновый рефреш, serve-stale переживает смерть апстрима до 3d, ошибки
  апстрима не кэшируются;
- SPKI-пин рендерится полем `certificate_public_key_sha256` (trust-on-pin:
  sing-box с 1.12 носит имя sha256; старое имя `certificate_public_key_pin`
  в 1.14.4 не существует — M1 field-verified 16.12, strict json decode).
- ndnproxy-поверхность ndm сводится к ОДНОЙ записи-мосту
  `ip name-server <host>:5354` (host — LAN-адрес роутера из `host:`) —
  dot/doh-вербы ndm в детур-режиме не генерятся (апстримы больше не ходят
  через ndm). Форма с loopback (`127.0.0.1`) ndm НЕ принимает: Dns::Manager
  отвергает 127.0.0.0/8 в `ip name-server` (error[22544486], поле 20.12,
  P0 DevWave-20.12) — порт-форма `<IP>:<port>` при этом документирована и
  принята. Снятие легаси-записей (включая ndm-side бридж 40500/40501) —
  drift-реконсилиация монитора; deploy-стадия ставит только мост;
  destroy-скрипт мост снимает.

Валидация (`detour`): значение `""` (легаси, direct — существующие конфиги
не меняют поведения) или `tunnel`; детур-апстрим обязан нести **IP-литерал**
(dot: `server`; doh: host URL) — иначе отказ «петля bootstrap»: доменный
detour-сервер резолвился бы доменным резолвером движка, а тот сам резолвится
этим же dns-блоком.

### Здоровье и fallback-семантика

- **Проба детур-апстрима = проба всей цепи** (dns-in → туннель → апстрим,
  canary-запрос на `<host>:5354` из демона): меряется заявленный путь.
  State-машина и статус — прежние (healthy/degraded/dead, словарь
  `kgate status`); проба ndnproxy (127.0.0.1:53) без изменений.
- **Feed генератора = декларация** (не probe-gated healthy-список):
  dns-in слушает только в сгенерённом конфиге — probe-gating не дал бы блоку
  родиться (bootstrap-петля, как у subscribe-bootstrap). Здоровье цепи живёт
  в мониторинге и статусе, а не в гейте генерации.
- **Dead-цепь**: sing-box молчит (закрывает соединение без ответа —
  protocol/dns/handle.go 1.14.4), клиенты видят таймаут, не SERVFAIL —
  осознанный дефолт. Optimistic/serve-stale отдаёт кэш мгновенно; remediation
  ndm-вербов при мёртвой цепи НЕ дёргается (мост структурный, не
  health-gated).
- Легаси-апстримы (`detour: ""`) того же списка пробуются напрямую и
  рендерятся БЕЗ ключа detour (plain dialer движка = прямой dial по
  OS-маршрутизации) — per-upstream семантика, режимный переключатель не
  глобальный. Литерал `detour: "direct"` в dns-сервере невалиден для
  sing-box 1.14: FATAL на старте «detour to an empty direct outbound makes
  no sense», который `sing-box check` не ловит (фикс v1.18.10, полевой
  дефект 23.12 — см. dnsDetourOf и lintNoDirectDetour).

### Как вернуть legacy

Убрать `detour: tunnel` у апстримов (или всю секцию `dns.upstreams`) и
перезапустить deploy: монитор следующими раундами снимет мост и восстановит
ndm-вербы `ip name-server`/`dns-proxy …` по легаси-декларации; генератор
перестанет генерить dns-in/hijack/кэш-ключи при ближайшей перегенерации
(kgate-015: dns-блок обновляется только при идущем рестарте движка).

### Границы

- dns-in слушает на LAN-адресе `<host>:5354` — прижать к loopback нельзя:
  ndm-верб моста отвергает 127.0.0.0/8 (error[22544486], поле 20.12).
  WAN не биндится при декларированном LAN-адресе; локальность не
  валидируется: чужой routable-литерал ловится bind'ом dns-in на старте —
  громкий отказ, а декларированный собственный WAN-литерал роутера
  забиндится молча (см. configuration.md). Клиенты LAN ходят через ndnproxy,
  прямые запросы на `<host>:5354` — wireformat dns-in; dport ≠ 53 — OUTPUT
  SBREDIRECT AAAA-фильтра пробу не матчит (анти-петля dnsprobe сохраняется).
- `kgate doctor` (ноутбук) детур-проб по цепи не меряет — пробы цепи живут на
  роутере (демон/статус); doctor по-прежнему WARN-ит недостижимые плечи.
- v6-литералы в `server` детур-апстримов валидатором не принимаются (тот же
  ndm-charset-гейт легаси-полей; в текущем деплойменте апстримы v4 — не
  задействовано).



## Фильтр AAAA (`dns.aaaa`, 1.12.0)

Роутер без глобального IPv6-маршрута (только link-local) + резолвер,
отдающий AAAA-записи = клиенты, выбирающие v6 первыми, виснут до таймаута.
Полевой кейс 2026-12-14: transmissiond на Keenetic перестал анонситься на
зеркала kinozal (tr\*.torrent4me.com): `curl -4` к трекеру отвечал за 0.15с,
`curl -6` вис весь таймаут — закачки стояли в нуле неделями.

```yaml
dns:
  aaaa: deny   # ""/allow (легаси DNAT) | deny (фильтр AAAA, по умолчанию off) | auto
```

Enum — `allow|deny|auto`. `auto` (ADR-0002 п. 4) должен включать фильтр
только при зелёном v6-пробнике сквозь туннель и откатываться в deny при его
смерти (fail-closed). Пробника на живом роутере ещё нет — окно обслуживания
M1; до него `auto` спит как deny: парсится и показывается в `status`
(`deny (auto: probe down)`), фактическое поведение = deny.

### Как работает (два контура перехвата)

- демон поднимает локальный DNS-форвардер (UDP+TCP, `daemon.dns_filter_listen`,
  по умолчанию `:5399`): запросы, спрашивающие ТОЛЬКО AAAA, получают пустой
  NOERROR (протокольно-честная форма «v6-адреса нет»), всё остальное
  ретранслируется на ndm-резолвер (127.0.0.1:53) — статическая зона
  `ip host`, кэш и апстримы ndm остаются в силе;
- **LAN-контур** (PREROUTING): SBREDIRECT вставляется ПЕРВОЙ правилом
  (`-I PREROUTING 1`, детерминированно, `-D`+`-I` при каждом apply) и
  REDIRECT'ит port 53 на фильтр. Позиция критична: ndm-цепочка
  `_NDM_HOTSPOT_DNSREDIR` стоит раньше appended-правил и уводит DNS «на сам
  роутер» в свой внутренний ingress (:41101) мимо фильтра (поле 15.12:
  счётчики SBREDIRECT стояли в нуле при живых запросах);
- **loopback-контур** (OUTPUT): процессы самого роутера (resolv.conf =
  127.0.0.1 — transmissiond и все локальные соседи) попадают в фильтр
  через `OUTPUT ... -d 127.0.0.1 --dport 53`. Собственные обмены фильтра с
  ndm идут с ФИКСИРОВАННЫМ source-портом `5398`, исключённым из правила
  (`! --sport 5398`) — иначе фильтр ловил бы сам себя (петля). Общий
  upstream-сокет с tid-demux держит конкурентные запросы;
- SBREDIR6 (дроп LAN-DNS по IPv6-транспорту) остаётся как был — теперь
  фильтруется и AAAA-СОДЕРЖИМОЕ внутри v4-ответов, и сам v6-транспорт;
- ndm-апстримы (ISP/DoH) и dns-модуль sing-box ходят на внешние адреса —
  OUTPUT-правило их не матчит (dst ≠ 127.0.0.1), других петель нет.

### Стойкость (LAN DNS обязан переживать демон)

- bind-ошибка на старте (включая занятый анти-петлевой порт 5398) → фильтр
  не включается, цепочка остаётся в легаси DNAT (fail-open, громкая строка в
  логе);
- супервизор-тик (15s) проверяет и позицию-1 PREROUTING, и OUTPUT-правило,
  перезапускает умерший фильтр и переприменяет цепочку;
- SIGTERM/SIGINT → перед выходом цепочка возвращается к direct-DNAT,
  легаси-позиции и снятию OUTPUT-правила;
- S99kgate stop → shell-предохранитель: снимает ВСЕ deny-артефакты (включая
  kill -9) — вторая линия обороны.

### Границы

Фильтр убирает AAAA-ОТВЕТЫ DNS. Клиент, вшивший IPv6-адрес в конфиг, по-прежнему
уйдёт в v6-чёрную дыру — это отключение IPv6 на хосте, не задача DNS-фильтра.
Смешанные запросы (A+AAAA в одном пакете) форвардятся целиком — срезать часть
ответов — протокольная ложь; на практике такие запросы патологичны.
TCP-DNS локальных процессов роутера не перехватывается (OUTPUT-правило
UDP-only — упрощение контракта анти-петли; musl/glibc резолверы говорят UDP
первым). Keenetic per-segment DNS-фильтры обходятся — фильтр один на всех.

### Проверка по внешним источникам (Bathys-исследование, 15.12.2026)

- **Штатной опции «не отдавать AAAA» в KeeneticOS/Netcraze нет** — ни в
  веб-интерфейсе, ни в CLI (research по help.keenetic.com/форумам не нашёл
  тоггла; пользователи решают выбором DNS-апстрима). Управление AAAA на
  уровне резолвера — принятый паттерн; наш фильтр делает его детерминированным
  и сетевым (не зависит от того, какой DNS прописан у клиента). Грубая
  альтернатива — выключить IPv6 на интерфейсе сегмента — стоит дороже:
  ломает v6-автоконфигурацию и будущую v6-совместимость целиком.
- **hy2 и UDP**: sing-box (дока hysteria2 outbound, поле `network`) носит UDP
  по умолчанию («Both is enabled by default»), известны баги UDP-relay
  (SagerNet/sing-box #4375 orphaned UDP sessions, #4193 unstable real-time
  UDP, #4769 malformed datagram kills QUIC conn). Но в текущей схеме kgate
  LAN-трафик перехватывается redirect-инбаундом (1081), а он по природе
  TCP-only — UDP BT (DHT/uTP/UDP-трекеры) в туннель не попадает вовсе
  (подтверждено полем 14.12: UDP 53 прокинут, 1337/6969 — чёрная дыра).
  Roadmap-кандидат для kgate: UDP-tproxy/tun-режим перехвата → оживит DHT
  и uTP для торрентов (отдельное решение владельца).
