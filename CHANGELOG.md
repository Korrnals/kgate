# Changelog

All notable changes to kgate are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/); the project
follows [Semantic Versioning](https://semver.org/).

## [1.17.0] - 2026-12-19

### Added

- **самообновление подписки на роутере** (1.17.0, директива владельца 19.12 —
  целевой кейс: ротация кредов провайдера, HYST-058: после reissue роутер
  забирает новые креды сам, нулевое ручное касание): демон фетчит подписку
  по расписанию (`subscription.auto_refresh`: `enabled` — нет секции/false =
  легаси без единой горутины; `interval` 30m + `jitter` 5m дефолты) — фетч
  direct через WAN (локальный трафик демона в туннель не попадает: работает
  и при мёртвом туннеле), только декларированный URL (https-only,
  same-host redirect), merge тем же кодом, что CLI apply, с НЕОСЛАБЛЕННЫМИ
  fail-loud гейтами (коллизия/безтеговый/дубль = отложить цикл, не применять
  частично); идентичный фид (хэш контента узлов) = ноль рестартов; применение
  — дисциплина apply: бэкап `config.json.pre-refresh` → `sing-box check` →
  атомарный своп → верифицированный рестарт; health-gate после свопа (проба
  egress по `route.final` через clash API) с матрицей было/стало: живо→мертво
  = немедленный откат (байт-в-байт прежний конфиг), мертво→мертво =
  СОХРАНИТЬ новый (кейс ротации: старый конфиг и есть причина), инфра за
  окно ~1м = сохранить с громким логом; adopt = 2 зелёных пробы подряд.
  Туннель деградировал по порогу entry-failover = внеплановый refresh
  (min-gap 15m) — окно ротации сжимается до минут. Backoff неудач
  interval × 2^streak (cap 24h, не короче базового интервала; переживает
  рестарт демона). Состояние на роутере `/opt/etc/kgate/subscribe-state.json`
  (0600, атомарно; пишет `subscribe apply` и демон; нет файла = degraded-режим
  с громкой подсказкой выполнить apply один раз — владение узлами не
  выдумывается). URL в логах демона маскируется до scheme://host (токен
  подписки живёт в ПУТИ — путь не печатается вовсе). Деплой доставляет
  ca-bundle на чистый роутер (гард не перетирает свежий ipk-бандл) — TLS
  фетча на Entware без firmware `/etc/ssl/certs`. Семантика —
  requirements.md и operations.md («Автообновление подписки»).

- **passthrough операторских аутбаундов** (design-P2 17.12, backlog V1161 — заменяет
  WARN 1.16.1 о стирании ручного reality-fallback): `subscribe add/update/apply` и
  деплой подписочного дома переносят аутбаунды живого конфига роутера, не
  принадлежащие kgate (например, ручной `reality-out`), в новый конфиг как есть.
  Владение по тегам: скелетные `hy2-out`/`sub-proxy`/`direct` + узлы прошлой
  подписки (состояние `~/subscribe.json`). Ни один операторский артефакт не
  проходит молча: висячий detour и почищенные member-списки selector/urltest
  (умершие члены убраны) — WARN в консоль, опустевший member-список —
  fail-loud; kgate-owned тег живого конфига заменяется свежим парсом/скелетом
  с WARN (ручная правка по нему теряется); пустой/нечитаемый живой конфиг —
  это НЕ «чистый роутер», замена отменяется. Коллизия тега / безтеговый
  аутбаунд / дубль тега в живом конфиге — fail-loud с remedy «переименуйте
  аутбаунд и повторите» (замена отменяется до записи на роутер);
  `deploy --dry-run` passthrough НЕ выполняет (dry показывает байты без
  passthrough); `subscribe remove` трогает только локальные артефакты —
  чистый возврат в статический дом = remove + `rm /opt/etc/sing-box/config.json`
  + `deploy --only files` (deploy существующий config.json не перетирает).
  Семантика — operations.md («Транспортный fallback») и requirements.md.

### Fixed

- **чтение состояния политик на роутере без baseline/deploy.result** (полевой
  кейс 19.12, Ultra): `deploy --adopt-user --only ndm` падал на стадии
  hotspot policies — «чтение живого состояния … не удалось за 3 попытки», —
  хотя DNSHosts тем же pty-чтением running-config проходил. Причина:
  policyStateScript заканчивался `cat deploy.result 2>/dev/null` — на
  отсутствующем файле busybox cat даёт rc=1, вся `;`-цепочка умирала по
  exit-коду, и readStateRetrying выбрасывал корректный вывод (все маркеры
  секций на месте) и ретраил 3× впустую. Теперь оба cat под `|| true`
  (идиома чтения baseline в save-пути): guard маскирует только «файла нет» —
  легитимное состояние первого деплоя, пустые секции — штатный случай
  splitPolicyState; провалы ndmc-чтений остаются fail-loud.

- **apply подписки на роутере, где конфига ещё нет** (хвост гейта 19.12):
  PushConfig (apply-путь `subscribe add/update/apply`) заливал `.new` без
  `mkdir -p /opt/etc/sing-box` и бэкапил жёстким `cp` — на роутере без
  `/opt/etc/sing-box/config.json` (deploy ставит бинарь и каталог, но сам
  config.json появляется только через подписку) своп падал «backup FAILED»,
  без каталога падал уже upload. Теперь PushConfig зеркалит дисциплину
  pushSubscriptionConfig: `mkdir -p` в upload, условный backup
  (`if [ -f config.json ]`), откат полуписанного `.new` при обрыве передачи.
  Check остаётся жёстким: на ни разу не деплоенном роутере apply отказывает
  на нём fail-loud (бинаря нет; состояние не пишется, роутер не тронут).
  Порядок upload → check → backup+swap → рестарт и error-контракт (состояние
  пишется только после успешного push) без изменений.

- **деплой подписочного дома валидирует конфиг перед заменой** (P2, TL-гейт
  17.12): merged-конфиг подписки (после passthrough — с операторским
  контентом as-is) заливался голым `cat` поверх живого `config.json` без
  проверки; невалидный конфиг клал бы движок. Теперь зеркало apply-пути:
  upload в `config.json.new` → `sing-box check` на роутере → провал: `.new`
  удалён, живой конфиг не тронут; успех: backup + атомарный swap (рестарт —
  в стадиях deploy, как и прежде).

### Tests

- **no-op-rollback гвард `fallbackTransportSwitch` закреплена с двух сторон**
  (деливери-1 слайса p2-fallback-tails): обе ветки гварда — no-op репойнт
  (тихий пропуск отката) и реальный сдвиг (rollback выполняется) — покрыты
  тестами; дополнительно гвард проверен РУЧНОЙ негативной процедурой
  (выломан → прогон краснеет → восстановлено байт-в-байт) — коммитнутого
  мутационного теста нет.

## [1.16.1] - 2026-12-17

### Fixed

- **INC-1712: архитектурный гейт упаковки** — в aarch64-ipk v1.16.0 уехал mipsle-бинарь
  sing-box (84 803 741 B, md5 `a408e2e…`) → на Netcraze Ultra `exec format error`,
  crash-loop супервайзера, strict kill-switch = LAN без интернета (инцидент 17.12,
  ~1.5 ч). `build-ipk.sh` сверяет EI_CLASS/e_machine обоих бинарей с целевым ARCH
  до упаковки (fail-loud «INC-1712-гейт»); make-цели `build/sing-box` и
  `build/sing-box-mipsle` проверяют архитектуру скачанного бинаря; `payload-mipsel`
  возвращает слот `build/sing-box` в arm64 сразу после упаковки. **Деплой
  опубликованного aarch64-ipk v1.16.0 на Ultra запрещён — ставьте v1.16.1.**
- **fallback-слой: десинхрон больше не висит молча** (P2, QA+Quality независимо):
  правила перепонтированы на reality-out, а outbound исчез (subscribe apply /
  двойной сбой) — раньше счётчики молча обнулялись каждый тик (мёртвое зависание
  без WARN). Теперь громкий WARN + репойнт на hy2-кольцо (за cooldown-гейтом).
- **fallback-слой: отказ канала наблюдения ≠ смерть reality** (P2, Design+Quality):
  `fallbackInfra` не тикает в `realityRed` (заморозка счётчика — та же доктрина,
  что `entryProbeInfra` на hy2-стороне); инфра-проба reality при деградации hy2
  не расходует кольцевой свитч.
- **route-pin: DEFIF-парсер ndm-commands.sh** (QA-ревью 17.12): слепая `print $NF`
  при колонках F/Metric забирала метрику → DEFIF не матчился → пин молча не
  ставился. Теперь скан полей строк 0/0 с отсечением tun-строки по Proxy0;
  фикстурные пробы парсера в mips-native.test.sh.
- **проба fallback: классификация зеркалит entryProbe** (security-P3): 401 = инфра
  (канал против нас), 503/504 = смерть outbound, прочие не-200 = инфра-заморозка.
- **транспортные переходы штампуют `lastSwitch`** (quality-P3): cooldown действует
  и на hy2↔reality (защита от пинг-понга; тайминги поля — в operations.md).
- **S99kgate start: comm-гвард already-running** (quality-P3, симметрично stop);
  атомарная запись конфига O_EXCL|O_NOFOLLOW с чисткой обломка (security-P3);
  паттерны перепонтирования пре-компилированы на пакете (mipsel-P3); no-op
  репойнт больше не «откатывается» (quality-P3); обломок tmp не оставляется при
  ошибке записи (quality-P3).
- **subscribe apply / деплой подписочного дома предупреждают** о стирании ручного
  reality-fallback (design-P2 → WARN + документация; полная передача операторских
  аутбаундов — backlog).
- gofmt: выравнивание комментария в internal/model/config.go (санитизация 1.16.0).

### Docs

- operations.md: тайминги переходов (~2.5 мин офлайна, reconnect-шторм = ожидаемое
  поведение, ping-pong-детектор), доктрина инфра-заморозки, CAUTION о
  subscribe-доме; releases.md: откат = установка предыдущего `.ipk`
  (бэкапа бинаря `kgate update` не хранит).

## [1.16.0] - 2026-12-17

### Added

- **Транспортный fallback на vless+REALITY (TCP/443)** (поле 17.12.2026 — полный блэкаут VPN:
  ISP-дроп + смерть hy2-входа + отказ UDP-транзита дефолтного маршрута (NAT-аплинк t2s0);
  hy2 = QUIC/UDP стал непроходим в принципе, кольцо фейловера крутилось впустую). Оператор
  добавляет в sing-box конфиг аутбаунд `reality-out` (vless+REALITY, TCP/443, маскарад под
  обычный TLS) рядом с `hy2-out` — демон автоопределяет его по пробе (404 = фича off,
  молчание) и держит второй уровень: hy2-вход деградировал (порог 3 + cooldown) и
  reality-out жив → правила перепонтируются на reality-out с честным recycle-рестартом;
  3 зелёных пробы hy2 подряд → автоматический возврат. Перепонтирование — токен
  `"outbound": "…"` (правила+final; собственный `tag` аутбаунда не матчится), атомарная
  запись + откат при провале рестарта.

### Fixed

- **entry-failover больше не замораживается при полной смерти входа** (поле 17.12.2026,
  полный блэкаут VPN: вход мёртв с 00:02 UTC, failover заморожен до ручного вмешательства).
  sing-box отвечает 503 («error in the delay test») / 504 («Timeout») на delay-тест
  мёртвого входа — прежняя классификация «не-200 = инфра-аномалия канала» (review P2)
  замораживала счётчик навсегда. Теперь: 503/504 от ответившего канала = смерть входа
  (счётчик тикает, порог 3 + кольцо); инфра = только транспортный отказ всех bind'ов и
  401/404 (канал сконфигурирован против нас). tcpdump-доказательство поля: UDP-пакеты
  от живого пути дошли до сервера при «замороженном» фейловере.
- **route-pin покрывает всё кольцо entry-failover** (поле 17.12): пин строился только
  от ТЕКУЩЕГО входа — кольцевые входы теряли route-pin, и после свитча новый вход до
  15s ходил без пина (в NAT-аплинк домах = мёртвый UDP в этом окне). serverHosts теперь
  включает все входы кольца.
- **ndm-commands: gateway-less point-to-point дефолт больше не FATAL** (поле 17.12:
  t2s0 NAT-аплинк — дефолт без next-hop, apply умирал, пины не восстанавливались).
  Dev-форма пина (`ip route <ip> <iface>`) корректна для point-to-point сессий;
  Ethernet-случаи — WARN без блокировки apply (пин = path-оптимизация: антипетля
  держится bind_interface direct-аутбаунда и socks5-upstream Proxy0).

- **S99kgate restart мог отрабатывать как NO-OP** (поле 16.12.2026 21:09 UTC, BUG-S99):
  «kgate stopped / kgate daemon started» при rc=0, но процессы не пересозданы — изменения
  конфига не применялись до настоящего перезапуска. Причины: `start` рапортовал успех
  безусловно (фоновый запуск `&` — смерть демона невидима, rc=0 всегда), `stop` не проверял
  смерть процесса (kill/killall c `2>/dev/null`, `rm pidfile` безусловен), `restart` =
  фиксированные `sleep 1` — гонка с graceful-шатдауном демона (ожидание тика под tickMu,
  наблюдаемо ≥2-3с). Теперь: `start` = верификационный цикл по tail-окну `kgate-boot.log`
  (база снимается ДО спавна; успех = pid жив и в приросшем хвосте появилась boot-строка —
  «dns-health: монитор стартовал», а для конфигов без dns-manage безусловная
  «supervisor: принял стек»; таймаут 30с, по его исчерпании зависший процесс снимается)
  с rc≠0 и честным `start FAILED (no recycle)` при неуспехе; `stop` = verify-dead
  (до 20с; SIGKILL-эскалация с 12-й секунды снимает и sing-box — иначе осиротевший движок
  держит порты/tun поверх снятых KILLSWITCH-цепочек; на graceful-пути движок выживает
  преднамеренно — его подметёт killAll следующего старта), kill по pidfile валидируется
  полностью — мусор, «-1», мёртвый pid и процесс с чужим comm сигнала не получают
  (переиспользование pid после ребута), зомби не считаются живыми; `restart`
  пробрасывает провал любого шага; параллельные инвокации блокируются lock-файлом
  (хранит pid + starttime + boot_id процесса — переиспользование pid и перезагрузка не
  держат lock вечно и не вскрывают чужой; публикация содержимого атомарная через
  жёсткую ссылку; вскрытие атомарное); `status` возвращает rc=1 при stopped
  (гейт для скриптов деплоя). busybox-sh (Entware), без bashism'ов.
- **S99: lock-публикация, legacy-мост, кап boot.log** — публикация lock различает «занято»
  и ошибку (нет места / ROFS / файловая система без жёстких ссылок — честный отказ «НЕ
  удалось создать/перепубликовать lock … — инвокация отменена» вместо ложной «параллельной
  инвокации»); lock старого поколения (два поля, без boot_id) трактуется как стеклянный
  (блокировки не держит — вскрывается новой инвокацией);
  `kgate-boot.log` каппируется до последних 8 MB перед каждым стартом (был append-only
  на годы — поле видало 466 MB); переживший stray-sweep в start = честный отказ.
- **deploy/self-update: rc-дисциплина перезапуска** — `kgate apply` (PushConfig) использует
  `stop && start && status` вместо глотавшей честный rc «;»-цепочки: деплой падает громко,
  если recycle супервизора/сервиса не подтверждён (restart-верб сознательно не используется
  — S99 старых поколений отвечают usage с rc=0). `kgate update` — аналогичная &&-цепочка
  в detached sh (без финального status — вердикт перезапуска в `kgate-boot.log`, куда
  уводится весь вывод цепочки exec-редиректом; verdict-echo при этом открывает лог ЯВНЫМ
  `>>` — после капа inherited exec-fd остаётся на осироченном (отвязанном от пути) иноде);
  при провале
  туда же пишется «перезапуск НЕ ПОДТВЕРЖДЁН» с ручной командой — раньше «обновлено»
  печаталось даже при неактивированном бинаре.
- **daemon: `procManager.restart` больше не «выстрелил и забыл»** — спавн движка
  (`tun_apply`/`entry_failover` пути) раньше глотал ошибку старта (`_ = m.start`), а
  «движок перезапущен» логировался безусловно. Теперь restart верифицирует recycle:
  фиксация старого pid → спавн → новый pid отличен от старого и пережил stability-окно 2с
  (exitCh не закрыт); при неуспехе — один ретрай; kill по pidfile сверяет comm процесса
  (чужой pid после переиспользования не снимается — честный отказ вместо SIGKILL
  произвольного процесса), не-ESRCH ошибки kill не глотаются. Вердикты честные:
  tun-путь логирует и успех («recycle подтверждён»), и неуспех («ПЕРЕЗАПУСК НЕ
  ПОДТВЕРЖДЁН: причина»); entry-failover логирует только неуспех — при провале свитч не
  фиксируется (cooldown не израсходован) и startedAt/markSelfToggle не обновляются,
  успех виден по строке о переключении.

## [1.15.0] - 2026-12-16

MINOR-волна: демон получает автоматический фейловер hy2-входов — поле
15.12/16.12 (вход флапал по UDP два дня подряд, ручное переключение
работало): приоритетный список `tun.entry_failover`, clash-проба текущего
входа, 3 неудачи подряд → атомарная правка `server` в живом конфиге +
рестарт движка; линия tun-tuning интегрирована до релиза: поле `tun.mtu`
(дефолт 1500 — байт-в-байт совместимость) и персистентные ядерные буферы
≥16MB (окна QUIC/hy2 на пути 76мс RTT, подготовка 1G-тарифа).

### Added

#### Auto-failover hy2-входов (entry auto-failover)

- **`tun.entry_failover`** — приоритетный список hy2-входов (порядок =
  приоритет); пусто/нет поля = фича выключена (байт-в-байт совместимость —
  fillDefaults сюда не пишет); валидация — charset-барьер IP/hostname-токенов
  (без шелл-метасимволов и host:port-форм, без дубликатов).
- **Проба и порог** — текущий вход пробится через clash API (hy2-out delay,
  запрос 5s / клиент 6s); 3 неудачи подряд (~90s) = вход деградировал.
- **Переключение** — точечная токен-правка `server` в живом config.json
  (charset-gated, атомарно .new+rename, байт-сохраняющая) + рестарт движка,
  кулдаун 60s; stick-to-working: пробуется только текущий вход,
  авто-возврата на первый нет (осознано — вход с хвостом отказов не
  подхватывается молча).
- **Гейты** — пустой список = нулевая активность; один вход — инертно + WARN;
  мёртвый движок — зона супервизора; intent=down и deploy-окно сбрасывают
  счётчик неудач; пин-покрытие после переключения — только WARN (новый вход
  запинится на следующем тике).

#### Tun-tuning: MTU и ядерные буферы

- **`tun.mtu`** — MTU tun-интерфейса utkg; 0/не задано = дефолт 1500
  (сегодняшнее поведение байт-в-байт), диапазон 68..65535 (68 — минимальный
  IP-MTU по RFC 791); едит через configgen — ручная правка живого config.json
  откатывается демоном-регенератором за секунды (эксперимент MTU 9000 на
  Ultra arm64 — подготовка 1G-тарифа: меньше пакетов → меньше per-packet
  overhead).
- **Персистентные ядерные буферы** — rmem_max/wmem_max = 16MB, tcp_rmem/
  tcp_wmem max = 16MB: окна QUIC/hy2 на пути 76мс RTT (BDP гигабита ≈
  9.5MB, 16MB — запас ×1.7; значения согласованы с ручными правками
  владельца в поле). sysctl-бинаря на Entware нет (проверено) — printf-вербы
  пишут напрямую в /proc/sys; дисциплина: idempotent read-before-write
  каждый тик, «не понижать» (значения ≥ цели не трогаются — ручные правки
  владельца и других сервисов не откатываются вниз), fail-loud
  KGATE_FAIL-вербы (log-once, повтор на следующем тике).

### Fixed

- **База пробы фейловера — через clashEndpoints()** (ревью P1) — адрес пробы
  строится из декларации clash-эндпоинтов, не из захардкоженного пути.
- **Классификация infra-failure vs entry-death** (ревью P2) — недоступность
  clash API (инфраструктурный отказ пробы) больше не считается смертью
  входа: фейловер не дёргается от проблем самой пробы.

## [1.14.0] - 2026-12-16

MINOR-волна: per-device policy-привязки становятся первоклассными —
трёхсторонний drift-diff при деплое (декларация ↔ baseline ↔ живые
ndm-биндинги, keep/revert/adopt); route-engine переходит с busybox `ip`
на netlink-транспорт (kgate-017); гигиена поля M1: INPUT-accept для tun
data-path, hashlimit capability-gate, ротация лога демона, netlink-инструменты
диагностики; упаковка: one-shot ipk для приватного фида за явным cred-гейтом
(релизный поезд — всегда санитизированный).

### Added

#### Policy drift-diff при деплое (policy-drift-diff)

- **Модель дрейфа: трёхсторонняя свёртка** — декларация (kgate.yaml) ↔
  baseline (что kgate записала при прошлом успешном деплое) ↔ живые
  ndm-биндинги; чистый классификатор помечает каждую строку; baseline и
  deploy-result сохраняются JSON-ом для разбора после деплоя.
- **Drift-aware стадия Policies**: `kgate deploy` показывает дифф-таблицу
  с колонкой BASELINE и разрешает каждую строку: **keep** — ручная правка,
  остаётся как есть; **revert** — вернуть декларацию; **adopt** — усыновить
  живое в kgate.yaml. Bulk-флаги `--keep-user` / `--enforce-declaration` /
  `--adopt-user` решают все строки разом; вне терминала (скрипт/cron) —
  автоматически keep-user; `--yes` глушит вопросы, заданный bulk-флаг
  старше `--yes`. Ручные правки владельца в веб-морде — это НЕ
  неисправность, а решение владельца: keep / revert / adopt.
- **Ревью-волна**: keep переживает baseline-sweep, revert-отказы громкие,
  MAC-ключи канонизируются в lowercase при парсе baseline (смешанный
  регистр больше не оставляет непроветрённый дубль), имена сегментов —
  ndm-токены (тот же charset-барьер, что у baseline и глаголов), обрезка
  reason-вербов rune-safe (UTF-8), tty-детект через x/term.

#### Route-engine: netlink-транспорт (kgate-017)

- **route-engine переведён с busybox `ip` на vishvananda/netlink** —
  table-семантика busybox `ip` мертва в поле (M1: пустые `ip rule` /
  `ip route` на ядре 4.9-ndm-5); вербы маршрутов идут напрямую через
  netlink.
- **Явный zero-dst на default/unreachable вербах** — netlink отвергает
  маршруты без Dst (поле M1).
- **routedump / ruleadd** — netlink-инструменты полевой диагностики.

#### Data-path и гигиена поля (M1)

- **INPUT accept для tun data-path** — локальный слушатель system-stack
  требует INPUT-accept; root-cause фикс M1.
- **hashlimit capability-gate** — Entware iptables без xt_hashlimit
  валил DoS-батч KGATE_FAIL каждый тик; при отсутствии модуля DoS-гард
  несёт connlimit.
- **Ротация лога демона** — `daemon.log_max_mb` (дефолт 50 МБ; превышение
  порога → усечение до последних 10 МБ; <0 = ротация отключена) плюс
  relay-сэмплер 1/100: per-connection строки релея разогнали kgate.log до
  466 МБ за месяц.

#### Packaging

- **one-shot ipk для приватного фида** — cred-embedded сборка (живые
  конфиги + mTLS-сертификаты) собирается вручную владельцем за явным
  сборочным гейтом; без гейта сборка embed-ит санитизированные шаблоны с
  WARN и пост-ассертом плейсхолдера — релизный поезд всегда санитизирован
  by construction (урок v1.3.1).

### Fixed

- **netlink scan bounds** — выход за границы скана в netlink-чтении мог
  паниковать mipsle-сборку (волна Security-каскада).
- **`daemon.log_max_mb` кламп ≥ 12** — порог ниже keep-лимита (10 МБ) дал
  бы steady-state «усечение каждый тик» (flash-износ); кламп до 12.
- **destroy tty-gate через term.IsTerminal** — ModeCharDevice считал
  терминалом и /dev/null (cron-запуск destroy требовал подтверждение);
  help `--yes` называет приоритет bulk-флагов.

## [1.13.1] - 2026-12-16

M1-нормализация (полевые блокеры Ultra-деплоя) + волны фиксов каскада-2
(w1/w2/w4). Роутер Ultra уже живёт на 1.13.0+фиксах (локальная arm64-
сборка) — поезд делает это состояние официальным.

### Fixed

#### Полевые блокеры M1 (Ultra live-deploy)

- **dns.aaaa: пустой NOERROR теперь эхом несёт секцию вопроса** — реальный
  клиент отбрасывал ответ с QDCOUNT=0 и ретрансмитил трижды по 1s;
  поле-доказательство tcpdump, семейство «3s DNS» вылечено (замеры
  3.00s → 0.06–0.36s).
- **subnet resolver: fallback Bridge0 → br0** — tun-активация
  блокировалась на bridge-конвенции Keenetic (ndm-субнет резолвится через
  kernel br-mapping fallback).
- **dns-proxy tls/https verb: убрана on-клауза** — глобальный tls upstream
  не поддерживает on, parse error[7405602] подтверждён в поле 16.12.
- **configgen: tun inbound — единый `address`-список вместо легаси
  `inet4_address`/`inet6_address`** — поля удалены в sing-box 1.12, на
  роутере 1.14.4 check валит «legacy tun address fields are deprecated»
  (M1 field-verified); активация tun разблокирована.
- **sing-box dns tls-блок: убран `certificate_public_key_pin`** — строгий
  декод 1.14.4 его отвергает (field-verified на M1); защиту несёт
  CA-chain валидация, SPKI-пин живёт в ndm-плече и пробах.
- **Chain-validation/spki-гейт проб DoT/DoH** — пробы dot/doh без
  `spki`-пина валидируют цепочку TLS: на самоподписанном/подменённом
  (MITM) сертификате проба больше не проходит — плечо честно деградирует,
  а не показывает «healthy» через чужой сертификат. Плечо без пина
  остаётся probe-only: ndm-вербов к нему нет ни на постановку, ни на
  снятие (running-config автономно не мутируется); управление —
  задекларировать пин.

#### Каскад-2, волна 1: DNS-upstreams, деплой, скрипты

- **deploy: declarative dns.upstreams bind-stage** — декларация 1.12.0
  теперь реально попадает в running-config: структурный двойник dns.hosts
  (диф live-конфига против декларации по каноническим ID, исполняются
  только недостающие bind-глаголы, один save, детерминированный порядок;
  синтакс-класс error[7405602] — fail-loud через failures-счётчик).
  Стадия в ndm после DNSHosts и до старта демона — декларативная база
  существует до первой автономной ремедиации.
- **deploy: proxy0 presence-gate до standby-verify**.
- **daemon: spki-gate ремедиация** — dot/doh плечи без spki-пина
  исключаются из ndm-глаголов (probe-only): MITM-пир с легальным
  сертификатом не попадает в роутер-конфиг автономным решением;
  исключённые плечи и не удаляются (desired = полный здоровый набор).
- **daemon: ndn-проба** — двойной подряд провал сообщает degraded
  (ndnproxy dead) с WARN-логом, снимается успехом; parseDNSUpstreamIDs:
  portless dns-proxy tls парсится в RFC 7858 дефолт 853; rebuildDNSBlock:
  merge-семантика — заменяются только servers+final, прочие dns-ключи
  выживают.
- **dnsprobe: полная chain-валидация без пина, DoH-redirect'ы запрещены**.
- **model: dns.health.probe_interval ниже 5s отвергается** — раунды проб
  изнашивают ndmc/pty и гоняют ремедиацию против самой себя.
- **scripts: cleanup-глаголы апгрейда, fail-loud gateway и feed-гейты;
  make: test-scripts включены в verify-цепочку.**
- **docs: честные DNS-upstreams-доки, словарь status.dns, комментарии
  зеркалят ensure+restart-коллеров, dns.md drift-reconciliation caveat.**

#### Каскад-2, волны 2 и 4: гонки и surface

- **daemon: poison-race устранён** — alive разделён на чистый aliveRead
  (status-путь) и мутирующую ensure-обёртку: флаг poison больше не гоняется
  между status-чтением и ensure (wave-4 P3).
- **daemon/deploy: removals-by-managed surface, poisoned log-once,
  WARN-маркер** (wave-2 micro-fixes).

## [1.13.0] - 2026-12-15

Волна mips-native (kgate-016): mipsel-линия становится первоклассной —
нативный запиненный движок sing-box, параметризованный ipk-конвейер с
control-readback, отдельный mipsel-фид и поле-уроки KN-1810, закодированные
в общий стек. aarch64-путь — без изменений (control-файл байт-в-байт).

### Added

#### Нативный sing-box-mipsle (kgate-016)

- Makefile: `build/sing-box-mipsle` скачивает запиненный официальный
  релиз `sing-box-1.14.4-linux-mipsle-softfloat.tar.gz` — пины
  `SB_MIPSLE_VER`/`SB_MIPSLE_SHA256`, digest сверен с GitHub-API и
  реальным скачиванием, `sha256sum -c` — fail-closed гейт. Переопределения:
  `build/sing-box-mipsle.local` — приоритет (проверенный движок),
  `SB_SRC=<dir>` — source-сборка **без QUIC**, только как offline-fallback
  при неудаче скачивания (checksum-пин не обходится никогда). Старое
  убеждение «готовых mipsle-бинарей не существует» исправлено 2026-12-15.
- `build-ipk.sh`: ARCH — четвёртый аргумент (env ARCH тоже читается);
  дефолт aarch64-3.10 — байт-в-байт как раньше; mipsel legacy =
  `mipsel-3.4` (токен Entware-репо mipselsf-k3.4, сверен с
  Packages-индексом bin.entware.net 2026-12-15). Новый шаг 6 читает
  control **обратно** из собранного .ipk (tar-in-tar) и ассертит
  Package/Architecture/Version/Depends/postinst-x.
- `build-feed.sh`: тот же readback-фикс — старый `ar p` тихо клал
  **ПУСТЫЕ** Package/Version в opkg-индекс для наших tar.gz-ipk
  (репродюс: «file format not recognized»); теперь tar-first с
  ar-fallback, fail-loud на нечитаемом control.
- `ipk-mipsel`: sed-оверрайд build-ipk.sh убран, ARCH передаётся
  аргументом.
- Тесты конвейера: `scripts/tests/mips-native.test.sh` (`make
  test-scripts`) — aarch64-control байт-в-байт равен до-изменению,
  mipsel-3.4 отличается только Architecture, S99kgate/ndm-commands.sh
  внутри пакета == examples/, консистентность пинов (Makefile arm64/mipsle
  + install.sh), поле-уроки заассерчены в ndm-commands.sh / sing-box-шаблоне
  / deploy.go включая целостный kgate-015 dns-upstreams блок.

#### Легаси-указатели и документация

- `install.sh` (openwrt-ветка): `uname -m mips*` объясняет легаси-путь
  (mipsel-3.4 ipk / deploy-keenetic.sh) вместо голого unsupported-arch die.
- `deploy-keenetic.sh`: заголовок обновлён — SB_SRC опциональный
  offline-fallback, дефолтный источник движка — запиненный релиз.
- `docs/admin/requirements.md`: mipsel-секция обновлена после реализации —
  движок (запиненный softfloat-релиз + переопределения, QUIC
  live-верификация открыта), ipk (`make ipk-mipsel`, токен mipsel-3.4),
  ndm-маршруты и auto_detect_interface (поле-уроки), DNS-строка (ТСПУ
  режет внешний UDP:53, подтверждено 2026-12-05).
- `docs/admin/alternatives-install.md`: новая секция «mipsel legacy» —
  пути ipk/feeder/deployer, переопределения, отличия от aarch64 (канон:
  primary manual остаётся лаконичным, легаси-путь живёт в alternatives).
- `README.md`: mips/legacy-указатель перенесён в alternatives-install.md.

### Fixed

#### Поле-уроки KN-1810 live-инсталла (2026-12-05, закодированы в стек)

- `ndm-commands.sh`: route-pins через **GATEWAY default-route** (форма
  on-link `ip route <ip> ISP` чёрно-дырила запиненную ноду за NAT-д
  аплинками — EHOSTUNREACH вплоть до собственного dial sing-box).
- **Proxy0 поднимается ДО разрешения политик** (таблицы политик строятся
  из permits в момент разрешения — построенные при лежащем Proxy0, VPN-
  таблица не имела дефолта и устройства в ней чёрно-дырились).
- standby-дефолт `ip route 0.0.0.0/0 Proxy0` добавлен (priority 1200
  сохраняет активный дефолт = ISP); финальный assert инвертирован
  (standby обязан СУЩЕСТВОВАТЬ, активный дефолт = ISP).
- Мёртвый пин 77.88.8.8 + name-server убраны (ТСПУ режет внешний UDP:53).
- sing-box-шаблон: `route.auto_detect_interface=false` — network monitor
  не резолвит дефолтный интерфейс на ndm-ядрах («missing default
  interface»), vless-dial умирал с EHOSTUNREACH; системная маршрутизация
  работает.
- deploy NDM-стадия: старый шаг «un-route stale 0/0 Proxy0» удалён и
  инвертирован в presence-гейт.
- `mergemd/` dev-инструмент закоммичен.

## [1.12.0] - 2026-12-15

Волна ADR-0002 + DNS-устойчивость (kgate-015) + dns.aaaa. Спит до
активации (кроме dns.aaaa, DNS-health/self-healing, doctor и
status-полей): конфиг-схема разбирается и валидируется уже сейчас,
трафиковая семантика (tun data-path, route-engine, config-gen, KILLSWITCH,
v6-оси) включается фазами M1→M3 — до активации поведение стека
байт-в-байт.

### Added

#### Конфиг-схема dual-stack (kgate-007)

ADR-0002 п. 1–4, 14 — конфиг парсится и валидируется уже сейчас,
семантика спит до активации tun data-path:

- `policies.ipv6.mode: block|tunnel` — глобальная ось v6; дефолт block =
  сегодняшнее поведение байт-в-байт. Ось сегмента — `ipv6:
  inherit|tunnel|block` (наследование сегмент → глобальный); на устройстве
  оси ipv6 НЕТ — минимальная единица v6-семантики сегмент, ключ
  отвергается разбором;
- объектная форма сегмента — пятиосевая матрица: `policy`
  (VPN|NO-VPN|none) + `ipv6` + `protocols` (all|tcp|udp) + `split`
  (geo|off) + `ru` (direct|tunnel); строковая форма = `{policy, ipv6:
  inherit}`;
- `devices[]` переопределяют оси protocols/ru/split индивидуально;
  sentinel `none` = снять привязку (lowercase — канон internal/policy);
- секция `tun`: `segments` (ndm-имена сегментов в data-path),
  `kill_switch: strict|backup` — дефолт strict (ратифицированный
  fail-closed);
- валидация ловит структурные конфликты при загрузке: routing-оси с
  NO-VPN/none, `ru` при `split: off`, ipv6 на устройстве.

#### Route-engine супервизора (kgate-008)

ADR-0002 п. 5–6 — маршрутизация v4+v6 ведётся супервизором через
/opt/sbin/ip (`auto_route: false` — встроенная автораздача sing-box
опирается на механики, недоступные на ядре 4.9-ndm-5, и сделала бы ndm
вторым писателем в main):

- правила per-семейство per-сегмент: 7850 (LAN↔LAN → main), 7900 (→
  таблица tun 5401 v4 / 5403 v6), 8000 (fail-closed → unreachable 5402
  v4 / 5404 v6; `kill_switch: backup` → ndm-таблица 16387 ISP — цена
  доступности: утечка домашнего IP, документирована); приоритеты ниже
  ndm-fwmark 100–105 — per-device NO-VPN работает без изменений;
- подсети LAN читаются динамически (PD-ротация), правила идемпотентны;
  sweep сносит чужие/устаревшие записи на собственных приоритетах и
  таблицах;
- `kgate routes rollback` — ручной откат route-артефактов супервизора
  (правила 7850/7900/8000, таблицы 5401–5404);
- до активации движок роутинг не трогает (секция tun пуста).

#### ADR-0002: IPv6 dual-stack и полный трафик в tun data-path

Ратифицирован АрхКомом 2026-12-15 — docs/adr/0002-ipv6-dual-stack-tun-data-path.md.
Ключевое: IPv6 — отдельная ось политик (`policies.ipv6.mode: block|tunnel`,
наследование сегмент → глобальный, оси ipv6 на устройстве нет; дефолт block = сегодняшнее
поведение байт-в-байт); v6-блок fail-fast (ip6tables REJECT вместо тихого
дропа); `dns.aaaa: auto` с v6-пробником и авто-откатом в deny; маршрутизация
v4+v6 супервизором через /opt/sbin/ip (prio 7850/7900/8000, таблицы 5401–5404);
двуслойный kill-switch (`tun.kill_switch: strict|backup`, дефолт strict);
фазы M1→M2→M3 с гейтами G1–G7. Развилка владельца: v6-egress туннеля
(RU-фронты vm-cloud-ru и beget без v6 по пробе 15.12) — до решения
`aaaa=deny`, v6-нога tun не ставится.

#### doctor «TC-0 / платформа» + status tun/kill_switch/aaaa-auto (kgate-010)

ADR-0002 п. 8: без doctor-проверки платформы G4-v6 проверяет пустость
дампа, а не механизм.

- `kgate doctor` получил блок «TC-0 / платформа», всё read-only:
  юзерленд ip6tables (`ip6tables -V`, версия в выводе), ядерная поддержка
  filter/nat по /proc/net/ip6_tables_names (вербальный вердикт «юзерленд
  есть, ядро filter/nat: да/нет»), /opt/sbin/ip — наличие, версия и
  сравнение пути (Entware, не системный busybox). ip6t_REDIRECT — только
  fail-loud пометка «требуется окно M1»: мутационную пробу doctor на живом
  роутере не делает. Вне роутера проверки деградируют в WARN с понятным
  текстом — doctor не падает (router-local fallback 1.10.1/1.10.2
  сохранён); WARN не влияет на exit-код;
- status демона (mTLS /api/v1/status и панель) дополнен полями в КОНЦЕ
  JSON (совместимость клиента): `tun` = up|down|absent по интерфейсу utkg
  (absent — tun-секция пуста, спящая семантика kgate-007), `kill_switch` =
  значение tun.kill_switch (fillDefaults ставит ратифицированный strict
  на пустую секцию — поле у живого демона всегда заполнено);
  aaaa-режим `auto` показывается как
  `deny (auto: probe down)` — v6-пробник придёт с kgate-009/011,
  fail-closed.

#### config-gen sing-box tun-режима + KILLSWITCH-цепочки (kgate-009)

Генератор sing-box конфига tun-режима (ADR-0002 п.2/5/14): при секции `tun`
демон каждый тик пересобирает `/opt/etc/sing-box/config.json` — inbound tun
(v4 /30 + ULA `fd5a:1f:5401::1/126`, `auto_route: false`, MTU 1500), без
redirect-in (:1081); mixed :1080 остаётся rollback-хвостом до фазы L;
route-правила по 5-осевой матрице (source_ip_cidr сегмент/узел × network
tcp/udp × geoip/geosite; per-узловые оверрайды /32 пересобираются каждый тик
по ndm host-таблице; ICMP следует за осью all на уровне ядра). Без секции
`tun` поведение байт-в-байт как раньше. Сопровождение:

- цепочки iptables/ip6tables `KILLSWITCH4/6` по source-subnet tun-сегментов
  (п.6b/8): hashlimit per-srcip новых конн, connlimit mask 32, icmp limit,
  clamp-mss-to-pmtu на tun-интерфейсе; позиция `-I FORWARD 1` (перед
  ndm-цепочками) восстанавливается каждый тик; nf_conntrack.max скриптом не
  применяется (sysctl на ядре 4.9-ndm не гарантирован — вербальный статус);
- fail-fast v6-блок (п.3): ip6tables REJECT (icmp6-adm-prohibited) v6-форварда
  сегментов с `EffectiveIPv6=block` — по входному мосту, префикс-независимо;
  SBREDIR6 DNS-блок сохранён;
- supervisor-ассерт loopback релея (п.8): конфиг с 0.0.0.0/не-loopback
  отклоняется на bind (fail-closed), тик-проверка каждый тик;
- глушение `2>/dev/null` в iptables/ip6tables-скриптах сведено к
  идемпотентным пробам, отказы вербов поднимаются в лог (п.8);
- `dns.aaaa: auto` спит как deny (deny-форма цепочек; пробник — kgate-011/M1).

#### kill-REJECT WAN-egress с исключением ndm-fwmark (kgate-014)

Kill-направление слоя (b) двуслойного kill-switch (ADR-0002 п.6b): цепочки
KILLSWITCH4/6 ловят окно route-drift — если дрейф ndm снёс правила
7850/7900/8000, трафик tun-сегментов падает в main и уходит на физический
WAN с домашним IP (принятый в ADR-0001 fail-open риск). На сегмент —
ACCEPT `-o utkg` (живой туннель — легитимный путь) и следом REJECT `-o WAN`
(v4 `icmp-host-prohibited`, v6 `icmp6-adm-prohibited`) без исключений, кроме
ndm-fwmark: per-device NO-VPN несёт марку ndm-политики и маршрутизируется
мимо tun — его REJECT'ить нельзя. Значения марок статически неизвестны —
discovery живого состояния на каждый тик (`ip rule` prio 100–105, оба
семейства; WAN-интерфейс — из main default route). Fail-closed контракт:
пустой discovery → исключение пустое + WARN, REJECT при неопознанном WAN не
ставится (пробы M1: реальные марки на роутере и `-m mark`/conntrack-модули
в Entware-iptables — вербальный вердикт).

#### dns.aaaa: deny — фильтр AAAA-ответов для LAN-DNS

Роутер без глобального IPv6-маршрута + резолвер, отдающий AAAA = клиенты,
выбирающие v6 первыми, виснут до таймаута. Полевой кейс 14.12.2026:
transmissiond перестал анонситься на зеркала kinozal (`curl -4` — 0.15s,
`curl -6` — таймаут на тот же хост), закачки стояли в нуле неделями.

- демон получил локальный DNS-форвардер (UDP+TCP, `daemon.dns_filter_listen`,
  по умолчанию `:5399`): запросы только за AAAA получают пустой NOERROR,
  остальные ретранслируются на ndm-резолвер (127.0.0.1:53) — статическая
  зона `ip host`, кэш и апстримы владельца остаются в силе;
- **два контура перехвата** (поле 15.12: одного PREROUTING-правила мало —
  ndm-цепочка `_NDM_HOTSPOT_DNSREDIR` стоит раньше и уводит DNS «на сам
  роутер» в свой ingress :41101, а локальные процессы ходят в ndm по
  loopback мимо PREROUTING):
  SBREDIRECT вставляется ПЕРВОЙ правилом PREROUTING (позиция 1,
  детерминированная перепостановка `-D`+`-I` при каждом apply), плюс
  OUTPUT-правило для loopback-DNS локальных процессов;
- **анти-петля**: собственный upstream фильтра ходит на ndm с фиксированным
  source-портом 5398 (`daemon.dns_filter_upstream_port`-константа),
  исключённым из OUTPUT-правила; общий upstream-сокет с tid-demux держит
  конкурентные запросы; апстримы ndm/sing-box на внешние адреса правилом не
  матчатся — других петель нет;
- в режиме `dns.aaaa: deny` SBREDIRECT REDIRECT'ит port 53 на фильтр вместо
  легаси-DNAT на wanDNS; `""`/`allow` — прежнее поведение байт-в-байт;
- стойкость LAN DNS: fail-open при bind-ошибке (включая занятый 5398),
  супервизор проверяет позицию-1 и OUTPUT-правило каждый тик, восстановление
  direct-формы в SIGTERM-обработчике демона и shell-предохранитель в
  S99kgate stop (kill -9 / crash);
- `status` отдаёт новое поле `aaaa` (allow | deny (filter running|DEAD));
  счётчик `dns rules` считает правила `dpt:53` (grep по IP upstream давал бы
  0 в REDIRECT-режиме);
- env-оверрайды: `KGATE_DNS_AAAA`, `KGATE_DAEMON_DNSFILTER_LISTEN`;
- тесты: парсер вопросов (включая враждебный qname), синтез пустого NOERROR,
  живой фильтр UDP/TCP против echo-фейка, конкурентные обмены через общий
  upstream-сокет, билдеры iptables-скриптов обеих форм, целостность
  shell-предохранителя S99; docs/admin/dns.md — раздел фильтра.

#### Декларативные DNS-upstream'ы, health monitor и self-healing (kgate-015)

DNS-устойчивость на «потеряющем» провайдере: каждый объявленный upstream
прощупывается независимо (ndnproxy — параллельная гонка, руки друг друга
не страховуют), стейт-машина по upstream'у ведёт идемпотентную ремедиацию
двух семейств ndm-команд: `ip name-server` (UDP-рука) и dns-proxy
tls/https-upstream (TCP-рука; CLI 5.0 Ultra 3.23.9–3.23.13).

Железные инварианты (урок полевого инцидента 15.12: удаление последнего
upstream'а валило DNS всей LAN):

- **replace-before-remove**: каждое добавление по ОБОИМ семействам
  подтверждается через ndmc до первого удаления; несостоявшиеся добавления
  откладывают удаления на раунд;
- **last-healthy по всем протоколам**: пост-состояние всегда надмножество
  непустого здорового набора;
- **все upstream'ы нездоровы — ничего не трогаем**: CRITICAL-лог,
  fail-current бьёт fail-empty;
- синтакс-класс отказов ndm-глаголов (класс error[7405602]) — громкий
  отказ: log-once + per-family флаг manage-unsupported, никогда тихий
  skip.

Конфиг: `dns.upstreams` [{server, proto udp|dot|doh, priority, port, sni,
spki, on, format}] + `dns.health` (probe_interval 60s, timeout 750ms,
degraded_ms 1500 по умолчанию). Валидация: `proto: tcp` отвергается явно
(документированного ndm TCP:53-upstream'а нет; TCP-транспорт — это DoT),
кривые формы server по семействам, дубликаты, health-without-upstreams.
Тест-пуйн: 3s-penalty-репродукция против живого локального пира
(dnsfilter) — регресс-защита инцидента 15.12.

### Fixed

- **daemon: честная ошибка доставки kill на pidfile-failure пути.** Сбой
  kill «сироты» (репер «сирота на каждом тике») раньше проглатывался —
  процесс мог остаться жив при выставленном статусе killed. Теперь
  kill-ошибка всплывает наружу, реап подтверждается через exitCh-шов до
  claiming (process killed), тестовые ассерты реапа детерминированы
  (проверено в pod-cgroup среде release-runner, где стандартный reap-путь
  не срабатывает; детектор среды даёт честную ошибку доставки SIGKILL
  вместо тишины).
- **supervisor: iptablesOK читал строку заголовка, а не правило цепочки.**
  Проверка «цепочка SBREDIRECT жива» матчилась по шапке вывода
  `iptables -L`, любое её содержимое считалось живой цепочкой; супервизор
  считал цепочку умершей и переставлял правила каждый тик (поле 15.12:
  131 реставрация за сессию, счётчики сбрасывались каждые 15 с). Правила
  в выводе `-L` начинаются с третьей строки — парсер исправлен.
- **docs: пять амендментов ADR-0002** по находкам каскада документации —
  sentinel `none` lowercase (канон internal/policy), enum dns.aaaa =
  `deny|allow` (без изменений; значения `manual` не было никогда),
  v6-ось
  только у сегмента, doctor TC-0 описан как только-чтение (мутационная
  проба ip6t_REDIRECT — окно M1), line-цитаты кода заменены символами
  (`relayLoopbackAddr`, `sbredir6Block`).

### Security

- **Тулчейн/stdlib: пин go1.27.4 → go1.27.5** — закрыты все 6 called-уязвимостей
  stdlib: GO-2026-7052/7051/7049/7037 (net/http + http2), GO-2026-7039
  (mime/multipart), GO-2026-7038 (encoding/json).
- **Зависимости**: x/crypto v0.41.0 → v0.48.0 — максимум с go-directive
  ≤ 1.24.0 (v0.49+ требует go1.25 — field-proven замерзает на ядре
  4.9-ndm-5; v0.56+ требует go1.26; proxy.golang.org, проверено 2026-12-15),
  x/sys → v0.41.0, x/term → v0.40.0 (MVS), go.mod → 1.24.0.
- **Оставшиеся 9 called-уязвимостей x/crypto** (GO-2026-5013/5015/5017/
  5018/5019/5020/5021/6354/6355) — accepted-findings: justification
  = mipsle field-pin constraint, revisit 2027-03-15. Перечень живёт этой
  докой в CHANGELOG (kgate гейтов и файлов манифеста не несёт); WARN-гейт
  конвейера и манифест-файл — в release-pipeline v0.3.22: красный только
  на не-манифестные находки, манифестные — WARN.
- **mipsle-пин go1.23.4 → go1.24.13** — FIELD-TEST REQUIRED на KN-1810
  (ядро 4.9-ndm-5): полевая верификация до боевого использования
  mipsle-артефакта. build-mipsel-деплойер — глобальный тулчейн go1.27.5;
  .goreleaser.yaml 1.27.3 → 1.27.5 (дрфт-фикс).

## [1.11.0] - 2026-12-05

mipsel legacy: стек собирается и живёт на 32-bit MIPS (KN-1810 и прочее
MT7621-поколение, KeeneticOS 5.01.C, Archive-канал) — field-verified
2026-12. Платформа остаётся вне официальной поддержки; жёсткие условия
поля — docs/admin/requirements.md, раздел «mipsel legacy».

### Added

- **Таргеты mipsle** (`make build-mipsel`, GOTOOLCHAIN=go1.23.4): go1.25+
  замерзает в serve на ядре 4.9-ndm-5 (futex_wait, весь стек встаёт за
  минуту), go1.27 SIGSEGV на runtime init. Зависимости запинены на
  версии, совместимые с go 1.23 (x/crypto v0.58.0 → v0.31.0 — новейшая
  совместимая; принятый surface). sing-box для mipsle собирается из
  исходников без QUIC (quic-go не работает на 32-bit mips):
  hysteria2/tuic недоступны — только vless/trojan/ss по TCP.
- **Deploy-автоматизация** (`scripts/deploy-keenetic.sh`) и router-side
  рендер `kgate.yaml`: api-пути указывают в /opt/etc/kgate (router-side
  `kgate status` падал с «CA не найден» — /root на роутере read-only
  squashfs), клиентский сет сертов заливается на роутер (0600);
  preflight печатает uname -m с legacy-пометкой для mips.
- **Fallback-режим демона**: ndm Proxy0 недоступен (компонент ndm
  «Клиент прокси» не докачался — ТСПУ-провайдеры закрывают докачку) →
  iptables REDIRECT :1081, `stack: fallback` в статусе. Деплой
  верифицирует Proxy0, best-effort ставит ndm-компонент и не падает;
  crash-loop backoff дочерних процессов, честный autoup, отдельный
  таргет SBREDIRECT.
- **`subscription.drop_protocols`** — вырезание типов узлов из подписки
  ДО применения (mipsle-движок без QUIC: hy2-узел валил sing-box на
  старте); пустой фид после фильтрации = громкая ошибка без записи на
  роутер.
- **`daemon.log_tz`** — таймзона логов демона (/etc/localtime на
  Keenetic нет → UTC; задай `log_tz: MSK-3`).
- **Локальные файловые фиды подписок**, panel-aware User-Agent;
  dev-утилита mergemd — парсинг фида панели, фильтр неподдерживаемых
  протоколов и склейка с kgate-скелетом (та же логика internal/subscribe).

### Fixed

- **selfkey bootstrap падал на каждой свежей установке**; путь
  authorized_keys dropbear исправлен.
- **POSIX TZ знак для `daemon.log_tz`**: «MSK-3» = UTC+3 (парсер трактовал
  знак наоборот).
- **Route-pins через WAN-шлюз** — NAT'нутые аплинки вставали с неверным
  next-hop.
- **Шаблон sing-box для ТСПУ/double-NAT домов**: detour-схема DNS валила
  движок (FATAL «detour to an empty direct outbound») — DNS роутера идёт
  системным путём (шаблон 192.168.1.1).

## [1.6.0] - 2026-11-10

kgate v1.6.0: the tunnel off-switch actually works now, the deploy path
fails loudly instead of lying green, and the management API/CLI follow
strict method and exit-code discipline. Shipped after a four-wave cascade
review (two consecutive clean waves from both the security and the
quality/architecture auditors).

### Fixed
- **The documented off-switch is now real.** Since 1.4.4 the docs promised
  that `kgate toggle off` persists and survives the flap self-heal — the
  implementation wrote a different word to the intent file than every
  reader expected, so the self-heal raised the tunnel back within one
  15-second tick. The vocabulary is unified (`up`/`down`), the intent is
  written before the tunnel is toggled, a failed intent write aborts the
  toggle with a clear 500, and boot auto-up respects an operator-set
  `down` on both platforms.
- `kgate destroy` no longer mis-detects the platform (a substring check
  matched "non-openwrt"); detection is now fail-closed — an ambiguous
  answer refuses the destroy instead of guessing.
- Deploy steps unpack/migrate/save/serve with `set -e` plus explicit
  asserts: a failed `ndmc system configuration save` no longer produces a
  green step with an unsaved flash, and the intent file is only written
  after the save succeeded.

### Changed
- **Subscription feeds are https-only** (including redirects: same host,
  up to 10 hops; cross-host/CDN redirects are rejected with a clear
  error). If your feed URL starts with `http://`, switch it to `https://`
  — feed credentials travel in the URL and must not go out in plaintext.
- Mutating API endpoints (`/api/v1/policy/*`, toggle, ruexit, reboot) are
  POST-only (405 otherwise). All behind the existing mTLS gate.
- CLI commands exit non-zero when the daemon reports an error (previously
  they printed the error and exited 0, breaking scripts).
- Policy binding is genuinely idempotent: re-binding a device/segment to
  its current policy sends no ndm writes and no flash save.
- `kgate apply` aborts loudly on the first push when no live config exists
  on the router (previously masked by a silent `mv`); run a full deploy
  for clean installs.
- OpenWrt installer hardening: checksums are mandatory (fail-loud),
  sing-box tarball sha256 is pinned, `KGATE_RELEASE_BASE` must be https,
  config files land 0600 (umask 077).
- `destroy` on OpenWrt refuses with step-by-step manual cleanup guidance
  instead of half-removing (full OpenWrt destroy comes with the field
  validation wave).

### Known scope
- The Phase 2 traffic-path files (`platform/openwrt/{nft-kgate.conf,
  sing-box-client.json,traffic-setup.sh}`) are scaffolding: they are NOT
  wired into install/init/shim, are not part of the release archives, and
  add no working traffic path yet. Wire-up is planned for the field
  validation on real hardware.

### Verification
Full test suite (`go test -race -count=1`, all packages) green on the
release commit; `go vet` and govulncheck clean (0 called vulnerabilities);
fresh suite re-run personally before merge. Review: four cascade waves —
P1 findings in waves 1–2 fixed and re-audited; waves 3–4 clean from both
auditors. Six new regression tests cover the fixes above.

## [1.6.1] - 2026-11-11

Hotfix from the live-router field E2E of v1.6.0.

### Fixed
- **`kgate policy set` refused every bind on real firmware.** The policy
  parser accepted the lab mock's `name: VPN` render, but KeeneticOS prints
  `show ip policy` as `policy, name = VPN, description = ...` — the set
  path failed closed with "policy not found" although the policy objects
  existed. The real render is parsed first now (older surfaces kept as
  fallback); the regression test pins the captured firmware output and the
  lab mock renders the real shape, so the lab parity gap is closed.
- Build: toolchain pin bumped to go1.27.4 — the release security gate
  caught GO-2026-6859 (net/http MaxBytesReader header race) in go1.27.3.

## [1.6.2] - 2026-11-11

Second live-router hotfix of the v1.6.x field E2E.

### Fixed
- **Policy bindings were invisible on real firmware.** KeeneticOS renders
  `policy:` empty in the global `show ip hotspot`, so `kgate policy list`
  showed every bound device as "default: direct" and repeat binds rewrote
  the flash each time (the idempotence check saw no binding). Bindings are
  now read from `show running-config` (`host <MAC> policy <NAME>` — one
  call, config truth), overlaid into the table: the list shows real
  policies, and repeat binds of an unchanged binding write nothing.
- Binding parsing fixture pinned to the captured running-config shape; the
  lab mock renders the real shape too.

## [1.6.3] - 2026-11-11

Owner-remark fix from live usage (CR-041 wave).

### Changed
- **Policy descriptions in the KeeneticOS web UI are short again.** The v2
  descriptions were CLI usage hints and the web default-policy dropdown
  rendered them verbatim («policy-v2: напрямую (ISP). Привязка: …») —
  «букв много, понятийность ниже». They are now «Туннель» / «Напрямую»;
  names, CLI and API semantics stay VPN/NO-VPN.
- Makefile: explicit warning that the payload (ndm-commands.sh included) is
  embedded at build time — editing the script without `make build` deploys
  the stale copy (field lesson).

## [1.6.4] - 2026-11-11

Owner-remark refinement of the v1.6.3 policy labels (CR-041 wave).

### Changed
- Web-facing policy descriptions follow the owner's format «word - short
  explanation»: «Туннель - весь трафик идет через VPN» / «Напрямую - весь
  трафик идет через провайдера, минуя VPN».

## [1.6.5] - 2026-11-11

Owner-acceptance wave: the dashboard switch and the honest default.

### Changed
- **The KeeneticOS dashboard switch now works.** Toggling the HYST VPN
  connection off in Системный монитор (or via ndmc) is adopted as operator
  intent — the tunnel stays off; toggling it back on adopts intent=up.
  Flap self-heal now covers ONLY real engine crashes (sing-box process
  dead); daemon-initiated toggles hold a 30s grace window so adoption
  never races a toggle in flight.
- **The default policy is provider-only.** Proxy0 is removed from the
  global priority chain entirely (no ip global): unbound traffic = ISP
  always, no VPN failover in the default chain. VPN is reachable
  exclusively via explicit device/segment binds (policy tables carry
  their own default route via Proxy0).

## [1.6.6] - 2026-11-11

Field correction of the v1.6.5 default-policy change (vol.2).

### Fixed
- **HYST VPN is back in Системный монитор and «Приоритеты подключений».**
  v1.6.5 removed Proxy0 from the global priority chain entirely — but
  `ip global` membership is what makes an interface exist for KeeneticOS
  management (dashboard, priorities, policy bindings). It is restored at
  priority 1200, BELOW the provider (700): the default policy remains
  provider-only, Proxy0 acts as standby (failover only when the ISP is
  down) and as the bind target for the VPN policy.
- **The tunnel no longer sticks OFF after a deploy.** The supervisor's
  web-switch adoption raced the deploy engine-restart window (Proxy0 is
  legitimately down while sing-box is alive) and could flip intent to
  down, after which autoup skipped raising. Deployments now stamp a
  deploy marker; the supervisor holds adoption for 3 minutes.

## [1.6.7] - 2026-11-11

Field vol.3: honor an OFF click that lands during a deploy.

### Fixed
- Toggling the tunnel OFF while a deploy was in flight no longer loses
  the click: autoup re-checks the Proxy0 admin state (running-config)
  right before raising — an operator OFF sets config `down` and holds
  (verified live), so autoup adopts intent=down and skips the raise.

## [1.6.8] - 2026-11-11

Field vol.3 correction — revert of the v1.6.7 autoup check.

### Fixed
- **Tunnels no longer stick OFF after a cold deploy.** The v1.6.7 autoup
  admin-state check was unsound: the running-config Proxy0 block mirrors
  the OPERATIONAL state (`down` while the engine warms up), so the check
  misread every cold deploy as an operator OFF and silenced the raise.
  Reverted to the straightforward raise; the deploy-window OFF-click gap
  (~60-90s during a deploy) is documented as accepted — OFF outside a
  deploy stays fully sticky.

## [1.6.9] - 2026-11-11

ROOT-CAUSE fix for the intermittent tunnel breakage reported all day
(ECONNRESET / connect timeouts through the VPN).

### Fixed
- **Tunnel endpoint pins were being poisoned.** The daemon resolved the
  tunnel front domain via plain UDP DNS; a prime ТСПУ target — poisoned
  answers returned bogus IPs that the daemon pinned as tunnel endpoints,
  sending traffic into a blackhole until the DNS answer flipped back.
  Endpoint resolution now goes over DNS-over-TCP (injection-proof), and
  the deploy script's DNS pin (77.88.8.8, anti-ТСПУ) is no longer removed
  by the pin reconciler.

## [1.7.0] - 2026-11-11

Sing-box runtime upgrade (owner directive: fresh version).

### Changed
- **Bundled sing-box 1.11.15 → 1.14.4** (fresh upstream). The generated
  config migrates to the 1.12+ format: typed DNS servers, explicit
  default domain resolver (the tunnel server is a domain), sniff moved
  from the inbound to a route action. install.sh checksum pins
  recomputed from the actual v1.14.4 tarballs.
- Validated: `sing-box check` PASS on the migrated template with real
  rulesets; field-verified on the router after deploy.

## [1.7.1] - 2026-11-11

Hotfix on top of the v1.7.0 upgrade.

### Fixed
- **The tunnel no longer sticks OFF after stack restarts.** The web-switch
  adoption (v1.6.5) misread the engine warm-up window (Proxy0 down while
  sing-box is freshly started — any deploy or stack restart) as an
  operator OFF, flipping intent and leaving the tunnel down. Adoption
  now requires the engine to have been alive for >90s.

## [1.7.2] - 2026-11-11

Field vol.4: the sing-box binary actually lands on Keenetic now.

### Fixed
- **The bundled sing-box is the MUSL STATIC build.** The previous payload
  shipped the glibc-dynamic binary, which KeeneticOS cannot load
  («not found») — and the router had silently kept a foreign Oct-23
  sing-box instead of kgate's own. Deploys now replace it for real.
- Payload binaries compressed with upx when available
  (sing-box 86MB → 27MB).
- The operator config migrates to the sing-box 1.12+ format on deploy
  (validated by the router-side `sing-box check` before the atomic swap).

## [1.8.0] - 2026-11-12

### Added
- **Declarative hotspot policies.** The new `policies` section of
  `kgate.yaml` declares segment (`Home: VPN`) and device
  (`mac: …, policy: NO-VPN`) bindings. `kgate apply` applies them
  idempotently after the ndm stage — it reads the live state
  (`show running-config`, the binding source of truth) and issues only the
  missing ndm verbs, then a single `system configuration save`; a converged
  state produces no writes at all. It also guarantees the VPN/NO-VPN policy
  objects exist (full ndm-commands.sh recipe as IaC fallback). Segment keys
  are ndm interface names exactly as running-config renders them
  (`policy Home VPN`) — descriptions are never resolved (kgate segment
  resolver bug 3de63d9e is bypassed). Logical policies map 1:1 to the router
  objects: `VPN` (web UI label «Туннель - весь трафик идет через VPN») and
  `NO-VPN` («Напрямую - …»).
- `kgate destroy` now respects declared policies: declared bindings are
  unbound (`no policy`) before policy deletion (ndm refuses to delete a
  policy while bindings remain), so destroy → re-apply restores the declared
  state from scratch.

## [1.8.1] - 2026-11-12

### Fixed

- **deploy/policy: реальные ndm-формы сегментных и host-unbind вербов**
  (таблица истинности 08.11, полевые пробы на живом Keenetic
  192.168.1.1). Старые вербы молча фейлились на реальном роутере при
  каждом деплое:
  - сегмент bind: `ip hotspot <SEG> policy <POL>` → рабочая форма
    `ip hotspot policy <SEG> <POL>` (старая = «no such command»
    [7405600]);
  - сегмент unbind (destroy): `ip hotspot <SEG> no policy` →
    `no ip hotspot policy <SEG>` (форма со значением = argument parse
    error [7405602]);
  - host unbind (`kgate policy set device none`, пре-existing с v1.5):
    `ip hotspot host <MAC> no policy` → `no ip hotspot host <MAC>
    policy`.
- **ANSI-безопасный парсинг**: вывод ndmc несёт `\x1b[K`-префиксы — оба
  парсера running-config слепы, план считал всё расходящимся и
  пере-применял вербы (лишние ndmc-записи + save на сошедшемся
  состоянии = износ flash). Escape-последовательности теперь strip'ятся
  перед парсингом (`policy.StripANSI`).
- **Вербальная проверка apply-цикла**: ndmc в tty возвращает rc=0 даже
  на invalid-вербах — отказ виден только текстом. Стадия apply теперь
  проверяет вывод каждого верба на `error[` / `system failed` /
  `no such command` и фейлует верб по вербальному признаку.
- examples/ndm-commands.sh: тот же мёртвый сегментный верб в
  migrate_legacy_policies исправлен; lab-ожидания и документация
  (admin/dev) переведены на истинные формы.

## [1.8.2] - 2026-11-12

### Fixed
- **deploy: PTY reads + convergent policy plan.** Field testing on the
  live router (2026-11-12) exposed three stacked read-path defects that
  made the declarative policies plan never converge (every apply
  re-issued all verbs and wrote flash):
  - `ndmc` without a tty clips its output - the tail of
    `show running-config` and the second `show ip policy` were lost,
    blinding the parsers. State reads now run over a PTY; process-start
    scripts deliberately stay PTY-free (a PTY session becomes the
    controlling terminal of the started daemons - closing ssh then
    SIGHUP-kills kgate/sing-box; caught live).
  - the split marker was printed before running-config while the splitter
    expects `rc; sep; pol` - the running-config side was always empty.
  - `show ip policy` renders the KeeneticOS 4.x table format
    (`policy, name = VPN, description = ...`) which the policy-existence
    check did not match, so creation recipes fired every time.
  Additionally the policy read now retries with backoff (ndmc can briefly
  return an EMPTY output with a nil ssh error right after the heavy ndm
  stage) and verb application checks ndmc's verbal error surface.
- A PTY regression that killed the daemon via SIGHUP on session close
  was caught and contained in the same slice: only reads get a PTY.

## [1.9.0] - 2026-11-12

### Added
- **Built-in web panel served by the daemon** at
  `https://<router>:8443/kgate` (enabled by setting `panel.password` in
  `kgate.yaml`; empty password keeps the panel off). Password login with
  per-IP rate limiting (5 fails/min), 12h session cookie
  (HttpOnly, SameSite=Lax), Origin checks on mutations. TLS reuses the
  existing daemon certificates; the listener lives in the same process —
  no extra services or children.
- **Panel features**: live status (engine, relay, Proxy0, exit IP),
  the VPN toggle delegating to the exact code path of the mTLS API,
  per-device access-policy switching (segments are shown read-only),
  and tailed kgate/sing-box logs with auto-refresh and download.
  Mobile-first dark UI in Russian, "Back to Applications" button
  (`panel.return_url`), PWA manifest + icon so the panel installs as a
  home-screen app on phones.
- `panel` config section (`password`, `port` = 8443,
  `return_url` = `http://192.168.1.1/`) with `KGATE_PANEL_*` env
  overrides; docs: docs/admin/panel.md.

## [1.9.1] - 2026-11-12

### Fixed
- **daemon: the web panel crashed the whole daemon at startup.**
  `http.Server.ServeTLS(nil, ...)` dereferenced a nil listener — the
  panel goroutine segfaulted right after the startup log line and the
  daemon died silently into the boot-log (caught live on the router).
  The listener is now created explicitly; a regression test drives a
  real HTTPS request through the self-signed panel path.

## [1.9.2] - 2026-11-12

### Added
- **Declarative DNS hosts (`dns.hosts`).** Static host records (fqdn → IPv4)
  declared in `kgate.yaml` are applied idempotently by the deployer right
  after the policies stage — a structural twin of the policies layer: the
  delta is computed in Go against the live running-config (`ip host` top-level
  lines parsed after ANSI stripping), only missing/divergent bind verbs are
  executed, followed by a single save. `kgate destroy` unbinds exactly the
  declared records (`no ip host <fqdn>`) before removing policies; the
  destroy plan reflects the new step. fqdn validation is ndm-safe
  (lowercase `[a-z0-9.-]`, at least one dot), addresses must be strict IPv4.
  See docs/admin/dns.md.

## [1.10.0] - 2026-11-16

### Added

- `kgate doctor` — самодиагностика на роутере (read-only): версия демона
  vs бинарник, egress-проба через socks (generate_204), TLS/SAN серта
  сервера из конфига sing-box, dry-прогон декларативных планов
  (policies, dns.hosts), логин-страница панели; FAIL-строки с подсказкой,
  exit 1 при проблемах. Все проверки — кодификация реальных инцидентов
  поля (16.11 устаревший демон, x509 12.11/16.11, ручной дрейф ndm).
- Версия работающего демона в `/api/v1/status`, панели (`версия демона`)
  и `kgate status`: единый источник — `internal/build.Version`, вшивается
  ldflags при сборке; при расхождении CLI печатает предупреждение
  «рестарт не активировал апгрейд; S99kgate restart» (инцидент 16.11:
  старый код крутился 4 дня после апгрейда бинарника).

### Fixed

- Имена сегментов в `/kgate/api/policies` и `kgate policy list segments`:
  парсер `show ip hotspot` принимал интерфейсный токен (Bridge0) за имя
  сегмента; теперь Name = реальное ndm-имя (Home — глагольный токен
  `policy Home VPN`), токен — в поле id, remark/description — источник
  имени (наблюдение TL 16.11).

## [1.9.4] - 2026-11-16

### Fixed
- **relay: the ndm UDP data path actually carries data now (kgate-004).**
  kgate-003 terminated a genuine SOCKS5 UDP ASSOCIATE upstream but assumed
  the ndm client would use RFC 1928 §7 framing on the BND socket. Live
  packet capture on the router (16.11, lo:1090) proved otherwise: cmd=5
  0.0.0.0:0 opens the client's UDP-over-TCP channel, and right after the
  BND reply the client streams length-prefixed datagrams INTO the control
  connection — `[data_len:2 BE][dst_ip:4][src_port:2 BE][dst_port:2 BE]
  [data]` (captured frames: NTP → :123, CoAP → :5683). kgate-003's silent
  monitor `io.Copy(io.Discard, conn)` ate every one of them; the client
  saw no answers and closed each association after 1-3s: 13 792/13 792
  dead associations on 16.11, LAN UDP down (TCP cmd=1 unaffected). The
  session is now dual-path: ndm TCP-framed datagrams are terminated
  locally, bridged into the same sing-box UDP endpoint as proper SOCKS
  frames, and replies are re-framed back into the control connection
  (mirrored header); RFC-framed datagrams to the BND socket keep working
  for RFC clients (cmd=3, KeeneticOS socks5-udp). kgate-003 semantics
  preserved: upstream is still a real UDP ASSOCIATE — zero
  `dial tcp 0.0.0.0:0` (signature-asserted in the lab). Per the ArchCom
  phase-S decision the association now also SURVIVES control-conn closure
  for a short grace window (`udpPeerGraceTimeout`, 15s) instead of dying
  instantly — RFC-shaped clients that close the TCP leg and keep sending
  UDP stay served, and idle/grace deadlines keep fd usage bounded.
  New tooling: `kgate udp-smoke` (circular datagram gate for the deployer:
  cmd=5 → DNS datagram → answer through the tunnel; non-zero rc = auto
  rollback) with `--rfc` for the second leg; lab matrix `make -C lab udp`
  runs the full UDP data-path suite against a REAL sing-box 1.14.4 (12
  rows incl. the red-green control-conn-close pair, dead-upstream rep=5,
  fd-hygiene after a 60-association burst, deterministic fuzz with no
  panics). Unit suite extended: ndm roundtrip, zero-len keepalive,
  oversized-frame desync hard-close, first-transport reply locking, fuzz
  survivor — `go test -race` green.

## [1.9.3] - 2026-11-15

### Fixed
- **relay: UDP ASSOCIATE terminated as a real SOCKS5 UDP session
  (kgate-003).** The tolerant relay translated EVERY request — including
  UDP ASSOCIATE (cmd=3, and the broken ndm client's cmd=5 with dst
  0.0.0.0:0) — into a TCP CONNECT towards sing-box mixed. sing-box then
  dialled `tcp 0.0.0.0:0` through the direct outbound and timed out after
  5s: 143 029 `open connection to 0.0.0.0:0 ... i/o timeout` errors in
  singbox.log over the kgate-001-dev deploy (staged 13.11 20:02, ~17/min)
  and dead UDP flows on the LAN. The relay now dispatches the UDP class
  (cmd=3 with any dst; cmd=5 with any-dst 0.0.0.0:0/"::":0) to a genuine
  RFC 1928 §7 session: upstream cmd=3 to sing-box (which opens its UDP
  endpoint instead of dialing), a client-facing UDP socket on the relay
  host, BND echoed as the address the client itself reached, and a
  transparent frame pump (RSV/FRAG/ATYP/DST headers pass through
  untouched; FRAG>0 dropped+logged). Demultiplex by datagram source: the
  first non-sing-box sender locks the session peer, strangers are
  dropped. Session ends on control-conn close (RFC: TCP holds the UDP
  state) or a 2-minute idle. TCP compatibility preserved: cmd=1 and the
  broken cmd=5 with a REAL target still go to CONNECT (tun2socks).
  Regression suite over a sing-box mock: cmd=3 and cmd=5/0.0.0.0:0 must
  reach upstream as cmd=3 (never CONNECT), UDP frame roundtrip client ⇄
  relay ⇄ sing-box byte-exact, FRAG dropped, cmd=5 with a real dst still
  CONNECTs.
- **`kgate policy set segment` failed on every real-router resolve
  (kgate-001).** KeeneticOS 4.x renders `show ip hotspot` as per-association
  blocks with an EMPTY `interface:` value and the segment identity on
  `id:`/`name:`/`description:` sub-lines (`id: Bridge0`, `name: Home`,
  `description: WLAN`). The parser took the empty value as the name, so every
  `Segment.Name` was `""` and every resolve died — by ndm name («сегмент не
  найден»), by description (resolved to an empty name, rejected by the bind
  token guard). The known bug 3de63d9e (declarative policies bypassed the
  resolver since 1.8.0) is fixed at the root: segment identity is parsed from
  the sub-lines (ndm name = verb token; bridge id and description are resolve
  aliases), associations dedup per segment, association `policy:`/`active:`
  lines attach to their host, and the daemon overlays segment bindings from
  running-config (`policy <seg> <VPN|NO-VPN>`) exactly as it already did for
  hosts — the set-segment idempotence check now sees real bindings. A failed
  resolve is loud: it names the searched target and lists what ndm actually
  showed. Regression fixtures pin the captured live render.
- **daemon: ndmc reads now run over a local PTY (kgate-002).** The daemon
  called `/bin/ndmc` through `sh` + pipes, so it inherited the non-tty clip
  documented in 1.8.2 for the deploy path: as the running-config grows, the
  tail of `show running-config` — where the `ip hotspot` bindings live —
  is lost, blinding the policy overlay (the daemon half of the kgate-001
  report). Every ndmc call from the daemon now runs under a fresh local
  PTY (creack/pty, 200x500 dumb profile, same as deploy), with ANSI/CR
  stripped before return. SIGHUP containment: the child is a short-lived
  ndmc show/config verb, waited for BEFORE the master closes; no ndm
  call site starts processes (sing-box is spawned by the proc manager on
  plain pipes). Failure surface is unchanged (`ERR(...)` prefix contracts
  ndmExecFailed/ndmcFailed), and a hung ndmc now fails loud at a 30s cap
  instead of stalling the supervisor forever — the master closes first
  (kernel hangup), SIGKILL reaping after a grace. The master is read in
  O_NONBLOCK via raw syscalls: `/dev/ptmx` does not reach the runtime
  poller (probe 2026-11-14: SetReadDeadline is accepted and ignored,
  Close does not interrupt a blocked read). New read-only diagnostic
  `kgate ndm "<verb>"` exercises exactly the daemon's reading path —
  `kgate ndm "show running-config" | wc -c` is the live clip probe.
  Golden fixture: a 30.8 KB PTY-rendered running-config (CRLF + erase-to-EOL,
  shapes from the field captures) pinned as testdata — 201 hotspot
  bindings, tail markers included, must parse whole (kgate-001 regression).

## [1.10.1] - 2026-11-16

### Fixed
- **doctor: работает на самом роутере из коробки.** Проверка версии демона
  требовала клиентские mTLS-сертификаты, которых на роутере нет by
  construction (CA-ключ живёт на control-node) — doctor падал с
  «CA не найден» до любых проверок. Теперь версия демона берётся через
  панель (логин паролем из конфига → /kgate/api/status, поле version
  с 1.10.0); control-node путь через mTLS не изменился.

## [1.10.2] - 2026-11-16

### Fixed
- **doctor: httpc() fatal on missing local certs bypassed the panel
  fallback** — the pre-check now returns an error instead of exiting,
  doctor works end-to-end on the router.

## [1.10.3] - 2026-11-16

### Fixed
- **config: router render path in the default resolution** — commands
  without -c on the router now read /opt/etc/kgate/kgate.yaml instead
  of a missing ~/.kgate (doctor/status reported wrong live state).

## [1.5.0] - 2026-11-09

### Added
- policies: `kgate policy` — per-device/segment policy management (list,
  devices, segments, set device/segment, all-vpn, all-direct). Deploy now
  creates exactly TWO policies — VPN (tunnel) and NO-VPN (direct) — with an
  honest default: the unbound device rides the base connection (ISP);
  Proxy0 priority raised to 1200 and the stale `0.0.0.0/0 Proxy0` static
  route is un-routed on every deploy (the web 'Приоритеты доступов' page
  re-checks both connections otherwise).
- openwrt (beta): ndmc-shim verb translation (uci/ip/nft), procd init,
  hotplug pin-reapply, `install.sh --platform=openwrt`, platform files in
  release archives; OpenWrt lab (podman) — shim verb matrix 19 PASS,
  migration matrix 21/21, install smoke PASS. Field E2E pending hardware.
- deploy migrates legacy policies (VPN-TV/VPN-Laptops-Phones/DIRECT-NOVPN)
  to NO-VPN bindings and removes the objects.

### Added
- policy-v2: честный дефолт = провайдер, политики VPN/NO-VPN и команда
  `kgate policy`. Деплой создаёт РОВНО ДВЕ политики — VPN (permit Proxy0,
  запрет ISP) и NO-VPN (permit ISP, запрет Proxy0) — и ставит Proxy0
  `ip global 1200`: дефолтный маршрут дома = ISP, устройство БЕЗ привязки
  ходит НАПРЯМУЮ (fail-safe дом), туннель включается только явной привязкой
  (`kgate policy set device <MAC> VPN` / `all-vpn`). CLI: `kgate policy
  list|devices|segments|set device|set segment|all-vpn|all-direct` через
  mTLS API демона (`/api/v1/policy/{list,segments,set-device,set-segment,
  all-vpn,all-direct}`); таблица привязок живая (`show ip hotspot`), пустая
  политика = дефолт. IaC-гарантия честного дефолта: застоявшийся статический
  `ip route 0.0.0.0/0 Proxy0` сносится и ndm-commands.sh, и стадией ndm
  (веб «Приоритеты доступов» возвращает его при каждом save) + финальный
  assert. Back-compat: legacy-эскейпы v1 (VPN-TV, VPN-Laptops-Phones,
  DIRECT-NOVPN) мигрируются деплоем — привязки (host и segment, включая
  offline-устройства и двухсловный ключ `access point:`) ре-указываются на
  NO-VPN, объекты удаляются, итог печатается; второй прогон — no-op.
  destroy чистит обе эпохи политик. Новый пакет internal/policy: разбор
  `show ip hotspot`/`show ip policy` + генераторы ndm-вербов (юнит-тесты на
  fixture'ах: пустая политика, отсутствующий hostname, offline-хост,
  мульти-хост). OpenWrt-лаба (podman, lab/): verb-покрытие шима с LAB-деградацией
  (rootless без NET_ADMIN — честные state-маркеры), миграционная матрица
  (реальный ndm-commands.sh под busybox sh с mock-ndmc), install.sh smoke из
  локального релиза (новый оффлайн-режим KGATE_RELEASE_BASE=<каталог>);
  policy-вербы шима отвечают явной Phase-2 заглушкой. Docs: operations.md
  (переписан per-device раздел), segments-and-policies.md (модель v2),
  api/endpoints-policy.md, day-to-day.md, glossary, man-страница.
- openwrt: platform support, Phase 1 (beta) — the Go daemon/deployer are
  unchanged; a POSIX-sh ndm-shim (platform/openwrt/ndmc-shim, installed as
  /usr/bin/ndmc + /bin/ndmc) translates the daemon's ndm verbs to uci/ip/nft:
  Proxy0 up/down = the `inet kgate` nft table (state marker, no redirect rules
  — traffic path is Phase 2), route pins = verified kernel /32 routes + netifd
  static routes (survive reboot and WAN reconnect, hotplug reapply on ifup),
  show running-config renders the ndm tokens so the destroy cleanliness grep
  works unchanged. procd init (/etc/init.d/kgate), WAN hotplug hook,
  install.sh --platform=openwrt (auto-routes on /etc/openwrt_release; no
  opkg/Entware dependency — prereqs checked and reported, dropbear
  authorized_keys, /opt compat symlinks for the daemon's hardcoded paths),
  release archives now carry platform/openwrt/* + the sing-box skeleton.
  Docs: README platforms section, install.md OpenWrt branch,
  requirements.md OpenWrt rows, operations.md platform boundaries.
  Field-untested — E2E on real hardware pending (see install.md for the
  honest Phase-1 scope: daemon/pins/self-heal/state, no LAN redirect yet).

## [1.4.6] - 2026-11-08

### Fixed
- stability: the flap self-heal intent moved to an operator intent file
  (/opt/etc/kgate/intent) — the sc view mirrors live state and cannot
  distinguish 'owner off' from 'flap'. kgate toggle on/off writes the file;
  the daemon re-raises a dropped tunnel unless it says down. The web
  dashboard switch can no longer take the tunnel down (clicks are overridden
  within one tick) — the off-switch is `kgate toggle off`.
- deploy: the ndm stage records intent=up after raising the tunnel.

## [1.4.5] - 2026-11-08

### Fixed
- deploy services: status poll (up to 20s) instead of a fixed 4s sleep — a
  fresh engine initializes longer, and the fixed wait raced it into a false
  FAIL (caught in the field on v1.4.4 immediately after deploy).

## [1.4.4] - 2026-11-07

### Fixed
- stability: the 06.11 flap class is closed — daemon flapSelfHeal re-raises
  Proxy0 when the SAVED intent is up (a deliberate off via web click or
  `kgate toggle off` persists intent=down and is respected); destroy asserts
  the processes actually died (SIGKILL escalation, loud failure on a silent
  survivor); deploy services force a fresh engine (a surviving old sing-box
  can no longer serve replaced configs; adoption removed). See
  task kgate-1.4.4-stability.

## [1.4.3] - 2026-11-06

## [1.4.2] - 2026-11-06

### Added
- ssh: self-managed keypair — kgate generates its own ed25519 pair
  (`~/.kgate/id_ed25519`, new default for `ssh_key`) and installs the
  public key on the router with a one-time password (env
  `KGATE_SSH_PASSWORD` or interactive prompt); append-only, existing
  keys preserved. Bootstrap chain: password on the main port →
  firmware ssh+SFTP (port 22, KeeneticOS admin user, default `temp`)
  for the case when the Entware keys file is clobbered/missing.

### Added
- subscriptions: `kgate subscribe add|update|remove|status` — provider
  subscriptions (base64 URI lists with vless incl. Reality/flow,
  hysteria2, trojan, shadowsocks — or a ready sing-box JSON) are parsed
  into sing-box outbounds, wrapped with a selector, and applied to the
  router while kgate's own inbounds and RU-split routing stay intact.
  The deploy files-stage no longer overwrites a subscription-managed
  config. URI-list parser is unit-tested (reality/flow/obfs/ss variants).

### Known limitations
- KeeneticOS dashboard switch quirk RESOLVED for ≥ 1.4.3 (deploy/destroy now
  run `system configuration save` — the config-view up-node materializes).
  ⚠️ Clicking the switch on a live tunnel is NOT a no-op: it writes a `down`
  intent and SAVES it to flash (observed: a click took the tunnel down for 33
  minutes with no auto-recovery). Use `kgate toggle off` / `kgate destroy`.
  Full investigation: docs/admin/operations.md.

### Fixed
- daemon: route-pin removals are PROVENANCE-SCOPED (wave-2/3/4 cascade): a
  pin is held only while its owner is in-config but DNS-unhealthy (resolve
  error or AAAA-only); pins of owners that left the config flush even when
  other hosts' DNS is down; healthy-owner stale pins flush on DDNS flips.
  destroy sweeps daemon-era /32 ISP pins before the startup-config save, so
  stale subscription routes no longer fossilize; the cleanliness gate counts
  leftover pins.
- deploy: PushConfig validates on-router (sing-box check) and swaps
  atomically with a backup; swap echo no longer masks mv failure; the check
  uses the full /opt/sbin path; ndmc failure detection covers exec-level
  ERR( prefix.

## [1.4.2] - 2026-11-06

### Fixed
- deploy: the files stage never clobbers `/opt/etc/ssh/authorized_keys`
  anymore — release payloads carry a sanitized placeholder key, and the
  unconditional copy locked the operator out of the Entware sshd
  (caught live by the manual-based E2E on v1.4.1).
- install.sh: release archives were renamed to
  `kgate_<ver>_linux_<arch>.tar.gz` (underscores) in v1.4.0, but the
  installer kept grepping the legacy hyphen form — the primary-path
  install found no asset.
- update.go: response bodies closed per-iteration; request error checked.

## [1.4.1] - 2026-11-05

### Added
- release binaries carry the sanitized stack (examples/etc placeholders
  + rulesets + binaries) via `make payload-release` + goreleaser build
  tag: `kgate deploy` from an installed release installs the stack out
  of the box — real credentials never enter release builds by
  construction (the v1.3.1 lesson, verified by payload marker check).

### Fixed
- man page version string synced to the release.

## [1.4.0] - 2026-11-05

Deployment lifecycle and console UX release: destroy cleans up
completely (no ndm rudiments), every step reports itself to the console,
and the requirements/compatibility story is documented.

### Added
- destroy: full ndm cleanup — the Proxy0 interface and the scenario
  policies (VPN-TV, VPN-Laptops-Phones, DIRECT-NOVPN) are deleted
  outright, plus a final cleanliness step that counts kgate traces in
  the running-config (expected 0; leftovers fail the command with exit
  1). Verified against a live router (syntax probed on a throwaway
  Proxy9 object first).
- console UX: every deploy/destroy step prints a colored mark (green ✓
  / red ✗; [OK]/[FAIL] outside terminals or with NO_COLOR) with
  duration; successful script output is shown indented too, and failed
  output is indented under the red mark.
- docs: requirements & compatibility page (devices, OS versions,
  storage, tunnel protocols, what kgate deliberately does not do) + a
  mandatory fit-check block in the README.

### Changed
- examples/S99kgate gains a restart case (for manual restarts; deploy
  and self-update deliberately keep stop+start so they work with any
  deployed S99 generation).
- deploy's ndm stage no longer masks script failures with a fallback
  echo; failed steps reach the failure counter and the exit code.
- ssh upload recovers from a stale connection once (before the first
  byte); failures after the transfer started stay loud.

### Fixed
- deploy: `--only services` against a router deployed by an older kgate
  no longer silently no-ops (stop+start works with any S99 generation).
- destroy: failures now gate the exit code (asymmetric with deploy —
  fixed); dry-run prints the plan.
- deploy: leftover ca-bundle install dropped from the files stage
  (follow-up to the v1.2.0 dependency slimming).

## [1.3.2] - 2026-11-05

Security-hardening release: the deploy payload can never leak into the
repository or release artifacts again, and deploying from a payload-less
build refuses loudly.

### Fixed
- **Incident:** the v1.3.1 release artifacts (and a git blob reachable
  from the v1.3.1 tag) briefly contained a real deploy payload with
  live sing-box credentials — `make payload` output was swept into a
  commit by `git add -A` right after the path stopped being gitignored
  (v1.2.0 committed the embed placeholder at the same path). The
  release was retracted within minutes, the history was rewritten
  (git filter-repo replaced the payload blob with the 45-byte stub in
  every tree) and the affected credentials should be rotated.
  - the real payload path `internal/deploy/payload.tgz` is gitignored
    again; the committed embed stub now lives at
    `internal/deploy/payload.embed.tgz` and is copied into place by
    `make ensure-empty` (verify/lint/test depend on it).
  - `kgate deploy` refuses loudly (before touching the router) when the
    embedded payload is the stub: release binaries are built from clean
    checkouts and never carry a stack — local deploys run `make payload`
    first.

## [1.3.0] - 2026-11-05

Deployment lifecycle and library-native transport release: the deployer
speaks ssh itself (no ssh binary needed on the workstation), the stack
can be removed with a single confirmed command, and the tool ships its
own man page.

### Added
- CLI: `kgate destroy` — the inverse of `deploy`: stops S99kgate,
  removes the stack files (running `opkg remove kgate` first when the
  package was installed), and cleans the ndm pins (Proxy0, route-pins,
  static name-server). Requires an interactive confirmation; `--yes`
  skips it for scripts, `--dry-run` prints the plan. Alias: `undeploy`.
- CLI: `kgate man` — the embedded kgate(1) man page (roff), rendered
  through man(1) in a terminal; the release archive now carries
  `kgate.1` and the installer places it into `~/.local/share/man/man1`.

### Changed
- deploy: the ssh transport is implemented in Go (golang.org/x/crypto/ssh)
  instead of shelling out to the ssh(1) binary — a workstation without
  OpenSSH works too. Key auth from `ssh_key`; host keys are verified
  TOFU-style (accept-new) against `~/.ssh/known_hosts`, a changed key
  fails loud. The router-side `openssh-server` dependency is unchanged
  (it is the sshd the deployer connects to).
- docs: uninstall.md documents `kgate destroy` as the primary path;
  bare-ssh removal moved to alternatives-uninstall.md.

### Fixed
- CHANGELOG 1.1.1: dropped the stale `kgate-feed` repository mention
  (the repo is retired).

## [1.2.0] - 2026-11-05

Onboarding and slimming release: the primary install path is now three
commands on a laptop (CLI → `config create` → `deploy`), the binary
can update itself from GitHub Releases, and the package drops the curl
and ca-bundle dependencies.

### Added
- CLI: `kgate config create` — seeds `~/.kgate/kgate.yaml` from the
  embedded template, opens `$VISUAL`/`$EDITOR`, warns on leftover
  placeholders, prints the path; `config view|path|edit` round it out.
  The default config path is `~/.kgate/kgate.yaml` (or `$KGATE_CONFIG`);
  `./kgate.yaml` keeps working when present.
- CLI: `kgate deploy` — the primary deploy verb (`apply` kept as an
  alias); same idempotent stages, `--only`, `--dry-run`.
- CLI: `kgate update` — self-update via the GitHub Releases API over
  pure net/http (no curl): version compare, platform archive download,
  sha256 verified against `checksums-sha256.txt`, atomic tmp+rename
  replacement; on the router it also restarts `S99kgate` (tunnel
  returns automatically in ~30-60 s).
- ipk ships a CA pool at `/opt/etc/kgate/ca-bundle.crt` — a TLS fallback
  for firmware builds without `/etc/ssl/certs`; the daemon exports
  `SSL_CERT_FILE` for sing-box only when the system store is missing.

### Changed
- ipk `Depends` slimmed to `iptables, openssh-server`: curl is unused
  (the verify socks-test is pure Go now) and the system CA store or the
  shipped bundle replaces ca-bundle.
- Binaries are built with `-s -w`: arm64 ~14.3 MB → ~10 MB, ipk
  ~19 MB → ~15 MB.
- iptables dependency audited and kept: on KeeneticOS 5.x (5.01.C) the
  ndm DNS-redirect chains are empty and unmanaged via CLI, so the
  SBREDIRECT DNS-DNAT remains the only client-DNS interception (needed
  against provider DNS poisoning).
- Docs restructured to a primary-vs-alternatives pattern:
  `install.md` now documents only the recommended laptop path, opkg
  feed and manual installs moved to `alternatives-install.md`; the same
  split for uninstall (`alternatives-uninstall.md`).

### Fixed
- build: the empty payload placeholder is committed so `go build`
  (verify/lint gates) works on a fresh checkout — `//go:embed` no
  longer breaks CI from a clean clone.
- removed the dead `S99Script` const from the deployer (the single
  source of truth is `examples/S99kgate`).

## [1.1.2] - 2026-11-05

Repository consolidation and install-hardening release: the project
repository goes public with the feed merged in, the ipk no longer
clobbers live configs, and the daemon fails loud on un-edited template
configs.

### Fixed
- ipk: tar members are built with `--format=ustar` — Entware `opkg`
  aborted with heap corruption ("free(): invalid next size") on
  GNU-format tars; installation now completes cleanly (verified on
  Netcraze Ultra).
- ipk: the package no longer ships live configs as conffiles. Templates
  are installed as `*.example` and `postinst` seeds real configs only
  if missing, so remove/reinstall can no longer destroy edited configs
  (the root cause of a dead-tunnel incident where Proxy0 was up but
  sing-box pointed at `HY2_PASSWORD` placeholders).
- ipk: init script and ndm script are required and verified non-empty
  at build time (a legacy empty `deploy/S99kgate` placeholder could
  ship a broken package silently).
- daemon: fails loud at startup when the sing-box config still contains
  template placeholders (`HY2_PASSWORD`, `hy2.example.com`) — the stack
  previously looked healthy (Proxy0 up) while the tunnel was unusable.

### Changed
- ipk is self-sufficient: ships the pinned sing-box engine, the ndm
  config script and the RU-split rulesets (previous feed artifact
  carried the kgate binary only).
- The opkg feed is served from this repository's gh-pages branch.
- Vendored rulesets under `examples/etc/sing-box/rulesets/` so clean
  checkouts (release pipeline) build complete packages.

## [1.1.1] - 2026-11-04

Feed and packaging release: an opkg package feed for `opkg`-native
installs, a hardened ipk build, fully static release binaries, and a
documentation expansion (glossary, per-section navigation, dedicated
feed and API pages).

### Added
- opkg feed builder (`scripts/build-feed.sh`): generates an
  Entware-compatible feed (`Packages`, `Packages.gz`, `.ipk`) from
  `dist/`, enabling `opkg install kgate` from any HTTP host.
- `KGATE_*` environment variable overrides: configuration values can
  be set or replaced via environment variables that take precedence
  over `kgate.yaml` (documented in `docs/admin/configuration.md`).
- Documentation: glossary (`docs/glossary.md`), an admin guide for the
  opkg feed (`docs/admin/opkg-feed.md`), and dedicated mTLS API
  endpoint references (`docs/api/endpoints-*.md`); all pages restyled
  with per-section navigation.

### Fixed
- ipk packaging: `data.tar.gz` is written where `ar` expects it and an
  empty rulesets directory no longer breaks the build — the package
  is now reliably installable.
- Release binaries are built with `CGO_ENABLED=0`, so both the amd64
  and arm64 builds are fully static ELF executables.
- Deploy hardening: stages continue on error and report failures at
  the end, payload root paths corrected, `KGATE_SERVER_IP` passed to
  the ndm-commands stage, `Proxy0` created if absent, `S99kgate` and
  `ndm-commands.sh` shipped in the payload, and the ndm route-pin
  parameterized via the server IP (sanitized example no longer
  carries a placeholder).
- Default SSH key for the managed router changed to `kgate-ed25519`
  (agent-independent).

## [1.1.0] - 2026-11-04

Documentation and onboarding release: a topic docs tree, a one-line
installer, and English-language source comments.

### Added
- One-line installer (`scripts/install.sh`): downloads the latest CLI
  binary (amd64/arm64) from GitHub Releases via `curl | sh`, honors
  `GITHUB_TOKEN` for the private repository, and drops a starter
  `kgate.yaml` into `~/.kgate`.

### Changed
- Documentation restructured from three monolithic pages (`ADMIN`,
  `USER`, `API`) into a topic tree: `docs/architecture/`, `docs/admin/`,
  `docs/user/`, `docs/api/` — 16 pages, including the RU-exit
  anonymization mechanics (clash_mode rules) and the release/signing
  procedure.
- Source comments translated to English across `internal/` and `main.go`.

## [1.0.0] - 2026-11-04

First stable release: one utility that supervises the whole home VPN stack
on Netcraze / Keenetic routers — deploy, run, control.

### Added
- Router-side supervisor daemon (`kgate serve`): runs sing-box 1.11.15,
  keeps DNS rules applied, auto-raises the ndm Proxy0 tunnel, and bridges
  local traffic into the proxy via a tolerant socks relay (tun2socks).
- mTLS control API (default `:9443`) with an ECDSA P-256 PKI generated at
  deploy time (10-year certificates); CLI commands `status`, `toggle`,
  `ruexit`, `reboot` are thin wrappers over the API.
- `kgate apply` — zero-to-working deployer over SSH: installs the Entware
  package on the router, generates the PKI, pushes configs, starts the
  S99 init script.
- Entware `.ipk` packaging (`aarch64-3.10`): kgate binary, S99 init
  script, `kgate.yaml` and sing-box config templates, routing rule-sets.
- Release pipeline: static Linux binaries (arm64 for the router, amd64
  for the operator's laptop), signed with SHA256SUMS + cosign + GPG.

[Unreleased]: https://github.com/Korrnals/kgate/compare/v1.15.0...HEAD
[1.15.0]: https://github.com/Korrnals/kgate/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/Korrnals/kgate/compare/v1.13.1...v1.14.0
[1.13.0]: https://github.com/Korrnals/kgate/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/Korrnals/kgate/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/Korrnals/kgate/compare/v1.10.3...v1.11.0
[1.1.0]: https://github.com/Korrnals/kgate/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Korrnals/kgate/releases/tag/v1.0.0
