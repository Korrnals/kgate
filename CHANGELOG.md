## [Unreleased]

### Added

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

[Unreleased]: https://github.com/Korrnals/kgate/compare/v1.19.4...HEAD
[1.19.4]: https://github.com/Korrnals/kgate/compare/v1.19.3...v1.19.4
[1.19.3]: https://github.com/Korrnals/kgate/compare/v1.19.2...v1.19.3
[1.19.2]: https://github.com/Korrnals/kgate/compare/v1.19.1...v1.19.2
[1.19.1]: https://github.com/Korrnals/kgate/compare/v1.19.0...v1.19.1
[1.19.0]: https://github.com/Korrnals/kgate/compare/v1.18.11...v1.19.0
[1.18.11]: https://github.com/Korrnals/kgate/compare/v1.18.10...v1.18.11
[1.18.10]: https://github.com/Korrnals/kgate/compare/v1.18.9...v1.18.10
[1.18.9]: https://github.com/Korrnals/kgate/compare/v1.18.8...v1.18.9
[1.18.8]: https://github.com/Korrnals/kgate/compare/v1.18.6...v1.18.8
[1.18.6]: https://github.com/Korrnals/kgate/compare/v1.18.5...v1.18.6
[1.15.0]: https://github.com/Korrnals/kgate/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/Korrnals/kgate/compare/v1.13.1...v1.14.0
[1.13.0]: https://github.com/Korrnals/kgate/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/Korrnals/kgate/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/Korrnals/kgate/compare/v1.10.3...v1.11.0
[1.1.0]: https://github.com/Korrnals/kgate/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Korrnals/kgate/releases/tag/v1.0.0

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
- **`kgate setup` — ревизия ADR-0004: учётка kgate born-locked + выделенный
  канал :2222 (C1b; ревизия архкома под доктрину владельца, утверждена
  владельцем 26.12 — фазировка A + порт 2222)** — на роутер-пути после
  bootstrap root-ключа setup создаёт учётку `kgate` прямой append-only
  записью в `/opt/etc/passwd`: поле пароля `!` — ЗАПЕРТО ПРИ СОЗДАНИИ,
  пароля не существует никогда (окна disable-after нет by construction;
  busybox adduser сознательно не используется), UID/GID авто-выдел,
  группа в `/opt/etc/group`, home `/opt/home/kgate` 0700; расщепление
  владения: учётке — только спул/логи (kgate-читаемые каталоги), конфиги/
  ключи root-owned 0600. Канал учётки — выделенный openssh-server инстанс
  :2222 (opkg install — прецедент deploy-стадии): отдельный конфиг
  `PasswordAuthentication no` + `KbdInteractiveAuthentication no` +
  `PermitRootLogin no` + `AllowUsers kgate` + свой
  `AuthorizedKeysFile /opt/etc/kgate/kgate_authorized_keys` +
  `Subsystem sftp internal-sftp` + ListenAddress = LAN-адрес (br0),
  init-скрипт автостарта; двойное запирание = конфиг-запрет + запертое
  поле. Ключ клиента кладётся в root-owned `kgate_authorized_keys` (бэкап
  непустого прошлого содержимого перед записью, idемпотентно по точной
  строке), key-auth на :2222 верифицируется свежим dial ДО любых
  дальнейших мутаций; после каждой мутирующей фазы — четырёхпунктный
  страж: ключ kgate работает / пароль kgate отвергается (born-locked
  проверяем открыто) / владельческий root-канал :222 жив / firmware :22
  отвечает. У9: эмпирическая проба passwd-мира в setup (учётка ровно в
  /opt/etc/passwd, отсутствует в firmware /etc/passwd, живые пробы ключа
  и пароля) + doctor-ассерт тройки «учётка есть, пароль заперт, ключ на
  месте» с одним passwd-миром (дрейф → подсказка recovery). Recovery:
  повторный setup восстанавливает ТОЛЬКО kgate-скоп файлы (бэкап перед
  записью + verify свежим dial), владельческие authorized_keys и
  firmware-строки не читаются и не перезаписываются никогда. Спутник:
  `status`/`deploy` без конфига печатают единый громкий указатель
  «запустите `kgate setup`» вместо Connection refused. Попутный фикс:
  `sshRunner.exec` — раздельные буферы stdout/stderr (общий bytes.Buffer
  для обоих потоков = data race двух copy-горутин x/crypto/ssh, вывод
  мог теряться). Вне среза: `--rotate` (нога C2), API-deploy ре-хост
  (v1.x).
- **`kgate setup --rotate` — ротация ключа учётки :2222 (C2; recovery-класс
  по утверждённой модели владельца «ключ — единственный вход»: управляемый
  ответ на «украденный ключ»)** — генерирует принудительно НОВУЮ пару ключа
  учётки (выделенный файл рядом с клиентским ключом, суффикс `-kgate`; ключ
  root-канала не заменяется — владельческий authorized_keys продолжает
  принимать его, root-канал жив), включает verify-окно: бэкап непустого
  прошлого `kgate_authorized_keys` в `.bak`, live = прежнее содержимое +
  новая строка (оба ключа валидны — переключение без окна недоступности),
  verify свежим dial :2222 с НОВЫМ ключом ДО удаления старого, затем
  атомарная замена файла одной маркерной строкой (старый ключ уходит вместе
  с заменой файла — не append; локальная запись новой пары — только после
  успешного verify). Запись требует root-сессии: админ-пароль один раз
  (Д3: /dev/tty no-echo / --password-stdin / env repair-only; нигде не
  хранится) через root-канал :222 (пароль-аут dropbear — канал
  самовосстановления/ротации, его держит страж C1b) прежде firmware SFTP
  :22 (порядок «whichever жив»: :222 → :22, каждый транспорт доказывает
  себя реальной пробой). Never-clobber: пустая/безмаркерная запись
  запрещена на клиенте и на роутере (скрипт-side sanity `.new` до mv),
  отказ громко с restore-подсказкой из `.bak`; провал verify →
  автоматический restore из `.bak` (прежний ключ вновь единственный).
  Гарантии: владельческие authorized_keys (root, firmware) и passwd-миры
  не читаются и не пишутся (тест байт-в-байт), пароль-аут админских
  каналов не трогается, страж 4 пунктов C1b после замены (провал п.3
  «root-канал жив», бывший мёртвым ещё до ротации, — канонический
  recovery-сценарий — докладывается громко как pre-existing, не валия
  операцию); громкий лог «ротация ключа учётки: старый …отпечаток → новый
  …отпечаток» (SHA256-отпечатки, материалы ключей не печатаются). Recovery
  (повторный `kgate setup`) после ротации переустанавливает ВЫДЕЛЕННЫЙ
  ключ учётки (идемпотентно по факту файла), не откатывая ротацию.
- **`kgate purge` — ПОЛНОЕ удаление всех следов kgate с роутера (C7;
  destroy-класс, обязательный функционал перед финальным релизом)** —
  печатает ПОЛНЫЙ план (каждый путь/объект/вердикт из единого
  инвентарного реестра с источниками-установщиками file:line) →
  интерактивное typed-подтверждение (прецедент destroy/rollback; без TTY
  — только `--yes`, флаг работает в скриптах — гейт пропускается;
  `--dry-run` показывает план, роутер не
  контактируется). Порядок: стоп стека (verified dead; kill только по
  kgate-cmdline — чужие движки владельца не задеваются) → kernel-остатки
  демона (iptables KILLSWITCH4/6, KGEXITNAT, SBREDIRECT и OUTPUT REDIRECT
  dport-53 по --to-ports листенера из ОБЪЕДИНЕНИЯ роутерного yaml и
  локального конфига; отбор правила по ТОЧНОЙ границе токена
  --to-ports/--dport — чужие редиректы (в т.ч. --to-ports 53990 /
  --dport 5300) не матчатся подстрокой и не трогаются; счётчик остатков —
  единый билдер для probe свипа и kernel-фазы; ip
  rules pref 96/97/7850/7900/8000; таблицы 5401-5404; tun utkg) — стоп
  стека чистит их штатно, остатки crash/kill -9 эпохи снимаются явными
  идемпотентными вербами (OUTPUT — по полной спецификации правила,
  каждое слово в sh-кавычках: shell передаёт xtables слова spec, а не
  слитый аргумент одним argv) с
  re-probe verify → ndm-ревербы (каждый с
  verify): маршруты — ТОЛЬКО из data-driven множества kgate (server_ip +
  Resolved подписки + 77.88.8.8; blanket /32-свип destroy'а запрещён —
  NVRAM-статики владельца не трогаются), политики VPN/NO-VPN + legacy
  после снятия привязок (декларация ∪ baseline), интерфейс Proxy0,
  декларированные dns-записи/апстримы, структурный свип мостов dns-in
  :5354 → верификация ревербов (счётчики остатков + атрибуция диффа
  running-config; проглоченные источники множеств = громкие advisory) и
  system configuration save ТОЛЬКО при чистом диффе — и при чистой
  ndm-верификации тоже (недочищенные остатки = skip-save с громкой строкой
  последствий связности: без save ndm воскресит при ребуте
  политики/привязки/Proxy0 поверх снесённых файлов; ребут восстановит
  NVRAM; состояние до ревербов персистится снапшотом
  в /tmp ДО фазы ndm с уникальным heredoc-разделителем — восстановимо при
  обрыве) → остановка инстанса
  :2222 (verified: не слушает; netstat-гвард — отсутствие netstat =
  громкий отказ, не «чисто»; kill по pidfile с cmdline-проверкой против
  PID-reuse) → критерий openssh-server (fail-closed на нечитаемом ps;
  чужой ssh-демон жив — пакет
  ОСТАЁТСЯ; установщики только kgate — opkg remove с явными маркерами
  провала и success только по маркеру в выводе; iptables остаётся
  всегда — общий зависимость Entware) → бэкап-тар
  `/tmp/kgate-purge-backup-<ts>.tar.gz` ДО ЛЮБЫХ удалений (0600,
  integrity-проверка `tar -tzf`, чистка частичного файла; конфиги/
  стейты/логи/учётный мир; провал бэкапа = отмена удалений fail-loud) →
  удаление учётки (строки passwd/group с md5-инвариантом «ушла ровно
  kgate-строка», атомарная замена mv — не truncate-окно lockout'а;
  транзит .purge чистится на всех выходах и виден свипу, home, spool) →
  opkg remove kgate, если стек ставился ipk-пакетом (паритет destroy;
  метаданные /opt/lib/opkg/info/kgate.* видит свип; провал — fail-loud)
  → удаление файлов инвентаря → финальный
  свип: каждый элемент инвентаря = отсутствует, do-not-touch = цел
  (sha256 владельческих authorized_keys байт-инвариант — УДАЛЕНИЕ тоже
  нарушение; tcp-пробы :22/
  :222; атрибуция диффа running-config — все исчезнувшие строки
  kgate-атрибутуемы: политики/пины/dns/hotspot-привязки по
  data-driven множествам/апстримы udp+dot/doh; иначе fail-loud) + отчёт
  «удалено / сохранено / НЕ
  тронуто (владельческое)». Идемпотентность: чистый роутер = «уже чисто»
  без подтверждения (probe-шорткат видит и ndm-хвосты ПОЛНЫМ набором
  классов ndm-верификации: Proxy0/политики/пины/мосты + декларированные
  ip host/name-server/tls-апстримы — «файлы снесены вручную, ndm жив» =
  прогон идёт), повторный
  прогон без мутаций. OpenWrt = честный отказ до мутаций; параллельные
  прогоны блокируются lease-локом (stale-лок снимается по мёртвому pid);
  lease межкомандный: deploy и destroy при живом lease purge отказываются
  стартовать (две пары рук на одни файлы/ndm/passwd недопустимы;
  недоказуемое состояние лока recovery-инструменты не кирпичит).
  НЕ трогается: firmware ssh :22, dropbear :222 пароль-аут и
  владельческие authorized_keys, NVRAM вне kgate-объектов, чужие пакеты
  Entware, /opt/etc/ssh/* (общий namespace), клиентские файлы ноутбука.

[Unreleased]: https://github.com/Korrnals/kgate/compare/v1.19.4...HEAD
[1.19.4]: https://github.com/Korrnals/kgate/compare/v1.19.3...v1.19.4
[1.19.3]: https://github.com/Korrnals/kgate/compare/v1.19.2...v1.19.3
[1.19.2]: https://github.com/Korrnals/kgate/compare/v1.19.1...v1.19.2
[1.19.1]: https://github.com/Korrnals/kgate/compare/v1.19.0...v1.19.1
[1.19.0]: https://github.com/Korrnals/kgate/compare/v1.18.11...v1.19.0
[1.18.11]: https://github.com/Korrnals/kgate/compare/v1.18.10...v1.18.11
[1.18.10]: https://github.com/Korrnals/kgate/compare/v1.18.9...v1.18.10
[1.18.9]: https://github.com/Korrnals/kgate/compare/v1.18.8...v1.18.9
[1.18.8]: https://github.com/Korrnals/kgate/compare/v1.18.6...v1.18.8
[1.18.6]: https://github.com/Korrnals/kgate/compare/v1.18.5...v1.18.6
[1.15.0]: https://github.com/Korrnals/kgate/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/Korrnals/kgate/compare/v1.13.1...v1.14.0
[1.13.0]: https://github.com/Korrnals/kgate/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/Korrnals/kgate/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/Korrnals/kgate/compare/v1.10.3...v1.11.0
[1.1.0]: https://github.com/Korrnals/kgate/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Korrnals/kgate/releases/tag/v1.0.0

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


- **Rebirth-гвард релея (волна B, нога B1)** — per-destination
  экспоненциальный backoff (база 10 с, ×2, кап 10 мин) + бюджет реальных
  upstream-диалов на назначение в окне (6/мин) на CONNECT-пути
  loopback-релея. Корень штормов 24.12 и 25.12×2 (fd 14.3k против базы
  тишины ~82, своп-трэш, брейкер): SNX-клиент ndm-стороны ретраит
  мёртвый эндпоинт 1–7 conn/s state-driven, без затухания. Успешный
  CONNECT сбрасывает состояние назначения (здоровый эндпоинт не
  троттлится); состояние in-memory — рестарт демона начинает заново,
  бюджет в первом же окне снова ограничивает цикл. Громкий лог — только
  на переходах: вход в backoff, достижение капа (раз за эпизод),
  восстановление. UDP (cmd=5 keepalive) не гейтится.

### Changed

- **postinst: громкий маркер «restart required» (волна B, B2)** — opkg-путь
  не рестартует демона (подтверждено полем 26.12, ноги k8-F/G: после
  `opkg install` прежний процесс продолжал обслуживать туннель старым кодом
  молча — postinst нес только echo-подсказки). postinst теперь издаёт маркер
  в оба канала — echo в stdout opkg и `logger -t kgate-postinst` в syslog/
  boot.log («RESTART REQUIRED — установлен X, работает прежний код (pid Z),
  рестарт: /opt/etc/init.d/S99kgate restart»; факт «исполняет удалённый
  старый образ» — через /proc/<pid>/exe → deleted; версия установленного
  пакета подставляется сборкой). Рестарт по-прежнему ВНЕ postinst (решение
  архкома) — маркер только громкость; любой провал маркера (нет pidof/
  logger/readlink) установку не валит. Поведенческие пробы в mips-native:
  upgrade-running / fresh / провал-каналов.

### Changed

- **Тихое per-attempt логирование релея (волна B, нога B1)** —
  retry-шум цикла (upstream dial err, upstream reject, gated-попытки,
  отказы UDP-ассоциаций) агрегируется в окне 1 мин: первая
  строка события пишется сразу, остальные считаются, suppressed-хвост
  одной строкой выходит при открытии следующего окна (≤2 строк на ключ
  за окно при любой частоте). Честные ошибки пользовательского трафика
  (не-SOCKS5 клиент, ATYP, greeting) остаются громкими; per-connection
  «dial … i/o timeout» в singbox.log ограничивается тем же гейтом —
  gated-попытки движка больше не достигают.

### Fixed

- **engine-guard: дедупликация WARN в kgate.log (волна B, B3)** — гард был
  stateless: каждый старт демона клал полный 4-строчный ГРОМКИЙ WARN заново,
  пока mismatch не устранён (restart-окна штормов — «дубль» блока в
  kgate.log). Причина устранена в источнике: log-once-щеколда per state
  (`/opt/etc/kgate/engine.guard-state`, пишет демон): первое состояние и его
  смена — полный блок, повтор того же mismatch — одна строка-повтор с
  restore-подсказкой; Match/NoPin снимают щеколду (re-arm — новый чужой
  движок звонит полным блоком с первого тика); нечитаемая/недоступная
  щеколда = полный громкий рендер (громкость важнее дедупликации). `kgate
  update` console-WARN остаётся безусловным — канал оператора, не тик.

## [1.19.5] - unreleased

Волны B и C после v1.19.4: kgate закрывает полный жизненный цикл стека на
роутере — первая установка (`kgate setup`), ротация ключа учётки, откат
конфига (`kgate rollback`) и полное удаление (`kgate purge`); наблюдаемость
DNS, релея и логов переезжает из ssh-разведок в команды CLI. Релей получает
защиту от штормов ретраев, пойманных в поле 24–25.12.

### Added

- **`kgate setup` — первая установка одним шагом (волна C, C1; ADR-0004,
  архком 26.12)** — оркестратор поверх существующих примитивов деплоя:
  журнал шагов «сделано/не сделано» (повторный запуск продолжает с места
  отказа; при живом key-auth пароль не спрашивается), preflight транспорта
  :22/:222 с честной инструкцией вместо тихого отказа, детекция пути
  роутер/клиент по признакам Entware (неоднозначность — громкий отказ, путь
  задаётся `--path router|client`), подтверждение отпечатка SHA256
  хост-ключа ДО передачи одноразового админ-пароля, установка ssh-ключа и
  проверка key-auth свежим соединением до любых мутаций. Подтверждающий
  host-key callback закрывает MITM-дыру обеих bootstrap-сессий (принимался
  любой host key) — в setup-пути и в deploy-bootstrap. Стек поднимается
  вызовом существующего деплоя (тот же OSC-снапшот и автогейт «туннель
  поднят»); сегменты по умолчанию получают NO-VPN — трафик не
  переключается без решения оператора. Гигиена секрета: пароль читается
  без эха или через `--password-stdin`, не попадает в argv, окружение и
  журналы; флаг `--password` структурно запрещён.
- **Служебная учётка `kgate` born-locked и выделенный канал :2222 (волна C,
  ревизия ADR-0004, C1b)** — на роутер-пути setup создаёт учётку `kgate` с
  запертым при создании полем пароля (пароля не существует никогда) и
  отдельным openssh-инстансом :2222: только key-auth, без входа по паролю и
  без root; ключ учётки — в `/opt/etc/kgate/kgate_authorized_keys`. После
  каждой мутирующей фазы — страж четырёх пунктов: ключ kgate работает,
  пароль kgate отвергается, владельческий root-канал :222 жив, firmware
  :22 отвечает. `kgate doctor` сверяет тройку «учётка есть, пароль заперт,
  ключ на месте» и при дрейфе печатает подсказку recovery; повторный
  `kgate setup` восстанавливает только kgate-скоп файлы — владельческие
  authorized_keys и firmware-строки не читаются и не перезаписываются.
  Спутник: `kgate status` и `kgate deploy` без конфига печатают единый
  указатель «запустите `kgate setup`» вместо Connection refused.
- **`kgate setup --rotate` — ротация ключа учётки (волна C, C2)** —
  управляемый ответ на «украденный ключ»: генерируется новая пара ключа
  учётки, verify-окно держит оба ключа валидными (переключение без окна
  недоступности), свежий dial новым ключом проверяется ДО удаления
  старого, затем файл атомарно заменяется одной маркерной строкой.
  Never-clobber: пустая или безмаркерная запись запрещена на клиенте и на
  роутере — отказ громкий, с restore-подсказкой; провал verify —
  автоматический restore из `.bak`. Запись требует root-сессии: админ-пароль
  один раз (без эха / `--password-stdin` / env repair-only), нигде не
  хранится. Ключ root-канала не заменяется; владельческие authorized_keys
  и passwd-миры не читаются и не пишутся; в журнал — только
  SHA256-отпечатки старого и нового ключа.
- **`kgate purge` — полное удаление всех следов kgate с роутера (волна C,
  C7)** — destroy-класс: печатает полный план из инвентарного реестра и
  требует typed-подтверждения (`--yes` для скриптов, `--dry-run` показывает
  план без контакта с роутером). Порядок: стоп стека с доказанной смертью
  (kill — только процессы kgate, чужие движки владельца не задеваются) →
  kernel-остатки (iptables, ip rules, таблицы, tun) с re-probe →
  ndm-ревербы с verify по каждому (маршруты — только из data-driven
  множества kgate, NVRAM-статики владельца не трогаются) →
  `system configuration save` только при чистом диффе →
  бэкап-тар `/tmp/kgate-purge-backup-<ts>.tar.gz` ДО любых удалений
  (провал бэкапа отменяет удаления) → удаление учётки, `opkg remove`, если
  стек ставился пакетом, файлов инвентаря → финальный свип с отчётом
  «удалено / сохранено / НЕ тронуто (владельческое)». Идемпотентен: чистый
  роутер — «уже чисто»; lease-лок блокирует параллельные прогоны (`deploy`
  и `destroy` при живом lease не стартуют). Никогда не трогает: firmware
  ssh :22, dropbear :222 с пароль-аутом и владельческие authorized_keys,
  NVRAM вне kgate-объектов, чужие пакеты Entware, `/opt/etc/ssh/*`, файлы
  ноутбука. На OpenWrt — честный отказ до мутаций. Поле 27.12 (клиент-путь):
  полный инвентарь удалён, свип файлов чист, бэкап сохранён.
- **`kgate rollback` — откат живого конфига движка одной командой (волна C,
  C4a)** — возвращает `config.json.bak` полным кругом вместо ручного
  восстановления по ssh: проверка бэкапа до мутаций (нет бэкапа — громкий
  отказ), маркер deploy.epoch, intent=up до рестарта, атомарный возврат
  конфига, верифицированный рестарт S99kgate и verify на слое проб
  deploy-автогейта (proxy0 up + egress жив, один автотоггл-ретрай, иначе
  громкий FAIL с атрибуцией причины). Подтверждение в терминале, `--yes`
  для скриптов, `--dry-run` печатает план; локальная apply-копия подписки
  синхронизируется с восстановленным конфигом.
- **Наблюдаемость DNS, релея и логов из CLI (волна C, C4b)** — `kgate
  status dns` и `kgate dns status` — chain-view DNS (dns-in :5354, путь
  детура, per-upstream состояние, p50, кольцо потерь, backoff, параметры
  кэша, пины dns.hosts) целиком из кэша мониторов, без живых проб в момент
  вызова; `kgate dns list` — та же view таблицей;
  `kgate dns pin <host> <ip>` / `unpin` — статическая A-запись через ndm с
  идемпотентностью по running-config и фиксацией в обеих декларациях;
  `kgate dns probe <домен>` — реальный A-запрос через текущую цепь;
  `kgate doctor` — новая строка `dns: dns-in (tun)` с end-to-end canary по
  мосту :5354; `kgate relay` / `kgate relay restart` — состояние релея и
  ручной рестарт accept-листенера без рестарта демона (живые сессии не
  рвутся); `kgate logs [kgate|singbox|boot|all]` с `--lines`, `--grep`
  (после чистки ANSI) и `--follow` по byte-offset; `kgate subscribe
  status` — полный state подписки (feed_hash, resolved-пины, last_attempt,
  last_result, divergent).
- **Доктрина наследования политик: явное > сегмент > дефолт (волна C,
  C3/U4)** — единый резолвер политики устройства: явная VPN/NO-VPN
  декларация старше сегмента; `none` — снятие привязки, устройство
  наследует политику своего сегмента; нет сегментной политики — политика по
  умолчанию. `kgate policy list` и `kgate policy devices` предупреждают
  (WARN в stderr, rc не меняется), если устройство с явным `none`
  наследует VPN-политику сегмента, с подсказкой «явное исключение = policy:
  NO-VPN».
- **Rebirth-гвард релея (волна B, B1)** — per-destination экспоненциальный
  backoff (база 10 с, ×2, кап 10 мин) и бюджет реальных upstream-диалов на
  назначение (6/мин) на CONNECT-пути loopback-релея. Корень штормов 24 и
  25.12: SNX-клиент ndm-стороны ретраит мёртвый эндпоинт по 1–7 conn/s
  (fd 14.3k против базы ~82, своп-трэш, брейкер). Успешный CONNECT
  сбрасывает состояние назначения; громкий лог — только на переходах
  (вход в backoff, достижение капа раз за эпизод, восстановление); UDP не
  гейтится. Состояние in-memory — рестарт демона начинает заново.

### Changed

- **`kgate update`: подсказка для второй стороны (волна C, C4a)** — ноутбук
  и роутер несут независимые копии бинаря; после успешного self-update
  любой стороны вторая получает громкую инструкцию своим легальным путём:
  на ноутбуке — `kgate deploy --only files` (пуш стека обновлённым бинарем,
  автогейт деплоя подтверждает туннель), на роутере — «`kgate update` на
  ноутбуке».
- **postinst: громкий маркер «restart required» (волна B, B2)** —
  установка или обновление `.ipk` через opkg по-прежнему не рестартует
  демона (решение архкома); теперь postinst печатает в stdout opkg и пишет
  в syslog строку «RESTART REQUIRED — установлен X, работает прежний код,
  рестарт: /opt/etc/init.d/S99kgate restart». Любой провал маркера
  установку не валит.
- **Тихое per-attempt логирование релея (волна B, B1)** — retry-шум
  (upstream dial err, upstream reject, gated-попытки, отказы
  UDP-ассоциаций) агрегируется в окне 1 мин: первая строка события пишется
  сразу, остальные считаются, suppressed-хвост выходит одной строкой при
  открытии следующего окна. Честные ошибки пользовательского трафика
  остаются громкими.
- **Доставка фида: конвейер v0.3.25 (волна B, B5)** — пин конвейера поднят
  до v0.3.25: шаг 9 обновления opkg-фида несёт релей ipk из
  `.goreleaser-ipk/` и громкие отказы на пустые ноги фида (фикс поезда
  v1.19.4).

### Fixed

- **Деплой на чистом роутере: CA-бандл не доезжал (поле 27.12)** —
  staging-чистка `rm -rf /tmp/px` стояла до копирования `ca-bundle.crt`;
  на upgrade-путях это маскировалось уже лежащим на диске бандлом, чистый
  роутер после purge обнажил порядок. Копирование теперь идёт первым.
- **`kgate purge`: транспортные ключи не зависят от `$HOME` (волна C,
  C7-fix6)** — на роутер-пути keygen шёл за `$HOME` ssh-сессии в tmpfs
  (умирал при ребуте) либо падал на read-only `/root/.ssh` ещё до диала.
  Ключевой материал транспорта пинается в `/opt/etc/kgate/`
  (`purge-transport-key`, `purge-transport-known_hosts`); файлы внесены в
  инвентарь и сносятся свипом.
- **`kgate purge` и destroy: доказанная смерть через `pidof` (волна C,
  C7-fix7)** — verified-dead ps-греп матчил собственный `sh -c` argv
  стоп-скрипта и ложно падал на уже мёртвом стеке (поле 27.12: «stack death
  not confirmed» без единого удаления). Теперь — `pidof` по имени процесса
  × `/proc/<pid>/cmdline` по скоупу kill-фазы; отсутствие `pidof` —
  fail-closed. Тот же латентный дефект исправлен в ассерте destroy: его
  ps-греп не мог пройти никогда.
- **ru-exit: устройство с явным `none` в VPN-сегменте (волна C, C3/U4,
  k8-G)** — пре-пас ru-exit брал raw-декларацию, `none` затенял сегментную
  политику, и гранула отказывалась с «политика "none"», хотя ndm держал
  host на сегментном VPN. Резолв идёт по доктрине: гранула появляется на
  ближайшей пересборке конфига; явная NO-VPN по-прежнему старше сегмента.
  Полевые декларации не переписываются.
- **engine-guard: дедупликация WARN в kgate.log (волна B, B3)** — гард был
  stateless и клал четырёхстрочный WARN на каждом старте демона, пока
  mismatch не устранён. Log-once-щеколда per state
  (`/opt/etc/kgate/engine.guard-state`): первое состояние и его смена —
  полный блок, повтор — одна строка-повтор; Match/NoPin снимают щеколду;
  нечитаемая щеколда — полный громкий рендер. Console-WARN `kgate update`
  остаётся безусловным.
- **[DRAFT-1.19.5-OSC] Деплой: окно OSC-осей при свежезагруженном демоне (API-first) — ПЛЕЙСХОЛДЕР: ждёт фикса (ветка feat/osc-api-first-v1195) и полевой проверки тест-бинарника 1.19.5-test.2; заменить описанием фикса ДО рейса.**

### Docs

- **Man и API-документация описывают поверхность волны C (C5)** — `kgate
  setup` и `setup --rotate`, `rollback`, `purge`, вербы `dns` и `relay`,
  `status dns`, `logs --follow`; пользовательская заметка о сносе
  владельца = `policy set none` (волна B, B6).

## [1.19.4] - 2026-12-26

### Added

- **Движок-гард: пин/бэкап/WARN+restore чужого движка (k8-A, P1-2)** —
  живой движок на поле обязан сверяться с декларацией сборки, а не
  считаться истиной (полевой цикл 25–26.12: tamper/порча-класс ловится
  гвардом, полевая улика 26.12). Postinst сеет
  `/opt/etc/kgate/engine.pin` из сборочной декларации (`SB_DECL_VER` = пин
  `SINGBOX_VER` Makefile) и write-once бэкап движка (`engine-backup`);
  демон при старте сверяет живой движок с пином (sha256 + версия) —
  расхождение = громкий WARN с restore-подсказкой; postinst при чужом
  движке (не строго новее пина) делает авто-restore пин-движка, чужой
  сохраняется рядом (`ipk-sing-box-<sha>`), не молча. Foreign-ipk сценарий
  доказан на полевой приёмке: громкий WARN + авто-restore, живой движок
  (64063d77…) не тронут.
- **`exit_ip` в `kgate status` (k8-B, P3-7)** — внешний egress-IP в статусе
  клиента и панели: общий кэш 60 с (панель переведена на тот же кэш — один
  probe-бюджет на обе поверхности), guard на пустой `RelayUpstream`, ошибка
  пробы хранит последнее известное значение, поле `omitempty`.

Ноты волны: снос владельца = `policy set none` (operations.md); WARN-форма
массового сноса (C1×bulk) ратифицирована архкомом (ADR-0003), реализация —
волна B. Ротация логов подтверждена полевой приёмкой (механизм v1.19.0, не
переоткрывалась).

### Changed

- **Пин движка `SINGBOX_VER` 1.14.11 (k8-B, P2-3)** — Makefile и
  `install.sh` sha-пины пересчитаны реальным скачиванием + API digest; гейт
  развязан на две линии: arm64 (Makefile == install.sh, оба 1.14.11) и
  mipsle (1.14.10 отдельно). Движок поле-проверенный: arm64-musl сборка
  sha256 64063d77… = полевой эталон бит-в-бит.
- **`policy list` — сегмент-эффективный рендер (k8-B, P2-6)** — список
  политик рендерится сегментно, без пер-правиловых проходов; заметно на
  больших policy-таблицах.

### Fixed

- **Автогейт «туннель поднят»: громкий FAIL + лестница дожития (k8-A)** —
  bootAutoup при engine-down умирал навсегда: туннель не поднимался, поле
  оставалось в деградации без сигнала. Теперь — громкий FAIL `engine-down`
  и лестница дожития из 5 шагов (bounded retry подъёма). Полевая приёмка:
  туннель поднят за 21 с.
- **Доставка фида: шаг 9 раннера релеит ipk + громкие fail'ы (раннер-репо
  Project-Umbra)** — feed-deploy.sh искал ipk в `dist/`, а goreleaser-сборка
  кладёт их в `.goreleaser-ipk/`: `set -euo pipefail` + пустой `ls` = тихая
  смерть rc=2 без единого байта в логе (фид отставал от релизов с эпохи
  1.12/1.13). Фикс: релей `.goreleaser-ipk/*.ipk` → `dist/` + громкие fail'ы
  на пустой ls и на недекларированную архитектуру; доставляется в составе
  поезда v1.19.4 (`fix/feed-step9-ipk-relay`).

## [1.19.3] - 2026-12-25

### Fixed

- **Роллбэк деплоя верифицирует ПОЛНЫЙ стек (К7-A, P1)** — самоверификация
  осей vs pre (К5-core) не видела смерть демона и деградацию стека: были
  эпизоды поля, когда откат отчитался `ROLLED BACK`, а роутер тем временем
  деградировал (rollback-без-демона 24.12, fallback-вступление 25.12
  09:44–12:00). После restore+рестарта откатной цепочки добавлена проба
  полного стека по четырём ногам: демон жив (API mTLS), proxy0 up,
  stack ≠ fallback (fallback = деградация), dns отвечает; деградация —
  bounded retry-start ×2, не помогло — громкий конверт
  `ROLLED BACK DEGRADED` (новое значение словаря вердиктов
  `rolled_back_degraded`: откат исполнен, стек деградировал, что вернуть
  руками).
- **Fallback-вступление демона — громкое (К7-A)**: автостарт в окно без
  tun (поле stack=fallback) больше не молчит — статус-поле `stack_since`
  (момент вступления в текущий режим, RFC3339), громкая лог-строка на
  вступление в деградацию и автоповышение после поднятия туннеля
  (громкая строка; в легаси-доме — снятие KGATE_FB-редиректов, ставленных
  fallback-режимом).
- **Egress-проба различает tunnel vs direct + бюджет-конверт (К7-A, P2)** —
  полевой факт Т-1А/Т-2: socks-проба через :1080 принимала прямой ISP-путь
  за «живой egress» после toggle-off (self-revert ×3) и полевой протокол
  убивал `kgate toggle` на 120s при круге 120–130s (rc=143, «тихая смерть»
  без вердикта). Самоверификация отката деплоя классифицирует путь пробы
  (canary через туннель vs прямой iface): при живой pre-базе прямой путь =
  «хуже pre», на off-полутакте ось egress suspended честной нотой. Конверт
  OSC несёт ожидаемую длительность круга (deploy: сумма окон гейта ~7m;
  toggle: честные 2 PV × 6 осей × окно + запас = 13m — статус-поле
  `osc_budget` + поле ответа toggle); клиент ждёт budget+запас (90s) и при
  истечении ведёт в `kgate status` поле osc вместо молчаливого обрыва.
- **Единый авторитет декларации: set/drift/adoption ходят одним API
  (К7-B, P2)** — полевой факт Т-4: policy set писал роутерный yaml, а
  drift читал ноутбучный; свежие set-значения всплывали в diff как C1
  «применится тихо», и следующий деплой мог отменить снос владельца.
  Новый пакет `internal/decl` (`AdoptPolicyLine`/`RemovePolicyLine`/
  `RestorePolicyNode` поверх yamlx-дома): демон policy set (роутерный
  yaml), клиент policy set (ноутбучный yaml; усыновление ТОЛЬКО при
  зелёном конверте) и `kgate deploy --adopt-user` ходят одним API;
  ~100 строк дрейфующих зеркальных копий срезаны. Тест-матрица
  set→decl→drift — все три поверхности согласны.
- **U4/defaults — доктрина владельца одной матрицей (К7-B)** —
  `bindings.DefaultResolutions`: единая матрица авторазрешения дрейфа
  для deploy resolveDrift и boot-drift демона (U4 → реставрация из
  декларации, остальное — keep). Снос по воле владельца
  (`policy set none`) в матрицу не входит: после set и усыновления
  декларация несёт none-сентинел, устройство наследует сегментную
  политику, host-верб не строится.
- **Гейт полноты HS-захвата + boot-drift (К7-B, улика Т-3)** — pre-HS
  после ребута видел 2/6 биндингов молча. Захват ride-through и status
  сравнивается с ожиданием (декларация ∪ baseline); неполный захват
  доулавливается ретрай-окном (3 попытки), не дополз — громкий WARN и
  note в osc-снапшоте (`BindingsNote`). Boot-drift — read-only доклад
  дрейфа привязок в логе загрузки через ту же матрицу авторазрешения,
  ноль вербов.
- **OSC-2 reason-chain: причина красной оси не теряется (К7-C)** —
  осевые пробы деплоя/демона под load теряли подлинную причину
  («причина потеряна поверхностью пробы»). Классифицированная цепочка
  «класс: причина» (ndmc-overload / timeout-transport / axis-real)
  строится по поверхности пробы и идёт в конверт оси: пустая деталь
  классифицируется по полевому факту с маркером OSC-2, sentinel несёт
  свой текст (вызов не выполнялся), живое наблюдение сохраняется
  байт-в-байт.
- **Armed-preflight прямые пины ×2 + кросс-пин sentinel-литералов
  (К7-C)** — тесты-претенденты из QA-ре-аудита v1.19.2: прямые пробы
  armed-breaker для policy set и deploy; sentinel-литералы
  `ndm_budget` ↔ `osc.AxisSentinel` связаны кросс-пином — расхождение
  словарей ловит тест, а не поле.
- **Снос destIP-огрызка sbcaps (guard-by-structure) + детерминизация
  флейка spawn-pending (К7-C)** — мёртвая capability-ветка удалена
  (гвард структурой, не условием); флейк
  `TestSh_Timeout_SpawnPending` переведён на worker-сеам — спонтанные
  красные прогоны больше не роняют поезд.
- **Panel hardening ×3 (К7-C)** — Secure-флаг cookie сессии (панель
  отдаётся только по TLS), сравнение пароля в constant-time
  (`subtle.ConstantTimeCompare`, CWE-208) и ротация пароля
  инвалидирует все выданные сессии (сессия привязана к отпечатку
  креденшела на момент выдачи; хранится sha256-отпечаток, не пароль).

## [1.19.2] - 2026-12-25

### Added

- **Каркас Operations Safety Contract: пакет internal/osc +
  health-снапшот демона + API** (срез поезда v1.19.2, спека
  docs/spec-osc-v1.md, директива владельца «операция, после которой всё
  ломается, обязана сама откатиться и громко сообщить»): чистый пакет без
  I/O (паттерн internal/bindings) — модель health-снапшота по осям
  (proxy0 с классом чтения, dns-in/ndn/upstreams из кэша мониторов, canary
  ndnproxy, ndm/breaker, живые биндинги, intent, sha256 живого config.json,
  route_guard), вердикты post-verify с человеческой причиной на каждой
  красной оси («не доказано» ≠ «сломано молча»), классификация было/стало
  (частичный успех — не успех; red→red не регрессия — причину громко
  оставляют, не откатывают) и рендер громкого конверта `ROLLED BACK` /
  `ROLLBACK FAILED`. Демон снимает снапшот и отдаёт его read-only по GET
  `/api/v1/health-snapshot`; схема версионирована (kgate.osc-snapshot/1) —
  чужая версия = отказ разбора, не додумывание. Основа OSC-кругов ниже.
- **OSC фаза-1: полный круг `kgate toggle` и pre/post-гейты deploy с
  авто-откатом** (срез К2, спека docs/spec-osc-v1.md §2). toggle —
  pre-flight до первой записи: ndm отвечает (нет = «toggle отложен», ноль
  мутаций) и health-снапшот записан в артефакт osc-state (не записался =
  отказ — источника отката нет, мутировать вслепую нельзя); затем верб и
  post-verify в boot-терпимом окне по осям: proxy0 в запрошенном
  состоянии, dns-in, ndnproxy, биндинги = снапшоту, egress (on→зелёный /
  off→ожидаемо-красный), ndm-сентинел. Красная ось при зелёном pre —
  авто-откат строго в порядке: intent и обратный toggle-верб ровно один,
  re-assert моста ndnproxy→dns-in, re-bind биндингов из захвата снапшота;
  `system configuration save` — только после подтверждённой стабильности
  (урок 24.12: не сохранять flash, пока биндинги не вернули). Вердикт
  green | rolled_back | rollback_failed — в JSON-ответе и поле osc в
  `kgate status`, конверт в stdout, не-зелёный = rc≠0; red→red — громкий
  keep с диагнозом, откатывать причину запрещено. deploy — демон в окне
  рестартует, поэтому pre-снапшот снимается по SSH (биндинги
  running-config, ip name-server-мост, наличие config.json.bak);
  CA-preflight: отпечаток локального ca.crt против роутерного, расхождение
  = отказ до upload (генерация отминтила бы чужой корень); промежуточная
  сверка биндингов сразу после NDM-стадии (снос = авто-реставрация из
  захвата с громкой строкой); финальный гейт расширен осями
  dns-in/ndnproxy/биндинги-vs-снапшот/ndm на тех же boot-терпимых окнах;
  красный при зелёной базе — откат по стадиям (config.json.bak с
  верифицированным рестартом, биндинги, мост), .bak нет — громкий
  NO-BACKUP keep, не маскировка под откат.
- **OSC фаза-1: sync-откат `policy set` и guard `kgate certs`** (срез К3
  поезда v1.19.2, спека docs/spec-osc-v1.md §2): круг set-команды — preValue
  до верба → верб → фиксация → live-перечитка running-config; расхождение =
  обратный верб прежней ЯВНОЙ формы ровно один + save + возврат фиксации
  (baseline/декларация возвращаются к pre-состоянию, включая снятие
  строк/файла, созданных командой) + громкий конверт `ROLLED BACK`, rc≠0
  (OSC-4); перечитка сошлась — зелёное поле osc «✓ PV». `all-vpn/all-direct`
  — фаза-1: конверт со списком прежних значений без массовых обратных
  вербов (бюджет ndm на тик не жжётся; per-target откат — фаза-2).
  `kgate certs` — guard инцидента x509: пустой локальный каталог + живой
  роутер со своим ca.crt = отказ до любых записей («генерация отминтила бы
  чужой корень; выполни deploy или удали осознанно»); без роутера и
  каталога — только явный `--offline`; печать создан/переиспользован
  корень. CLI `policy set/all-*` несёт конверт вербатимом и маппит
  не-зелёный вердикт в rc≠0.
- **Фиксация `kgate policy set device|segment` в оба персистентных слоя**
  (нога binding-persist из аудита идемпотентности 7711424d, правило
  владельца «все действия идемпотентны и фиксируются»; кейс поля 23.12:
  ручные web-привязки core-51/ТВ, съеденные реактивацией компонента, нечем
  было доказать как «kgate писал»): успешная команда демона — включая
  already-ветку, где ndmc-записей не было вовсе, — пишет результат в
  baseline `/opt/etc/kgate/policy-baseline.json` (change-only: идентичный
  повтор не трогает flash) и усыновляет строку в секцию `policies`
  роутерного `kgate.yaml` (точечная правка yaml-узлом: комментарии и
  соседние секции переживают; unbind = сентинел `none`; routing-оси
  зачищаются при исключающей политике — следующий загруз конфига
  остаётся валидным). Заявленный контракт baseline-файла теперь
  соответствует коду; граница зафиксирована в
  docs/admin/operations.md: ключ, который утилита не трогала ни разу,
  после ручного web-сноса невидим классификатору — защита включается с
  первой утилитной операции, это не волшебство.
- **policies-merge из роутерного kgate.yaml в деплое** (та же нога):
  ноутбучный конфиг БЕЗ секции `policies` больше не стирает роутерную
  секцию — ни при рендере (ConfigAndCerts, по образцу merge'а ru_exit),
  ни при классификации дрейфа (стадия Policies принимает роутерную
  декларацию, иначе снос утилитной привязки не доехал бы до таблицы).
  Локальная секция есть — локальная побеждает целиком (осознанный
  удаление-интент не воскрешается). Чтение роутерного yaml — кэш на
  прогон: один cat обслуживает оба merge.
- **Панельные привязки вне декларации перестают быть невидимыми**
  (area-6 поезда v1.19.2; кейс сноса 24.12: привязка из веб-панели ndm
  утилитой не фиксируется — ни в `kgate.yaml`, ни в baseline — и молча
  сносится toggle/ndm-событиями): `kgate policy list` сверяет живые
  привязки с декларацией и baseline и при «живых-вне-декларации» печатает
  громкий WARN-блок в stderr — stdout с таблицами остаётся машинным, rc
  не меняется; демон на роутере старше клиента — одна строка «сверка
  недоступна», list не роняется. Новая read-only команда
  `kgate policy drift` — таблица дрейфа всех привязок (живое vs
  декларация vs baseline, классификатор тот же, что у deploy-стадии);
  ничего не чинит: rc=0 при любом дрейфе, ненулевой — только когда
  демон/транспорт не отвечает. Разбор и примеры вывода —
  docs/admin/operations.md.
- **Поле osc статуса: «круг идёт» и вердикт kept** (К5-hardening, design
  F4 / quality F7): toggle-круг длится до ~12 минут — прежде поле всё это
  время показывало ПРЕДЫДУЩИЙ вердикт, и CLI-таймаут отправлял оператора
  именно туда; теперь от guard'а мутации поле = `running` с моментом
  старта (`osc_taken_at`, новые поля — в конце Status-JSON), по завершении
  заменяется вердиктом, прерванный круг возвращает прежнее значение.
  Красное-было-красным (OSC-6) получило собственное значение словаря
  `kept` с заголовком «KEPT (причина не в мутации)» — мониторинг по
  `osc != green` больше не путает осознанный keep (мир не тронут) с
  провалом отката; rc≠0 сохранён.

### Changed

- **yaml.Node-хелперы правки kgate.yaml — в общем пакете internal/yamlx**
  (quality F10): зеркальные копии из daemon/policy_persist.go,
  deploy/policies_drift.go и deploy/router_sections.go сведены к одной
  реализации; семантика унифицирована — SetScalar заменяет существующее
  не-скалярное значение вместо дописывания второй пары с тем же ключом
  (невалидный double-key yaml). ruexit/yaml.go сознательно не перенесён
  (другой контракт mapValue — с индексом пары).
- **NDM-стадия: `components install proxy` исполняется только при
  отсутствии Proxy0** (та же нога, стиратель из аудита): прежнее
  безусловное выполнение на роутере с живым Proxy0 реактивировало
  компонент ndm «Клиент прокси», и тот сносил явные host-биндинги —
  в NDM-стадии, ДО стадии Policies и ДО открытия окна ride-through,
  поэтому ни окно, ни тихий декларационный apply того же прогона потерю
  не закрывали. При живом Proxy0 шаг бессмыслен (версией компонента
  kgate не управляет) — теперь громкий skip; при отсутствующем — доезжает
  как прежде, а его снос (в т.ч. отложенный, после ребута) закрывает
  стадия Policies этого же прогона реставрацией U4 (см. Fixed).

### Fixed

- **Ложный [FAIL] ride-through close на пустом стейте** (P3 волны
  v1.18.11, гонка окна close): чтение стейта окна попадало в момент записи
  (обрезка файла перед записью не атомарна), пустое тело разбиралось как
  битый стейт — громкий FAIL с советом «удали вручную» на ровном месте, а
  удаление потеряло бы захваченные привязки. Пустое чтение в окне close =
  не-FAIL: скромная строка «чтение попало в окно записи», файл остаётся
  писателю, следующий тик/закрытие читает полное тело (демон и CLI).
- **`route_guard` различает причины нулевого пина и отказ apply** (нога
  F1, карточка bc5e68c3): голый `pin=0` в статусе лжал — поле
  «throw=4 pin=0 iface=none» читалось как поломка, хотя на поле это
  честное «нечего pinить» (приватных литералов в фиде нет — pin
  неприменим). Формы различены: `pin=n/a` — литералов нет вовсе (честное
  состояние); `pin=0 … pending=K` — литералы есть, живой интерфейс не
  разрешён (деградация, шумит как прежде); отказ применения конфига
  (запись/check/подмена) помечается маркером `apply=write-failed |
  check-rejected | swap-failed` — «нечем применить» больше не маскируется
  счётчиком последнего рендера (класс инцидента 24.12: check отвергал
  пересбор, а статус продолжал показывать счётчик никогда не применённого
  рендера). Маркер живёт до первого успешного apply.
- **route-pin не целится в on-link-шлюзы и не пинит через туннель** (P0-1
  поезда v1.19.2, корень шторма 24.12): при поднятом туннеле первая
  default-строка `show ip route` — on-link-рукав t2s0 «0.0.0.0/0 0.0.0.0
  Proxy0»; 0.0.0.0 разбирается как валидный адрес, целью пина становился
  нулевой адрес, и ndm отвергал `ip route <ip> 0.0.0.0` каждым тиком
  (exit 123). Разбор строк выправлен: on-link-строки (шлюз 0.0.0.0) и
  мусорные шлюзы отвергаются; туннельные интерфейсы (Proxy0, utkg*) не
  пинятся — пин через туннель = петля; берётся первая default через
  физический интерфейс. Валидного next-hop нет — верб пропускается целиком
  (warn-once: устаревший пин = прямой маршрут, безопасно) вместо прежнего
  слепого фолбэка на ISP, ломавшего NAT-хозяйства. Цель пина считается
  один раз на тик, а не один `show ip route` на каждый верб.
- **Классификация отказов ndm: отвергаемый верб больше не открывает окно
  недоступности ядра** (P0-2, шторм 24.12 поверх P0-1): любой ERR-поверх
  открывал backoff-окно, поэтому verb, отвергаемый каждым тиком,
  переоткрывал окно бесконечно — шторм break'ера поверх сломанного верба.
  Поверхность разделена на классы: verb-level отказ (exec-путь здоров,
  ядро живо и сказало «нет») — окно не открывает и серию не растит;
  ресурсные отказы spawn (fork/exec, pipe2, pty) — отдельный счётчик и
  громкая log-once строка, в серию идут, окно ядра не открывают;
  PTY-таймаут («ndmc не закончил за отведённое время») — окно немедленно,
  как прежде; неизвестные ERR — только в серию; не-ERR вывод (включая
  отказы вербов живого ядра) — сброс серии и уровня. Окно открывается
  только на PTY-таймаут или 3 подряд отказа exec-пути; семантика backoff
  (база 1 мин, x2, кап 15 мин) не тронута.
- **Emission dest_ip загейчена версией ядра sing-box** (P1, инцидент
  24.12: sing-box 1.14.10 на роутере отвергал поле dest_ip в route-rule —
  check убивал каждую пересобранную конфигурацию на ~15-секундном тике,
  канал применения конфигов умер fail-closed при живом старом конфиге).
  Версия ядра пробуется один раз за процесс (бинарник меняется только
  деплоем с рестартом): ниже 1.15.0 или нечитаемый ответ — легаси-рендер
  «zero guard» байт-в-байт с golden (ADR-0002 п. 17); сбой пробы нарочно
  деградирует в «не поддерживается» — легаси сохраняет канал применения
  живым, прежний guard-путь убивал весь канал. Валидация private_throws
  не убивает легаси-рендер старого ядра (вход guard-а обнуляется до
  разбора декларации), артефакты прошлого guard-рендера снимаются тем же
  обнуляющим путём. Даунгрейд — громкой строкой один раз, с версией и
  порогом.
- **Guard-правила рендерятся назначением через ip_cidr — полная
  anti-loop защита на всех ядрах sing-box** (срез К6, пробы 24.12 на
  трёх ядрах: поле dest_ip отвергается не только 1.14.10, но и 1.14.11,
  и 1.15.0-beta.6 — всюду json: unknown field; поле не существует
  upstream ни в одной версии, провизорный порог 1.15.0 P1-гейта никогда
  бы не открылся). Pin/throw-формы guard'а переезжают с dest_ip на
  корректное поле назначения ip_cidr при том же source-маркере
  0.0.0.0/0: семантика матча назначения идентична, форма field-verified
  на всех трёх ядрах (1.14.10 — real-check прецедент К4). Верси-гейт P1
  с пути рендера guard'а снят: поле NoDestIP и легаси-ветка «zero guard
  на старом ядре» удалены; зонд sbcaps (разбор версии, порог-сравнение)
  сохранён как инфраструктура без живых потребителей — честная шапка
  файла. Статус route_guard безусловен: «off» остался только честным
  инертным состоянием (нечего guardить — публичный uplink и пулов нет,
  или вход не разбирается), смысл «ядро не поддерживает» исчез вместе с
  гейтом; маркеры apply=write-failed/check-rejected/swap-failed (нога
  F1) без изменений. Чистка К4 не тронута: посторонние dest-only
  (ip_cidr/dest_ip без source_ip_cidr) сносятся как прежде — до-К6
  dest_ip-артефакты прошлого рендера на роутере снимутся громкой
  строкой при первом рендере новой версии. Real-check: guarded-рендер
  проходит check 1.14.11 и 1.15.0-beta.6 (локальные amd64-пробы).
- **Чужие dest-only правила вычищаются из рендера с громкой строкой
  дрейфа** (срез К4, поле 24.12: рукописное dest-only правило —
  ip_cidr/dest_ip без source_ip_cidr, например ручное правило
  «Яндекс-подсети → ru-exit» — переживало цикл рендера и возрождалось
  каждым тиком). Генератор никогда не создаёт dest-only правил
  (guard-формы несут source_ip_cidr, матрица source-only — инвариант под
  тестом), поэтому dest-only в живом конфиге — не его артефакт, а ручная
  правка: такие правила сносятся наравне с чужими source-артефактами,
  каждая — с громкой строкой сноса (dest-список и цель) в stderr демона;
  снос идемпотентен — после свопа скелет чист, строка замолкает сама.
  Ручные правила владельцу не запрещены, но жить должны в yaml-декларации
  (single-control-plane), не в живом конфиге.
- **Дрейф U4 в авторазрешении (non-tty/--yes без bulk-флагов) больше не
  теряет привязку**: дефолт для строк «kgate писал (baseline известен),
  живое снесено» — реставрация декларации с громкой строкой
  «восстановлено: снесено не владельцем»; U1/U2 (живая правка видна как
  воля оператора) и UB (baseline неизвестен — различать нечем) остаются
  keep, явный `--keep-user` перекрывает реставрацию, в tty-диалоге
  дефолт Enter=keep не менялся. Прежний keep-дефолт делал тезис
  «следующий Policies-прогон восстановит из декларации» ложным ровно в
  том кейсе, ради которого baseline и заводился (снос компонентом —
  не рука владельца).
- **Toggle-откат проверяется против pre-состояния мира, а не направления
  команды** (К5-волна, P1-1 каскада): направление «обратного» верба и
  ожидания повторного PV выводятся из pre-снапшота — «toggle on при уже
  поднятом туннеле» регрессией dns больше не опускает туннель, поднятый ДО
  команды (прежде успех отката рендерился ROLLBACK FAILED и наоборот);
  повторный PV сверяется по осям против PRE через матрицу было/стало.
- **Ось биндингов красная только по сносу против HS-захвата** (P1-2):
  появившиеся живые ключи (декларационная дельта деплоя) — информационная
  строка, не краска; прежний гейт красил extra>0 и самооткатывал деплой с
  декларационной дельтой на полу-применённом состоянии (конфиг старый,
  биндинг живой). Деградировавший pre-HS — ось «недоказуема» громко.
- **Sentinel ndm (breaker/budget) = ось «недоказуема», не «сломано»**
  (PV×БЮДЖЕТ): вызов не выполнялся — голоса регрессии нет, авто-откат по
  такой оси не зовётся; громкий keep с перечнем недоказуемых осей.
- **Пер-ключ union-merge секции policies из роутерного kgate.yaml**
  (P1-3 каскада): локальная секция побеждает ПО КЛЮЧУ, а не целиком —
  снятие утилитной привязки выражается `kgate policy set … none`
  (сентинел в yaml), а не удалением записи из ноутбука; merge читает
  роутерный yaml даже при полной локальной секции (ровно один раз, кэш);
  client policy drift WARN различает авторство строк.
- **GUARD мутаций: вторая мутация при открытом круге отказывает ДО любых
  изменений** (спека §4): toggle/policy set под mutex-кругом, деплой под
  штампом deploy.epoch; конфликт = 409 с человеческой причиной, ноль
  вербов и записей intent/osc-state.
- **Pre-HS деплоя ждёт полноты host-таблицы** (поле деплоя №1.7: после
  серии рестартов снят «биндингов 2 из 6» — bindings-ось отказала
  обоснованно, но деплой обязан был отказаться до мутаций): захват
  стабилизируется (два равных чтения подряд) в окне 90s; не сошлось —
  отказ pre-flight «демон ещё поднимается, повтори позже», ноль мутаций.
  Граница документирована: два равных неполных чтения = легитимный
  стабильный HS (клиентского оракула полноты нет).
- **DNS-декларация доезжает при первой генерации процесса** (поле: doh-
  декларация не попадала в живой конфиг sing-box): dns-only-дефер тика
  больше не глотает декларационную дельту на бут-рендере — конфиг на
  диске мог остаться от OSC-отката/прошлого демона до смены декларации;
  mid-run компромисс «dns-only без рестарта» сохранён. Рендер doh (тип
  https) закреплён тестами на обоих профилях ядра (NoDestIP-легаси не
  трогает dns-секцию) с real-check золотой пробой на 1.14.10.
- **Осям OSC запрещён FAIL без причины** (поле деплоя №1.5: оси падали с
  [FAIL] и пустой причиной ×3 при ndmc-таймаутах под load): контракт
  OSC-2 enforced на границе исполнителя (RunPV и deploy-гейт) — пустая
  деталь красной оси заменяется громким маркером; живые поверхности проб
  (toggle/deploy) покрыты инвариант-тестами на всех красных путях.
- **Settling-пауза осей деплоя 50s → 90s** (поле: dns-монитор с backoff
  до 15×60s не сходился за 50s — гейт мерил рано; запрошено 60–120s).
- **osc-state гигиена** (security-ревью): артефакт и tmp 0600; tmp через
  os.CreateTemp — предпосаженный симлинк на фиксированном .tmp-имени
  больше не пишется насквозь (CWE-59-класс); GC не сносит артефакт ЖИВОГО
  круга — штамп deploy.epoch (GUARD) держит тик GC, эффективный TTL
  считается от конца круга.
- **Окно ride-through переживает обрезанное тело стейта** (касс 24.12):
  оба писателя — tmp+rename (демон) и tmp+sha256+mv на роутере (CLI) —
  truncate-then-write окно устранено; читатель на обрезанном-но-непустом
  теле делает ретрай-одно-чтение: дозрело — обычное закрытие, не дозрело —
  громкий FAIL с файлом (потеря захвата недопустима).
- **U4-реставрация деплоя печатает построчный аудит** (security F4):
  каждый возвращённый ключ строкой «U4: <mac> → <класс>» + строка
  семантики для владельца (панельный снос отличим от инцидентного не
  будет — реставрируем декларацию; несогласен — `kgate policy set device
  <mac> none`); счётчик остаётся в итоговой строке.
- **Route-pin сверяет кэш шлюза с живой таблицей раз в минуту**
  (security F5: TTL-кэш 10 мин при DHCP-renew уводил пин-вербы в мёртвый
  next-hop): HIT старше 60s перепроверяется одним свежим `show ip route`
  (цена: 1 чтение/мин вместо 1/тик), смена шлюза под кэшем — громкая
  строка.
- **Мгновенная смерть ndmc растит серию breaker'а** (quality F8):
  exit/сигнал с ПУСТЫМ payload = спавн умер, не сказав ни байта — класс
  unknown (окно на K=3); прежний verb-класс сбрасывал серию, и crash-loop
  окна не получал никогда. Exit с выводом — по-прежнему verb-класс.
- **Rebind отката не вербует MAC вне живой таблицы hotspot** (design F8:
  известная карта host'ов строилась впустую): исчезнувшее устройство —
  skip с громкой строкой (класс вернёт тик/стадия Policies при появлении),
  присутствующие возвращаются как прежде.
- **CLI toggle различает отказ транспорта и таймаут круга** (quality
  F9): connection refused — «демон недоступен — жив ли S99kgate»; иное —
  прежний совет «смотри kgate status поле osc» с расшифровкой
  running-маркера (круг мог ещё идти).
- **Лог неудачи save говорит правду** (quality F11): «тик повторят»
  обещал несуществующий save-ретрай — теперь честно: вербы не
  зафиксированы во flash; intent держит состояние, flash догонит
  следующей мутацией.

## [1.19.1] - 2026-12-24

### Added

- **Anti-loop guard рендера: разрыв петли t2s0 × ip_is_private→direct и
  рекурсии ядра туннеля через собственный uplink** (батч v1.19.x, нога
  route-loop; полевая петля 866b7a56 + усилитель 81a8ce16: при поднятом
  ndm-мосте Proxy0 main default = dev t2s0 (hev-socks5-tunnel → relay
  :1090 → sing-box), и catch-all скелета `ip_is_private→direct` резолвится
  обратно в движок — ре-инъекция с оборотом ~20с, хроника с 22.12:
  conntrack 73 %, fd-пик 14887 с EMFILE, DNS dead-эпизоды; CONNECT
  sing-box на собственный RFC1918-uplink 192.168.67.178:8443 (294/окно) =
  рекурсия ядра туннеля). Слой — РЕНДЕР, не скелет: скелет
  (deploy-шаблон/подписочный merge) — собственность провайдера и
  пересобирается при каждом refresh; матрица route.rules в tun-режиме уже
  принадлежит генератору (ADR-0002 п. 14), guard живёт там же —
  internal/daemon/configgen.go:203 (`buildTunSingBoxConfigGuarded`;
  нулевой guard инертен, легаси golden байт-в-байт). (1) **Throw-нога**:
  декларация `tun.private_throws` (internal/model/config.go:341 — CIDR
  только private-пространства, без дублей; форма ловится Validate'ом
  internal/model/config.go:729, коллизия с подсетью сегмента — fail-closed
  отказ генерации до записи) встаёт ОДНИМ правилом `action: reject`
  СТРОГО перед catch-all (internal/daemon/configgen.go:1080 — в скелете
  catch-all стоит раньше матрицы, first-match-wins: позиция после него
  означала бы мёртвое правило), собственные utkg-ноги движка
  (10.54.1.0/30, fd5a:1f:5401::/126 — direct-dial в них тот же hairpin)
  входят в набор всегда, когда guard активен; артефакты помечены
  source_ip_cidr — идемпотентность держится той же ногой чистки, что и
  матрица. (2) **Uplink-нога (авто)**: множество uplink'ов =
  ЛИТЕРАЛЬНЫЕ private-IP в `server` outbounds фида
  (internal/daemon/configgen.go:911; ВСЕ ноды, не только активная —
  entry-failover/ru-sticky переписывают server, цель флипа обязана иметь
  путь без петли с первого пакета; hostname-серверы пропускаются,
  bootstrap-пин subscribe приводит их к литералу и следующий рендер
  увидит); каждый получает `bind_interface` на живой не-VPN интерфейс
  (тот же выбор ноги, что у direct-ru: набор проб ya.ru+lenta.ru TLS с
  привязкой, sticky — ruexit.SelectInterface; прецедент механики
  augmentRUDirectBind) + правило `dest_ip→uplink-direct`
  (internal/daemon/configgen.go:879 — синтетический direct-outbound с тем
  же bind) раньше catch-all: outer-dial ядра проходит насквозь iface,
  минуя main default, ре-инжект приземляется на прямую ногу — туннель не
  проксирует сам себя. Нет живого интерфейса — пин СНИМАЕТСЯ целиком
  (устаревший bind к мёртвому iface хуже отсутствия пина), отсутствие
  catch-all — правила не заводятся (перекрывать нечего), bind ноды
  ставляется. (3) **Loud-счётчик**: `kgate status` поле `route_guard`
  (internal/daemon/daemon.go:2042; разбор отрендеренного конфига
  internal/daemon/configgen.go:1123) — «throw=N pin=M iface=X» |
  «… iface=none pending=K» (K — private-uplink'и без пина: деградация не
  молчит) | «off»; верба log-once по смене состояния
  (internal/daemon/tun_apply.go:170 — wiring тика,
  internal/daemon/tun_apply.go:185 — счётчик); sing-box пишет
  каждый reject в свой лог. Конфиг-пин-тесты: легаси-публичный uplink —
  рендер не меняется вовсе; uplink=RFC1918 → пин сгенерирован; mesh/tun
  пулы → reject раньше catch-all (не-реинжект); пересборка по собственному
  выходу байт-в-байт; потеря iface снимает артефакты; коллизия с сегментом
  — отказ. Поле НЕ трогалось (деплой — стадия координатора после приёмки);
  приёмка в поле — спад conntrack/fd против базы 866b7a56 и ноль
  CONNECT-на-свой-uplink в relay-профиле.

- **relay_stats: gauge UDP-ассоциаций + словарь причин закрытия
  {idle|timeout|eof}** (заполнение наблюдаемости по полю v1.19.0-соака,
  board 81a8ce16): reap UDP ЖИВЁТ (accept 713 ≤ closed 743, чистый сток), а
  «close_idle=0 всегда» при active 1.3–2.2k был дефектом наблюдаемости —
  v1.19.0-блок считал только TCP-pipe (relay-ka decision п.4: UDP-ассоциации
  намеренно не учитывались), закрывавшиеся ассоциации оставались слепы. В
  тот же блок `relay_stats` аддитивно (новые поля — только в конец,
  byte-compat-пины статуса обновлены, internal/daemon/daemon.go:2034):
  `udp_active` — живые ассоциации сейчас (gauge с BND-ответа до выхода
  read-лупа, internal/daemon/relay.go:806); `close_udp_idle` — срабатывание
  udpIdleTimeout при живой control-ноге (тот самый reap — после этой ноги
  его работа наблюдаема в поле); `close_udp_eof` — чистый EOF control-ноги +
  истёкший grace (штатное сворачивание клиента — массы QUIC/UDP-churn
  уходят именно сюда); `close_udp_timeout` — ошибка/обрыв control-ноги перед
  grace либо принудительное закрытие сокета (рассинхрон ndm-кадрирования,
  отказ моста в sing-box). Словарь `udpClose*` —
  internal/daemon/relay.go:73, классификация по ошибке выхода лупа + флагу
  смерти control-ноги (`ctrlEOF`) — internal/daemon/relay.go:203; таймеры
  получают тестовые швы d.udpIdle/d.udpGrace (прецедент
  relayGrace/relayKA),prod-значения не изменены. Тесты: матрица
  классификатора + три живых пути на mockSingbox (eof-roundtrip, idle-reap,
  oversized-кадр→timeout) + сквозняк в status-JSON с пином хвоста.

### Changed

- **Счётчики PTY-сессий в debug-статусе + panic-safe закрытие мастера** —
  open/total/peak gauge (internal/daemon/pty.go:31) в Status.Debug
  (`pty_open=/pty_total=/pty_peak=`); аудит веток ptyRun подтвердил
  отсутствие утечки (штатный выход, таймаут-SIGHUP, SIGKILL-реквизиция,
  exec-отказ до регистрации сессии — все закрывают мастер; добавлен
  panic-safe defer). Полевой вывод зафиксирован: pipe-составляющая fd-штормов
  20.12/23.12 — exec-пайпы sh()/CombinedOutput-ноги (шапка ndm_budget.go),
  НЕ PTY-сессии. Тесты: фейк-PTY режимы garbage/empty, ретраи без утечки,
  fd-монотонность по /proc/self/fd — internal/daemon/pty_test.go:209.

### Fixed

- **Чтение ndm-состояния различает реальный вывод / пустоту / garbage-обрывок;
  bounded-ретрай свежей PTY-сессией** (task:pty-robust-v119x; деплой-гейт
  v1.19.0 23.12: при живом туннеле `show interface Proxy0` вернулся
  повреждённым PTY-рендером — строка из нулевых байт + обрывок «priority:
  1200»; читалка вернула его как обычный вывод, гейт записал «неубедительно»
  в корзину down и получил ГРОМКИЙ FAIL, автотоггл-ретрай — пустой ответ).
  Демонская нога: классификатор strict (полная структура state:/presence-
  маркер; control-байты = garbage, ноль значимых байт = empty) —
  internal/policy/quality.go:69 (переехал из daemon в общий лист policy —
  setup читает ndm поверх ssh-PTY по тем же классам, волна C C1);
  ретрающий читатель (до 2 свежих PTY-сессий,
  каждая через дверь breaker'а — бюджет не обходится; ERR-поверхность не
  ретраится — её ведёт лестница; read-only вербы, мутации сюда не ходят) —
  internal/daemon/ndmread.go:85; proxyState переведён на строгое чтение —
  internal/daemon/daemon.go:1684; в Status.Debug — честный класс последнего
  чтения + pty-счётчики — internal/daemon/daemon.go:2138.

- **Deploy-автогейт: «неубедительное чтение» ≠ «Proxy0 down»** — качество
  чтения отделено от состояния (internal/deploy/autogate.go:95), proxy0-проба
  идёт через ssh PTY-сессию с bounded-ретраем на empty/garbage
  (internal/deploy/autogate.go:120); при неубедительном чтении вердикт
  решает финальная сверка с egress-стриком (fail-closed сохранён — двух
  зелёных подряд никто не отменял), а текст FAIL атрибутирует причину:
  реальный down и «не прочитали достоверно» — разные утверждения
  (internal/deploy/autogate.go:287). Автотоггл больше не тратится на
  транспортный артефакт, а ложный FAIL живого туннеля — на битое чтение.

- **AccountFps: %3A-кодированное двоеточие userinfo декодируется до split —
  --expect-fp чинится на формате, который kgate сам пишет в ru-exit**
  (хвост деплоя v1.19.0, board 25aba655 п.2 / 81a8ce16): Go режет userinfo
  по первому ЛИТЕРАЛЬНОМУ «:» до unescape — в форме
  «abyss_ru%3Apw@…» (её генерирует сам kgate в ru-exit.uri/yaml)
  разделитель не находился, hasPass=false схлопывал пару в bare==auth, и
  позитивный `kgate ru on --expect-fp` отвергал каноническую пару
  провайдера (bare≠auth) как «чужую учётку»; в поле fp сверялись вручную.
  Внутренний split по декодированному userinfo —
  internal/subscribe/converge.go:172: ветка трогает только hasPass=false
  (литеральный «:» сохраняет приоритет — смешанная форма «u%3Av:pw2»
  разбирается как sing-box), однотокенный userinfo и двойное кодирование
  остаются честной деградацией (один decode). «user%3Apw» и «user:pw» дают
  ОДНУ пару fp. Тесты: матрица форматов (%3A≡литеральная пара, base64+%3A,
  смешанная, %3A внутри пароля, %253A) + позитивный путь --expect-fp на
  %3A-формате (в поле приёмка 6 была только негативная — позитив записал бы
  dummy-учётку).

- **TestRelayPipe_CountersInStatus: синхронизация in-flight проверки**
  (тест-гонка v1.19.0 ноги relay-ka, воспроизводится на чистом main детерминированно
  под загрузкой): m.sess доставляется сразу после записи upstream-ответа,
  тогда как relaySessions.Add(1) исполняется обработчиком позже — после
  чтения этого ответа; мгновенная проверка `active == 1` ловила гонку
  планировщика. Заменена на awaitCount (ожидание по событию, прежний
  мгновенный assert оставлен как контроль после схождения). Прод-код не
  затронут.
## [1.19.0] - 2026-12-23

### Fixed

- **relay TCP: транспортный keepalive на обе ноги + grace после FIN +
  счётчики причин закрытия** (архком 23.12 п.1, консенсус acf5144d/план SSE
  a635a5c0; накопитель «учётка врёт» 5c4c49c6: half-open без FIN вешал обе
  io.Copy бессрочно — fd+goroutine+conntrack осадок на 1ГБ коробке). Первая
  линия — детерминированный SO_KEEPALIVE: явный период 60с
  (internal/daemon/relay.go:73) на accept-ноге через тестируемый шов
  `tcpKeeper` (internal/daemon/relay.go:98) и на dial-ноге заменой
  `net.DialTimeout` на `relayDial` = net.Dialer{Timeout 5s, KeepAlive}
  (internal/daemon/relay.go:116, оба диала: CONNECT и UDP-control). Верх
  мёртвому пиру ~(60s + KEEPCNT×60s) ≤ 10 мин вместо sysctl-рулетки
  (tcp_keepalive_time=7200s на 4.9-ndm). App-layer idle/total-дедлайны НЕ
  введены (возражение SSE принято: легитимная тишина VOD/long-poll;
  многочасовой live ≥2ч не рвётся — в pipe дедлайнов нет вообще); условие
  возврата к idle-reap зарегистрировано в протоколе (fd<200/conntrack<3000
  за 7 суток). Вторая линия — grace: после FIN/EOF с одной стороны
  противоположное направление доживает 15с-окно (relay.go:81, прецедент
  udpPeerGraceTimeout) для легитимного half-close flush, затем сессия
  закрывается — мёртвая нога не держит fd/conntrack. Причина закрытия
  классифицируется по первому завершившемуся copy (relay.go:567: nil→eof,
  ETIMEDOUT от умершего keepalive→idle, прочее→reset) и пишется в
  атомарные счётчики + gauge живых сессий, видимые статус-блоком
  `relay_stats` (internal/daemon/daemon.go:2016; instrument-first по AL
  M1.4 — без причин приёмка п.1 не принимается). Новых обязательных
  конф-ручек нет (knob relay_tcp_idle снят комитетом). Тесты: fake-шов
  tcpKeeper (запись вызовов + период), half-open-классификация
  idle/reset/eof, живая сессия переживает ×5 grace-окон тишины,
  half-close-ответ доходит в окне, CLOSE_WAIT-сторона (клиентский FIN —
  класс ~1k осадка на :1090 по атрибуции B0) закрывается grace-механизмом
  с обеих ног, гонка счётчиков; getsockopt TCP_KEEPIDLE==60 на обеих
  ногах (linux). Полевые fd-критерии — по p95/максимуму осциллирующей
  базы (поправка B0, точные пороги за комитетом); M1.1
  blackhole→reap ≤11м, soak 12ч Δfd<20, conntrack-дельта — за B0
  базлайном (leg-0).
- **Деплой-окно и recycle движка больше не усугубляют друг друга: маркер
  270с, снятие по вердикту, окно коалесинга reconfig-рестартов 15с**
  (v1.19.0-батч leg-1 п.3, приоритет №1; протокол архкома acf5144d, полевые
  данные SRE c1b97885: 31 «recycle подтверждён»/сутки, парные рестарты
  через 7-14с — «одна логическая правка = 2 полных рестарта движка,
  коалесинга нет»; pswpin ~33.5ГБ/сутки — refault-шторм от churn, не от
  утечек). Три атома:
  (3a) `deployInFlight` 180→270с (daemon.go:1488): суммарный худший путь
  health-гейта ~255с (boot-wait ≤45 + рестарт + waitUp ≤90 + boot-tolerant
  пробы ≤115; арифметика комментария исправлена) переживал прежнее окно —
  бой 23.12 14:15: гонка «маркер истёк раньше гейта» → ложный вердикт →
  лишний авто-откат ~40мин; adoption-цена +90с на честный веб-тумблер
  принята комитетом;
  (3b) clear-on-done: CLI снимает `deploy.epoch` FINALLY по любому вердикту
  деплоя — subscribe apply через defer в гейт-методе (healthgate.go:191;
  покрывает успех, *GateFailure с откатом/keep, отказ PushConfig и панику),
  deploy-команда — сразу после автогейта, до выноса вердикта и до os.Exit
  (deploy.go:734, main.go:721). TTL остаётся только crash-fallback (CLI умер
  до снятия — окно живёт ≤4.5 мин, как сегодня при смерти CLI). Провал
  снятия — WARN, вердикт не меняет. Четыре потребителя маркера
  (flapSelfHeal, subscribeRefreshTick, entry_failover пробы, ridethroughTick)
  получают семантику «деплой кончился = тик свободен»: хуже всех был
  ridethrough (закрытие окна откладывалось на остаток TTL — устройства
  дольше на direct), теперь он освобождается первым актом после вердикта;
  (3c) коалесинг целевых reconfig-рестартов движка (пути tun/route/dns-rules):
  `applyGeneratedConfig` свапает конфиг на диске по-прежнему сразу, а recycle
  становится pending-заявкой (tun_apply.go:414) с окном тишины 15с —
  повторная декларация внутри окна переставляет pending («последняя
  декларация побеждает», цель = состояние диска), тик супервизора закрывает
  окно ОДНИМ верифицированным recycle (tun_apply.go:439; в wiring — перед
  tunTick, daemon.go:2527). Pending НЕ переносится через `deploy.epoch`
  (ограничение архкома): в деплой-окно отменяется громко — деплой/S99
  рестартует движок сам, следующий тик перезаявит при реальном отличии
  контента. Путь crash-restart супервизора (`procManager.ensure`)
  коалесингом НЕ подавляется: ensure ни маркера, ни pending не читает —
  смерть движка переспавнит его на новый конфиг даже быстрее; если движок
  уже переспавнен после последней декларации — лишний recycle снимается без
  шума. Провал recycle держит pending с повтором следующим тиком (прежняя
  строка «повторит на следующем тике» не работала: конфиг на диске уже
  сошёлся, диффа нет). Пины текстов синхронизированы («молчат 3 мин» →
  «≤4.5 мин, снимаем по вердикту»), docs/admin обновлены. Переход цикла
  пинов цитат v1.18.11 → historical — механика первой ноги нового цикла
  (как ноги v1.18.11). Тесты-приёмка: маркер снимается по обеим веткам
  вердикта и по отказу свопа (epoch_clear_test), TTL-граница 260/280с,
  правки через 5с → ОДИН recycle / через 20с → ДВА, «не через deploy.epoch»,
  переспавненный движок не рестартуется, провал recycle ретраится
  (recycle_coalesce_test); полевые критерии SRE после батча:
  recycle ≤10/сутки, ноль пар <30с.
### Added

- **Conntrack-observability (батч v1.19.0, п.2 протокола архкома acf5144d;
  позиции Security 5ead0d7f / SRE c1b97885)** — тик демона читает proc-файлы
  таблицы только-на-чтение (count/max); мутационный инвариант ADR-0002.8
  «M1-manual» сохранён целиком: продукт не применяет кап/таймауты и никогда
  не флашит таблицу (безусловный flush запрещён навсегда; механический
  grep-pin TestConntrackObs_MutationGrepPin режет регресс и по файлам ноги,
  и по security_chains). `kgate status` несёт поле `conntrack`:
  `count=525/max=32768 (1%) recyc=N`, при выключенном модуле/до первого
  тика — честный `n/a` (daemon.go:2000), дампа таблицы нет нигде (PII
  потоков — только счётчики). Пороги верба 50/70/90% — info / WARN
  log-once / CRITICAL (conntrack_obs.go:60), пер-армирование порога только
    после спада ≥5 п.п. — hover у порога лог не флудит. Триггер
  «count>10000 держится ≥30 мин» — loud CRITICAL-строка в лог + суффикс
  `TRIG>10000≥30m` в статусе (conntrack_obs.go:155) — профиль осадка
  мёртвых relay-сессий инцидента 23.12 («table full, dropping» ×4/сутки).
  На каждый подтверждённый recycle движка — снапшот-строка
  `conntrack@recycle #N` + счётчик срабатываний (conntrack_obs.go:185):
  полевое доказательство приёмки SRE «nf_conntrack_count<3000 в
  деплой-окне». Провязка тика — supervisorTick (daemon.go:2524). Тесты:
  fake-sysfs границы 49/50/70/90, гистерезис warn-once, отсутствие файлов
  = n/a и пер-арминг при возврате, 30-минутное окно триггера (не мгновенно,
  одна строка, сброс ниже порога, новое окно при рецидиве), счётчик
  recycle-снапшотов.

- **Гигиена памяти (батч v1.19.0, leg-4, протокол п.4: карточки
  acf5144d/5ead0d7f/c1b97885) — anti-thrash guard, bounded-ротация собственных
  логов, правило сайзинга.** (4a) Тик супервизора сравнивает HeapInuse демона с
  `limits.memory_mb` (memguard.go:58): строго больше 90 % — WARN log-once
  («GOMEMLIMIT ниже живой кучи, режим GC-thrash»), в статусе `mem: pressure` +
  `heap_mb` (MiB последнего замера); состояние держится до строгого сброса ниже
  70 % (гистерезис: полоса 70–90 молчит, не спамит; после сброса новый перелёт
  вербанул снова — обе границы наблюдаемы на soak). При нулевом лимите guard
  memstats не читает вовсе (STW-цена платится только за включённую кнопку),
  статус честный `n/a`. Fake HeapInuse — через шов `MemStatsFn`
  (memguard.go:39); мутаций рантайма нет: guard детектит misconfig, не лечит.
  (4d) Бounded-ротация теперь на всех sinks собственных логов продукта:
  полевой корень — singbox.log вырос до 751МБ, потому что контур `log_max_mb`
  знал только kgate.log (daemon.go:2566). Схема (daemon.go:2626): превышение
  порога сдвигает цепь поколений `.1 → .2` (`logRotateCopies` = 2, старейшее
  вытесняется), хвост последних `logRotateKeepBytes` (10МБ) пишется в `.1`,
  текущий файл усечён до нуля с сохранением inode (писатели — O_APPEND-fd
  logger'а демона и sing-box с fd, унаследованным при spawn, — не отрываются;
  rename sink'а запрещён). Состояние цепи — имена файлов на диске, а не
  память: ротация переживает рестарты; легаси-файлы вида `singbox.log.old`
  (ручные полевые) продукт не трогает — сжатие/удаление остаётся линией
  деплоя/SRE (протокол п.4). Новый knob не введён: порог — существующий
  `daemon.log_max_mb` (дефолт 50МБ, кламп снизу 12), потолок одного sink'а на
  дефолтах ≈70МБ. (4b) Доксы сайзинга: правило
  `memory_mb ≤ (MemAvailable_idle − stubby_RSS − headroom)/2` с полевым
  значением Ultra 256 (requirements.md); коррекция комментария стековых портов
  (config.go:998): экземпляров stubby на коробке 6 суммарным RSS ≈36МБ по
  замеру 23.12, а не «×2» по паре портов 40500/40501. Поверхность статуса
  дополнена полями `heap_mb`/`mem` (аппенд в конец структуры, CR-075:
  задекларированы в docs/api/endpoints-status-verify.md); в
  troubleshooting-таблицу — расшифровка верб `memory: WARN`/`logrotate:`.
  Дефолт `memory_mb: 0` = off не тронут (обратимость, limits.go). Тесты:
  гистерезис 90/70 с байт-точными границами, log-once, сброс состояния при
  рестарте limit→off, цепь/глубина ротации/движковый sink с сохранением
  легаси (темпоральные кейсы на маленьких капах через шов `logRotateKeep`).

- **DNS chain-view в status (вишлист №4, archcom 23.12 п.5, leg-5/kgate-015)**:
  `status.dns_chain` (сборка — `dnschain.go:242`, подключение в status() —
  `daemon.go:2094`) — цепочка DNS одним когерентным блоком: dns-in :5354
  (`addr/mode/answers` — ответ по кэшированным detour-пробам тика),
  per-upstream `{id, state, since, last_probe, p50_ms, loss ring «ok ok LOSS»,
  backoff_rounds}`, ndn-плечо, detour, и `failover {on, since, pending
  «2/3 to ON» / «8/10 to OFF»}` со своим staleness. Все поля читаются
  СВОИМ кодом только из кэшированного валидированного tick-состояния
  мониторов — ноль живых iptables/ndm-проб в момент вызова status
  (класс b83f0d40; регресс-пин `TestStatus_DNSChain_NoLiveProbes` пинит
  точное число shFn/ndmcFn-вызовов статуса), протухший кэш помечается
  `stale Ns` вместо ретуши живой пробой. `kgate status` печатает
  текстовый блок `=== dns chain-view ===`; панель несёт `dns_state`/
  `dns_chain` данными (UI-карточка — отдельная линия, прецедент
  failover/ru_mode).
- **Первичное поле `status.dns_state` — одна строка dns state-машины**
  (`healthy | degraded(since ts) | dead(all,since ts) |
  failover-ON(since ts, n/10 to OFF)` + суффикс `failover-pending(n/3 to ON)`;
  словари `unmanaged`/`starting` сохранены). Дериват — прежние `dns`,
  `dns_rules`, `failover` остаются байт-совместимым словарём kgate-015 п.4
  для клиентов ≤1.18.11 (аддитивность: новые ключи только в конец
  структуры). Первичное и дериват поля собраны из ОДНОГО снимка состояния —
  двойной флап двух статус-полей (3bd9fe18, семья «учётка врёт») убивается
  как класс.

### Changed

- **DNS health: dwell-гейт выхода degraded→healthy (archcom 23.12 п.5)** —
  восстановление (`dnshealth.go:181`) требует `recoverStreak=2` И пребывания
  в нездоровом состоянии ≥2 probe-раунда (~120с при дефолтном интервале;
  ts-метки эпизода — since/lastProbe в step, dns_failover.go:116 — since
  флипа фейловера): одиночный
  транзиент = один эпизод 2 минуты вместо стробоскопа (p50-канал, где
  серия успехов уже выполнена на входе, раньше давал однораундовый флип).
  Порог входа 1/3 НЕ поднят (маскировка хуже флапа — PA/AL единогласно),
  `dead=3`, p50-канал входа, backoff мёртвого апстрима и гистерезис
  DNS-FAILOVER 3/10 не тронуты (пины тестов). Счётчик dwell — в РАУНДАХ
  пробы, не wall-clock (интервал — knob `dns.health.probe_interval`).
  Приёмка волны — парой метрик M5.1 (flaps/hour ≤ pre-fix/2) + M5.2
  (30% loss → degraded ≤2 циклов; 5% → healthy), pre-fix базлайны — leg-0.
- **Отказ autoup больше не записывается на счёт оператора: маркер
  `autoup-failed`, adoption только по наблюдавшемуся up, лестница ретраев
  ≤38 мин, поле `autoup` в статусе** (v1.19.0-батч leg-6 п.6; протокол
  архкома acf5144d, дизайн PA b587fe0d, приёмка AL 6900aa43 M6.1/M6.2;
  полевые прецеденты 78e4b99/rc2 и 660ce828: после бута ndm отвергал
  подъём Proxy0, супервизор через 90с ложно принимал это за «веб-тумблер
  вниз», переписывал intent=down — туннель висел выключенным до ручного
  `kgate toggle on`). Четыре атома:
  (а) маркер `/opt/etc/kgate/autoup-failed` `{reason, ts}` пишется при
  исчерпании рестарт-цикла bootAutoup (daemon.go:1862) и живёт до
  успешного up любым путём (daemon.go:1527), явного `kgate toggle off`
  (хендлер снимает немедленно) или перехода up→down;
  (б) adoption-ветка flapSelfHeal принимает внешний down только при
  `proxyUpSeen` — Proxy0 хоть раз наблюдался up с момента бута
  (daemon.go:1425); never-up down = незавершённый autoup: intent не
  трогается, тик тихий (лог-once), бюджет ретраев у лестницы;
  (в) лестница ограниченных ретраев 1/2/5/10/20 мин (≤38 суммарно,
  daemon.go:1884), re-check intent перед КАЖДЫМ шагом (паттерн 42f51a52;
  off-клик останавливает мгновенно), после потолка — тишина и честный
  статус, НИКАКОГО переворота intent;
  (г) аддитивное поле `autoup: pending|ok|failed(reason, ts)` в конце
  `kgate status` (daemon.go:2114, omission когда autoup не запускался):
  без reason-поля сценарии «оператор» и «отказ autoup» неразличимы —
  условие приёмки AL. Осознанный компромисс протокола: РЕАЛЬНЫЙ веб-down,
  щёлкнутый в never-up окне, принимается с лагом до ~38 мин (после
  исчерпания лестницы); `kgate toggle off` уважается мгновенно всегда —
  строка продублирована в docs/admin/operations.md. М6.3 (сессии не
  рвутся) не затронуто: новых рестартов движка нога не вносит.

- **Конвергенция выдачи подписки: поколение = две пробы по сырым байтам,
  расхождение — не применяем** (волна v1.19.0-batch, нога L7; протокол
  архкома 23.12 item 7 — позиция PA b587fe0d, решение acf5144d, корень —
  инцидент полуротации 49da1872 и «лотерея фронтов» RC3 90f6fa5a).
  Refresh-цикл демона и CLI `kgate subscribe add/update` фетчат ДВЕ пробы
  с интервалом 15–30с: байт-в-байт совпали — применяем; разошлись — НЕ
  применяем, громкий вердикт feed=divergent(since, attempts) в
  subscribe-state, backoff пар по 5 мин до лимита 3, затем обычный
  fail-backoff; retry-until-stable запрещён (Security 5ead0d7f: расхождение
  = вердикт «подозревай ротацию у провайдера, спроси выдачу — была ли
  ротация», а не повод долбить CDN). ЭВРИСТИКА БЕЗ field-map провайдера
  (п.7: блокер «нужен field-map» опровергнут — конвергенция по СЫРЫМ
  БАЙТАМ, не по семантике полей): generation-fp = sha256(raw body)+len
  (converge.go:62), протокол пары — ConvergeWith (converge.go:97);
  провайдерский канон fp sha256(password после «:») (21965ddc) живёт
  отдельной осью и не конкурирует. Churn-guard: одна double-fetch пара на
  refresh-цикл (single-flight), floor цикла 5 мин. subscribe-state: новые
  поля feed_fp / diverged_since / diverged_pairs; `kgate subscribe status`
  показывает с роутера поколение feed_fp, last_attempt, last_result и
  громкий feed=divergent — частичное закрытие вишлиста №6 (68a885ef).
  Серия расхождений переживает рестарт демона (state — источник), совпавшая
  пара снимает вердикт и фиксирует feed_fp применённого поколения;
  расхождение НЕ двигает feed_fp — старое поколение активно
  (subscribe_refresh.go:861).
- **commit-confirm-revert CLI-apply подписки** (тот же протокол, инвариант 2
  8d94ea2a): после apply — фаза commitConfirm (healthgate.go:314):
  handshake-проба живого подключения (для подписочной ноды socks/egress)
  в окне 15с. Auth-отказ при живом прежнем поколении → АВТО-откат на
  config.json.bak + loud (инвариант: никогда не оставлять применённым
  неподтверждённое ПОКОЛЕНИЕ при живом прежнем). Матрица red→red keep
  subscribe-гейта 1.18.11 НЕ сломана и увязана: при красной базе
  auth-отказ оставляет новый конфиг громко (откат вернул бы причину —
  кейс ротации) с вопросом выдаче. Окно истекло без вердикта — решает
  boot-tolerant egress-цикл (board 7219a991 не регрессирован). Состояние
  подписки при непройденном confirm НЕ пишется (reject-до-записи,
  Security 5ead0d7f).
- **`kgate ru on --from FILE --expect-fp <bare>,<auth>`** — сверка учётки с
  парой fp из формального ready-верба провайдера ДО ЛЮБОЙ записи
  (урок 97c7481b: двухфазная выдача секретов, преждевременный материал с
  плейсхолдером не смеет стать живым поколением): несовпадение = отказ,
  роутер не тронут (main.go:106). bare = sha256(password после «:»)[:12]
  (провайдерский канон, 21965ddc), auth = sha256(full userinfo)[:12];
  base64-файл и percent-encoded userinfo разбираются по декодированному
  значению.


- **Кап 8MiB фетча фида больше не усечёт молча** (Security item 7,
  5ead0d7f): прежний io.LimitReader обрезал переполненный конверт в
  байтовый префикс ЧУЖОГО поколения — парсинг его пропускал (обрыв после
  последнего валидного URI), и обе пробы конвергировали детерминированно.
  Теперь переполнение — явная ошибка цикла без тела (subscribe.go:1319):
  ровно 8MiB — валидно, 8MiB+1 — fail-loud.

## [1.18.11] - 2026-12-23

### Fixed

- **RU-кред переживает deploy: merge сохраняет роутерную учётку при частичной
  локальной декларации** (ru-cred-sync; поле 23.12, карточка 27fe5bdd —
  «RU-обход то работает то нет»). Ноутбучный yaml с `subscription.ru_exit`
  без `uri` (например только `enabled`+`exit_devices`) считался полной
  декларацией и перетирал роутерный `uri` пустым: `augmentRUExitOutbound`
  (ru_failover.go:584) становился no-op, RU-выход умирал после каждого
  deploy до повторного `ru on --from`. Фикс — три точки:
  (1) `MergeRUExitFrom` (config.go:216) сохраняет роутерные `uri`/`account_ref`,
  когда локальный блок их не несёт (локальный `uri` — осознанная замена,
  побеждает); wholesale-ветка дополнительно спасает локальный `exit_devices`,
  который не учитывался в `RUExitDeclared`;
  (2) deploy config-стадия (deploy.go:528) мерджит и при частичной
  декларации, с честной строкой о сохранении учёта;
  (3) managed-набор passthrough стадии Files() (`managedRenderTags`,
  deploy.go:582) считает ru-exit kgate-рендером по ЭФФЕКТИВНОЙ декларации
  (локальной или роутерной): laptop без uri больше не делает ru-exit
  «операторским» — ротация кредов не роняет деплой fail-loud «расхождение
  версий» (класс самострела f1e759e8). Плюс атомарность `ru on/off/node`:
  персистентность yaml ДО обновления памяти демона (ru_bind.go:560) — отказ
  записи не оставляет поколение в памяти/живом конфиге, которого нет на
  диске. Контракт источника истины задокументирован в
  examples/kgate.yaml.example: кред живёт только в роутерном yaml, ноутбук
  несёт режим/opt-in. Тесты: field-repro deploy-merge через model.Load
  (roundtrip, класс ef28ffc7), preserve-контракты merge, managed-набор из
  роутерной декларации, отказ персистентности не меняет память.
- **Гонка health-гейта `subscribe update` — ложный FAIL больше не откатывает
  рабочее поколение** (board 7219a991, инцидент 23.12): post-swap гейт
  (internal/deploy/healthgate.go:192) начинал egress-пробы сразу после
  консультативного waitUp, без окна бута демона: после swap+рестарта S99
  data-plane поднимается до ~60с (AutoupDelay 25s + tick-отложенный спавн
  движка), а waitUp ловил stale ndm «state: up» (down-верб S99 stop
  best-effort, на wedged ndm-core не доезжает) → окно 4×5s истекало ДО
  подъёма → EOF×4 → ложный FAIL → авто-откат на РАБОЧИЙ конфиг. Фикс
  (L4-паттерн waitDaemonBoot, уже живший в deploy-автогейте): (0) окно бута
  API демона перед консультацией (недоступность API вердиктом не является —
  решают пробы); (б) boot-tolerant окно проб subGateProbeAttempts=12
  (internal/deploy/healthgate.go:65) ≈ 55-60с покрывает штатный бут, 2
  зелёных подряд по-прежнему обязательны; (в) pre-swap baseline-проба
  (internal/deploy/healthgate.go:139) = матрица было/стало протокола
  8d94ea2a (зеркало subscribeObserveTick демона): green→red = регрессия →
  откат, red→red (кейс ротации: старый конверт и есть причина) → новый
  конфиг ОСТАВЛЕН громко, откат вернул бы причину. Сеам daemonUp
  (client.PingDaemon) подан в CLI-замыкании main.go.
- **autoup: off-клик владельца в окне ожидания/ретрая больше не затирается**
  (P2 follow-up приёмки L4, чекпойнт 42f51a52): bootAutoup
  (internal/daemon/daemon.go:1569) перепроверяет intent=down ПОСЛЕ waitPort
  (до 60с) и МЕЖДУ попытками bounded-retry — подъём отменяется/прерывается
  громко, intent владельца уважается (прежде writeIntent(up) затирал
  off-клик, принятый в окне).
- **fetch подписки: cache-busting против «лотереи фронтов»** (полуротация
  23.12, протокол 8d94ea2a): фетч шлёт Cache-Control/Pragma: no-cache
  (internal/subscribe/subscribe.go:1284) — CDN-edge обязан ревалидировать
  конверт у origin, а не отдавать закэшированное старое поколение кред.
  Конвергенция выдачи ДО отзыва старых кред — серверный гейт ротации
  (hysteria-сторона); клиент не усугубляет полуротацию своим кэшем.

- **Статус больше не врёт: relay-liveness по отслеживаемому состоянию,
  Proxy0/Stack/Debug из одного рендера** (status-coherence; поле 23.12,
  семья b83f0d40 — «relay: DEAD при живом листенере», разрыв тройки
  Proxy0/Stack/Debug внутри одного ответа). `relayAlive` (relay.go:142)
  читает отслеживаемый канал смерти слушателя под relayMu вместо свежего
  TCP-dial: прежний dial под load/EMFILE падал к живому листенеру →
  ложный DEAD, мигающий между вызовами; never-started = DEAD (байт-совместимо
  с прежним dial к пустому порту). status() (daemon.go:1714) выводит
  Proxy0/Stack/Debug из ОДНОГО рендера `show interface Proxy0` — когерентная
  тройка + 1 ndm-вызов вместо 3 (прежние 3 могли разойтись внутри ответа
  при breaker_cutoff посреди status). Тесты: TestRelayAlive_TrackedLiveness,
  TestStatus_Proxy0SingleRender; daemon -race зелёный.

## [1.18.10] - 2026-12-23

### Fixed

- **DOT_DIRECT рендер-фикс — нога `dns.fallback.dot_direct` больше не валит
  движок** (direct-форма без detour-ключа dnsDetourOf internal/daemon/configgen.go:437,
  порядок «декларация первична» IsFallbackLeg internal/model/config.go:1090,
  fail-loud инвариант lintNoDirectDetour internal/daemon/configlint.go:315)
  (полевой дефект 23.12 на v1.18.9, откат выполнен продуктивно): включение
  `dns.fallback.dot_direct: true` рендерило запись движка с `"detour":
  "direct"` — sing-box 1.14 отвергает detour на встроенный пустой
  direct-outbound НА СТАРТЕ (FATAL «detour to an empty direct outbound makes
  no sense», инициализация детур-диалера в transport Start): движок умирал,
  LAN оставался без DNS на cache-miss. `sing-box check` класс не ловит (box
  конструируется без Start) — гейт check→swap→restart проходил, мина
  взрывалась уже на поднятии движка. Форма жила в рендерере с kgate-015 (тот
  же класс, что у старого подписочного шаблона); dot_direct стал первым
  нетуннельным апстримом в детур-декларации поля и вскрыл её. Фикс:
  нетуннельные апстримы (легаси и ноги) рендерятся БЕЗ ключа detour —
  единственная валидная direct-форма 1.14 (plain dialer: прямой dial по
  OS-маршрутизации мимо туннеля; при смерти туннеля дефолт роутера падает на
  WAN — нога выживает); detour декларированных туннельных ног не изменяется
  (полевой repro-тест: route.final=sub-proxy, декларация держит kgate-up-0 и
  dns.final). Порядок рендера: синтетические ноги (маркер fallbackLeg) всегда
  ПОСЛЕ декларации — нога не отнимает kgate-up-0/dns.final даже при
  doh-only-декларации (прежний чистый proto-rank выводил dot-ногу вперёд).
  `kgate config lint` усилен против класса: CLI кормит lint ЭФФЕКТИВНЫМ
  множеством (ноги в зоне покрытия — lint поймал бы дефект пре-деплой),
  сверка stray-detour на нетуннельных записях + жёсткий инвариант «ни одна
  dns.servers не несёт detour на пустой direct».

- **RIDE-THROUGH из ЖИВЫХ биндингов — окно защищает VPN-устройства, а не
  декларации** (захват CaptureRideThrough internal/policy/ridethrough.go:148;
  исполнители internal/daemon/ridethrough.go:102, internal/deploy/ridethrough.go:79)
  (полевой бой 23.12, кандидат v1.18.10 P2: живой iPhone в VPN-политике ndm
  через наследование сегмента `policy Home VPN` — вне yaml-деклараций — окну
  был невидим и не защищён в окнах деплоя; journal-закон смертей транспортов
  в окна операций). Окно v1 считало только явные host-биндинги
  `host <MAC> policy VPN` и снимало их unbind-вербом — на живой политике с
  VPN-сегментом это молча не работало двояко: сегментно-наследованные
  устройства не захватывались, а unbind явного биндинга ронял устройство
  обратно в VPN-наследование сегмента (окно-пустышка для ТВ/core-51).
  Теперь захват = ЖИВАЯ эффективная VPN-принадлежность одним read-only
  чтением ndm (running-config host-биндинги ∪ рендер `show ip hotspot`:
  эффективный `policy:` association-рендера ИЛИ вывод сегментного
  наследования design-рендера); временный верб окна — явный
  `host <MAC> policy NO-VPN` (перекрывает наследование сегмента, uniform
  для обоих классов); стейт-файл хранит ПРЕД-оконный биндинг класса
  ("VPN" = явная привязка → возврат rebind VPN; "none" = наследование →
  возврат снятием временной привязки) и пишется ДО вербов, как прежде.
  Guard оператора класс-осведомлён (отпечаток окна NO-VPN vs чужая
  привязка), легаси-окна v1.18.9 закрываются честно (апгрейд посреди окна
  не теряет привязки); клин-текст ndmc в секции hotspot сужает захват до
  host-биндингов (fallback v1.18.9, громкий WARN), в running-config —
  fail-closed. YAML-декларация не самостоятельный источник захвата (возврат
  «из декларации» молча применил бы её поверх операторского keep-дрейфа) —
  она входит через живую материализацию в running-config. Границы: сами
  сегментные биндинги окно не переворачивает; offline-устройство под
  VPN-сегментом без host-биндинга неперечислимо. Полевая верификация
  захвата на живом роутере: 7 устройств (iPhone class=none в их числе)
  против 2 декларационных в v1.18.9.

- **NO-MASQUERADE LAN-src на utkg — нога C (per-device RU-exit) ожила на
  живом трафике** (полевое доказательство M1 деплоя v1.18.9, 23.12;
  applyExitNat internal/daemon/exit_nat.go:157, вайринг в тике
  internal/daemon/tun_apply.go:228):
  нога C v1.18.9 проложена верно — ip-rule 96/97 заводят exit-устройство в
  tun-in (`utkg`) с реальным src, /32-гранулы отрендерены, — НО ndm
  (KeeneticOS) маскарадит LAN-src, уходящий через `utkg`, в адрес интерфейса
  `10.54.1.1` (= `tunInetAddress4`): clash-connections несут src
  `10.54.1.1`/`127.0.0.1` вместо `192.168.1.x`, /32-гранулы реальный src не
  матчат, живой RU-egress ноутбука = NL вместо cloud.ru (сценарий владельца
  «обход провайдера через RU-узел» не работает; счётчики utkg растут).
  MASQUERADE на utkg в kgate не рендерится вовсе (поиск по репо — ноль
  вербов): это собственный nat-рендер платформенного ndm на появившемся
  tun-интерфейсе, снять его «из ndm» продуктовой поверхностью kgate нельзя.
  Фикс — исключение ДО маскарада: демон держит собственную цепочку
  `KGEXITNAT` на позиции 1 `nat POSTROUTING` (jump `-D`+`-I … 1`, дисциплина
  SBREDIRECT/KILLSWITCH4 — ndm затирает nat, перезакладка КАЖДЫЙ тик),
  внутри per-device `-s <IP>/32 -o utkg -j ACCEPT` (ACCEPT в nat = src не
  переписывается); прочий LAN RETURN'ом проходит дальше в правила ndm — его
  маскарад не тронут. `-o utkg`-скоуп обязателен: без него LAN/прямой трафик
  exit-устройства (правило 96 → main → ISP) потерял бы ISP-маскарад и ушёл к
  провайдеру с приватным src = чёрная дыра. ИНВАРИАНТ ноги C сохранён:
  исключение вооружается ТЕМ ЖЕ единым резолвом `resolveExitDeviceHosts`
  (routes_exit.go:86)
  (набор из `Devices[].RUExit` = условие рендера /32-гранулы = условие правил
  96/97) — исключение ⟺ гранула ⟺ ip-rule по построению; off / пустой список
  / нерезолв снимают все три поверхности. v4-нога только (симметрично
  правилам 96/97 и /32-форме гранул); не-v4 хост списка — громкая строка
  (log-once), исключения нет. Снятие: опустошение списка/off — идемпотентный
  remove-скрипт с пост-проверкой; выход из tun data-path (rollback) и
  downgrade-путь несут снятие цепочки в `killswitchRemoveScript` +
  ghost-детект (nat-призрак переживает kill -9, как kill-цепочки); призрак
  после рестарта демона снимает одноразовая проба. Сигнатурная сверка
  `-t nat -S KGEXITNAT` + один пере-apply + громкий log-once (паттерн
  killChainsOK/sig2). Типичный ландшафт (список пуст, никогда не вооружали) —
  ноль вербов. Отклонены: исключение в ndm-рендер стадии деплоя
  (ndm-commands.sh) — список динамический (`kgate ru devices add/remove`
  будит route-engine без деплоя), статический скрипт стадии за ним не
  успевает; и сегмент-wide no-masquerade — теряет per-device точность
  (маскарад снимался бы со всего LAN, не только устройств списка).
- **ДЕПЛОЙ-АВТОГЕЙТ ждёт бут демона, а не скипает его** (окно API
  internal/deploy/autogate.go:123, сеам internal/deploy/autogate.go:151,
  проба internal/client/client.go:117; полевой deploy 3 23.12 — продолжение
  wishlist №2 68a885ef): connection refused к daemon mTLS API в окне
  рестарта демона читался как «staged/partial-установка» — гейт
  ГРОМКО пропускался, Proxy0 оставался down до ручного `kgate toggle on`.
  С этого релиза skip требует ДОКАЗАННОГО отсутствия стека: если движок не
  несёт туннель, автогейт сначала выжидает окно готовности API (retry с
  бэкоффом, граница `deploy.GateBootWait` ~45с) — ожил = идёт штатный
  вердикт (waitUp/proxy0/egress), не ожил = прежний громкий skip. Окно
  сужается тестами через сеамы (gateBootPause/gateBootDeadline), живого
  роутера в тестах нет.
- **AUTOUP-ГЭП: стартовый подъём туннеля intent-драйвен, opt-out явный**
  (reconcile internal/daemon/daemon.go:1567, ключ
  internal/model/config.go:146): недекларированный `daemon.boot_autoup`
  (zero-value false в полевом yaml) молча глушил горутину подъёма — поле
  2026-11-11 (холодный деплой) и 23.12 (после рестарта демона Proxy0
  поднимали руками); наблюдение ee915dba («один зелёный прогон ≠ гарантия»).
  Контракт: ключ становится *bool с дефолтом true — недекларированный =
  поднимать; явный `boot_autoup: false` (yaml/env KGATE_DAEMON_BOOT_AUTOUP)
  остаётся легитимным OFF-knob'ом, но ГРОМКИМ (строка пропуска в логе).
  Сам подъём — дисциплиной toggleHandler: intent=down владельца уважается,
  intent=up/нет файла → ждём движок (:1080), уже up → без верба, отказ
  ndm-core в окне бута — bounded-ретрай ровно 3 верба (шторм недопустим),
  финальная строка с remedy. Операторский off-switch — `kgate toggle off`.
- **ru_mode в `kgate status` отражает effective-конфигурацию** (словарь
  internal/daemon/ru_failover.go:452, семья b83f0d40): поле 23.12 —
  `kgate status` печатал `ru_mode: direct`, пока `kgate ru` докладывал
  «включен»: поле было словарём ЭПИЗОДА монитора (nil/off/ON-без-цели →
  direct), а per-device RU-EXIT v1.18.8 (declaration
  `subscription.ru_exit.enabled` + непустой `exit_devices`) в статусе не
  виделся вовсе. Словарь расширен: `direct` (off ИЛИ on с пустым списком —
  on ≡ off по поверхности правил), `ru-node` (on + exit_devices:
  устройства реально идут через российский узел; узел/адрес — `kgate ru`),
  `failover-tunnel` (живой эпизод монитора с целью — сильнее декларации),
  `«—»` (нет tun-секции). Источник истины один — живой конфиг демона
  (handler `/api/v1/ru` синхронизирует декларацию в память и yaml на
  каждый apply; отдельного кэша статуса на CLI-side нет).

## [1.18.9] - 2026-12-23

### Added

- **RIDE-THROUGH — VPN-устройства переживают окна kgate-операций на direct**
  (RideThroughOpen/RideThroughClose internal/deploy/ridethrough.go:51, internal/deploy/ridethrough.go:118)
  (полевой закон 8 дней journal: смерти SNX-транспортов ровно в окна
  deploy/toggle, транспорты не автореконнектятся). На окно рестарта/выключения
  стека host-биндинги политики VPN временно снимаются (устройства уходят на
  честный дефолт direct = ISP) и возвращаются после подтверждённого подъёма:
  `kgate toggle off` открывает окно ДО опускания Proxy0, `kgate toggle on`
  закрывает после подъёма; полный деплой открывает окно CLI'ем до остановки
  Services и закрывает после финального гейта (крах CLI посреди окна закрывает
  тик демона — один стейт-файл `/opt/etc/kgate/ridethrough.json` для обоих
  исполнителей, запись файла ДО вербов = восстановимый след). Возврат
  идемпотентен; правка привязки оператором В окне сильнее окна (громкая
  строка); deploy никогда не меняет policy-стейт молча — окно закрывается при
  любом исходе. Граница v1: только host-биндинги VPN (сегментные — follow-up);
  движковые крэши не окно (анти-шторм ndm-записей).
- **DEPLOY-АВТОГЕЙТ — деплой не отчитывается успехом с мёртвым туннелем**
  (окно ride-through internal/deploy/ridethrough.go:51)
  (wishlist №2; прецедент 23.12: rc=0 при FAIL verify + Proxy0 down и ручном
  toggle on). Любой недря-деплой заканчивается финальным гейтом «proxy0 up +
  egress жив»: proxy0 — решающая ssh-проба `show interface Proxy0` (missing =
  fallback-режим легитимен, вердикт по egress; неубедительный вывод —
  fail-closed), egress — socks5-проба через роутер (2 зелёных подряд, окно 4
  попыток — зеркало post-swap health-gate), подтверждение демона через mTLS
  API — консультативно. Не подтвердилось — ОДИН автотоггл-ретра
- **RU-EXIT src-fix — per-device RU-выход заработал на VPN-политике** (полевая
  (resolveExitDeviceHosts internal/daemon/routes_exit.go:76, резолв списка internal/daemon/configgen.go:781)
  находка v1.18.8, тикет 3560b9ca): релейный путь VPN-политики (ndm Proxy0 →
  hev-socks5-tunnel → sing-box mixed-in) входит с `src=127.0.0.1` — SOCKS5
  несёт только назначение, /32-гранулы `exit_devices` не матчились, ру-класс
  перехватывала loopback-гранула (direct-ru): рендер был корректен, путь — нет
  (clash connections src=127.0.0.1 ×1021, chains direct-ru ×5 / ru-exit ×0).
  Фикс — вариант «tun-in стек»: route-engine заводит трафик exit-устройств в
  СУЩЕСТВУЮЩИЙ tun-in (utkg) парой ip-rule ВЫШЕ ndm-марок per-device политик —
  `96: from IP/32 to <подсеть> lookup main` (LAN carve-out, паттерн 7850) +
  `97: from IP/32 lookup 5401`; sing-box видит реальный src, гранулы матчатся
  (RU → ru-exit, зарубежное → route.final), остальные VPN-устройства остаются
  на релее без изменений. ndm/hev не тронуты; диапазон 1–99 свободен на поле
  (read-only проба 22.12: ndm-марки 100/101/1150–1153), 96/97 — собственность
  kgate (sweep снимает правила при выводе из списка). Условие армирования =
  условие рендера гранулы (ЕДИНЫЙ резолв `resolveExitDeviceHosts`: режим on +
  VPN-политика + имя в host-таблице + сегмент в `tun.segments`) — путь и
  рендер согласованы по построению; off / пустой список / нерезолв = правил
  нет, не-v4 хост — громкая строка (гранулы v4-only). Смена списка будит
  route-engine (`Nudge`) без ожидания тика. Отклонены: передача src через
  hev-socks5 (SOCKS5 и mixed-in 1.14 src клиента не несут — патч сторонних
  движков вне продукта) и loopback-гранула по факту непустого списка (теряет
  per-device точность: на loopback все VPN-устройства неразличимы, матрица
  владельца «только abyss через RU-узел, остальные RU напрямую» нарушалась).
- **CLI-переключатель `kgate ru devices add|remove|list`** (тикет 1c5b33c5):
  (Use: "devices" main.go:423)
  opt-in список exit_devices поверхностью команды владельца — «устройство
  через RU-узел ↔ RU напрямую» без правки yaml руками (mTLS API демона, ops
  `devices-add`/`devices-remove`; список и так был виден в `kgate ru`).
  Писатель — тот же барьер `model.ValidExitDeviceNames` ДО записи
  (hostname-токен, без дублей), файл атомарен (tmp+rename, 
- **CONFIG LINT — roundtrip-гарантия рендера** (wishlist №3, тикет 68a885ef п.3): `kgate config lint` — автоловушка класса «рендер потерял поле молча» (прецеденты: `detour` — DNS-апстримы рендерились direct мимо туннеля, `mtu` — откат на 1500; дважды за ночь полем). Команда parse'ит текущий yaml → исполняет ТОТ ЖЕ прод-конвейер рендера, что тик демона (блоклист-аугмент → генерация → dns-инвариант poison-санитайзера), офлайн над скелетом → diff → репорт ПОТЕРЯННЫХ/ИЗМЕНЁННЫХ полей. Проверки: (1) декларационное покрытие — tun.mtu, dns.upstreams[] (server/server_port/sni/spki/detour), dns.blocklist.domains ищутся в отрендеренном конфиге по своим местам; (2) обход листьев скелета вне зон собственности рендера (outbounds, experimental, …) — каждый лист доживает до выхода байт-в-байт. Скелет: `--skeleton <path>` либо daemon.singbox_config с диска (на роутере — живой конфиг); на ноутбуке — громкая подсказка со scp-рецептом. Матрица tun — синтетический lint-сегмент (split:off, без geo-требований к скелету; политики устройств/сегментов требуют живой таблицы ndm — вне scope). `--json` для скриптов; код возврата 1 = есть находки (пре-деплой-гейт). Отказ рендера (fail-closed: detour без моста, …) — громкий отказ, не
  (Use: "lint" main.go:293, LintRender internal/daemon/configlint.go:101)

- **DNS-FALLBACK — ноги отказоустойчивости LAN-DNS** (P1 266d48e7; кейс: DNS всей LAN был одноточечным — единственный апстрим DoT через туннель, рестарт туннеля = «can't resolve» на свежих доменах у всех устройств): декларация `dns.fallback` — `dot_direct` (DoT 1.1.1.1:853 НАПРЯМУЮ, переживает смерть туннеля) и `doh_tunnel` (DoH https://1.1.1.1/dns-query ЧЕРЕЗ туннель, alternate resolver-path). Ноги — синтетические апстримы, добавляемые к декларации (`EffectiveUpstreams`, дедуп по ID+пути: задекларированный direct-эквивалент глушит флаг — форма владельца со всеми полями первична; декларация того же сервера через туннель — нет), вторичны по рангу: гонка движка отвечает с ноги, только когда декларированное плечо молчит — auto-failover без флипов, поверх serve-stale (optimistic-кэш) и DNS-FAILOVER (страховка рендера). Полевой профиль провайдера (проба 23.12, тикет 0a756639: прямой UDP:53 деградирован рандом-дропами, прямой DoT:853 жив) учтён синтетикой DNS-FAILOVER — теперь DoT 1.1.1.1:853 direct вместо мёртвой в этом поле udp 1.1.1.1:53. Барьеры валидации: `dns.fallback` без `dns.upstreams` и `doh_tunnel` без декларированного detour-апстрима — fail-loud (детур-режим флагами не включается). Ноги без SPKI-пина — probe-only в ndm-плоскости (пробы/статус есть, ndm-вербов нет — MITM-гейт каскада; чужие dns-proxy-вербы running-config не трогаются). Документация — operations.md § «Ноги отказоустойчивости DNS» (DotDirect internal/model/config.go:923, синтетика-ноги internal/model/config.go:1143).

### Fixed

- **build-feed.sh: Depends индекса — зеркало control пакета** (инцидент
  22.12): индекс Packages хардкодил `Depends: iptables, openssh-server,
  ca-bundle`, а в реальном control v1.18.8 — `iptables, openssh-server`;
  фид обещал зависимость ca-bundle, которой в пакете нет (opkg на роутере
  видел несуществующую зависимость; 22 записи gh-pages чинили вручную).
  Теперь Depends читается из control каждого ipk дословно; при отсутствии
  Depends-строки в control применяется дефолт `iptables, openssh-server`
  (переопределяется env `FEED_DEPEN
- **Race-хелперы тестов — детерминированная синхронизация вместо гонок**
  (mu-арбитраж internal/deploy/deploy_ndm_test.go:30, callsMu internal/daemon/ru_bind_test.go:189)
  (тикет 6a7b5559; полный `-race` по пакетам был красным ТОЛЬКО на них):
  `fakeTransport` (internal/deploy/deploy_ndm_test.go) арбитрует мьютексом
  журнал скриптов/счётчик pty/тела upload-ов — ndmStep гонит каждую
  watchdog-попытку в своей горутине, и три ретрая писали `scripts`
  одновременно; `TestProbeIfacePath_TLSToBothSites`
  (internal/daemon/ru_bind_test.go) ведёт журнал проб под мьютексом —
  probeIfacePath гонит обе TLS-пробы параллельно. Прод-код не тронут,
  поверхность — только `_test.go`.
- **Полнопакетная приёмка `-race -count=10` — анти-петлевой порт 5398**
  (пин порта internal/daemon/dnsfilter.go:76)
  (второе pre-existing исправление ноги, вне тикета 6a7b5559, авторизовано
  координатором 23.12): старт DNS-фильтра в тестах биндит фиксированный
  прод-порт 5398 (`dnsUpstreamPort`, seam'а для инжекции нет); в raced-
  прогоне полного пакета он эпизодически занят, и соседние тесты ловили
  «bind: address already in use» (2 из 3 полных прогонов; соло и unraced —
  чисто; внешний держатель SIGQUIT-охотой не найден). Живые сайты старта
  фильтра (8 шт: dnsfilter_test, cascade_fix, wave2_fix) переведены на
  `startDNSFilterRetry` — ретрай только класса «5398 занят» (окно 2s),
  остальной отказ громкий; сайты с собственной семантикой отказа
  (
- **UX-хвосты подписочного дома (нога D v1.18.9; тикеты f1e759e8, c8b3d94a)**: деплой подписочного дома больше не стреляет собственным гейтом после ротаций. Корень: демон рендерит `ru-exit` outbound из декларации `subscription.ru_exit` и перепинивает фронт (`augmentRUExitOutbound`/`pinRUExitFront`) — apply-копия на ноутбуке отставала, и гейт passthrough «расхождение версий» ронял деплой на собственном рендере (полевой кейс — деплой v1.18.6 22.12). Фиксы: (1) managed-классификация kgate-рендера — `subscribe.PassthroughManaged` (deploy.Files): различающееся тело managed-тега берётся из живого конфига с громкой строкой `Refreshed` (приоритет декларации, унификация с apply-путём, который на рендере демона не фейлит никогда); без декларации `ru_exit` тег остаётся операторским — прежняя защита «расхождение версий … ручная сверка» в силе (reality-out по-прежнему охраняется requirements.md:54); (2) гейт «расхождение версий» несёт рабочее ремеди: «обнови копию — kgate subscribe update, затем повтори deploy» (прежде — только «ручная сверка», а CopyOnlyNotice отсылал к несуществующей команде `kgate subscribe apply` — исправлено на `kgate subscribe update`); (3) порядок снятия apply-копии при провале health-gate: когда новый конфиг ОСТАЛСЯ на роутере (откат невозможен/не подтверждён — новый typed-флаг `GateFailure.ConfigKept`), CLI обновляет apply-копию под живое — следующий deploy проходит гейт копии без ручной сверки; при чистом откате копия остаётся прежней (= живому), состояние подписки по-прежнему не пишется (push-first). Гейт-кейс п
  (RuntimeTagRUExit internal/subscribe/subscribe.go:88, gateGreenStreak internal/deploy/healthgate.go:43)
## [1.18.8] - 2026-12-22

### Added

- **DNS-FAILOVER — LAN-резолв переживает смерть туннеля**: kgate перехватывает DNS LAN на dns-in и вёл все декларированные DoT-апстримы через туннель — при смерти туннеля (auth) резолв умирал целиком, включая веб-панель роутера; RU-FAILOVER тут бессилен (умер транспорт). Теперь при подтверждённой смерти туннеля (clash delay route.final, гистерезис 3 неудач / 10 успехов, интервал 5s) dns-блок движка пересобирается из одного direct-апстрима (plain udp 1.1.1.1:53, минуя туннель — замена, не добавка: detour-апстримы мёртвого туннеля вешали запросы), при оживлении декларация возвращается; direct-апстримы декларации владельца сохраняются со всеми полями (кастомные 8.8.8.8, SPKI/SNI-пины не режутся — TL-решение), синтетический legacy-direct добавляется только если direct-апстримов нет (DNS не дублируется); громкие строки переключения; статус «dns: dead» при фейловере уходит, показывается «failover (direct 1.1.1.1:53)»; состояние без файла, рендер fail-closed под tickMu.

- **DNS-BLOCKLIST — опциональный блок-лист рекламных/трекер-доменов** (фича a9efe4be; кейс: Яндекс ТВ Станция — эфирная реклама/advid/счётчики): декларация `dns.blocklist` (domains и/или include-файл; enabled-флаг) — резолв домена из списка движок отвечает NXDOMAIN (dns-правило predefined rcode 3, первый приоритет в dns.rules — блок не зависит от DNS-FAILOVER и выбора апстрима). Include-файл читается на каждый рендер — правки доезжают без рестарта; мусорные строки вычёркиваются с громкой строкой (fail-closed по домену); включение без содержимого или без dns.upstreams — fail-loud в Validate. Громкие строки «DNS-BLOCKLIST: применён (N доменов)» / «снят»; статус несёт счётчик blocklist=N. Выключение — чистый рендер без списка (roundtrip-класс). Глобально на LAN; per-device — следующая итерация.

- **Кнопка памяти стека (capacity, v1.18.8)**: `limits.memory_mb` — мягкий
  лимит Go-кучи НА ПРОЦЕСС (GOMEMLIMIT-семантика) для обеих кухонь стека —
  демона kgate и sing-box. Корень: heaps kgate+sing-box растут без предела
  на 1ГБ-коробке → kswapd-шторм → волны TCP-connect (рестарт лечил ~10
  минут). Границы 128–512 MiB с громкой валидацией на старте
  (internal/model/limits.go:35); 0 / секция отсутствует = байт-в-байт
  легаси — лимит не применяется вовсе. Точки приложения (одно значение
  `memory_mb`): демон применяет лимит себе при ЛЮБОМ старте `kgate serve`
  (debug.SetMemoryLimit, internal/daemon/daemon.go:1840 — работает и без
  S99), sing-box получает `GOMEMLIMIT` в env при спавне движка
  (internal/daemon/daemon.go:617 — своей конфиг-ручки memory-limit у
  sing-box 1.14 нет, env при спавне — продуктовый путь), S99kgate
  дополнительно экспортирует `GOMEMLIMIT` перед стартом демона (разбор
  `limits.memory_mb` из yaml тем же sed-стилем, что host/dns_filter_listen
  в stop-пути). Статус-поверхность: `kgate status` показывает
  `memory_limit` («256MiB» или «off»; новое поле в конце Status-JSON —
  совместимость клиентов). Рекомендации для 1ГБ-коробки и follow-up
  (GOGC-тюнинг, буферы sing-box) — раздел Capacity в docs/admin/operations.md.

- **RU-exit per-device (opt-in по устройствам, v1.18.8)**: RU-выход cloud.ru
  рендерится ТОЛЬКО для устройств, явно перечисленных в
  `subscription.ru_exit.exit_devices` (имена из `show ip hotspot`;
  декларация internal/model/config.go:95, единый барьер имён
  ValidExitDeviceNames internal/model/config.go:751, писатель
  SetExitDevices internal/ruexit/yaml.go:136 с roundtrip-гейтом через
  model.Load). По умолчанию ВСЕ устройства — RU-трафик напрямую
  (провайдер): пустой/отсутствующий список = ru-exit-правила не рендерятся
  вовсе; зарубежное VPN-политики — туннель как прежде; `ru off` перекрывает
  список. Резолв списка — через существующую per-device матрицу
  (resolveTunSegments internal/daemon/configgen.go:777: имя → host-таблица
  → VPN-политика → IP; нерезолвленное имя/не-VPN политика/сегмент вне
  tun.segments/неприменимые оси = громкая строка с именем, не молчаливый
  пропуск); гео-ветка /32-гранулы списочного устройства целятся в
  валидированный тег ru-exit (internal/daemon/configgen.go:669), сегментная
  нога всех прочих гранул — direct-ru (привязка к живому интерфейсу) или
  громкий reject при мёртвом прямом пути (on-ветка тика
  internal/daemon/tun_apply.go:100). Причины смены LAN-wide формы
  («правила 8/9»: source 192.168.1.0/24 + RU → ru-exit — весь RU-трафик
  сегмента выходил с датацентрового IP cloud.ru): антифрод-пейволл OTT-подписок
  при валидной учётке (инцидент 22.12, TV Station Pro 55). Отказ выбора
  фронта бьёт только списочные устройства; монитор RU-FAILOVER, аугментация
  outbound и семантика `ru on/off/node` сохранены. Диагностика и матрица
  егресса — docs/admin/operations.md; структурные барьеры списка
  (hostname-токен, без пустых записей и дублей, поверхность tun.segments) —
  Config.Validate.

## [1.18.6] - 2026-12-21

### Fixed

- **deploy больше не стирает ru_exit пользователя (контракт «включил один
  раз и забыл»)**: локальный конфиг ноутбука без блока ru_exit при деплое
  больше не вытесняет роутерный — включённый на роутере ru_exit
  переживает deploy; недостающий блок до-мердживается из живого роутерного
  yaml (MergeRUExitFrom internal/deploy/deploy.go:512 на сайте
  ConfigAndCerts-merge, гвард RUExitDeclared с обеих сторон, громкая
  строка «ru_exit сохранён из роутерного yaml»); локальный блок остаётся
  источником истины, когда он есть.
- **semver-сравнение в `kgate update` учитывает prerelease-порядок**
  (Compare internal/update/update.go:124): строка вида `1.18.5-dev.2`
  больше не может сравниться с релизом `1.18.5` неверно — dev-сборки
  поля корректно считаются старше релиза с тем же номером, самообновление
  предлагает релиз, а не считает dev равным или новым (команды
  `kgate deploy` main.go:490 и `kgate update` main.go:876 читают вердикт
  сравнения без ручных проверок версии).

## [1.18.5] - 2026-12-21

### Added

- **Российский выход RU-сегмента без ручной правки yaml**: `kgate ru`
  показывает режим (main.go:912), `kgate ru off` оставляет RU на прямом
  пути через найденный живой не-VPN интерфейс (интерфейс не зашит —
  SelectInterface internal/ruexit/select.go:109), `kgate ru on` и
  `kgate ru node auto|cloud.ru|beget` переводят RU через outbound
  ru-exit (IP выбранного фронта — SelectNode
  internal/ruexit/select.go:137), зарубежный трафик по-прежнему выходит
  через внешние узлы. Включение без реально прочитанной учётки
  отказывается вербатимом «учётка российского выхода не задана»
  (AccountMissing internal/ruexit/select.go:19) и не уходит на NL;
  учётка нормализуется и проходит через машину разбора подписки
  (NormalizeAccount internal/ruexit/select.go:185, гейт коммита 0bd3c80
  на subscribe.Parse). auto держит один здоровый узел и не выбирает
  beget, пока cdn hy2 down. Здоровье прямого пути — набор целей, один
  TCP к пину ya.ru больше не считается достаточным (prodDirectHealth
  internal/daemon/ru_bind.go:65 — «прямой путь не подтверждён набором
  проб»). Автоматика RU-FAILOVER v1.18.4 (флип на sub-proxy/ru-exit и
  откат цели по delay-пробе) погашена: off — детерминированный direct с
  громким reject при мёртвом прямом пути (ruTransitionOff
  internal/daemon/ru_bind.go:206), on — ru-exit, NL-фолбэка нет ни в
  одном режиме.

## [1.18.4] - 2026-12-21

### Added

- **RU-FAILOVER v1.18.4 — автоматический перевод RU-трафика с прямого пути
  провайдера на failover-цель при подтверждённой смерти прямого пути,
  возврат при оздоровлении** (кандидат b5ca5061; поле: провайдер CGNAT-
  блэкхолит RU-направление при живом туннеле — весь RU-сегмент browsing-а
  мёртв). Проба — чистый TCP-dial пинового IP ya.ru `77.88.55.242:443`
  напрямую с роутера (timeout 3s, интервал 5s, ноль ndm-вызовов —
  prodRUProbeDial ru_failover.go:168); асимметричный гистерезис 3 подряд
  неудач → ON / 10 подряд успехов → OFF (счётчики step
  ru_failover.go:181). Цели флипа (коррекция MAIN 21.12, репоинт по
  health — резолвер ruFlipResolve ru_failover.go:448): (1) ПОЛНАЯ —
  выделенный RU-EXIT outbound из yaml-декларации
  `subscription.ru_exit.uri` (model/config.go:74; _ru-креда hysteria:
  сервер отдаёт RU-адрес выхода — чинит даже Яндекса; outbound
  рендерится демоном из декларации под тегом ru-exit идемпотентно —
  augmentRUExitOutbound ru_failover.go:564, delay-проба clash API
  подтверждает живость; машинерия закодирована — при появлении креды
  всё заработает конфигом); (2) INTERIM — селектор подписки sub-proxy
  (NL-выход, восстанавливает весь RU-кроме-Яндекса); (3) целей нет —
  громкая строка, рендер не меняется. В эпизоде ON цель пере-разрешается ~раз в минуту:
  ru-exit деградировал (3 красных) → откат на sub-proxy, оздоровел
  (2 зелёных) → повышение. Флип — на уровне рендера configgen (geo-правила
  гранул ru:direct целятся в failover-цель вместо direct —
  tunGranuleRules configgen.go:673), ререндер + рестарт движка
  fail-closed по тик-паттерну tunTick под tickMu (скелет-аугментация
  декларации в тике tun_apply.go:67); громкие
  строки `RU-FAILOVER: direct мёртв (3 пробы) — RU-трафик переведён в
  туннель (цель: …)` / `RU-FAILOVER: direct восстановлен (10 проб) —
  возврат на direct`; состояние без файла — re-деривация пробами на старте
  (self-healing, философия poison-guard); индикатор `ru_mode: direct |
  failover-tunnel` в `kgate status` и payload панели (bookkeeping).
  Известное ограничение (scope-граница, не забытый кейс): сервисы Яндекса
  недоступны на direct (CGNAT-блэкхол) и через interim-цель sub-proxy
  (Yandex режет TLS с NL-выходов, замер 20.12) — чинит только полная цель
  ru-exit; документировано в docs/admin/segments-and-policies.md;
  Yandex-исключение кодом сознательно не кодировалось.

### Fixed

- **тест-инфраструктура релизного конвейера — герметичность сюиты в чистой
  среде (урок оборванного поезда v1.18.2: зелёный на dev-боксе ≠ зелёный
  в поде)**: дисковый шов `ruleSetDiskProbe` установлен на все
  shipped-skeleton ноги драйверов (13 точек класс-свипом; новый helper
  `stubRuleSetDiskFixture` — os.Stat по tmp-фикстуре, ближе к
  прод-семантике) — тесты больше не зависят от содержимого хостового
  `/opt/etc/sing-box/rulesets`; скан цитат CHANGELOG работает на
  фриз-фолбэке (младшая релизная секция после заморозки `[Unreleased]`).
  Прод-код не тронут (только `_test.go`); полный сюит проверен в
  под-эквивалентных условиях (хост-дерево `/opt/etc/sing-box` замаскирован).

## [1.18.3] - 2026-12-21

### Fixed

- **hotfix4 poison-гвард на state-load dns-health монитора (полевой вердикт
  21.12: второй источник x509-шторма — yaml-декларация демона, переживая все
  чистки, вечно кормила монитор ядом)**: апстримы, загружаемые из стейта для
  health/probe/резолва, сверяются с единым реестром PoisonUpstreams (тот же,
  что у санитайзера hotfix3, — шов policy.IsPoisonUpstream); poison-апстрим
  не входит в рабочий набор монитора — ноль проб/диалов и ndm-вербов, каждый
  отказ громкая строка с именем маркера и файла-источника (Config.SourcePath);
  все-ядо декларация — громкая честная деградация (пустой рабочий набор,
  all-dead CRITICAL штатного пути, роутер/движок не тронуты); detour-фид
  генератора кормится огороженным набором (raw-декларация везла яд мимо всех
  гвардов hotfix3). Регресс-пины: эквивалентность шва policy.IsPoisonUpstream
  с санитайзером (единая матрица вердиктов), отказ при загрузке с dial-пином
  probeFn (ноль dial'ов к poison), all-poison деградация, detour-фид от
  огороженного набора. Старт-строка монитора теперь несёт обе цифры — N в
  декларации, M в работе (расхождение = сработавший state-load гвард); grep
  по старой форме "(N апстримов," строку больше не находит.
- **каскад волна-13 — консолидированный hardening-слайс (гигиена громких
  поверхностей ndm-budget/dns-poison + операторские докс дельты)**:
  маркеры DNS-poison инварианта сверяются регистронезависимо (EqualFold —
  SNI-семейства `dns.yandex.ru` / `.dot.dns.yandex.ru` ловятся в любом
  регистре), добавлен точечный bare-IP-маркер `77.88.8.8:853` (транспорт
  не проверяется: матчится любая форма на этом адресе — порт явный или
  дефолтный для tls/dot, SNI любой или отсутствует); дедлайн sh-вызова
  (потолок 35s) — гонка таймаута с медленным стартом процесса снята
  (spawn-pending: дерево добивает самопроверка спавн-горутины); сентинел
  исчерпания
  ndm-бюджета (32 вызова на тик) сформулирован нейтрально: «вызов не
  выполнялся» читается как ОТЛОЖЕННЫЙ вызов, а не отказ живого core;
  строка `pins: err` проходит StripANSI и экранируется %q
  (log-spoofing-гигиена, зеркало Kept-строк отчёта passthrough).
  Регресс-пины: ledger-гард журнала sh-спавнов (валидация атрибуции
  сирот), startup-only старт-свип сирот (вне старта демона свип не
  выполняется), конкурентный smoke, CopyOnly-поверхность CLI-отчёта
  passthrough, кейс Kept==0 (отчёт без идемпотент-совпадений).
  Громкие поверхности дельты задокументированы для оператора
  (operations.md, requirements.md): sentinel'ы circuit-breaker/budget
  (окно молчания 1 мин → ×2 → потолок 15 мин, само-восстановление при
  первом успешном вызове), ERR(sh timeout 35s), pins: err, сэмпл
  relay-лога 1/100 (lifecycle-строки — пульс, не ошибки; ошибки протокола
  логируются всегда), форматы громких строк DNS-poison санитизации и
  все-ядо fail-loud с ремеди.
- **CLI-путь отчёта passthrough выровнен с каноном микро-раунда-10 (apply
  подписки — третий прод-потребитель PassthroughResult)**: Kept-строка
  экранирована %q (log-spoofing-гигиена; была строка из strings.Join),
  kgate-owned теги с телом живого конфига БЕЗ изменений сведены в одну
  агрегатную строку «заменены штатно, тело живого без изменений» —
  per-tag «ручная правка потеряна» кричал на каждом apply и для рутинных
  штатных замен (кри-волф канала потери); построчная «потеря» осталась
  только для различающихся тел (SkippedChanged). Формулировки
  detour/member-строк выровнены с эталонными поверхностями
  (deploy.Files, daemon refresh). CopyOnlyNotice на CLI-пути структурно
  недостижима (скелет examples/etc/sing-box/config.json несёт только
  owned-константы outbounds, MergeLive несёт freshTags) — зафиксировано
  комментом в printPassthroughReport (main.go:171); пин формы отчёта —
  stdout-захват TestPrintPassthroughReport_Form.
- **ndm-budget слайс (полевой инцидент 20.12, зонд 21.12: fd-пила демона
  10k↔15k с пайп-доминантой — 8420 pipe / 6661 socket у пика; wedged ndm
  core вешал вложенный /bin/ndmc внутри sh-скриптов проб статуса — shell
  вызов таймаута не имел, каждый вешавшийся вызов держал pipe-концы и
  HTTP-конн до смерти дерева, release en masse при распускании клина;
  сериализация тика превращала клин в stall — wedged запрос «show ip
  hotspot» SIGKILL'ился демоном каждые ~2.7 мин)**: (1) shell-вызов
  демона получил потолок 35s, собственную процесс-группу, групповой
  SIGKILL на таймауте и похоронный агент (репа и закрытие пайпов в фоне —
  при True-D-state вложенном процессе пайпы освобождаются в момент смерти
  дерева, вызывающий freed всегда); обёртка тела — builtins-хвост с
  сохранением exit-статуса: dash exec-оптимизация не вырождает процесс
  (валидация атрибуции видит «sh -c»), ненулевой exit оригинала не
  маскируется (check-гейт sing-box и iptables ERR-поверхности в силе).
  (2) Журнал shell-спавнов + старт-свип сирот после рестарта демона:
  валидированный групповой kill по трём проверкам (жив / лидер группы /
  точная cmdline-атрибуция по отпечатку тела — pid-reuse защита), чужие
  процессы выбрасываются из журнала БЕЗ kill (kill-дисциплина 5b7830d2);
  вариант Pdeathsig+trap отклонён недостоверным — шелл-трап не срабатывает
  под ожиданием wedged-внука в подстановке (именно полевой сценарий).
  (3) Circuit-breaker на ndm-вызовы демона (карта 86666d63): budget 32
  вызова на окно тика + backoff при недоступности core — ERR-поверхность
  вызова = клин, окно молчания 1 мин → ×2 за подряд клин → потолок 15 мин
  (один клин на окно вместо клина на каждом тике); отказ ВЕРБА («[C] …
  system failed» — живой core отвечает) и собственный отказ фильтра верба
  клином не считаются; sentinel — ERR-поверхность, совместимая с
  ndmcFailed/ndmExecFailed, reconciler-дисциплина «состояние не тронуто,
  повтор на следующем тике» сохранена. (4) Пробы статуса pins/debugRaw
  переведены с shell-скриптов с вложенным ndmc на ndm-seam — класс «ndmc
  внутри sh» из горячих путей убран: при открытом окне breaker'а пробы
  короткозамкнуты sentinel'ом без спавна, при закрытом — PTY-потолок 30s;
  отказ ndm в статусе громкий (err-поверхность) вместо маскировавшего
  клин «pins: 0». (5) Relay first-frame лог под сэмпл 1/100: ресинк-флуд
  ndm-клиента (каждый LAN DNS/NTP флоу при ресинке, пик 1073 строк/мин,
  kgate.log 15.8MB/день) — lifecycle-шум; ошибки протокола — мимо
  сэмплера, всегда.
- **каскад волна-12b — микро-раунд-10, финальный пин-слайс (докс-правда
  идемпотента, кри-волф канала потери, громкий CopyOnly, пины отчёта,
  состава и цитат)**: гарантия passthrough (requirements.md:54,
  operations.md) дополнена идемпотент-исключением честно в доксах —
  глубоко идентичное тело живого аутбаунда и merged-копии (порядок
  JSON-ключей не важен) не конфликт: no-op keep с громкой строкой,
  замена не отменяется (потерь контента нет). Кри-волф канала потери
  снят: kgate-owned тег с телом БЕЗ изменений (direct из live-скелета)
  попадает в одну агрегатную строку «заменены штатно», построчная
  «потеря» — только для различающихся тел; Kept-строки потребителей
  (deploy.Files, refresh-цикл демона) экранированы %q
  (log-spoofing-гигиена). CopyOnly: не-скелетные теги merged-копии,
  отсутствующие в живом конфиге (оператор вывел reality-out), больше не
  ре-заливаются молча — громкая строка с перечнем и ремеди. Пины:
  refresh-отчёт passthrough (logger-захват: Kept-класс + агрегат + спам
  без Kept красит), точный состав множества kgate-owned (лишний тег в
  наборе молча уводил бы операторские аутбаунды в Skipped), route.final
  из копии в идемпотент-пине (фолбэк обязан ре-армиться с копии),
  клин-фикстура регистро-векторов от константы порога + вектор
  «порог-1» (подъём порога больше не маскирует векторы молча),
  CHANGELOG-цитаты вида файл.go:N резолвятся против пин-дерева
  механической ногой (фикс трижды-заявленной цитаты DNSHosts,
  315→382); честная оговорка uuid-пина (value-неразличимо при
  идентичной паре, семантика охраняется Diverges).
- **hotfix3 DNS-poison инвариант + ndm-харденинг (полевой инцидент 20.12: движковый
  конфиг после деплоя нёс DoT-апстрим 77.88.8.8:853 с SNI dns.yandex.ru при серте
  *.dot.dns.yandex.net — x509 hostname-mismatch каждого обмена, шторм health-проб,
  load 25.61; dns-секция едет из мердж-скелета/подписки МИМО yaml-декларации, яд
  возвращался при каждом apply)**: registry-константа `policy.PoisonUpstreams` с
  обоими инцидентными маркерами (SNI dns.yandex.ru; 77.88.8.8:853 с SNI-семейством
  *.dot.dns.yandex.ru) и санитизация `policy.SanitizeDNSPoison` по контракту
  аддендума-4: poison-апстрим вырезается из dns.servers, dns.final /
  route.default_domain_resolver / dns.rules-ссылки на вырезанный тег переназначаются
  на ПЕРВЫЙ ЧИСТЫЙ апстрим (в инцидентном конфиге — kgate-up-1, 1.1.1.1 DoT, физически
  второй); fail-loud ТОЛЬКО при все-ядо dns-секции («DNS-секция целиком poisoned —
  деплой отменён, движок не тронут (требуется ручная чистка yaml)»); чистый конфиг —
  байт-в-байт no-op. Гвард стоит на всех поверхностях сборки/пуша движкового конфига:
  рендер-выход configgen (включая легаси-passthrough и легаси-конфиг отката; громкие
  строки — в kgate.log через stderr демона), deploy Files ПЕРЕД pushSubscriptionConfig
  (второй рубеж — poison из подписки после рендера; все-ядо = fatal до пуша, роутер не
  тронут), PushConfig (CLI apply) и daemon subscribe-refresh (поверхность «яд
  возвращается при каждом apply»). **ndm-харденинг deploy-CLI (два деплоя подряд
  умерли одинаково: ndmc в D-state ~10 мин, CLI 12+ мин 0 байт 0% CPU БЕЗ таймаута)**:
  per-call watchdog на каждом ndmc-шаге NDM-стадии (бюджет 90s на вызов, скрипт
  ndm-commands.sh — агрегат 600s; «медленный, но живой» ndmc отвечает секундами,
  клин — никогда), зависание = громкая строка «ndmc не ответил за Ns — ретрай k/3»
  (идемпотентный прогон повторяется, 3 попытки), исчерпание = финальный fail-loud
  «ndm-стадия не пройдена — деплой прерван, движок не тронут»; per-call таймаут 75s
  на pty-чтениях ndmc в ssh-транспорте (show-верб в D-state больше не молчит вечно —
  попытка рвётся sess.Close, ретрай-цикл readState отрабатывает как обычную ошибку).
  Регресс-пины: инцидентная фикстура (санитизация → final=kgate-up-1), все-ядо
  fail-loud, чистый конфиг байт-в-байт, маркер-матрица (верный SNI *.dot.dns.yandex.net
  чист; волна-13 сняла: bare-IP маркер 3 матчит любую форму на этом IP:853),
  проводка гварда в Files до пуша, watchdog-вербатимы.
- **hotfix passthrough (полевой инцидент 20.12: deploy rc=1 на files-стадии —
  «passthrough не удался: коллизия тега: операторский аутбаунд "reality-out"
  живого конфига совпадает с тегом merged-конфига», замена конфига отменена,
  роутер не тронут)**: коллизия тега операторского аутбаунда между живым
  конфигом и merged-копией (subscribe-config.json, сохранившей тег ещё с
  apply-времени) решается КОНТЕНТ-СРАВНЕНИЕМ (идемпотент-Kept):
  глубоко идентичное тело (порядок JSON-ключей не важен) = идемпотентный
  no-op — тег остаётся с телом копии, громкая строка «идемпотентно» в лог;
  различающееся тело = fail-loud «расхождение версий» (ручная правка после
  apply?) — ручная сверка, замена отменена. Гарантия requirements.md:54
  сохранена: ручной reality-out не стирается и заново не заливается, проба
  fallback находит его по живому конфигу. Ownership-правда восстановлена
  (revert классификации fb63538): reality-out — операторский аутбаунд (демон
  лишь перепонтирует правила при деградации hy2 и делает server-rewrite при
  кольцевом свитче), тег — константа `subscribe.RuntimeTagFallback`, демон
  объявляет алиас `fallbackOutbound` (расхождение = ошибка компиляции).
  Отчёт passthrough (Kept/Skipped/Detours/Members) теперь громко логируется
  и в refresh-цикле демона (третий прод-потребитель наряду с deploy.Files и
  CLI apply). Регресс-пины инцидента в тестах subscribe (идемпотентная пара,
  второй деплой тем же аутбаундом, расхождение версий).

- **каскад волны-11 — микро-раунд-9 (P2 дискриминативность регистро-векторов клина + шов PINS/column-0 в полной формулировке + якоря lifecycle-карты по пин-дереву)**:
  Регистро-векторы клина (W11-QA: оба недискриминативны — снятие ToLower из
  `ndmcGuardErrorHit` оставляло сюит зелёным) развёрнуты: клин-фикстура =
  клин-блок из ровно `ndmMinConfigLines` строк (порог ПРОПУСКАЕТ —
  единственный reject-путь при лживом rc=0 остаётся сигнатурной ноге),
  ToUpper-вектор матрицы гварда и mixed-подтест обёртки поднимают регистр
  ОБЕИХ альтернатив сигнатуры на каждой строке (прежний Replace(...,1)
  оставлял 3 lowercase-хвоста «unable to connect» + lowercase «retries» —
  сырой RE-матч хвоста альтернации); red-check раунда-9: снятие ToLower
  красит и матрицу, и обёртку. Шов PINS/column-0 в полной формулировке
  (W11-design+sec): контракт column-0 = ЛЮБАЯ bare-IP строка с отступом —
  нарушение; счётчик `IPIND` (`grep -cE "^[[:space:]]+IP…"`) при значении >0
  роняет гейт exit 1 ДО счётчиков; прежний шов `[IPTRIM>0 && IPCOL0=0]`
  пропускал гибридный рендер (column-0 default + индентированные /32-пины —
  PINS-греп их не видел = fail-open окно частичного отступа). Формулировка
  sed-free: Entware sed недоказан — при отсутствии sed trim-счётчик молча
  давал 0 и выключал шов в поле; `grep -E` с POSIX-классами доказан тем же
  скриптом гейта. Тест-векторы: полностью индентированный рендер → exit≠0,
  гибридный → exit≠0 «рендер с отступом — контракт column-0 нарушен»
  (с отступом=1), column-0 → зелёный. Lifecycle-карта: якоря range-цитаты
  пересчитаны по пин-дереву — entry_failover.go:304-478 (fb-infra:474,
  fbdead:478): прежние 280-454/:450/:454 считали по дереву до вставки шапки
  раунда-8 и уехали на +13 строк; в AST-guard добавлена механическая нога —
  range-цитата обязана бракетить ВСЕ warn/clear-сайты ключей ranged-строки
  карты, конец якоря приходится на последний сайт («FB-якорь бракетит
  fbdead-литерал»), расхождение range-цитат шапки красит. Состояние-нога
  семейного guard'а: warn ищется во ВСЕХ именах поля (multi-name — прежде
  только Names[0]); пределы детекции декларированы честной строкой в
  контракте шапки entry_failover.go: принимается только литеральный
  map[string]bool — named-type/alias-поле, embedded-структура и var-уровень
  (ValueSpec) не детектируются (в пакете таких нет; намеренно: конверсия
  существующего семейства красит обратную ногу guard'а, новое ловит нога
  методов — резолв *ast.Ident дал бы непрокрытую векторами механику).
  AST clear-сторона: пустой ключ префикс/конкат-ветки = явный отказ
  (HasPrefix(х, "") всегда true — guard был бы вакуумно armed). Wiring-пин
  хвоста `; echo "NDMC_RC=$?"` верифицирован на месте (доставлен
  микро-раундом-7, подтверждала волна-10): мутационный откат аппенда красит
  подтест обёртки «команда без хвоста rc-маркера» — находка W11-QA stale.
- **каскад волн-8/9/10 — харден-раунд-8 (три проходки: ноль код-дефектов; остаток = тест-харден, пины, формулировки)**:
  шов PINS/trim cleanliness-гейта закрыт громкой проверкой render-контракта
  ВНУТРИ скрипта гейта: bare-IP строки по trim есть, а column-0 (якорь
  PINS-грепа) ноль → exit 1 «рендер с отступом — контракт column-0 нарушен»
  (легаси-индентированный рендер проходил Go-гвард по TrimSpace
  `ndmRouteRowSig` при мёртвом column-0-якоренном PINS-грепе = PINS 0 при
  живых пинах, fail-open; направление проверки fail-closed; тест:
  indented-рендер → exit≠0 с диагнозом). Единый registry сигнатуры ошибки
  ndmc: валидатор show-чтений матчил `ndmcGuardErrRE` в сыром регистре при
  лоуэркейсящей ack-ноге — «единый registry» неедин («Unable to connect…»
  отклонялся ack-ногой, но проходил гвард show-чтений); теперь одна нога
  `ndmcGuardErrorHit` (ToLower) для обоих потребителей, регистро-вариант
  клина пинится матрицей гварда и через readStateValidated-канал (3
  попытки). Прод-мёртвая обёртка `validNDMSample` (захардкоженная
  ndmShapeConfig, звали только тесты — второй вход в гвард, cry-wolf класс
  для show ip route) снесена — матрица зовёт `validNDMShowSample(s,
  ndmShapeConfig)` явно, консервативный дефолт registry пиннится реальной
  функцией. Lifecycle-карта: range reality/fb-семейства —
  entry_failover.go:280-454 — значение, записанное раундом-8 по дереву
  раунда-7 (fb-infra:450, fbdead:454 — правка раунда-7 остановилась за
  9 строк); устарело на +13 к моменту раунда-8 — вставка шапки, истинные
  на дереве раунда-8 fb-infra:463/fbdead:467 (см. микро-раунд-9);
  пересчитано раундом-9 по пин-дереву с шапкой: entry_failover.go:304-478,
  fb-infra:474, fbdead:478),
  scope-out дополнен анкерами/объёмом
  (dnsHealthMonitor.warnOnce dnshealth.go:461 — 21 вызов,
  routeEngine.warnOnce routes.go:278 — 17), AST clear-сторона ужесточена до
  семантики прод: полные литералы clearWarn/ksClearWarn матчатся ТОЧНЫМ
  совпадением по armed-ключу (типографский clearWarn("pin") мимо armed
  «pin:<entry>» прежде проходил guard по HasPrefix), префикс — только для
  *Prefix-методов и конкатенаций («pin:"+entry»); семейный guard получил
  состояние-ногу (struct-поле map[string]bool с warn в имени поля — детекция
  не зависит от имён методов; naming-конвенция поля декларирована в шапке
  entry_failover.go как контракт guard'а). Атрибуция traversal-сообщения
  честна на slash-free классах: «декодируется со слэшем ИЛИ попадает под
  traversal-барьер (сработавшие классы: …)», пин-подстрока «декодируется со
  слэшем» сохранена дословно во всех причинах; коммент «перечень в порядке
  условий барьера» синхронизирован с фактом (invalid-escape-нога проверяется
  ПЕРВОЙ, в перечне стоит предпоследней). Фикстура полевой таблицы: одна
  оговорка вместо слитых чисел — 1100Б после StripANSI; 1197Б сырых в поле
  (ANSI-хвосты pty). Wording «pty + 3 ретрая» → «pty; 3 попытки — 2 ретрая»
  (deploy.go ×2, deploy_pushconfig_test.go; исторический буллет волны-5 не
  тронут). Пины: вектор «%c0%af» в общий класс-цикл причин барьера (пин
  «декодируется со слэшем» во ВСЕХ 7 причинах), ECMA-48 +2 вектора
  (BEL-терминированный DCS, CSI private+intermediate `\x1b[>2 q`); векторы
  slash-free `x%zz`/`a%2` и границы truncateForLog 120/121 верифицированы на
  месте (доставлены раундом-7; мутация err-ноги барьера красит таблицу на
  `x%zz`). Верификация ansiRE (W10-sec): цитата «[0-9;?]*» — pre-образ
  коммита b85335e, файл несёт полную ECMA-48 — расхождения нет. Публикуемый
  CHANGELOG: неразрешимые литералы «[diag]» разрешены в слова (буллеты
  раунда-7 и волны-6/7).
- **каскад волн-8/9 — микро-раунд-7 (P2 пер-командная форма приемки show-чтений + миграция декларативных стадий + клин-ack + P3-копилка)**:
  Диагностический полевой зонд (20.12 18:06 UTC, здоровое окно после ребута, тот же
  pty-канал readState-механики): `show ip route` рендерится ТАБЛИЦЕЙ —
  bare-IP строки (`0.0.0.0/0 … Proxy0`, `<ip>/32 … ISP`), шапка
  «Destination Gateway Interface», 11 строк данных / 1197Б, НОЛЬ ndm-секций;
  `show running-config` — конфиг-форма (20153Б/694 строк, секции
  ip/interface/system); маркерная команда `NDMC_RC=$?` отработала end-to-end
  на живом канале (прежде её не покрывала ни одна diag-проба). Прежний общий
  гвард (ndm-секции ИЛИ ≥100 строк) отвергал ЗДОРОВЫЙ рендер RQ → destroy на
  здоровом роутере = 3 попытки бэкоффа + громкий красный всегда (cry-wolf;
  W8-sec зонд через go test -overlay подтвердил: mock-табличный рендер →
  valid=false). Гвард переведён на per-command acceptance — registry «команда
  → форма»: show ip route — табличная форма (`^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+
  (/n)?\s`, ≥1 bare-IP строка данных), show running-config — ndm-секции/порог
  (байт-идентично прежнему); ноги маркера/rc/сигнатуры общие для всех форм.
  Фикстуры выровнены по полевому рендеру (прежде повторяли неверную веру в
  конфиг-форму RQ; публичные адреса ISP в фикстурах заменены на TEST-NET с
  сохранением sha формы), lab/mock-ndmc теперь рендерит полевую таблицу и
  ведёт state /32-пинов (вербы `ip route X ISP`/`no ip route X ISP`) —
  «pin виден/снят» матрицы проверяет реальное состояние в полевой форме;
  PINS-греп и awk /32-свипа подтверждены живыми на полевом рендере (полевой
  тест решает противоречие волны-8 в пользу табличного мира). Декларативные
  стадии DNSHosts и DNSUpstreams мигрированы на `readStateValidated`
  (аддендум W8-quality P2): в окне клина ndm-core голый readState принимал
  клин-текст → план на пустом парсе = ПОЛНЫЙ дельта-apply → вербы ack-ались
  `ndmcVerbFailed` (клин «unable to connect … (N retries)» не содержит
  `error[`/`system failed`/`no such command`) → «applied++» зелёная строка →
  save ack-ился `ndmcSaveFailed` (слова «error» в клине нет) → деплой
  ЗЕЛЁНЫЙ при ничем не применённых декларациях (detour-режим: отсутствующий
  мост = сломанный detour-DNS с зелёным отчётом; само-излечивался следующим
  деплоем). Теперь клин = провал попытки гварда → стадия краснеет громко,
  ВЕРБОВ НОЛЬ и save нет; verb/save-ack клин-осведомлён (`ndmcAckWedgeFailed`
  — единый хелпер над registry `ndmcGuardErrorSig`, все 6 сайтов ack:
  dnshosts×2, dnsupstreams×2, policies verb/save/K1). Вне дельты раунда —
  отмечено для следующего состава: policyState (policies.go:249,
  split-сепараторы fail-closed), baseline-пост (policies.go:402 — сценарий
  poisoned-baseline «клин на пост-чтении → пустой LiveSnapshot → отравленный
  baseline персистится → тихий реверс ручного состояния» отмечен в
  комментарии как кандидат гварда), policy-таблица, /32-свип (shell-шаг с
  ndmc внутри), daemon-remediation (прикрыт пост-верификацией). Wording
  ретраев унифицирован («3 попытки — 2 ретрая, бэкофф 2s/4s» вместо «3
  ретрая»). P3-копилка: traversal-барьер + overlong-UTF-8 нога (`%c0%af` —
  валидные %-escape, декод C0 AF не слэш/не контроль, но не валидный UTF-8 —
  посредник с C0AF-нормализацией собирает traversal) с наблюдаемой причиной
  (перечень сработавших классов в порядке условий, пин «декодируется со
  слэшем» дословно); slash-free инвалид-escape векторы `x%zz`/`a%2` в
  reject-таблицу (заявка микро-раунда-6); lifecycle-карта: range
  reality-семейства 280-445 (fb-infra/fbdead за старой границей), scope-out
  дополнен (dnsHealthMonitor, routeEngine, subRefreshState — перечень
  соседних семейств полный; формат цитат «файл+семейство без границ, либо
  точный диапазон»), AST-тест получил clear-сторону (каждый clear/clear-
  Prefix бьёт по armed-ключу или префиксу — дефект класса «remap» впредь
  невидим нет) и семейный guard (warn-метод на новом receiver-типе вне
  registry/scope-out краснит — whole-package scan вместо хардкода files);
  prefix-семантика clearWarnPrefix("blocked") запинена синтетической третьей
  причиной через настоящий success-выход (замена на ручное перечисление
  краснит); `ansiRE` — полная ECMA-48 грамматика (CSI с colon-субпараметрами
  `\x1b[38:2:…m`, приватными префиксами `\x1b[>c` и промежуточными байтами
  `\x1b[2 q`/`\x1b[!p`; DCS/SOS/PM/APC до BEL/ST, терминатор опционален —
  незакрытая строка жрёт хвост fail-closed; Fe-одиночные ESC 7/8/D/M/E/=/>) —
  прежде частный случай оставлял эти формы в тексте несущего StripANSI;
  `truncateForLog` — bidi/zero-width руны (U+202A–202E, U+2066–2069,
  U+200B–200F, U+FEFF — класс Trojan Source log-spoofing) выкидываются до
  рунного бюджета, boundary-векторы ровно 120 (без «...») и 121 (117+«...»).
  QA-пины: полевой табличный рендер в матрице гварда (проходит форму своей
  команды, отвергается конфиг-формой — прежний ложный красный воспроизведён
  как регрессия-пин), registry команд, PINS=4 на полевой таблице (sh-exec),
  клин-ack обеих сигнатур, миграция стадий на клине (вербов ноль, failures
  растут), классы причин барьера по векторам, 120/121 границы.
- **каскад волна-6/7 — микро-раунд-6 (P2 контент-гвард show-чтений + P3-набор W6/W7-sec)**:
  чтения show-состояния для cleanliness-гейта И структурного свипа мостов
  переведены на `readStateValidated` — контент-гвард на канале, а не внутри
  гейта (аддендум W6-sec: тот же fail-open класс был у свипа — текст ошибки
  ndmc на scanBridgeHosts давал «мостов нет»): образец валиден только при
  (а) маркере `NDMC_RC=0`, прикладываемом к выводу той же ssh-инвокацией
  (`; echo "NDMC_RC=$?"` — канон маркер-строки FetchLiveSingBoxConfig; вывод
  без маркера = недоверенный), (б) отсутствии сигнатуры ошибки ndmc
  (`unable to connect|retries` — registry-набор, defense-in-depth против
  лживого rc), (в) пороге конфига: ≥100 строк ИЛИ ndm-секция (полевой замер
  волны-5: здоровый running-config 19406 байт/692 строк, текст ошибки ~196
  байт). Нечитаемое/невалидное = провал попытки (3 попытки — 2 ретрая,
  бэкофф 2s/4s) → громкая строка потребителя; на голом `readState` оставался
  больший класс чтений, чем названо здесь (полный перечень — находка
  QA волны-9: policyState policies.go:249 [split-сепараторы fail-closed],
  baseline-пост policies.go:402 [poisoned-baseline — кандидат гварда],
  DNSHosts-дельта dnshosts.go:382 и DNSUpstreams-дельта dnsupstreams.go:202
  [обе мигрированы на `readStateValidated` микро-раундом-7], policy-таблица,
  /32-свип — shell-шаг с ndmc внутри). Диагностическая exec-проба
  канала до поезда: полный рендер гейта с heredoc-образцами — крупнейшая
  inline ssh-команда кодовой базы, лимиты exec-строки sshd Keenetic из
  дерева недоказуемы; полевая проба по pty-канону (read-only скрипт, ndmc не
  зовёт): лестница 5.6KB/15.2KB/22.9KB — все ступени exit 0 с валидным
  выводом счётчиков (22.9KB > полевых 19.4KB) — «22.9KB exec жив», лимит не
  найден, upload+sh file не нужен. Traversal-барьер probe-URL расширен
  (волна-6/7 W6-sec): backslash-класс («..%5Cx»/сырой «\» — нормализация
  `\`→`/` у декодирующего посредника собирает тот же traversal) и
  контроль-байты (<0x20 кроме легитимного пробела, 0x7f — класс `%0d%0a`
  request-splitting) в raw и декодированной формах, той же строкой барьера
  (пин-подстрока «декодируется со слэшем» сохранена дословно); пустой тег —
  явный отказ (из call-site недостижимо — пин решения). `truncateForLog`:
  ANSI-формы снимаются StripANSI, остаточные контроль-байты выкидываются,
  обрезка по рунам (прежняя `s[:117]` рвала UTF-8). `ansiRE` расширен —
  приватные CSI-режимы (`\x1b[?25h`), OSC (BEL/ST), голый `\x1bc`:
  StripANSI теперь несущий для NS35-концевого якоря гейта и truncateForLog
  (непокрытая ESC-форма в хвосте — fail-open направление). Карта
  advisory-ключей дополнена 8 отсутствующими ключами (entryFO:
  `pinresolve:<entry>`, `pinnov4:<entry>`, `pin:<entry>`; killswitch:
  `apply:<chain>`, `wan`, `marks`, `sysctl:read`, `sysctl`), фантомная
  строка «remap» снята с карты и из кода (мёртвый `clearWarn("remap")` гасил
  никогда не armed ключ; remap-адвизори — setFoNote-строка статуса),
  атрибуция reality-семейства исправлена (entry_failover.go:280-445 —
  диапазон уточнён микро-раундом-7: fb-infra/fbdead за старой границей —
  не entry_fallback.go; killswitch = tun_apply.go + sysctls.go), плюс строка
  scope-out (pinWarned, sr-subscribe infra-window); дрейф карты ловит
  механический AST-тест (множество ключей warnOnce/ksWarnOnce файлов
  семейств ↔ строки карты, обе стороны — фантом тоже фейл). Докс-правды:
  operations.md — трёхчастная история барьера (до волны-4 слэш-тег
  экранировался и отправлялся; волна-4 отсекла слэш; волна-5 инвертировала в
  полный fail-closed — невалидные %-escape тоже отказ; волна-6/7 добавила
  «\» и контроль-байты), CHANGELOG-буллет волны-5 уточнил грань классов
  (слэш отсечён волной-4, волна-5 = невалидные %-escape) и заменил
  неразрешимый маркер на «полевой зонд волны-5», configuration.md и
  kgate.yaml.example получили полную двухчастную WAN-форму «громко/молча».
  QA-пины: матрица гварда (текст ошибки при лживом rc=0, спуфинг маркера из
  тела — последний побеждает, 99/100-строчный порог), обёртка end-to-end
  (валидный образец = одна попытка + маркер-эхо в команде; текст ошибки =
  3 попытки — 2 ретрая, бэкофф 2s/4s), полный render+sh-exec гейта (wired
  leftover → NS35=1/exit≠0,
  чистый → 0/0/0/exit 0, evil$(touch) не исполняется shell'ом, файла нет,
  делимитер-таблица с консервативной подстрокой и безвредным чужим
  делимитером), backslash/контроль-векторы барьера (`..%5Cx`, `a%5cb`,
  `..\x`, `%0d%0aEvil`, `a%0db`, 0x7f-формы; легитимные `sub%20name`,
  `100%25`, `a-b_c.d`), StripANSI приватные CSI/OSC/RIS, truncateForLog
  (ANSI+CRLF+0x7f+130 рун — руны не рваны).
- **каскад волна-5 — микро-раунд (P2 PTY-канон cleanliness-гейта + P3-набор)**:
  cleanliness-гейт destroy читает running-config/ip route каноническим
  pty-каналом (`readState` — pty + 3 ретрая, тот же канал, что структурный
  свип) вместо ndmc-внутри-ssh-скрипта без PTY: без tty ndmc клипует хвост
  running-config — гейт на клипнутом образце был бы ложно зелёным при живом
  осиротевшем мосте за точкой клипа (канон ssh.go); образцы въезжают в
  скрипт квотированными heredoc'ами (shell не расширяет контент,
  делимитер-коллизия отсекается fail-loud), счётчики LEFT/PINS/NS35 считает
  shell как прежде; RC/RQ прогоняются через `StripANSI` до рендера —
  ANSI-хвост слепил бы концевой якорь `[[:space:]]*$` NS35-счётчика; при
  нечитаемых образцах гейт fail-loud (слепой cleanliness-гейт запрещён).
  Полевая A/B-проба одного окна (ndm 5.02.C.2.0-1): non-PTY и PTY каналы
  дают построчно и байт-в-байт идентичный running-config (19406 байт,
  692 строк, хвосты равны) — клип non-PTY на этой ndm в здоровом окне
  эмпирически не воспроизводится; перевод гейта выполнен по канону проекта
  («PTY обязателен для ndmc-чтений», ssh.go) — правило не опирается на
  эмпирику конкретной прошивки. В окнах деградации ndm-core (поле 20.12,
  17:05–17:45, полевой зонд волны-5) ndmc по обоим каналам отдаёт
  ~196-байтный текст
  `[E] … unable to connect to the NDM core` — ретраи readState такие окна
  не ловят (текст непуст, transport-ошибки нет; known-gap протокола
  целостности show-чтений, задокументирован в deploy.go с волны-3; именно
  этот класс в волне-6/7 закрывает контент-гвард show-чтений — см.
  микро-раунд-6 ниже).
  Traversal-барьер probe-URL инвертирован в полный fail-closed: невалидная
  %-escape-форма (`../x%zz`, `a/b%2` — прежде `err == nil && …` пропускала)
  — тоже отказ без HTTP-вызова. Грань по классам: слэш-теги (сыр «/» и
  декод-в-слэш) отсечены ещё волной-4, волна-5 инвертировала в отказ
  невалидные %-escape (слэш-теги до HTTP не доходят — узлы подписки с «/»
  в имени переименовывать; operations.md — трёхчастная история барьера).
  Advisory entry-фейловера: `blocked:*` гасится префиксом на
  БЕЗУСЛОВНОМ success-выходе single-cands-ветки (same-tag-восстановление
  прежде оставляло ключ — второй эпизод молчал; заметка статуса после
  восстановления — remap-строка, не blocked-остаток и не ложный канон),
  `notinlist:` гасится префиксом (кросс-server цепочка «A вне → B в списке →
  A вне» больше не молчит), добавлен `clearWarnPrefix` по образцу
  `ksClearWarnPrefix`; карта advisory-ключей (сигнатура × цикл × чем
  гасится) — в шапке entry_failover.go. Докс-правды: dns.md — двухчастная
  WAN-форма (чужой routable-литерал ловится bind'ом dns-in громко на старте,
  собственный WAN-литерал роутера забиндится молча). QA-пины:
  shell-исполнение NS35 дополнено ANSI-загрязнённым образцом (через
  StripANSI канала красится, сырым паттерном слепнет — пин причины),
  traversal reject-таблица (`../x%zz`, `a/b%zz`, `a/b%2`, `a%2fb`,
  `%2e%2e%2fx`, `..%2F`, `a/b`) с легитимными слэш-free %-тегами
  (`sub%20name`, `100%25`), mixed-ОДИН-вызов scanBridgeHosts (v4-хост +
  v6-дубль → hosts=1/skipped=1), делегация `ndmSegTokenOK` — вектор «a\rb»
  (дрейф-класс управляющих символов).
- **каскад волна-4 — микро-раунд (9 пунктов: advisory-семантика, гейт-якорь,
  барьер-канон, докс-правды; ноль полевых код-дефектов)**: `cfg-read`
  advisory entry-фейловера гасится КАЖДЫМ успешным чтением живого конфига —
  до ветвления резолвера, а не только на success-return сайтах (эпизод
  «нечитаем → читаем, но blocked → снова нечитаем» больше не молчит);
  blocked-WARN ключуется по причине (`blocked:no-cands` /
  `blocked:multi-cands` — переход ноль→несколько кандидатов без успеха
  логируется заново), `notinlist:<server>` пере-вооружается возвратом
  server'а в список; dot-барьер probe-URL дополнен traversal-веткой (тег,
  чья %-декодированная форма содержит «/», — `..%2Fx` — не отправляется;
  литерал `%252e%252e` остаётся легитимным); третий барьер семейства
  ndm/sh-чарсета устранён — канон переехал в листовый package policy
  (`policy.ValidVerbToken`), `model.NdmVerbTokenOK`/`ndmUnsafeName` и
  `checkToken` команд-генераторов — делегации (у `checkToken` была своя
  копия чарсета без `\r`); cleanliness-гейт :5354 заякорен в конец строки
  (чужая запись `...:53546` и v6 с хвостом-гекстетом больше не красняют
  ложноположительно), skip-адвизори свипа печатается при skipped>0
  независимо от снятых мостов (mixed-случай слышен) и красит `failures`
  симметрично blind-sweep, skipped дедуплицируется той же seen-мапой (v6-дубль
  = один кандидат); докс-правды: поле `failover` — в `/api/v1/status` И в
  JSON панели `/kgate/api/status` (карточки HTML не рендерят; набор ключей
  panel-статуса запинен тестом вместо неверного перечня
  `tun`/`kill_switch`/`aaaa`), хвост WAN-оговорки моста сужен (чужой
  routable-литерал ловится bind'ом движка, декларированный собственный
  WAN-литерал роутера забиндится молча — синхронизировано в
  configuration.md и kgate.yaml.example); QA-пины: reject-набор токена
  (`\"`/`&`/`<`/`>`/`\`/`\n`), fqdn-формы (`localhost`, underscore,
  digit-first, `%2e`), boundary `Content-Range end=have-1`, делегация
  `ndmSegTokenOK` → канон, shell-исполнение NS35-гейта на реальном grep.
- **каскад волна-3 — финальный микро-слайс (остаточные P3, ноль код-дефектов)**:
  барьеры-близнецы сведены к канону model — экспортированы `model.DNSFqdnOK` /
  `model.NdmVerbTokenOK`; unbind-барьеры destroy-стадии и rollback-сегментный
  барьер демона (байт-близнецы с дисциплиной «чинить ОБА в одном коммите»)
  живут на едином источнике, идентичность вердиктов пинена twin-тестом на
  общей таблице векторов; cleanliness-гейт destroy дополнен счётчиком
  `:5354` (осиротевший мост, который свип НЕ снял — громкий ✗), а
  :5354-кандидаты, ушедшие в skip по барьеру (IPv6-форма хоста,
  достижимость ndm-формы не подтверждена), считаются до барьера и кричат
  громкой строкой вместо немого «мостов нет»; `cfg-read` advisory
  entry-фейловера пере-вооружается успешным чтением живого конфига
  (второй эпизод после восстановления больше не молчит); третий дом сборки
  probe-URL (reality-проба) сведён к общему билдеру `probeDelayURL`, его
  dot-барьер доукреплён %-декодированием (тег `%2e%2e` не отправляется);
  докс-правды: оговорка о WAN-биновании моста (локальность не валидируется —
  декларированный собственный WAN-литерал роутера забиндится), placement
  валидации «полный `Config.Validate` — только serve; apply — секционные
  валидаторы + bridge-host fail-loud», поле `failover` — в `/api/v1/status`
  (mTLS) и в JSON панели `/kgate/api/status` (парольная auth; значения —
  теги outbound, не IP), HTML-карточки панели поле не рендерят; QA-пины:
  конвергенция
  gen==cur гасит dns-defer, слепой свип fail-loud, Content-Range с end<have,
  comment/indent/v6-формы свипа, pass-through-рендер charset-чистых
  токенов; wiring-тест досылает yaml-ногу (Load → New → Destroy на
  evil-токенах из YAML).
- **destroy: инъекция через соседние unbind-вербы** (каскад волна-2, P2 —
  соседи барьера bridgeHost волны-1): `kgate destroy` читает декларацию БЕЗ
  `Config.Validate` (`model.Load` не валидирует; полный `Config.Validate` —
  только serve-стадия, apply несёт секционные валидаторы `DNS.Validate`/
  `Policies.Validate` + bridge-host fail-loud), и unbind-скрипты рендерили
  невалидированные токены в
  root-sh: fqdn из `dns.hosts` — в двойных кавычках верба (`$var`/бэктик/
  кавычка живы → command substitution от root), server из `dns.upstreams` —
  в одинарных (`8.8.8.8'; reboot'` рвал quoting до лишних команд). Барьер
  стоит теперь на билдерах unbind-семейства: fqdn — беллист-regex доменной
  формы (`dnsFqdnRE`, близнец model), upstream-server — ndm/sh-чарсет; на
  провал верб пропускается НЕ тихо — громкая echo-строка `UNSAFE-SKIP` в
  скрипт (печатается в консоль step'ом), сами токены в скрипт не попадают
  ни в каком виде. Той же россыпью: пропуски невалидных токенов в
  `policiesUnbindScript` стали громкими; ложный комментарий deploy (о
  «валидации токенов в model») приведён в соответствие. Wiring destroy-
  уровня накрыт тестом (путь load → New → Destroy).
- **destroy: осиротевший мост dns-in снимается структурно** (каскад
  волна-2, P3): мост, поставленный при валидном `host` и испорченный в
  декларации ПОСЛЕ apply, декларационным вербом не снимался (skip на
  невалидном host — теперь с громкой echo-строкой «мост НЕ снят
  декларационно»), а cleanliness-гейт :5354 не грепает — destroy отчитывался
  чистым при живом мосте на LAN. Destroy теперь читает running-config
  каноническим парсером (`parseUpstreamIDs`) и снимает ВСЕ записи формы
  `udp:<host>:5354` независимо от декларации; нечитаемый running-config —
  громкий провал шага (слепой свип запрещён).
- **docs: dns.md врал про порт 5354** — «только loopback, наружу не
  слушается» осталось от до-P0 эры: dns-in слушает на LAN-адресе
  `<host>:5354` (прижать к loopback нельзя — ndm-верб моста отвергает
  127.0.0.0/8, error[22544486]). `configuration.md` и `kgate.yaml.example`
  дополнены: `::ffff:`-форма host принимается и канонизируется в
  dotted-quad; локальность адреса не валидируется — класс адреса ловит
  bind dns-in на старте. Stale-комментарий механики заворачивания в
  `model/config.go` (loopback «размазан» по сегментным правилам) приведён
  к семантике выделенной relay-гранулы.
- **RU-direct правило матрицы не срабатывало на relay-пути** (находка
  DevWave-20.12): релей биндится только на loopback (ADR-0002 п.8), и весь
  его трафик — LAN-клиенты ndm tun2socks и роутер-локальные потоки — входит
  в sing-box (mixed :1080) с source 127.0.0.1. Сегментные правила матрицы с
  `source_ip_cidr: 192.168.1.0/24` на этом пути не матчились никогда:
  RU-класс сегментов с `ru: direct` уходил в `route.final` (туннель) вместо
  direct. Генератор теперь несёт loopback `127.0.0.0/8` рядом с подсетью
  сегмента во всех сегментных правилах (wrapped / network-direct / гео);
  `/32`-оверрайды устройств остаются точными — sing-box не атрибуцирует
  relay-трафик устройству (SOCKS несёт только назначение), а loopback в
  первом `/32`-правиле перехватил бы весь relay-путь (first match wins).
  Идемпотентность пересборки сохранена (чистка артефактов по наличию
  `source_ip_cidr`). Полевая верификация direct-пути отложена до
  оздоровления RU-direct у провайдера (CGNAT-блэкхол — отдельная претензия).
- **relay-loopback матрицы пересобран в выделенную гранулу** (уточнение
  решения TL в фикс-волне DevWave-20.12 — надстройка над предыдущим
  пунктом): loopback `127.0.0.0/8` больше не размазывается по сегментным
  правилам — один блок В ГОЛОВЕ матрицы sing-box с политикой первого
  сегмента декларации `tun.segments` (порядок декларации значим);
  сегментные гранулы и `/32`-правила устройств — без loopback.
  Обоснование: SOCKS CONNECT не атрибутирует устройство, first-match по
  сортировке имён сегментов = неявная политика; выделенная гранула делает
  политику relay-пути декларированной (ADR-0002 п. 15).
- **`kgate update` на медленном/флапающем канале** (тикет db3185a6,
  директива «продуктовый путь = святое»): скачивание релизного архива
  (~40 МБ) падало «context deadline exceeded (Client.Timeout …)» —
  общий `http.Client.Timeout` 30s покрывал и чтение тела, убивая любой
  канал медленнее ~10 Мбит/с; retry и resume не было. Клиент разрезан:
  служебные запросы (GitHub API, checksum-файл) живут с прежним коротким
  таймаутом, скачивание архива идёт клиентом без blanket-таймаута —
  бюджет задаёт context (30 мин на запуск, каналы до ~180 кбит/с) плюс
  stall-watchdog (20s без единого байта = попытка брошена). Добавлены:
  retry до 3 попыток с экспоненциальным бэкоффом 2с/4с (4xx и ошибки
  валидации не ретраются), Range-resume (дообнение `Range: bytes=N-` в тот
  же временный файл; ответ 200 / несовпадающий Content-Range / 416 =
  рестарт с нуля) и прогресс в stderr (раз в 2с или 5%, проценты+МБ).
  Итоговый SHA256-гейт не ослаблен: хэш считается по собранному на диске
  файлу после всех resume, мисматч = громкая ошибка, установка не
  начинается.
- **fail-loud rule_sets при деплое + дисковая верификация .srs** (ночной
  инцидент 20.12): проглоченная ошибка копии (`cp ... 2>/dev/null`) оставляла
  роутер без .srs rule_sets — sing-box стартовал, правило матчило ничего, и
  трафик молча уходил не туда (ya.ru проваливался в туннель). Теперь: payload
  без .srs = деплой падает до копий; каждая ошибка копии — явный FATAL с
  именем файла; после копий — проверка НА ДИСКЕ (существует, не пуст,
  байт-в-байт равен источнику через cmp, пока каталог распаковки жив);
  провал стадии распаковки прерывает деплой, а не продолжает с
  недокомплектованным стеком; сборка payload в Makefile тоже перестала
  глотать ошибки копии. Генератор конфига (verifyRuleSets) помимо тегов
  скелета проверяет каждый `type: local` rule_set НА ДИСКЕ (путь из
  декларации, размер > 0) — конфиг с отсутствующим файлом не записывается
  (fail-closed). build-ipk.sh/install.sh (ipk/одноразовый установщик) — тот
  же класс глотания, в слайс не вошли (поверхности не деплойные).
- **фейловер входа перестаёт молчать при переименовании outbound-тега**
  (ночной инцидент 20.12): подписочный merge переименовывал тег туннельного
  outbound (`hy2-out`) — фейловер логировал WARN один раз и молчал вечно, а
  проба продолжала бить по каноническому тегу (404 = «инфра», счётчик
  деградации заморожен). Теперь: канонический тег на месте — работа как
  прежде; тег переименован и в живом конфиге ровно один outbound с `server`
  — громкий РЕМАП на него (проба и правка server работают, возврат
  канонического тега снимает ремап громко); кандидатов ноль или несколько —
  фейловер громко ЗАБЛОКИРОВАН со списком кандидатов (молчаливая деградация
  запрещена). Новое поле `failover` в обеих статус-поверхностях —
  `/api/v1/status` (mTLS) и JSON панели `/kgate/api/status` (парольная
  auth): `off | hy2-out | remap: <тег> | blocked: <причина> | off: single`
  (значения — теги outbound, не IP) — деградация видима в статусе, не
  только в логе; HTML-карточки панели поле не рендерят.
- **backoff проб мёртвых DNS-апстримов** (ночной инцидент 20.12): мёртвый
  DoT-апстрим пробовался каждый раунд монитора вечно — ретрай без
  ограничения держал fd-пол демона на 12–14k (пики 89% soft limit; 4420
  коннектов к дохлому 77.88.8.8:853 за день). Теперь пауза перед следующей
  пробой dead-апстрима растёт экспоненциально от глубины отказов
  (2^(отказы−3)) с потолком 15 раундов (~16 мин при дефолтном интервале
  60 с), успешная проба сбрасывает паузу громко; до dead-порога пауз нет —
  детект смерти держит прежние 3 пробы; state-машина, remediation и
  DNS-TUN-поверхность не тронуты.
- **ndm отвергал верб LAN-DNS моста DNS-TUN — непинованные домены LAN падали
  с Temporary failure** (P0 DevWave-20.12). Эмиссия `ip name-server
  127.0.0.1:5354` упиралась в класс-отказ ndm: Dns::Manager не принимает
  ЛЮБОЙ loopback-адрес (127.0.0.0/8) в `ip name-server`
  (ERR exit 122, `error[22544486]: invalid IP address` — поле-пробы 20.12:
  `1.2.3.4:1253` и `192.168.1.1:5354` принимаются, `127.0.0.1[:port]` и
  `127.0.0.2[:port]` — нет; порт-форма `<IP>:<port>` при этом документирована
  и рендерится в running-config байт-в-байт). Мост переехал на LAN-адрес
  роутера из декларации `host:`: ndm-верб `ip name-server <host>:5354`,
  sing-box dns-in слушает на том же адресе (один источник истины —
  `Config.DNSBridgeHost()`; валидация IPv4-литерала без loopback/0.0.0.0 в
  `Config.Validate` — fail-loud на старте демона и в deploy-стадии),
  прод-пробы цепи detour — на том же адресе. Замена loopback-bind расширяет
  порт 5354 на LAN-интерфейс (равнозначно ndnproxy-пути; WAN не биндится при
  декларированном LAN-адресе; локальность не валидируется — декларированный
  собственный WAN-литерал роутера забиндится).
  Без iptables: ndm верб переживает апдейты, drift-реконсилиация и
  replace-before-remove сохранены. Поражённые поверхности: `model.DNSInbound*
  (вербы/ID — параметризованы host)`, `configgen.addDNSInbound` (listen),
  `dnshealth` (проба + remediateDetourLocked + FAIL-LOUD-строка),
  `deploy` (план моста + unbind-скрипт); контракт-тесты обновлены
  (TEST-NET-1 фикстуры — прод-пробы тестов не бьют в живой роутер).
- **Фикс-волна каскада DevWave-20.12 — сводно**: канонизация
  IPv4-mapped IPv6 в `DNSBridgeHost` (`::ffff:`-форма больше не доходит до
  ndm-верба) + destroy-барьер на невалидном `host:`; честная 206-семантика
  `kgate update` (короткий/misaligned спан = ретрай, не успех);
  kill-цепочки вынесены из-под early-return генерации конфига + log-once
  повторов; PathEscape тега outbound в пробе фейловера + новый статус
  `off: single` (единственный вход в `tun.entry_failover` — переключаться
  не на что); доки волны — examples/kgate.yaml.example (мост
  `<host>:5354`, relay-гранула), API-словарь (`failover`), ADR-0002 п. 15.

## [1.18.1] - 2026-12-20

### Changed

- **Bundled sing-box 1.14.4 → 1.14.10** (последний stable 1.14.x; ~260
  коммитов апстрима, включая «Fix hysteria obfs corrupting retransmitted
  connection close», «Fix SOCKS UDP relay accepting datagrams from other
  hosts», «Fix UDP reply addresses through proxy outbounds», фиксы
  DNS reverse-mapping — весь профиль наших транспортов). Пины обновлены:
  `Makefile` (`SINGBOX_VER`, `SB_MIPSLE_VER`, `SB_MIPSLE_SHA256` — пересчитан
  с официального тарболла v1.14.10 linux-mipsle-softfloat, сверен с
  GitHub-API digest и реальным скачиванием), `scripts/install.sh` (пины
  arm64/amd64 теперь точно musl-ассеты, которые скрипт скачивает: старый
  amd64-пин исторически соответствовал plain glibc-ассету 1.14.4 —
  расхождение латентное, на amd64 install падал бы checksum-гейтом),
  `lab/run.sh` (lab UDP-сюита прогоняется против 1.14.10), UA подписки
  поднят до `sing-box/1.14.10` (панели роутят по префиксу — совместимо).
  Бинари движка пересоберутся при следующем поезде. Совместимость конфига
  подтверждена `sing-box check` 1.14.10: живой конфиг роутера
  (dns-in/hijack-dns/optimistic/detour-tls), golden-генерат
  (`TestGoldenConfig_RealSingBoxCheck`), examples-шаблон — PASS с нулём
  предупреждений; `certificate_public_key_pin` по-прежнему unknown field
  (рендер через `certificate_public_key_sha256` без изменений); полная
  lab UDP data-path матрица против реального 1.14.10 зелёная.

### Fixed

- **апстрим-фиксы движка профиля kgate** (выборка из апстрим-чейнджлога
  1.14.5→1.14.10, релевантная нашим транспортам): «Fix hysteria obfs
  corrupting retransmitted connection close»; «Fix SOCKS UDP relay
  accepting datagrams from other hosts» (SOCKS UDP relay security);
  «Fix UDP reply addresses through proxy outbounds»; фиксы DNS
  reverse-mapping (lifetime/ECH); race/leak в cached connections и
  sniff buffers (память-тесные роутеры — класс KN-1810 и штормовых OOM).

## [1.18.0] - 2026-12-20

### Added

- **DNS upstreams ride the tunnel (detour)** — режим детура для DNS-апстримов
  (`dns.upstreams[].detour: tunnel`, дизайн B): генератор рендерит апстримы
  dns-серверами sing-box с `detour` в туннельный outbound — DoT/DoH живут
  сквозь туннель, прямой DNS провайдера больше не давит на непинованные
  домены (кейс DNS-TUN: провайдер глушит внешние DNS-транспорты). SPKI-пин
  рендерится полем `certificate_public_key_sha256` — старое имя
  `certificate_public_key_pin` в пиннутом sing-box 1.14.4 не существует,
  strict decode отверг бы конфиг (сверено по исходнику 1.14.4).
  Валидатор требует IP-литерал в detour-апстримах (петля bootstrap
  недопустима). Проба детур-апстрима = вся цепь dns-in→туннель→апстрим.
- **sing-box dns-inbound LAN bridge with hijack-dns guard** — LAN-мост
  direct-inbound `dns-in` (127.0.0.1:5354) + hijack-dns правило, поставленное
  СТРОГО ПЕРВЫМ в правила (полевой кейс: отсутствие правила первым местом
  вешало движок OOM'ом); ndm-поверхность в этом режиме = единственная
  запись-мост `ip name-server 127.0.0.1:5354` (dot/doh-вербы ndm не
  генерятся, легаси-хвосты вычищаются drift-реконсилиацией).
- **serve-stale DNS cache — instant answers survive tunnel flaps** —
  включаются `cache_capacity: 4096` + `optimistic` (serve-stale до 3d) +
  `strategy: ipv4_only`: ответы держатся в кэше и отдаются мгновенно при
  флапе туннеля, закрытые ответы обновляются в фоне. Легаси-конфиг (без
  `detour`) — поведение байт-в-байт прежнее.

## [1.17.3] - 2026-12-20

### Fixed

- **Relay survives connection storms** — accept-луп релея завершался на
  ЛЮБОЙ ошибке accept: пик соединений X→1090→1080 исчерпывал файловые
  дескрипторы (пачка EMFILE на пике ~15k fd), фаза дрена валила пачками
  ECONNABORTED/ECONNRESET — горутина уходила, слушатель 127.0.0.1:1090
  закрывался навсегда, а supervisorTick живость листенера не проверял:
  LAN оставался без VPN до ручного рестарта. Теперь временные ошибки
  (EMFILE/ENFILE/ENOBUFS/ENOMEM, EINTR/EAGAIN, churn массового закрытия)
  ретраятся с экспоненциальным бэкоффом (2мс→200мс) в пределах бюджета
  (64 подряд); постоянная ошибка или исчерпание бюджета — листенер
  закрывается (фд не течёт) и взводится dead-сигнал; relayHealthTick
  переподнявает слушатель на следующем тике, с бэкоффом для мгновенных
  повторных смертей (3 быстрых попытки, дальше не чаще раза в минуту,
  стабильная жизнь сбрасывает счётчик) — ребайнд не превращается в
  собственный шторм.
- **Supervisor no longer dies on crash-loop respawn** — panic
  close-of-closed-channel в procManager.start убивал весь демон на
  переходах crash-loop (поле 01:10:13Z: стек мёртв до ручного S99 start).
  Причина: reaper-горутина читала канал из поля в момент close —
  следующий спавн пере-присваивал `p.exitCh`, первый reaper закрывал
  НОВЫЙ канал, второй паниковал на закрытом. Канал захвачен в локальную
  переменную — close-by-field устранён; регрессия-тест: двойной close
  без фикса паникует, зомби вытесняются.
- **Adoption of a live engine ends cache-file fights** — dual-engine
  гонка за cache-файл: `ensure()` спавнил кандидата sing-box, не
  проверив, что живой движок уже держит bbolt-лок и порт 1080; кандидат
  FATAL'ился за 9–14с («initialize cache-file: timeout»), вечный
  crash-loop, статус врал «DEAD» при живом обслуживающем движке. Теперь
  `ensure()` ищет живой sing-box в /proc (argv-token scan, зомби
  пропускаются) плюс TCP health-проба relay_upstream: жив+здоров →
  adopt (pid пишется в pidfile, crash-loop-состояние сбрасывается, спавн
  конкурента отменяется); жив, но нем → спавн отложен (log-once на
  эпизод). Гейт усыновления требует сконфигурированный движок
  (`p.bin == singbox_bin`) и адрес пробы — легаси-пути байт-в-байт
  прежние.

## [1.17.2] - 2026-12-20

### Fixed

- **ротация подписки при мёртвом DNS роутера (bootstrap-пины hostname)** —
  фид hysteria несёт узлы с `server = hostname` (cdn-фронт), который DNS
  роутера не резолвит (провайдер перекрывает внешний DNS, домен под
  фильтром): после первого apply туннель падал с `lookup REFUSED`, и
  ротация кредов (HYST-058, живая приёмка 19.12) с hostname-узлами и новыми
  кредами не поднималась вовсе. Теперь резолв выполняет ноутбук при
  `subscribe add/update/apply` (system-DNS, при кризисе — hotspot):
  IP подставляется в outbound, а пара hostname→IP пишется в роутерное
  состояние (`resolved`); демон при автообновлении hostname не резолвит —
  пинует IP из state (ротация = тот же hostname с новыми кредами применяется
  без единого DNS-запроса), опциональный резерв — `subscription.bootstrap_dns`
  (голые IP). У hostname-узлов изменился канонический JSON (`server_host`) —
  первый apply после обновления пере-применит hostname-фид один раз;
  IP-фиды байт-в-байт прежние. См. `docs/admin/operations.md`
  («Hostname-узлы: роутеру резолвер не нужен»).
- **`subscribe add/update/apply` не оставляет мёртвый туннель «готово»**
  (health-gate после swap+рестарта; приёмка 19.12: первый apply сменил
  конфиг, туннель не поднялся, kill-switch закрыл LAN до ручного
  вмешательства): после применения CLI ждёт подтверждение подъёма (mTLS,
  до 90s) и пробует egress через роутерный socks (2 зелёных подряд, окно
  4 попыток). Туннель мёртв — АВТОМАТИЧЕСКИЙ откат: прежний конфиг
  возвращается из `config.json.bak` (оставляет PushConfig), движок
  перезапускается, состояние подписки НЕ записывается (push-first), ошибка
  наружу. Недоступность mTLS API вердиктом не является — решает egress-проба;
  если бэкапа нет (первый конфиг на чистом роутере) — громкий отказ без
  маскировки под откат. Перед рестартом apply ставит deploy-маркер
  `deploy.epoch` — супервизор и автообновление демона молчат в окне
  apply/гейта (иначе daemon-refresh мог бы свапнуть конфиг посреди чужого
  apply); в текстах отката — remedy «kgate toggle on» на случай принятого
  intent=down.

## [1.17.1] - 2026-12-19

### Fixed

- **парсер подписки: hysteria2 с порт-хоппингом** — URI вида
  `hysteria2://…@host:443,20000-50000/?…` отвергались `net/url`
  («invalid port … after host»), и фид целиком из таких узлов не парсился
  (живая приёмка 19.12: весь фид hysteria — порт-хоппинг). Разбор теперь
  отделяет список портов (валидация: цифры, 1..65535, lo≤hi; IPv6 — в
  скобках, «голое» мульти-двоеточие без скобок = отказ с ясной ошибкой),
  рендерит sing-box `server_ports` («start:end», конец ИНКЛЮЗИВНЫЙ — сверено
  с пиннутым sing-box 1.14.4; одиночные — «p:p») и пропускает через
  url.Parse канонический одно-портовый URI. Маршал одно-портовых подписок
  байт-в-байт прежний (`omitempty`) — обновление не имитирует смену фида
  (хэш контента узлов не меняется, ноль лишних рестартов).
- **ошибки парсинга фида — контент-фри** — внутренняя ошибка `url.Parse` /
  `encoding/json` больше не попадает в лог/терминал вместе с URI фида
  (владелец получал полный URI с паролем в терминале): все парсеры
  семейства parseURIList (hysteria2/vless/trojan/ss + sing-box JSON)
  отдают сообщение без содержимого строки; обёртка «line N (scheme)»
  сохраняется.
- **версия в релизных бинарях** — tar.gz-бинари v1.17.0 сообщали
  `kgate dev`: goreleaser-сборка инжектила версию в несуществующий символ
  (`main.appVersion`) вместо `kgate/internal/build.Version`, поэтому
  `kgate version` печатал «kgate dev», а `kgate update` не мог сравнить
  версии. ldflags исправлены — бинари релиза ≥ 1.17.1 рапортуют свою
  версию.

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

[Unreleased]: https://github.com/Korrnals/kgate/compare/v1.19.4...HEAD
[1.19.5]: https://github.com/Korrnals/kgate/compare/v1.19.4...v1.19.5
[1.19.4]: https://github.com/Korrnals/kgate/compare/v1.19.3...v1.19.4
[1.19.3]: https://github.com/Korrnals/kgate/compare/v1.19.2...v1.19.3
[1.19.2]: https://github.com/Korrnals/kgate/compare/v1.19.1...v1.19.2
[1.19.1]: https://github.com/Korrnals/kgate/compare/v1.19.0...v1.19.1
[1.19.0]: https://github.com/Korrnals/kgate/compare/v1.18.11...v1.19.0
[1.18.11]: https://github.com/Korrnals/kgate/compare/v1.18.10...v1.18.11
[1.18.10]: https://github.com/Korrnals/kgate/compare/v1.18.9...v1.18.10
[1.18.9]: https://github.com/Korrnals/kgate/compare/v1.18.8...v1.18.9
[1.18.8]: https://github.com/Korrnals/kgate/compare/v1.18.6...v1.18.8
[1.18.6]: https://github.com/Korrnals/kgate/compare/v1.18.5...v1.18.6
[1.15.0]: https://github.com/Korrnals/kgate/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/Korrnals/kgate/compare/v1.13.1...v1.14.0
[1.13.0]: https://github.com/Korrnals/kgate/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/Korrnals/kgate/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/Korrnals/kgate/compare/v1.10.3...v1.11.0
[1.1.0]: https://github.com/Korrnals/kgate/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Korrnals/kgate/releases/tag/v1.0.0
