# Operations Safety Contract (OSC) — спека v1

Статус: ДИЗАЙН-ГАТ ПРОЙДЕН ТехЛидом 24.12, TL-решения по открытым вопросам — §8.
Директива владельца: «утилита не должна позволять что-то сломать; операция, после которой всё ломается, обязана сама откатиться и громко сообщить; команды учитывают комбинации под капотом».
База: ветка `feat/binding-persist-v1192` (0825d7d / 57283b8 / c9670c1 поверх f5f904b). Все file:line — по этому дереву.

> Носители (сверка круга 13, C17 A28): после фаз 1–2 волны F (мержи 5aa8d5e/494b4ca) main.go — 54 строки; `main.go:*`-координаты §2/§3 (deploy-обвязка, certs, FINALLY-хвост) историчны и с текущим деревом НЕ сверяются — фактические носители: CLI-семья internal/deployer (deployer.go, stages.go), каркас internal/cli. Остальные file:line привязаны к базе f5f904b. Перенос spec-*.md в координатный гейт (TestAdrAnchorCitationsResolve) и полный ре-пин — KGATE/P28.

## 0. Проверяемые свойства

- **OSC-1 (pre-flight)**: мутирующая команда до первого мутационного шага снимает health-снапшот (HS) и проверяет инварианты старта; отказ инварианта = отказ ДО изменений («роутер не тронут»).
- **OSC-2 (post-verify, PV)**: после мутации команда ДОКАЗЫВАЕТ «не сломано»: dns-in отвечает, ndnproxy (LAN-DNS) отвечает, биндинги = HS, egress (где ожидается живым), ndm отвечает. «Не доказано» ≠ «сломано молча».
- **OSC-3 (авто-откат)**: PV красный при зелёном pre → авто-откат из источника, зафиксированного в HS; откат сам верифицируется тем же PV.
- **OSC-4 (громкость)**: любой не-зелёный исход = единый блок `ROLLED BACK:` / `ROLLBACK FAILED:` (причина + что вернуть руками), rc≠0.
- **OSC-5 (комбинации)**: частичный успех — не успех; матрица было/стало по осям решает keep-or-rollback; red→red не регрессия.
- **OSC-6 (не откатывать причину)**: pre-состояние было красным → громкий keep с диагнозом (дисциплина ConfigKept).
- **OSC-7 (flash-бережность)**: фиксации change-only; окно мутации помечается (deploy.epoch), супервизор в окне молчит.

Прецеденты в коде: deploy-автогейт (autogate.go: поднял → проверил → ретрай → громкий FAIL), subscribe health-gate (healthgate.go: pre → swap → post-verify → авто-откат → ConfigKept). OSC = вынос механики в общий контракт.

## 1. Механизмы

### 1.1 Health Snapshot (HS)
Демон-сайд `snapshotHealth()` рядом с status() (daemon.go:2068). Оси: proxy0+класс чтения (ndmInterfaceRead daemon.go:2111); dns_in+ndn+upstreams (кэш мониторов dnschain.go:328, ноль живых проб); ndnproxy жив (canary dnshealth.go:68); ndm/breaker (sentinel через d.ndm, ndm_budget.go:91); биндинги живые (policy.CaptureRideThrough); intent (/opt/etc/kgate/intent); sha256 живого config.json; route_guard (маркер apply=* не заметается зелёным).
Клиент-сайд: API `/api/v1/health-snapshot` (GET, read-only, mux daemon.go:2880). Для deploy — ssh-снапшот: биндинги running-config, ip name-server-мост (ридер rtLiveSeparator, ridethrough.go:44), наличие config.json.bak.
Артефакт: `/opt/etc/kgate/osc-state-<cmd>.json`, TTL = окно мутации (как deployInFlightWindow 270s, daemon.go:1512), ротация на последний снапшот, GC тиком демона.

### 1.2 Post-Verify — оси
1. dns-in отвечает (кэш монитора со свежим тиком; stale = красный);
2. ndnproxy отвечает (LAN не теряет DNS ни при каком исходе — инцидент 24.12);
3. биндинги = HS (классификация U4 — bindings.Classify);
4. egress: 2 зелёных подряд (константы healthgate.go:43-68); для toggle off / ru off ось инвертируется: ожидаемо красный egress + зелёный ndnproxy;
5. ndm отвечает (sentinel breaker'а = красный с причиной);
6. proxy0 в ожидаемом состоянии (только где команда его меняет/требует).
PV-окно boot-tolerant (зеркала waitDaemonBoot autogate.go:181 / subGateProbeAttempts healthgate.go:68; урок гонки 23.12, board 7219a991).
Перед открытием PV-окна деплоя — ступень API-first пробы живости mTLS API демона (поле-дефект №4 27.12: свежий бут после ndm-хирургии биндит :9443 позже осей-бюджета; оси «health-snapshot недоступен» исчерпывали окно красными → fail-closed откат рабочего деплоя). waitOscAxesAPI (osc_deploy.go): ступень 1 — окно oscAxesBootWait с бэкоффом (паттерн waitDaemonBoot), ступень 2 — settling-бюджет (oscSettlePeriod + одна повторная проба); оба бюджета исчерпаны — законный fail-closed: оси «не выполнялись» уходят в матрицу было/стало (голос отката сохранён).

### 1.3 Конверт громкого отчёта
```
=== OSC: ROLLED BACK ===
причина: <одно предложение человеческим языком>
что сделано: <шаги отката, каждый с подтверждением>
проверить: kgate verify / kgate status
вручную (если откат неполный): <команды или docs/recovery-manual.md §N>
```
ROLLBACK FAILED — та же форма, «что вернуть руками» обязательно и конкретно (прецедент rollbackAfterSwap NO-BACKUP, healthgate.go:350-369). rc≠0 всегда.

## 2. Матрица команд × защита

| Команда | Pre-flight | PV-оси | Источник отката | Авто-откат |
|---|---|---|---|---|
| **toggle on/off** (daemon.go:2777) | ndm отвечает (sentinel=отказ «toggle отложен»); HS снят | proxy0=запрошенному; dns-in; ndnproxy; биндинги=HS; egress (on→зелёный, off→инверсия) | (а) обратный toggle-верб; (б) мост ndnproxy→dns-in re-assert (remediateDetourLocked dnshealth.go:798); (в) re-bind из HS-захвата (формат ride-through-стейта); (г) system configuration save | PV красный ≥1 ось при зелёном pre → откат (а)+(б)+(в) → повтор PV |
| **deploy --only \*** (main.go:651-747) | Preflight (deploy.go:303) + **CA-preflight** (fp ноутбуучного ca.crt vs роутерного — расхождение = отказ до upload); HS + ssh-снапшот; API-first проба живости демона (дефект №4 27.12, waitOscAxesAPI) перед pre-осями и окном осей | существующий PostDeployGate (autogate.go:209) + dns-in, ndnproxy, биндинги-vs-HS, ndm | config: config.json.bak (deploy.go:1093) + restore-скрипт (healthgate.go:135); биндинги: U4-restore resolveDrift (policies_drift.go:131); мост: remediateDetourLocked; ride-through-стейт | по стадиям: после NDM-стадии промежуточная сверка биндингов; после services — полный PV; красный = откат конфига+биндингов+моста |
| **policy set \*** (policy.go:207-391) | target/политика существуют; ndm отвечает | live-перечитка hotspot = заявленной (прецедент dnshealth.go:860-877); baseline записан (D1 policy_persist.go:87); yaml adopt (:115) | прежнее значение (прочитано до верба, policy.go:237/282) → обратный policyBind + save | перечитка не сошлась → обратный верб → ROLLED BACK; all-vpn/all-direct — per-target по pre-списку (фаза-2: только конверт со списком, см. §8.5) |
| **ru on/off/node/devices** (ru_bind.go:512-657) | учётка/expect-fp/tun-секции (есть); HS: fingerprint + ruState | outbound ru-exit в конфиге (ru_bind.go:572); dns-in/ndnproxy (ruRerender = полный re-render+swap); route_guard не в apply=* | re-ruexit.Apply(previous ruState); persistRU-дисциплина (ru_bind.go:555-563) | check-rejected маркер → re-Apply прежнего стейта → PV; devices — откат списка (SetExitDevices идемпотентен) |
| **update** (update.go:860) | версия/checksum (есть); pre-проба роутера; фиксация `.prev` до замены | bounded-окно waitDaemonBoot → mTLS version == новая → egress-проба | `.prev`-бинарь (§8.2) | версия не подтвердилась → рестарт на `.prev` → повторная проба; `.prev` нет → ROLLBACK FAILED + recovery-manual §2 |
| **certs** (main.go:1165-1178, certs.go:20) | **главный guard инцидента x509**: каталог пуст + роутер доступен + на нём есть /opt/etc/kgate/ca.crt → ОТКАЗ «окружение без деплоя: генерация отминтила бы чужой корень; выполни deploy или удали осознанно»; без роутера и каталога → только `--offline` | печать WHAT/WHERE (создан/переиспользован корень; живёт только после deploy) | не нужен (guard-by-refusal: CA откатом не восстанавливается) | — |
| **destroy** (deploy.go:1144) | platform-detect + подтверждение (есть) + pre-снапшот НА НОУТБУК (биндинги, мост, intent, subscribe state → kgate-destroy-backup-<ts>.json); ndm breaker → отказ «снос вслепую запрещён»; туннель up → пере-подтверждение | cleanliness-gate (deploy.go:1349); **первый красный шаг = остановка** | авто-отката нет по определению; pre-снапшот + recovery-manual §5 | abort-on-first-red вместо отката |

subscribe-apply — уже OSC-полен (healthgate); фаза-2 переупаковывает вердикт в общий конверт.

## 3. Карта реализации
- **internal/osc** — новый чистый пакет (паттерн internal/bindings): Snapshot/VerifyResult/Verdict, классификация было/стало, рендер конверта.
- **daemon**: snapshotHealth() (daemon.go:2068); API-нога health-snapshot; PV-исполнитель с сеамами probeFn/ndmFn/clockFn (паттерны sbcaps/ridethrough).
- **toggle**: toggleHandler (daemon.go:2777): pre-HS после валидации (:2787) ДО записи intent (:2795); post-PV вместо «sleep 1 + save + sleep 5 + proxyState» (:2838-2841); вердикт в JSON-ответе (поле osc); откат: remediateDetourLocked + re-bind ride-through-стейт; CLI client.Toggle (client.go:350) печатает конверт.
- **deploy**: pre-HS в RunE (main.go:667-672); CA-preflight перед ConfigAndCerts (deploy.go:524); промежуточная сверка после NDM() (deploy.go:763); финальный PV в PostDeployGate (autogate.go:209) к тем же attempt-окнам; FINALLY-хвост рядом с ClearDeployEpoch (main.go:722-723).
- **policy set**: policy.go:248-260/299-311 обвязка preValue → verb → persist → re-read → rollback-if-red; osc-поле ответа.
- **ru**: после storeRUState (:564) и ruRerender (:566) PV; apply=* → откат прежнего ruState.
- **update**: после applyUpdate (:890) сохранять .prev; после рестарта (:917) bounded-вердикт версии в CLI.
- **certs**: main.go:1168-1176 pre-flight + `--offline`.
- **destroy**: main.go:772 снапшот; abort-on-first-red в Destroy().

## 4. Комбинации
| Комбо | Правило |
|---|---|
| Туннель поднялся, dns нет | PV красный по dns при зелёном pre-dns → откат + re-assert моста; dns не вернулся и pre был красный → red→red keep, ROLLBACK FAILED |
| Биндинги снесены, baseline известен | классификация U4 → авто-RESTORE + громкая строка «restored: wiped not by the owner» |
| Биндинги снесены, baseline бит | НЕ выдумывать: ROLLBACK FAILED + список ключей из HS |
| ndm breaker до старта | pre-flight отказ (мутация вслепую запрещена); reboot-исключение (daemon.go:2912-2919) не расширяется |
| ndm клин посреди операции | sentinel → шаг красный → откат уже сделанного; breaker мутацией не «чинится» |
| Бэкапа нет | семантика NO-BACKUP keep громко (первая установка — прежнего состояния не было) |
| Откат не подтвердился | ROLLBACK FAILED + «что вернуть руками» |
| HS снять не удалось | только `--yes`-эскейп toggle/deploy с громкой строкой «защита ослаблена»; certs/destroy — полный отказ (§8.4) |
| Параллельные мутации | окно = расширение deploy.epoch; вторая мутация при открытом окне = отказ; краш CLI закрывается тиком демона |

## 5. Фазировка
**Фаза 1 — выполнено, поехало в test.2**: toggle-круг (полный круг защиты); deploy CA-preflight / промежуточная сверка / PV; policy set с sync-откатом; общий конверт громкого отчёта + health-snapshot API; пакет `internal/osc`; certs pre-flight + `--offline` (9e28b13); dest-drift чистка (К4); WARN панельного drift + `kgate policy drift` (Area 6); guard ip_cidr (К6 — вышел за пределы исходной спеки, отмечено).
**Фаза 2 — истинный остаток**: ru*; update (.prev); destroy (снапшот + abort); subscribe-переупаковка; all-vpn/all-direct per-target откат; авто-adopt Variant А + маркер происхождения (архком 25.12).

Сверено с фактом доставки 25.12, архком.

## 6. Тест-стратегия
Сеамы (паттерны shRunFn/sbVersionFn, verbFn/showFn dnshealth, probe-замыкания healthgate, nowFn ndm_budget, fake-транспорт deploy) → хаос = последовательность ответов сеамов. Таблица сценариев: toggle dns-red → ROLLED BACK ровно одним обратным вербом; ndm ERR mid-way → откат сделанного; deploy снос биндинга между стадиями → auto-RESTORE; битый baseline → ROLLBACK FAILED; .bak нет → NO-BACKUP keep; policy set перечитка разошлась → обратный верб; ru check-rejected → re-Apply; certs пустой каталог+роутерный ca → отказ; update версия не подтвердилась → .prev; breaker на всех вызовах → pre-flight отказ всех, кроме reboot. Инварианты конверта: не-зелёный = rc≠0 + блок; зелёный = ровно один «✓ PV»; pre-flight отказ = ноль мутаций. Санитарные: PV без ложных красных в бут-окне (урок 7219a991), change-only флеш-ассерты. Golden: health-snapshot JSON-схема, CLI-рендер конверта. Soak: полевая матрица (toggle×N, deploy --only ndm на живом Proxy0, policy set) — критерий: ноль ручных вмешательств в сценариях, которые раньше роняли LAN.

## 7. Открытые вопросы → §8 TL-решения
(см. §8)

## 8. TL-решения по открытым вопросам (24.12, ТехЛид)
1. **toggle-OSC — демон-сайд, вердикт асинхронным полем** (CLI ждёт окно; таймаут → «вердикт: см. kgate status поле osc»). PV-окно до ~60c с boot-tolerance.
2. **update `.prev` — хранить**: один `.prev` на хост (`/opt/etc/kgate/prev/` на роутере; рядом с exe на ноуте), следующий update перезаписывает. Диск не дефицит (216GB); это единственная мутация без источника отката — закрываем.
3. **Daemon-side `.bak` — ввести**: единая семантика отката важнее экономии флеша; конфиг ~6КБ, мутации редки (render-loop и сейчас пишет .new каждые 15с — сравнение несоизмеримо).
4. **pre-HS недоступен**: `--yes`-эскейп только toggle/deploy (громкая строка «защита ослаблена»); certs/destroy — полный отказ.
5. **all-vpn/all-direct**: фаза-1 = конверт со списком прежних значений (без массовых ndm-вербов в бюджет ndmBudgetPerTick=32); per-target откат — фаза-2 при подтверждённом бюджете.
6. **subscribe-гейт** не трогаем в фазе-1 (работающий healthgate); переупаковка в общий конверт — отдельный срез после стабилизации фазы-1.
7. **osc-state артефакты**: TTL = окно мутации 270s + ротация на последний; GC тиком демона; ручного `osc gc` не заводим.

Ключевые источники: healthgate.go / autogate.go / subscribe_refresh.go (прецеденты); daemon.go:2777-2843, dnshealth.go:798, ndm_budget.go, tun_apply.go:403-435, certs.go:20, deploy.go:676-763 (поверхности инцидентов); docs/recovery-manual.md, docs/admin/operations.md (восстановление руками).
