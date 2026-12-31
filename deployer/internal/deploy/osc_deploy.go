package deploy

// OSC деплоя (фаза-1, срез К2; спека docs/spec-osc-v1.md §2 строка deploy,
// §4 комбинации, §8.4 TL-решение). CLI-сайд: демон в окне деплоя рестартует,
// поэтому pre-HS — SSH-снапшот (§1.1 «для deploy — ssh-снапшот»):
//
//	pre  — биндинги running-config (захват ride-through: mac → VPN|none),
//	       ip name-server-мост (ридер-разделитель — паттерн rtLiveSeparator),
//	       наличие config.json.bak; артефакт /opt/etc/kgate/
//	       osc-state-deploy.json (TTL+GC демона К1 страхуют краш CLI);
//	       HS снять не удалось → без --yes отказ ДО мутаций, с --yes громкий
//	       «защита ослаблена» (TL §8.4);
//	CA   — preflight отпечатка локального ca.crt vs роутерного ПЕРЕД
//	       ConfigAndCerts: расхождение = отказ до upload (guard инцидента
//	       x509: генерация отминтила бы чужой корень);
//	inter — сверка биндингов=HS сразу после NDM-стадии: снос = auto-RESTORE
//	       из HS-захвата + громкая строка «restored: wiped not by the owner»
//	       (§4, класс U4);
//	PV   — финальный гейт расширяется осями dns-in, ndnproxy, биндинги-vs-HS,
//	       ndm (boot-tolerant те же attempt-окна, урок board 7219a991);
//	roll — красный PV при зелёной базе → откат по стадиям §2: config из
//	       config.json.bak + верифицированный рестарт (прецедент
//	       rollbackAfterSwap), биндинги U4-restore, мост re-assert;
//	       .bak нет → семантика NO-BACKUP громкий keep (НЕ маскировать под
//	       откат); red→red база (egress был мёртв до деплоя) → громкий keep
//	       с диагнозом, откат вернул бы причину (OSC-6);
//	FIN  — снятие артефакта + громкий конверт osc.Envelope (§1.3) у
//	       FINALLY-хвоста деплой-входа (внутренний носитель — internal/deployer/stages.go, волна F Phase 2; до F2 — main.go).

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"kgate/internal/decl"
	"kgate/internal/model"
	"kgate/internal/osc"
	"kgate/internal/policy"
)

// Маркеры разбора снапшота (паттерн маркер-строк FetchLiveSingBoxConfig:
// вывод без маркера = сбой транспорта).
const (
	oscPreMarker    = "KGATE_OSC_PRE=start"
	oscHotspotSplit = "=== kgate-osc-hotspot-split ==="
	oscTailSplit    = "=== kgate-osc-tail-split ==="
)

// oscStateArtifact — артефакт деплоя на роутере (cmd="deploy"; форма имени —
// osc.OscStateFileName, словарь [a-z0-9_-]; вычисление при инициализации —
// невалидный cmd = громкий провал старта, не тихий путь).
var oscStateArtifact = func() string {
	name, err := osc.OscStateFileName("deploy")
	if err != nil {
		panic("osc: имя артефакта deploy вне словаря: " + err.Error())
	}
	return "/opt/etc/kgate/" + name
}()

// oscPreScript — SSH-снапшот одной инвокацией: running-config (биндинги +
// мост) | рендер hotspot (эффективная принадлежность, урок 23.12) | хвост
// (config.json.bak + окно ride-through).
const oscPreScript = `echo "` + oscPreMarker + `"
ndmc -c "show running-config"
printf '%s\n' "` + oscHotspotSplit + `"
ndmc -c "show ip hotspot"
printf '%s\n' "` + oscTailSplit + `"
if [ -f /opt/etc/sing-box/config.json.bak ]; then echo "KGATE_OSC_BAK=present"; else echo "KGATE_OSC_BAK=absent"; fi
if [ -f ` + rtStatePath + ` ]; then echo "KGATE_OSC_RT=present"; else echo "KGATE_OSC_RT=absent"; fi`

// OscAxesFn — сеам осей финального PV деплоя (прод-замыкание — у
// носителя internal/deployer/stages.go с волны F Phase 2; до F2 жило в
// main.go): GET /api/v1/health-snapshot демона — client.HealthSnapshot, разбор
// КОНВЕРТА {schema, snapshot} через osc.ParseSnapshotEnvelope: чужая схема
// и отсутствие ключа snapshot = fail-loud; моки в тестах). nil = оси не
// поданы: гейт громко предупреждает и вердиктит только proxy0+egress
// (поверхность осей недоступна ≠ тихий пропуск).
type OscAxesFn func() (osc.Snapshot, error)

// oscState — pre-HS деплоя (SSH-снапшот) на прогоне.
type oscState struct {
	taken     bool              // снапшот снят (false = dry-run/--yes-эскейп)
	bindings  map[string]string // HS-захват (формат ride-through-стейта)
	bindErr   string            // захват деградировал (hotspot-клин → fallback-захват)
	bridgeID  string            // ожидаемый id моста ("" = detour не заведён)
	bridgeWas bool              // мост был в running-config на снапшоте
	bakWas    bool              // config.json.bak существовал на снапшоте
	rtWas     bool              // окно ride-through было открыто на снапшоте
	preAlive  bool              // база матрицы было/стало: egress ДО деплоя
	// preAxes — health-снапшот демона ДО деплоя (каскад D-1: матрица
	// было/стало OSC-осей dns-in/ndnproxy/ndm/proxy0); Known=false = сеам
	// не подан / демон не ответил (старый демон без осей) — красная ось
	// после деплоя трактуется регрессией (fail-closed, OSC-5).
	preAxes      osc.Snapshot
	preAxesKnown bool
}

// SetOscPreAlive — база оси egress ДО деплоя (одна проба, прецедент
// preAlive ApplyConfigWithGate): красная база = red→red keep (OSC-6).
func (r *Runner) SetOscPreAlive(alive bool) { r.osc.preAlive = alive }

// SetOscAxesFn — сеам осей финального PV (прод-замыкание в
// internal/deployer/stages.go — re-пин F2; до F2 — main.go); ТЕМ ЖЕ
// сеамом снимаются pre-оси (OscPreSnapshot → captureOscPreAxes) — вызывать
// ДО OscPreSnapshot.
func (r *Runner) SetOscAxesFn(fn OscAxesFn) { r.oscAxesFn = fn }

// SetOscDaemonUp — сеам API-first пробы живости демона (полевой дефект #4
// 27.12): прод-замыкание подаёт internal/deployer/stages.go (re-пин F2; до
// F2 — main.go) = client.PingDaemon (mTLS GET /api/v1/status,
// любой HTTP-ответ = жив/поднимается). Обслуживает pre-оси (OscPreSnapshot —
// проба ПЕРЕД captureOscPreAxes) и пост-окно осей (PostDeployGate принимает
// тот же сеам параметром).
func (r *Runner) SetOscDaemonUp(fn func() bool) { r.oscDaemonUpF = fn }

// SetOscEgressProbe — сеам повторной пробы egress (самоверификация отката
// D-5: прод-замыкание = тот же socks-пробник, что у гейта).
func (r *Runner) SetOscEgressProbe(fn func() bool) { r.oscEgressProbeF = fn }

// StackHealth — вердикт пробы ПОЛНОГО стека после отката (К7-A). Тип уехал
// в internal/decl швом F1 (ADR-0006 Phase 1): контракт нужен клиентскому
// stackhealth.go без зависимости client→deploy (транзитивное замыкание на
// x/crypto). Алиас сохраняет прежнее имя и набор методов (OK/Why) — прод-
// замыкание не меняется по существу: с F2 его подаёт internal/deployer
// (SetStackHealthProbe × client.StackHealth; до F2 — main.go).
type StackHealth = decl.StackHealth

// SetStackHealthProbe — сеам пробы ПОЛНОГО стека после отката (К7-A:
// прод-замыкание — internal/deployer/stages.go / internal/deployer/deployer.go
// (re-пин F2; до F2 — main.go) — client.StackHealth по mTLS status; моки в тестах).
// nil = старый вызывающий: верификация недоказуема честно (шаг-нота), вердикт
// держится на стадиях + осях — как oscAxesFn==nil.
func (r *Runner) SetStackHealthProbe(fn func() StackHealth) { r.stackHealthProbeF = fn }

// EgressPath — классификация пути egress-пробы (К7-A, лег A-2а; полевой
// факт Т-1А/Т-2: socks-проба через :1080 принимала прямой ISP-путь за
// «живой egress» после toggle-off → self-revert ×3).
type EgressPath int

const (
	EgressDead   EgressPath = iota // canary не ответил (путь не доказан)
	EgressTunnel                   // canary ответил через туннель (exit ≠ прямой-база)
	EgressDirect                   // canary ответил с ПРЯМОГО ISP-пути (exit = прямой-база): туннель трафик НЕ несёт
)

// String — словарь классификации (логи/детали осей).
func (p EgressPath) String() string {
	switch p {
	case EgressTunnel:
		return "tunnel"
	case EgressDirect:
		return "direct"
	}
	return "dead"
}

// SetOscEgressClassify — сеам классификации пути egress (К7-A): canary через
// proxy0 vs прямой iface — ось знает, какой egress ожидаем на данном
// полутакте (on-полутакт: pre жив → ожидаем tunnel; off-полутакт: pre не был
// жив → ось suspended честной нотой, прямой путь ожидаем). ЧЕСТНАЯ МАРКИРОВКА
// (круг 12 C16 A18): это ТЕСТОВЫЙ шов (canary-класс) — прод-замыкания нет,
// сеттер вызывается только из osc_egress_classify_v1193_test.go;
// прежнему комментарию «прод-замыкание main.go: socks-проба через роутер +
// прямая проба ноутбука» доверять нельзя (ложный claim прод-замыкания,
// находка docs-ноги круга 12). nil = старый вызывающий — ось живёт по
// bool-сеаму oscEgressProbeF (известная слепота к прямому пути, класс поля
// Т-1А/Т-2).
func (r *Runner) SetOscEgressClassify(fn func() (EgressPath, string)) { r.oscEgressClassifyF = fn }

// oscDeployGateBudget — ЧЕСТНЫЙ бюджет деплоя до вердикта (К7-A, лег A-2в:
// конверт несёт ожидаемую длительность — полевой rc=143). Сумма худших окон
// по константам гейта: бут демона GateBootWait (45s) + подтверждение подъёма
// GateWaitUpTimeout (90s) + egress-окно subGateProbeAttempts×gateProbePause
// (12×5s=60s) + оси PV: API-first проба живости демона (ступень 1
// oscAxesBootWait 45s + ступень 2 settling oscSettlePeriod 90s — полевой
// дефект №4 27.12) + окно осей (gateProbeAttempts-1)×gateProbePause +
// settling oscSettlePeriod (3×5+90=105s) + откат с ретрай-стартами стека:
// рестарт ~15s + 2×(start+oscStackBootPause 20s) + повторные оси (3×5=15s)
// ≈ 105s. Худший first-pass ~540s; ветка автотоггл-ретрая добавляет второй
// gateAttempt+toggle — до ~600s (F6 фикс-раунда каскада 1e2d35b: прежние
// 560s обрезались внешними рантаймами — класс rc=143). Константа
// информационная: печатная строка/конверт — честная верхняя планка, не гарант.
var oscDeployGateBudget = 600 * time.Second

// OscDeployGateBudget — честный бюджет деплоя до вердикта (К7-A): печатается
// деплой-вход (internal/deployer/stages.go — re-пин F2; до F2 — main.go)
// ДО гейта — полевой протокол видит ожидаемую длительность заранее
// (класс rc=143: обрыв без вердикта); конверт несёт ту же величину (Budget).
func OscDeployGateBudget() time.Duration { return oscDeployGateBudget }

// LastOSC — конверт последнего OSC-вердикта деплоя (FINALLY печатает; nil =
// OSC-поверхность не взводилась — dry-run/--yes-эскейп без гейта).
func (r *Runner) LastOSC() *osc.Envelope { return r.lastOSC }

// markOSCGreen — зелёный конверт финального PV осей (гейт прошёл при снятом
// HS): «✓ PV» ровно один, печатается в FINALLY (OscFinally). Живёт здесь,
// а не в autogate.go, чтобы осциллятор OSC-импортов не сдвигал пин-строки
// CHANGELOG-цитат (TestChangelogGoLineCitationsResolve).
func (r *Runner) markOSCGreen(res osc.VerifyResult) {
	env := osc.GreenEnvelope(res)
	env.Budget = oscDeployGateBudget // К7-A: конверт несёт ожидаемую длительность круга
	r.lastOSC = &env
}

// OscPreSnapshot — OSC-1 pre-HS деплоя: SSH-снапшот до ПЕРВОЙ мутации +
// артефакт osc-state на роутер. Перед снятием — ожидание ПОЛНОТЫ host-
// таблицы (oscPreStableRead: два равных чтения подряд; К5-hardening, поле
// №1.7 — неполный HS «2 из 6» после серии рестартов недоказуем как откат-
// источник). Ошибка без --yes = отказ ДО изменений (роутер не тронут);
// с --yes — громкий «защита ослаблена» и продолжение без HS (сверка/restore
// биндингов и база отката недоступны — TL §8.4).
func (r *Runner) OscPreSnapshot(c *model.Config, yes bool) error {
	if r.dry {
		fmt.Printf("  %s osc: pre-HS деплоя (dry-run: ssh-снапшот и артефакт пропущены)\n", r.mark(true))
		return nil
	}
	if c.DNS.DetourMode() {
		if h, err := c.DNSBridgeHost(); err == nil {
			r.osc.bridgeID = model.DNSInboundID(h)
		}
	}
	// ПОЛНОТА host-таблицы ДО снятия HS (К5-hardening, поле №1.7): ждём
	// стабилизации числа ключей захвата — HS «2 из 6» после серии рестартов
	// недоказуем как откат-источник. Не сошлось = отказ ДО мутаций (pre-flight
	// отказ, не красная ось): «демон ещё поднимается, повтори позже».
	out, unstableWhy, ok := r.oscPreStableRead()
	if !ok {
		return r.oscPreRefuse("host-таблица демона не стабилизировалась ("+unstableWhy+") — HS неполный недоказуем как откат-источник; демон ещё поднимается? повтори позже или подтверждай --yes осознанно", yes)
	}
	runCfg, hotspot, tail, err := splitOscPre(out)
	if err != nil {
		// defense-in-depth: стабилизация уже разбирала этот образец
		return r.oscPreRefuse(err.Error(), yes)
	}
	if err != nil {
		return r.oscPreRefuse(err.Error(), yes)
	}
	r.osc.bakWas = strings.Contains(tail, "KGATE_OSC_BAK=present")
	r.osc.rtWas = strings.Contains(tail, "KGATE_OSC_RT=present")
	if rtSectionWedge(runCfg) {
		return r.oscPreRefuse("running-config — текст ошибки ndmc (клин/деградация): захват по битому образцу слеп (fail-closed)", yes)
	}
	hosts := []policy.Host(nil)
	if rtSectionWedge(hotspot) {
		// FALLBACK (бриф v1.18.10): рендер hotspot деградировал — захват
		// сужается до host-биндингов running-config; сегментно-наследованные
		// VPN-устройства в HS не попадут — честно в BindingsError.
		r.osc.bindErr = "рендер hotspot — текст ошибки ndmc: захват сужен до host-биндингов (сегментно-наследованные невидимы)"
	} else {
		hosts = policy.ParseHotspot(hotspot).Hosts
	}
	r.osc.bindings = policy.CaptureRideThrough(hosts, policy.ParseHotspotBindings(runCfg), policy.ParseSegmentBindings(runCfg))
	// мост ищется в running-config ПО ФОРМЕ ВЕРБА (`ip name-server <host>:<port>`)
	// — канонический ID (udp:host:port) есть форма парс-апстримов, running-config
	// её не рендерит (поле-проба 20.12, model.DNSInboundID комментарий)
	r.osc.bridgeWas = r.osc.bridgeID != "" && oscCfgHasBridge(runCfg, model.DNSInboundAddr(r.oscBridgeHost()))
	r.osc.taken = true

	bridgeField := "не заведён (detour off)"
	if r.osc.bridgeID != "" {
		bridgeField = map[bool]string{true: "на месте (" + r.osc.bridgeID + ")", false: "ОТСУТСТВОВАЛ при заведённом detour"}[r.osc.bridgeWas]
	}
	fmt.Printf("  %s osc: pre-HS снят — биндингов %d, мост %s, config.json.bak %s, окно ride-through %s\n",
		r.mark(true), len(r.osc.bindings), bridgeField,
		map[bool]string{true: "есть", false: "нет"}[r.osc.bakWas],
		map[bool]string{true: "открыто", false: "закрыто"}[r.osc.rtWas])

	// pre-оси демона (каскад D-1): health-снапшот ДО первой мутации — база
	// per-axis матрицы было/стало финального гейта. Best-effort: сеам не подан
	// (старый вызывающий/тест) — матрица по egress-базе; демон не ответил
	// (старый демон без осей / ещё не поднялся) — громко, fail-closed.
	// API-first проба ПЕРЕД снятием (F1 фикс-раунда каскада 1e2d35b — дефект
	// #4 в новой форме через матрицу): pre-оси — одна непрогретая попытка;
	// на свежем буте (незабинденный :9443) preAxesKnown оставался false, и
	// любая красная post-ось голосовала «pre неизвестен → fail-closed»
	// (oscMatrix) — откат рабочего деплоя. Те же bounded-ступени, что у
	// пост-окна осей; живой демон → preAxesKnown=true (база матрицы
	// доказана). Мёртвый API в обоих бюджетах → pre-оси честно не сняты
	// громко, preAxesKnown=false — прежняя fail-closed семантика матрицы
	// (деплой продолжается: pre-HS — ssh-снапшот, от API не зависит).
	if r.waitOscAxesAPI(r.oscDaemonUpF) {
		r.captureOscPreAxes()
	} else {
		fmt.Printf("  %s osc: pre-оси не сняты — API демона нет после обоих бюджетов API-first пробы; красная post-ось будет трактована регрессией (fail-closed, OSC-5)\n", r.warnMark())
	}

	// артефакт osc-state (crash-recovery): CLI-видимые оси (биндинги) + честные
	// нули остальных (нулевая Axis = красная = «неизвестно», никогда не
	// интерпретируется как зелёное); TTL+GC демона (К1) снимут его, если CLI
	// умрёт до FINALLY.
	snap := osc.Snapshot{
		Schema:        osc.SnapshotSchema,
		Cmd:           "deploy",
		TakenAt:       policy.NowUTC(),
		Bindings:      r.osc.bindings,
		BindingsError: r.osc.bindErr,
	}
	b, err := osc.MarshalSnapshot(snap)
	if err != nil {
		return r.oscPreRefuse("артефакт osc-state не сериализуется: "+err.Error(), yes)
	}
	if err := r.uploadErr(b, `mkdir -p /opt/etc/kgate && cat > `+oscStateArtifact,
		"osc: артефакт pre-HS деплоя на роутер (источник отката + GC-страховка краша CLI)"); err != nil {
		return r.oscPreRefuse("артефакт osc-state не передан: "+err.Error(), yes)
	}
	return nil
}

// oscPreRefuse — отказ pre-HS: без --yes = ошибка (RunE прервёт деплой ДО
// стадий), с --yes = громкое «защита ослаблена» и продолжение без HS
// (TL §8.4: эскейп только toggle/deploy, громкая строка обязательна).
func (r *Runner) oscPreRefuse(why string, yes bool) error {
	msg := "osc: pre-HS деплоя не снят (" + why + ")"
	if !yes {
		return fmt.Errorf("%s — деплой ОТМЕНЁН ДО мутаций (роутер не тронут, OSC-1); повтори, когда ssh/ndmc ответят, или подтверждай --yes осознанно", msg)
	}
	fmt.Printf("  %s %s — ЗАЩИТА ОСЛАБЛЕНА (TL §8.4): сверка/restore биндингов и база отката недоступны, деплой продолжается без OSC\n", r.warnMark(), msg)
	return nil
}

// captureOscPreAxes — pre-оси демона для per-axis матрицы было/стало
// (каскад D-1, OSC-5/6). Один вызов health-snapshot ДО первой мутации
// (демон ещё прежний и живой). Не ответили (старый демон без осей / API не
// поднялся) — Known=false громко: красная ось после деплоя будет
// трактована регрессией (fail-closed), а не red→red.
func (r *Runner) captureOscPreAxes() {
	if r.oscAxesFn == nil {
		return // сеам не подан (старый вызывающий/тест) — матрица по egress-базе
	}
	snap, err := r.oscAxesFn()
	if err == nil && osc.SnapshotLooksEmpty(snap) {
		// defense-in-depth «оси пустые» (v1.19.5): та же ловушка на pre-ноге —
		// zero-value снапшот не становится базой матрицы (Known=false громко)
		err = fmt.Errorf("health-snapshot пуст (нет taken_at и ни одной причины осей) — ответ не соответствует контракту конверта")
	}
	if err != nil {
		fmt.Printf("  %s osc: pre-оси демона не сняты (%s) — матрица было/стало осей недоказуема: красная ось после деплоя = регрессия (fail-closed, OSC-5)\n",
			r.warnMark(), firstLine(err.Error()))
		return
	}
	r.osc.preAxes, r.osc.preAxesKnown = snap, true
	fmt.Printf("  %s osc: pre-оси демона сняты (dns-in=%s, ndnproxy=%s, ndm=%s, proxy0=%s) — база матрицы было/стало\n",
		r.mark(true),
		map[bool]string{true: "ok", false: "КРАСНАЯ"}[snap.DNSIn.OK],
		map[bool]string{true: "ok", false: "КРАСНАЯ"}[snap.NdnProxy.OK],
		map[bool]string{true: "ok", false: "КРАСНАЯ"}[snap.NDM.OK],
		map[bool]string{true: "ok", false: "КРАСНАЯ"}[snap.Proxy0.OK])
}

// oscSettlePeriod — settling-период перед ФИНАЛЬНОЙ пробой осей (каскад
// D-2, полевой деплой №1): после бута демона и закрытия окна ride-through
// осям нужно время устояться (кэш мониторов дозревает тиками) — финальная
// проба сразу после бута давала ложные красные и ложный авто-откат.
// Бут-окно НЕ расширяется (урок 7219a991: окно поглощало ложные красные
// ретраями) — вместо этого одна осознанная пауза перед последней пробой.
// 90s (К5-hardening п.3, поле деплоя №1.5): 50s не сходился с backoff
// dns-монитора (dead-апстрим пробуется раз в раунд с паузой-ретраями до
// 15×60s — за 50s ось не успевала дозреть, гейт мерил рано; поле подтвердило
// settling фактом, но попросило 60–120с). 90s — середина запрошенного окна
// при терпимом удлинении худшего круга деплоя.
var oscSettlePeriod = 90 * time.Second

// oscSettleSleep — сеам паузы settling (паттерн gateProbePause: тесты —
// no-op, прод — time.Sleep).
var oscSettleSleep = time.Sleep

// oscPreStabilizeWindow/Pause + clock/sleep сеамы — bounded-ожидание ПОЛНОТЫ
// host-таблицы перед снятием pre-HS (К5-hardening, поле деплоя №1.7): после
// серии рестартов демона pre-HS снял НЕПОЛНУЮ таблицу («биндингов 2» из 6) —
// bindings-ось отказала обоснованно, но деплой обязан был ОТКАЗАТЬСЯ до
// мутаций: откат-источник «2 из 6» — недоказуемый HS (класс U4-restore по
// неполным данным). Готовность = два последовательных ЧИСТЫХ чтения pre-
// образца с одинаковым числом ключей захвата (стабилизация); не сошлось за
// окно = отказ pre-flight «демон ещё поднимается, повтори позже» (не красная
// ось — мутации ещё не начинались). 90s — то же окно, что settling (п.3).
var (
	oscPreStabilizeWindow = 90 * time.Second
	oscPreStabilizePause  = 3 * time.Second
	oscPreClock           = func() time.Time { return time.Now() }
	oscPreStabilizeSleep  = time.Sleep
)

// oscPreStableRead — чтение pre-образца до стабилизации числа ключей
// захвата. Чистое чтение = маркеры разобрались, running-config не клин
// (hotspot-клин легален — деградировавший захват честен в BindingsError).
// Возвращает (образец, почему-нестабильно, ok); timeout-ветка громкую
// строку печатает сама.
//
// ГРАНИЦА МЕХАНИЗМА: два РАВНЫХ чтения с неполным числом ключей = легитимный
// стабильный HS — клиентского оракула полноты нет (ndm сам знает полную
// таблицу, нам доступен только её рендер). Ловится дребезг/дозревание
// rebuild'а; стойко стабильный неполный рендер — нет (лечение — daemon-side
// маркер генерации таблицы, отдельный слайс).
func (r *Runner) oscPreStableRead() (string, string, bool) {
	deadline := oscPreClock().Add(oscPreStabilizeWindow)
	prev, prevClean := -1, false
	why := "живое состояние не прочитано (транспорт/ndmc)"
	for attempt := 1; ; attempt++ {
		clean, keys := false, -1
		out, ok := r.readState(oscPreScript)
		switch {
		case !ok:
			why = "живое состояние не прочитано (транспорт/ndmc)"
		default:
			runCfg, hotspot, _, err := splitOscPre(out)
			switch {
			case err != nil:
				why = err.Error()
			case rtSectionWedge(runCfg):
				why = "running-config — текст ошибки ndmc (клин/деградация)"
			default:
				hosts := []policy.Host(nil)
				if !rtSectionWedge(hotspot) {
					hosts = policy.ParseHotspot(hotspot).Hosts
				}
				keys = len(policy.CaptureRideThrough(hosts, policy.ParseHotspotBindings(runCfg), policy.ParseSegmentBindings(runCfg)))
				why, clean = "", true
			}
		}
		if clean && prevClean && keys == prev {
			return out, "", true
		}
		prev, prevClean = keys, clean
		if !oscPreClock().Before(deadline) {
			if why == "" {
				why = fmt.Sprintf("захват не стабилизировался за %v (последнее чтение: %d ключей)", oscPreStabilizeWindow, keys)
			}
			fmt.Printf("  %s osc: host-таблица демона не стабилизировалась за %v (%s) — демон ещё поднимается? повтори позже\n",
				r.warnMark(), oscPreStabilizeWindow, why)
			return "", why, false
		}
		oscPreStabilizeSleep(oscPreStabilizePause)
	}
}

// splitOscPre — разбор снапшота: маркер | running-config | hotspot | хвост
// (bak/rt). Отсутствие любого маркера = сбой транспорта (fail-closed,
// паттерн splitRTLive).
func splitOscPre(out string) (runCfg, hotspot, tail string, err error) {
	out = policy.StripANSI(out)
	i := strings.Index(out, oscPreMarker)
	if i < 0 {
		return "", "", "", fmt.Errorf("вывод без маркера %q — сбой транспорта", oscPreMarker)
	}
	body := out[i+len(oscPreMarker):]
	j := strings.Index(body, oscHotspotSplit)
	if j < 0 {
		return "", "", "", fmt.Errorf("вывод без разделителя %q — сбой транспорта", oscHotspotSplit)
	}
	runCfg, body = body[:j], body[j+len(oscHotspotSplit):]
	k := strings.Index(body, oscTailSplit)
	if k < 0 {
		return "", "", "", fmt.Errorf("вывод без разделителя %q — сбой транспорта", oscTailSplit)
	}
	return strings.TrimSpace(runCfg), body[:k], body[k+len(oscTailSplit):], nil
}

// oscCfgHasBridge — мост в running-config: строка `ip name-server` с ожидаемым
// id (host:port). Построчный скан: ANSI уже снят splitOscPre.
func oscCfgHasBridge(runCfg, bridgeID string) bool {
	for _, l := range strings.Split(runCfg, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "ip name-server") && strings.Contains(l, bridgeID) {
			return true
		}
	}
	return false
}

// OscInterStageBindings — промежуточная сверка биндингов=HS СРАЗУ после
// NDM-стадии (§2 deploy, §4 «снесено не владельцем»): расхождение =
// auto-RESTORE из HS-захвата + громкая строка «restored: wiped not by the
// owner»; restore не подтвердился = фатал (продолжать деплой на
// полуприменённом ndm с потерянными привязками нельзя).
func (r *Runner) OscInterStageBindings() {
	if r.dry {
		return
	}
	if !r.osc.taken {
		fmt.Printf("  %s osc: сверка биндингов пропущена — HS не снят (--yes-эскейп, защита ослаблена)\n", r.warnMark())
		return
	}
	if r.osc.bindErr != "" {
		fmt.Printf("  %s osc: HS-захват деградировал (%s) — сверка покрывает только явные host-биндинги\n", r.warnMark(), r.osc.bindErr)
	}
	cur, rtOpen, ok := r.oscLiveBindings()
	if !ok {
		r.failures++
		fmt.Printf("  %s osc: живые биндинги после NDM не прочитаны — сверка не доказана (сойдутся следующий прогон/тик демона)\n", r.mark(false))
		return
	}
	if rtOpen {
		fmt.Printf("  %s osc: окно ride-through открыто с прошлого прогона — временные NO-VPN, сверка с HS бессмысленна до закрытия (тик вернёт классы)\n", r.warnMark())
		return
	}
	wiped, _ := diffOscBindings(r.osc.bindings, cur)
	if len(wiped) == 0 {
		fmt.Printf("  %s osc: сверка после NDM — биндинги = HS (%d устройств)\n", r.mark(true), len(r.osc.bindings))
		return
	}
	// §4: снос при известном захвате = класс U4 → авто-RESTORE громко.
	// H7 (v1.19.8, п.2): ОДИН объект = ОДНА строка «MAC | имя | политика |
	// источник» (HS-захват имён не несёт — честный «—») вместо comma-join.
	fmt.Printf("  %s osc: NDM СНЕС привязки (%d) — auto-RESTORE из HS-захвата (объект | имя | политика | источник):\n", r.warnMark(), len(wiped))
	{
		wm := make([]string, 0, len(wiped))
		for mac, want := range r.osc.bindings {
			if cur[mac] != want {
				wm = append(wm, mac)
			}
		}
		sortedOscStrings(wm) // тот же детерминированный порядок, что у diffOscBindings
		for _, mac := range wm {
			fmt.Println(objectRow(mac, "", r.osc.bindings[mac], "HS-захват (живьём: "+oscDash(cur[mac])+")"))
		}
	}
	restored, err := r.oscRestoreBindings(r.osc.bindings, cur)
	if err != nil {
		r.fatal(fmt.Sprintf("osc: restore биндингов не подтвердился (%v) — деплой прерван на полуприменённом ndm (fail-loud); верни руками: kgate policy set device <mac> VPN|NO-VPN по списку выше", err))
	}
	r.oscLogRestoredU4(restored)
	fmt.Printf("  %s osc: restored: wiped not by the owner — привязки возвращены из HS-захвата и сохранены (%d)\n", r.mark(true), len(restored))
}

// oscLogRestoredU4 — построчный аудит U4-реставрации в stdout (К5-hardening
// п.8, security F4): счётчик для разбора инцидента недостаточен — владелец
// обязан видеть КАЖДЫЙ возвращённый ключ, и строку семантики: панельный снос
// отличим от инцидентного не будет — реставрируем декларацию; несогласен —
// kgate policy set device <mac> none.
func (r *Runner) oscLogRestoredU4(restored []string) {
	for _, mac := range restored {
		fmt.Printf("      osc: U4: %s → %s — восстановлен из HS-захвата\n", mac, oscDash(r.osc.bindings[mac]))
	}
	if len(restored) > 0 {
		fmt.Println(wrapLongWarn(fmt.Sprintf("  %s ", r.warnMark()),
			"osc: U4-семантика для владельца: панельный снос отличим от инцидентного не будет — реставрируем декларацию; несогласен — kgate policy set device <mac> none"))
	}
}

// oscLiveBindings — живой захват + факт окна ride-through одной инвокацией
// (тот же oscPreScript: маркеры те же — разбор общий).
func (r *Runner) oscLiveBindings() (cur map[string]string, rtOpen, ok bool) {
	out, ok := r.readState(oscPreScript)
	if !ok {
		return nil, false, false
	}
	runCfg, hotspot, tail, err := splitOscPre(out)
	if err != nil {
		return nil, false, false
	}
	rtOpen = strings.Contains(tail, "KGATE_OSC_RT=present")
	if rtSectionWedge(runCfg) {
		return nil, rtOpen, false
	}
	hosts := []policy.Host(nil)
	if !rtSectionWedge(hotspot) {
		hosts = policy.ParseHotspot(hotspot).Hosts
	}
	return policy.CaptureRideThrough(hosts, policy.ParseHotspotBindings(runCfg), policy.ParseSegmentBindings(runCfg)), rtOpen, true
}

// oscAxisProbe — одна строка оси финального PV (имя/вердикт/причина).
// warn — громкая «не красная, не зелёная» строка (ось недоказуема /
// информационная): гейт не красит, зелёным не заметается (семантика
// NO-BACKUP громкости).
type oscAxisProbe struct {
	name string
	ok   bool
	warn bool
	det  string
}

// diffOscBindings — wiped: ключи HS с иным/отсутствующим живым классом;
// extra: новые живые ключи (не снос — не трогаем).
func diffOscBindings(hs, cur map[string]string) (wiped, extra []string) {
	for mac, want := range hs {
		if cur[mac] != want {
			wiped = append(wiped, mac+" (было "+want+", стало "+oscDash(cur[mac])+")")
		}
	}
	for mac := range cur {
		if _, ok := hs[mac]; !ok {
			extra = append(extra, mac)
		}
	}
	sortedOscStrings(wiped)
	sortedOscStrings(extra)
	return wiped, extra
}

func oscDash(v string) string {
	if v == "" {
		return "—"
	}
	return v
}

// sortedOscStrings — детерминированный порядок строк вывода (инвариант
// diff-гигиены: один прогон = один порядок; паттерн sortedMACs для срезов).
func sortedOscStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// oscRestoreBindings — вербы возврата по классам HS (guard оператора =
// зеркало RideThroughClose: «уже дома»/«воля оператора» не перевязываются) +
// save. Возвращает список ВОССТАНОВЛЕННЫХ ключей (построчный аудит U4,
// К5-hardening п.8); ошибка = хотя бы один нужный верб не подтвердился
// (stepErr-механика: счётчик failures честен).
func (r *Runner) oscRestoreBindings(hs, cur map[string]string) ([]string, error) {
	var sb strings.Builder
	n := 0
	var restored []string
	for mac, want := range hs {
		if !policy.ValidMAC(mac) || !policy.ValidPolicyName(want) {
			return nil, fmt.Errorf("ключ HS вне ndm-барьера: %q/%q", mac, want)
		}
		c := cur[mac]
		switch {
		case c == want:
			continue // уже дома
		case c == policy.PolicyNoVPN, c == "" && want == policy.PolicyVPN:
			// отпечаток окна/легаси — возвращаем класс
		case c == "" && want == policy.PolicyNone:
			continue // наследование сегмента уже вернулось
		default:
			fmt.Printf("      osc: %s перевязан на %s — возврат на %s не делаю (воля оператора)\n", mac, oscDash(c), want)
			continue
		}
		cmd, err := policy.RideThroughRestoreCmd(mac, want)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&sb, "ndmc -c '%s'\n", cmd)
		restored = append(restored, mac)
		n++
	}
	if n == 0 {
		return nil, nil
	}
	sortedOscStrings(restored)
	sb.WriteString(`ndmc -c "system configuration save"` + "\necho osc-rebind-ok\n")
	return restored, r.stepErr(fmt.Sprintf("osc: restore %d привязок из HS-захвата (+save)", n), sb.String())
}

// ---- API-first проба живости демона перед окном осей (полевой дефект №4
// 27.12, 3 случая, карточка 9c5e13a9) ----

// ось-сеамы API-first пробы (паттерн gateBootPause/gateBootDeadline: прод —
// значения по умолчанию, тесты — нулевые окна и no-op сон).
var (
	// oscAxesBootWait — окно ступени 1 (то же значение, что GateBootWait:
	// 45s покрывает штатный бут API демона с запасом).
	oscAxesBootWait = GateBootWait
	// oscAxesBootPause — стартовая пауза бэкоффа ступени 1 (1s → ×2 → cap
	// gateBootPollCap; паттерн waitDaemonBoot).
	oscAxesBootPause = time.Second
	// oscAxesBootSleep — сеам паузы ступени 1 (паттерн oscSettleSleep).
	oscAxesBootSleep = time.Sleep
)

// waitOscAxesAPI — API-first проба живости API демона (mTLS :9443) ПЕРЕД
// открытием OSC-окна осей. Полевой дефект №4 (27.12, карточка 9c5e13a9):
// после ndm-хирургии circuit-breaker даёт PTY-таймауты, на свежем буте демон
// (S99-старт) биндит mTLS API позже осей-бюджета окна — оси «health-snapshot
// недоступен» исчерпывали окно красными → fail-closed откат рабочего деплоя.
// Две bounded-ступени:
//
//	ступень 1 — окно oscAxesBootWait с бэкоффом (паттерн waitDaemonBoot);
//	ступень 2 — settling-бюджет: одна пауза oscSettlePeriod (тот же сеам
//	            oscSettleSleep) и одна повторная проба — расширение settling
//	            даёт пробе больший бюджет (вторичная ступень, НЕ
//	            самостоятельный фикс).
//
// true = API зелёный — окно осей открывается. false = оба бюджета исчерпаны —
// ЗАКОННЫЙ fail-closed путь: окно осей не открывается, вызывающий вердиктит
// красными осями «не выполнялись» через oscAxesNotReadyVerdict — матрица
// было/стало даёт то же распределение rollback/keep, что исчерпанное окно
// (путь отката не менялся). Каждая ступень печатает громкую строку с её
// именем — «какая ступень не дождалась» видна в полевом протоколе.
// Прод-проба — daemonUp (client.PingDaemon; сеам подаёт
// internal/deployer/stages.go — re-пин F2, до F2 — main.go: любой HTTP-ответ mTLS
// API = демон жив/поднимается; транспортный отказ = ещё бутится); nil =
// старый вызывающий (гейт гарантирует не-nil, ветка защитная) — проба
// пропущена громко, решает окно осей.
func (r *Runner) waitOscAxesAPI(daemonUp func() bool) bool {
	if daemonUp == nil {
		fmt.Printf("  %s osc-оси: сеам пробы API не подан (старый вызывающий) — API-first ступень пропущена, решает окно осей\n", r.warnMark())
		return true
	}
	deadline := time.Now().Add(oscAxesBootWait)
	pause := oscAxesBootPause
	for attempt := 1; ; attempt++ {
		if daemonUp() {
			fmt.Printf("      osc-оси: API-first проба зелёная (ступень 1, попытка %d) — API демона жив, окно осей открывается\n", attempt)
			return true
		}
		if !time.Now().Before(deadline) {
			break
		}
		fmt.Printf("      osc-оси: API-first проба %d: API демона не ответил — повтор через %v\n", attempt, pause)
		oscAxesBootSleep(pause)
		pause *= 2
		if pause > gateBootPollCap {
			pause = gateBootPollCap
		}
	}
	fmt.Printf("  %s osc-оси: API-first ступень 1 не дождалась (%v с бэкоффом) — ступень 2: settling-бюджет %v и одна повторная проба\n",
		r.warnMark(), oscAxesBootWait, oscSettlePeriod)
	oscSettleSleep(oscSettlePeriod)
	if daemonUp() {
		fmt.Printf("      osc-оси: API-first проба зелёная (ступень 2, после settling %v) — окно осей открывается\n", oscSettlePeriod)
		return true
	}
	fmt.Printf("  %s osc-оси: API демона нет после ОБЕИХ ступеней (ступень 1 %v + ступень 2 settling %v) — окно осей НЕ открывается: оси не выполнялись, вердикт по матрице было/стало (fail-closed, путь отката прежний)\n",
		r.warnMark(), oscAxesBootWait, oscSettlePeriod)
	return false
}

// oscAxesNotExecutedMark — маркер «измерений не было» в деталях
// синтезированных осей oscAxesNotReadyVerdict; oscMatrix распознаёт его и
// формулирует вердикт честно (F7 фикс-раунда каскада 1e2d35b): без
// распознавания ось биндингов попадала в special-case «снос против pre-HS» —
// вердикт утверждал снос без доказательств, а оси с зелёным pre подписывались
// «было зелёным, стало красным» без измерений. Голос отката при
// распознавании СОХРАН при любом pre (распределение rollback/keep прежнее —
// rollback, red→red keep в этом пути недостижим).
const oscAxesNotExecutedMark = "оси не выполнялись"

func oscAxesNotExecuted(detail string) bool { return strings.Contains(detail, oscAxesNotExecutedMark) }

// oscAxesNotReceivedMark — маркер «снапшот не снимался» в деталях осей
// err-ветки исчерпанного ретрая (единый источник: err-ветка oscGateAxes
// строит reason из него, матрица по нему узнаёт красную bindings, у которой
// измерений не было — re-review A1: без распознавания она попадала в
// special-case «снос против pre-HS» при снапшоте, который не снимался).
const oscAxesNotReceivedMark = "health-snapshot не получен"

func oscAxesNotReceived(detail string) bool { return strings.Contains(detail, oscAxesNotReceivedMark) }

// oscAxesNotReadyVerdict — fail-closed вердикт при исчерпанных бюджетах
// API-first пробы: оси не выполнялись (окно не открывалось) — красные оси
// «не выполнялись» идут в OscPostGateVerdict с tunnelUp=true (proxy0+egress
// гейт подтвердил). Вердикт — ВСЕГДА ветка отката (fail-closed): oscMatrix
// распознаёт маркер «оси не выполнялись» (F7) и даёт каждой красной оси
// голос отката НЕЗАВИСИМО от pre — red→red keep здесь недостижим («было
// красным» измерить было нельзя), как и в прежнем пути исчерпанного окна
// на мёртвом API (ось биндингов голосовала всегда). Формулировка честная:
// «не доказана», без приписанного сноса/регрессии измерений.
func (r *Runner) oscAxesNotReadyVerdict(why string) error {
	res := osc.VerifyResult{Green: false}
	for _, name := range []string{osc.AxisNDM, osc.AxisDNSIn, osc.AxisNdnProxy, osc.AxisBindings} {
		res.Axes = append(res.Axes, osc.AxisResult{Name: name, OK: false,
			Detail: oscAxesNotExecutedMark + ": API демона не ожил за оба бюджета API-first пробы (ступень 1 + settling) — окно осей не открывалось"})
	}
	return r.OscPostGateVerdict(why, true, res)
}

// oscAxesWindowOrVerdict — общий хвост осей ОБОИХ раундов автогейта (F2
// фикс-раунда каскада 1e2d35b: guard-блоки первой/второй попытки были
// копипастой, retry-ветка без теста): окно осей открывается только после
// зелёной API-first пробы; оба бюджета исчерпаны — законный fail-closed
// (oscAxesNotReadyVerdict); зелёные оси — конверт «✓ PV»; красные —
// OSC-вердикт с атрибуцией раунда. round — суффикс раунда для текстов
// вердиктов ("" | " после автотоггла"). nil = гейт зелёный по осям.
func (r *Runner) oscAxesWindowOrVerdict(daemonUp func() bool, round string) error {
	if r.oscAxesFn == nil {
		// Старый вызывающий (прод-вход internal/deployer/stages.go всегда подаёт
		// сеам — re-пин F2; до F2 — main.go): API-first
		// ступени нет — oscGateAxes громко пропустит оси, решают
		// proxy0+egress (конверт «✓ PV» без осей — прежняя семантика nil-пути).
		ok, res := r.oscGateAxes()
		if ok {
			r.markOSCGreen(res)
			return nil
		}
		return r.OscPostGateVerdict("proxy0 up и egress жив"+round+", но оси OSC красные (dns-in/ndnproxy/биндинги/ndm)", true, res)
	}
	r.restampDeployEpoch() // хвост гейта (проба ≤135s + окно осей ≤105s) длиннее остатка TTL 270s (F5)
	if !r.waitOscAxesAPI(daemonUp) {
		return r.oscAxesNotReadyVerdict("proxy0 up и egress жив" + round + ", но API демона не ожил за оба бюджета API-first пробы — окно осей не открывалось")
	}
	ok, res := r.oscGateAxes()
	if ok {
		r.markOSCGreen(res)
		return nil
	}
	return r.OscPostGateVerdict("proxy0 up и egress жив"+round+", но оси OSC красные (dns-in/ndnproxy/биндинги/ndm)", true, res)
}

// restampDeployEpoch — пере-штамп deploy-маркера (F5 фикс-раунда каскада
// 1e2d35b, безопасность-нога): роутерный TTL маркера — deployInFlightWindow
// 270s (daemon: супервизор/автообновление молчат, пока штамп свеж; TTL —
// crash-fallback смерти CLI), а хвост гейта с API-first пробой длиннее:
// waitUp/gateAttempt ~110s + проба ≤135s (ступень 1 45s + ступень 2 settling
// 90s) + окно осей ≤105s, ветка вердикта-отката ещё ~105-200s — без пере-
// штампа супервизор просыпался бы в середине осей/отката. Штамп — тот же
// deployEpochScript (healthgate.go): семантика «свежий штамп = живая
// операция» — CLI пере-утверждает окно, пока реально жив; сам TTL не
// поднимается (crash-fallback смерти CLI остаётся тесным). Провал
// транспорта — громкий WARN БЕЗ вердикт-веса (маркер advisory; прецедент
// ClearDeployEpoch deploy.go:913 — снятие тоже WARN), гейт вердиктит пробами.
func (r *Runner) restampDeployEpoch() {
	if r.dry {
		return
	}
	if _, err := r.ssh.run(deployEpochScript); err != nil {
		fmt.Printf("  %s osc: пере-штамп deploy-маркера не удался (%v) — хвост гейта без защиты супервизора после TTL 270s\n", r.warnMark(), err)
	}
}

// oscGateAxes — OSC-оси финального PV (§1.2: dns-in, ndnproxy, биндинги-vs-HS,
// ndm) в boot-tolerant окне гейта (те же attempt-константы: оси дозревают
// после рестарта стека — урок 7219a991, НЕ одиночные пробы). Перед
// ФИНАЛЬНОЙ пробой — settling-пауза oscSettlePeriod (каскад D-2: полевой
// деплой №1, ложные красные недозревших осей; бут-окно не расширяется).
// Ось биндингов красная ТОЛЬКО по сносу против HS (фикс каскада P1-2):
// extra>0 — декларационная дельта деплоя (информационная строка);
// деградировавший pre-HS (bindErr) — ось «недоказуема» громко (не красная,
// не зелёная). Возвращает (зелёный ли PV осей, результат для конверта).
func (r *Runner) oscGateAxes() (bool, osc.VerifyResult) {
	res := osc.VerifyResult{Green: true}
	if !r.osc.taken {
		fmt.Printf("  %s osc: оси PV пропущены — HS не снят (--yes-эскейп, защита ослаблена); решают proxy0+egress\n", r.warnMark())
		return true, res
	}
	if r.oscAxesFn == nil {
		fmt.Printf("  %s osc: сеам осей не подан (старый вызывающий?) — dns-in/ndnproxy/ndm/биндинги не проверены, решают proxy0+egress\n", r.warnMark())
		return true, res
	}
	var probed []oscAxisProbe
	for attempt := 1; attempt <= gateProbeAttempts; attempt++ {
		if attempt > 1 {
			time.Sleep(gateProbePause)
		}
		if attempt == gateProbeAttempts && attempt > 1 {
			fmt.Printf("      osc-оси: settling-пауза %v перед финальной пробой (дозревание после бута/закрытия окна ride-through; бут-окно не расширяется, урок 7219a991)\n", oscSettlePeriod)
			oscSettleSleep(oscSettlePeriod)
		}
		snap, err := r.oscAxesFn()
		if err == nil && osc.SnapshotLooksEmpty(snap) {
			// defense-in-depth «оси пустые» (v1.19.5): валидный по схеме ответ
			// без taken_at и без единой причины/вердикта оси = контракт
			// конверта нарушен (голый ParseSnapshot на конверте давал
			// zero-value оси и ложный маркер OSC-2 «ndmc-таймаут»).
			// Трактуем как err — ретрай-ветка бут-окна, маркер не рендерим.
			err = fmt.Errorf("health-snapshot пуст (нет taken_at и ни одной причины осей) — ответ не соответствует контракту конверта")
		}
		if err != nil {
			// API демона ещё поднимается / ответ не разобран — ретрай, не вердикт.
			// Причина прокидывается на ВСЕ оси с нейтральным префиксом: для
			// guard-кейса «оси пустые» (v1.19.5) демон ОТВЕТИЛ — «нет данных
			// (API демона не ответил)» было ложью, а причина (refused/таймаут/
			// пустое тело) обязана быть видна на каждой строке оси полевого лога.
			reason := oscAxesNotReceivedMark + ": " + firstLine(err.Error())
			probed = []oscAxisProbe{
				{osc.AxisNDM, false, false, reason},
				{osc.AxisDNSIn, false, false, reason},
				{osc.AxisNdnProxy, false, false, reason},
				{osc.AxisBindings, false, false, reason},
			}
			continue
		}
		probed = []oscAxisProbe{
			{osc.AxisNDM, snap.NDM.OK, false, snap.NDM.Detail},
			{osc.AxisDNSIn, snap.DNSIn.OK, false, snap.DNSIn.Detail},
			{osc.AxisNdnProxy, snap.NdnProxy.OK, false, snap.NdnProxy.Detail},
		}
		probed = append(probed, r.oscBindingsProbe(snap))
		green := true
		for _, w := range probed {
			if !w.ok {
				green = false
			}
		}
		if green {
			break
		}
	}
	for _, w := range probed {
		mark := r.mark(true)
		det := osc.EnsureDetail(w.ok, w.det) // OSC-2 на границе исполнителя: красная ось без причины невозможна (К5-hardening п.2)
		switch {
		case !w.ok:
			mark = r.mark(false)
			res.Green = false
		case w.warn:
			mark = r.warnMark() // «не красная, не зелёная» — громко, гейт не красит
		}
		fmt.Printf("      osc-ось %s %s — %s\n", w.name, mark, det)
		res.Axes = append(res.Axes, osc.AxisResult{Name: w.name, OK: w.ok, Detail: det})
	}
	return res.Green, res
}

// oscBindingsProbe — ось биндингов финального PV (фикс каскада P1-2, TL
// РЕШЕНИЕ): красная ТОЛЬКО по сносу (wiped>0) — зеркало межстадийной сверки
// OscInterStageBindings, где extra сознательно игнорируются. extra>0 —
// декларационная дельта деплоя (deploy ДОБАВИЛ привязку по декларации —
// ключи легальны): информационная строка, не краска. Деградировавший pre-HS
// (bindErr) при нулевом сносе = ось НЕДОКАЗУЕМА громко (сверка покрывает
// только явные host-биндинги; сегментно-наследованные не сравнивались).
func (r *Runner) oscBindingsProbe(snap osc.Snapshot) oscAxisProbe {
	// открытое окно ride-through (возврат после гейта — RideThroughClose
	// идёт ПОЗЖЕ) делает сравнение бессмысленным
	if r.rtWindowOpen() {
		return oscAxisProbe{osc.AxisBindings, true, false,
			"окно ride-through открыто — временные NO-VPN, сверка отложена закрытию окна"}
	}
	switch {
	case snap.BindingsError != "":
		// захват не удался — красная с причиной (как раньше); sentinel-текст
		// breaker'а матрица распознаёт первой (AxisSentinel до special-case
		// биндингов), остальное — честный fail-closed голос отката.
		// Non-nil карта при заявленной ошибке — противоречивый снапшот,
		// диагностика обязательна (re-review A2: иначе «N ключей» молча
		// терялись за вердиктом «захват недоступен»).
		diag := ""
		if snap.Bindings != nil {
			diag = fmt.Sprintf(" (при этом Bindings: %d ключей — противоречивый снапшот)", len(snap.Bindings))
		}
		return oscAxisProbe{osc.AxisBindings, false, false,
			"HS-захват демона недоступен (" + oscDash(snap.BindingsError) + ") — сверка не доказуема" + diag}
	case snap.Bindings == nil:
		// nil при ПУСТОЙ ошибке = нарушенный контракт провода (до v1.19.6
		// omitempty выбрасывал пустой захват из JSON — полевой класс (б):
		// мир реально 0 привязок читался как «захват недоступен» → ложный
		// откат) или несанкционированный производитель снапшота. Мир мог
		// быть реально пуст — КРАСНОЙ НЕ СЧИТАТЬ: WARN-unprov зеркалом
		// ветки bindErr, с честной нотой K7-B (bindings_note).
		return oscAxisProbe{osc.AxisBindings, true, true,
			"НЕДОКАЗУЕМА: живой захват nil при пустой BindingsError — нарушен контракт провода (omitempty до v1.19.6) или чужой производитель снапшота; сверка отложена (bindings_note: " + oscDash(snap.BindingsNote) + ")"}
	}
	wiped, extra := diffOscBindings(r.osc.bindings, snap.Bindings)
	switch {
	case len(wiped) > 0:
		return oscAxisProbe{osc.AxisBindings, false, false,
			fmt.Sprintf("биндинги ≠ HS: снесено/изменено %d (%s), появилось %d (%s)",
				len(wiped), strings.Join(wiped, ", "), len(extra), strings.Join(extra, ", "))}
	case r.osc.bindErr != "":
		return oscAxisProbe{osc.AxisBindings, true, true,
			"НЕДОКАЗУЕМА: pre-HS деградировал (" + r.osc.bindErr + ") — сверка покрывает только явные host-биндинги, сегментно-наследованные не сравнивались (живых ключей " + fmt.Sprint(len(snap.Bindings)) + ", сноса против захвата нет)"}
	case len(extra) > 0:
		return oscAxisProbe{osc.AxisBindings, true, false,
			fmt.Sprintf("биндинги = HS, +%d новых живых ключей (%s) — декларационная дельта деплоя, не снос (легально)",
				len(extra), strings.Join(extra, ", "))}
	default:
		return oscAxisProbe{osc.AxisBindings, true, false,
			fmt.Sprintf("биндинги = HS (%d устройств)", len(snap.Bindings))}
	}
}

// rtWindowOpen — дешёвая проба файла окна ride-through (сверка биндингов
// откладывается, пока окно не закрыто).
func (r *Runner) rtWindowOpen() bool {
	out, ok := r.readState(`if [ -f ` + rtStatePath + ` ]; then echo "KGATE_OSC_RT=present"; else echo "KGATE_OSC_RT=absent"; fi`)
	return ok && strings.Contains(policy.StripANSI(out), "KGATE_OSC_RT=present")
}

// OscPostGateVerdict — OSC-вердикт деплоя при красном финальном гейте.
// Per-axis матрица было/стало (каскад D-1, OSC-5/6): pre красный + post
// красный = keep-loud (откат НЕ выполнялся, громкий RollbackFailed-конверт
// с честным шагом); pre зелёный + post красный = регрессия → откат по
// стадиям §2 с самоверификацией (каскад D-5) и конвертом ROLLED BACK /
// ROLLBACK FAILED. tunnelUp — подтвердил ли гейт туннель (proxy0+egress);
// post — результат PV OSC-осей (пустой = оси не добрались). Возврат —
// всегда ошибка (rc≠0 через существующий путь DeployGateFailure).
func (r *Runner) OscPostGateVerdict(why string, tunnelUp bool, post osc.VerifyResult) error {
	r.restampDeployEpoch() // ветка вердикта (откат+самоверификация ~105-200s) длиннее остатка TTL 270s (F5); красный keep тоже громко пере-утверждает окно
	regress, kept, unprov := r.oscMatrix(why, tunnelUp, post)
	if len(regress) == 0 {
		// громкий keep (OSC-6): красное было красным и до деплоя / недоказуемо
		reason := "финальный гейт красный, но регрессии нет (OSC-5/6): откат не выполнялся, откат вернул бы причину; " + why
		if len(kept) > 0 {
			reason += "; " + strings.Join(kept, "; ")
		}
		if len(unprov) > 0 {
			reason += "; оси НЕДОКАЗУЕМЫ (sentinel ndm — вызов не выполнялся): " + strings.Join(unprov, "; ")
		}
		steps := []osc.RollStep{{Desc: "откат НЕ выполнялся (OSC-6): громкий keep — new config ОСТАВЛЕН, причин не откатываем", Confirmed: true}}
		manual := []string{
			"kgate status / kgate verify / kgate logs — ось была красной ДО деплоя или недоказуема: чини причину, не деплой",
		}
		if len(unprov) > 0 {
			manual = append(manual, "оси не доказаны из-за ndm budget/breaker — повтори проверку, когда breaker закроется (kgate status поле ndm)")
		}
		env := osc.Kept(reason, steps, manual) // К5-hardening п.5: keep = kept, не RollbackFailed-форма
		env.Budget = oscDeployGateBudget       // К7-A: конверт несёт ожидаемую длительность круга
		r.lastOSC = &env
		fmt.Printf("  %s osc: красное было красным и ДО деплоя (red→red) — откат НЕ выполнялся, конверт в FINALLY (OSC-6)\n", r.warnMark())
		return &DeployGateFailure{fmt.Errorf("%s; регрессии нет (OSC-6: red→red по всем красным осям) — откат не выполнялся, новый стек ОСТАВЛЕН громко; диагностика: kgate status, kgate verify, kgate logs", why)}
	}
	fmt.Printf("  %s osc: регрессия деплоя (%s) — авто-откат по стадиям (§2): config.json.bak → рестарт → биндинги из HS → мост\n", r.warnMark(), strings.Join(regress, "; "))
	steps := []osc.RollStep{}
	manual := []string{"kgate status / kgate verify — диагностика после отката"}

	// (1) config из config.json.bak + верифицированный рестарт (прецедент
	// rollbackAfterSwap: маркеры restored/NO-BACKUP парсятся, пустой вывод НЕ
	// успех). Бэкапа нет → NO-BACKUP keep громко (НЕ маскировать под откат).
	out := r.step("osc-откат: возврат config.json.bak", configBackupRestoreScript)
	switch {
	case strings.Contains(out, "NO-BACKUP"):
		fmt.Printf("  %s osc: NO-BACKUP — config.json.bak отсутствует (первый деплой, прежнего конфига не было): откат конфига НЕВОЗМОЖЕН, громкий keep (прецедент healthgate rollbackAfterSwap)\n", r.warnMark())
		steps = append(steps, osc.RollStep{Desc: "откат конфига НЕ выполнялся: .bak отсутствует — NO-BACKUP keep (возвращать нечем, маскировать под откат запрещено)", Confirmed: true})
		manual = append([]string{"config.json.bak отсутствовал ещё на pre-HS — прежнего конфига не было; туннель, вероятно, мёртв: kgate verify, kgate logs; возврат в статический дом: kgate subscribe remove + deploy"}, manual...)
		env := osc.RollbackFailed("гейт красный ("+why+"); откат конфига невозможен: config.json.bak отсутствует — NO-BACKUP keep, новый конфиг ОСТАВЛЕН", steps, manual)
		env.Budget = oscDeployGateBudget // К7-A: конверт несёт ожидаемую длительность круга
		r.lastOSC = &env
		return &DeployGateFailure{fmt.Errorf("гейт красный (%s); откат НЕВОЗМОЖЕН: config.json.bak отсутствует (первый деплой) — NO-BACKUP keep громко, состояние конфига не маскируется под откат; см. конверт OSC", why)}
	case !strings.Contains(out, "restored"):
		manual = append(manual, "возврат config.json.bak НЕ подтверждён (пустой/мусорный вывод) — конфиг на роутере, вероятно, НОВЫЙ; разбери руками: kgate verify, kgate logs")
		steps = append(steps, osc.RollStep{Desc: "возврат config.json.bak: НЕ подтверждён", Confirmed: false})
	default:
		steps = append(steps, osc.RollStep{Desc: "config возвращён из config.json.bak", Confirmed: true})
	}
	if err := r.stepErr("osc-откат: рестарт на прежнем конфиге (S99kgate)", s99RestartChain); err != nil {
		steps = append(steps, osc.RollStep{Desc: "рестарт на прежнем конфиге: НЕ подтверждён (супервизор поднимет движок сам)", Confirmed: false})
		manual = append(manual, "рестарт S99kgate не подтвердился — проверь kgate status; при мёртвом стеке: /opt/etc/init.d/S99kgate start")
	} else {
		steps = append(steps, osc.RollStep{Desc: "движок перезапущен на прежнем конфиге (S99kgate)", Confirmed: true})
	}

	// (2) биндинги U4-restore из HS-захвата (guard оператора внутри)
	switch {
	case r.osc.bindings == nil:
		steps = append(steps, osc.RollStep{Desc: "биндинги: HS-захвата нет (--yes-эскейп) — restore не выполнялся", Confirmed: true})
		manual = append(manual, "биндинги не защищены (HS не снят) — сверь kgate policy list с декларацией (kgate policy drift)")
	default:
		if cur, _, ok := r.oscLiveBindings(); ok {
			if restored, err := r.oscRestoreBindings(r.osc.bindings, cur); err != nil {
				keys := make([]string, 0, len(r.osc.bindings))
				for mac, class := range r.osc.bindings {
					keys = append(keys, mac+" → "+class)
				}
				sortedOscStrings(keys)
				steps = append(steps, osc.RollStep{Desc: "restore биндингов из HS-захвата: НЕ подтверждён", Confirmed: false})
				manual = append(manual, "биндинги из HS не вернулись — восстанови руками: kgate policy set device <mac> VPN|NO-VPN по списку: "+strings.Join(keys, "; "))
			} else {
				r.oscLogRestoredU4(restored) // построчный аудит U4 (К5-hardening п.8)
				steps = append(steps, osc.RollStep{Desc: "биндинги возвращены из HS-захвата (U4-restore + save)", Confirmed: true})
			}
		} else {
			steps = append(steps, osc.RollStep{Desc: "restore биндингов: живое состояние не прочитано — шаг не выполнялся", Confirmed: false})
			manual = append(manual, "живые биндинги после отката не прочитаны — сверь kgate policy list с декларацией (kgate policy drift)")
		}
	}

	// (3) мост ndnproxy→dns-in re-assert (CLI-эквивалент remediateDetourLocked:
	// идемпотентная вставка при отсутствии; снятия лишнего — домен монитора
	// демона после рестарта)
	if r.osc.bridgeID == "" {
		steps = append(steps, osc.RollStep{Desc: "мост ndnproxy→dns-in: не требуется (detour не заведён)", Confirmed: true})
	} else if out, ok := r.readState(`ndmc -c "show running-config"`); ok && !rtSectionWedge(out) {
		if oscCfgHasBridge(policy.StripANSI(out), model.DNSInboundAddr(r.oscBridgeHost())) {
			steps = append(steps, osc.RollStep{Desc: "мост ndnproxy→dns-in на месте — re-assert не требуется", Confirmed: true})
		} else if err := r.stepErr("osc-откат: re-assert моста ndnproxy→dns-in", `ndmc -c '`+model.DNSInboundAddVerb(r.oscBridgeHost())+`'`); err != nil {
			steps = append(steps, osc.RollStep{Desc: "re-assert моста: НЕ подтверждён (LAN без DNS-моста — риск инцидента 24.12)", Confirmed: false})
			manual = append(manual, "мост не вернулся: ndmc -c \""+model.DNSInboundAddVerb(r.oscBridgeHost())+"\" (или docs/recovery-manual.md)")
		} else {
			steps = append(steps, osc.RollStep{Desc: "мост ndnproxy→dns-in перевставлен (re-assert)", Confirmed: true})
		}
	} else {
		steps = append(steps, osc.RollStep{Desc: "re-assert моста: running-config не прочитан — шаг не выполнялся", Confirmed: false})
		manual = append(manual, "мост после отката не проверен: ndmc -c \"show running-config\" | grep name-server")
	}

	reason := "финальный гейт деплоя красный при зелёной базе: " + why + " — авто-откат по стадиям §2 исполнен (config из .bak → рестарт → биндинги из HS → мост); регрессии: " + strings.Join(regress, "; ")
	// верификация ПОЛНОГО стека после restore+рестарта (К7-A, P1): оси vs PRE
	// не видели смерть демона/деградацию стека (эпизоды rollback-без-демона
	// 24.12 и fallback-вступления 25.12 — ROLLED BACK при деградировавшем
	// поле). Деградация, не снятая bounded retry-start ×2, → громкий
	// ROLLED BACK DEGRADED (честный вердикт: откат исполнен, стек
	// деградировал, что вернуть руками) — раньше осей: мёртвый демон сделал
	// бы оси «не доказаны» и вердикт ROLLED BACK солгал.
	stackSteps, stackDegraded := r.oscRollbackStackVerify()
	steps = append(steps, stackSteps...)
	if len(stackDegraded) > 0 {
		manual := []string{
			"kgate status — смотри поля stack/proxy0/dns_state: " + strings.Join(stackDegraded, "; "),
			"при мёртвом стеке: /opt/etc/init.d/S99kgate start; восстановление стека: docs/recovery-manual.md",
			"туннель не поднимается: kgate toggle on (супервизор уважает intent=down)",
		}
		env := osc.RollbackDegraded(reason+"; верификация полного стека после отката: деградация НЕ снята ретрай-стартом ×"+fmt.Sprint(oscStackRetryStarts)+" — "+strings.Join(stackDegraded, "; "), steps, manual)
		env.Budget = oscDeployGateBudget // К7-A: конверт несёт ожидаемую длительность круга
		r.lastOSC = &env
		return &DeployGateFailure{fmt.Errorf("%s — откат исполнен по стадиям, но стек после него ДЕГРАДИРОВАЛ (верификация полного стека; retry-start ×%d не спасли): честный вердикт ROLLED BACK DEGRADED, разбирай руками; конверт OSC в FINALLY", why, oscStackRetryStarts)}
	}
	// самоверификация отката (каскад D-5, OSC-3): bounded-окно повторных
	// осей (те же attempt-сеамы) + сверка против PRE-осей — как toggle
	// (фикс P1-1): post==pre (в т.ч. оба красные) → ROLLED BACK; post хуже
	// pre → ROLLBACK FAILED + manual.
	svSteps, svWorse, svManual := r.oscRollbackSelfVerify()
	steps = append(steps, svSteps...)
	if svWorse {
		manual = append(manual, svManual...)
		env := osc.RollbackFailed(reason+"; самоверификация осей после отката: мир ХУЖЕ pre", steps, manual)
		env.Budget = oscDeployGateBudget // К7-A: конверт несёт ожидаемую длительность круга
		r.lastOSC = &env
		return &DeployGateFailure{fmt.Errorf("%s — откат исполнен, но самоверификация осей показала мир ХУЖЕ pre (OSC-3): разбирай руками, конверт OSC в FINALLY", why)}
	}
	env := osc.RolledBack(reason, steps)
	env.Budget = oscDeployGateBudget // К7-A: конверт несёт ожидаемую длительность круга
	if len(svManual) > 0 {
		env.Manual = svManual // оси после отката не доказаны — честный manual
	}
	r.lastOSC = &env
	return &DeployGateFailure{fmt.Errorf("%s — выполнен авто-откат по стадиям с самоверификацией против PRE-осей (конверт OSC в FINALLY): прежний конфиг/биндинги/мост возвращены", why)}
}

// oscMatrix — per-axis матрица было/стало красного гейта (каскад D-1,
// OSC-5/6). Возвращает регрессии (pre зелёный → post красный — голос
// отката), red→red keep-факты и недоказуемые оси (sentinel ndm). Оси без
// pre-значения (старый демон на роутере — preAxes не снялись) трактуют
// красный post как регрессию (fail-closed, OSC-5), кроме биндингов: их pre —
// сам HS-захват, красная ось = снос против pre. Оси с маркером «health-
// snapshot не получен» (err-ветка исчерпанного ретрая — снапшот НЕ снимался)
// — отдельный честный класс по причине продюсера, вне классификации по pre:
// осевых показаний нет, ось не верифицирована, fail-closed голос отката
// (аудит D1-3); bindings из той же ветки — «снос недоказан» (0d257b7).
func (r *Runner) oscMatrix(why string, tunnelUp bool, post osc.VerifyResult) (regress, kept, unprov []string) {
	preOf := func(name string) (osc.Axis, bool) {
		if !r.osc.preAxesKnown {
			return osc.Axis{}, false
		}
		switch name {
		case osc.AxisDNSIn:
			return r.osc.preAxes.DNSIn, true
		case osc.AxisNdnProxy:
			return r.osc.preAxes.NdnProxy, true
		case osc.AxisNDM:
			return r.osc.preAxes.NDM, true
		case osc.AxisProxy0:
			return r.osc.preAxes.Proxy0, true
		}
		return osc.Axis{}, false
	}
	for _, ax := range post.Axes {
		if ax.OK {
			continue
		}
		if osc.AxisSentinel(ax.Detail) {
			unprov = append(unprov, ax.Name)
			continue
		}
		if oscAxesNotExecuted(ax.Detail) {
			// синтезированные оси oscAxesNotReadyVerdict (F7 фикс-раунда):
			// измерений не было — «снос против pre-HS» и «было зелёным,
			// стало красным» были бы ложью; голос отката СОХРАН при любом
			// pre (fail-closed: недоказуемое поле при поднятом туннеле =
			// регрессия, прежнее распределение rollback/keep)
			regress = append(regress, fmt.Sprintf("ось %s: не доказана — оси не выполнялись (API демона нет); fail-closed голос отката", ax.Name))
			continue
		}
		if ax.Name == osc.AxisBindings {
			// pre оси биндингов = сам HS-захват. Красная post-ось вне сноса
			// больше не подписывается «снос против pre-HS» (полевой фикс №3
			// v1.19.6: красной она бывает и по ошибке захвата «HS-захват
			// недоступен» — снос тогда НЕДОКАЗАН); формулировка честная,
			// голос отката СОХРАН (fail-closed, распределение прежнее).
			if oscAxesNotReceived(ax.Detail) {
				// второй продюсер красной bindings: ось из err-ветки
				// исчерпанного ретрая — снапшот НЕ снимался, сноса быть
				// не могло; честная формулировка, голос отката СОХРАН
				regress = append(regress, fmt.Sprintf("ось %s: HS не получен — снос недоказан; fail-closed голос отката (%s)", ax.Name, firstLine(ax.Detail)))
				continue
			}
			if strings.Contains(ax.Detail, "HS-захват демона недоступен") {
				regress = append(regress, fmt.Sprintf("ось %s: захват HS недоступен — снос недоказан; fail-closed голос отката (%s)", ax.Name, firstLine(ax.Detail)))
				continue
			}
			regress = append(regress, fmt.Sprintf("ось %s: снос против pre-HS (%s)", ax.Name, firstLine(ax.Detail)))
			continue
		}
		if oscAxesNotReceived(ax.Detail) {
			// ось ndm/dns-in/ndnproxy из err-ветки исчерпанного ретрая (та же
			// продюсерская ветка oscGateAxes, что и честная bindings-ось
			// выше): снапшот НЕ снимался — осевых показаний НЕТ, и
			// классификация по pre утверждала измерения, которых не было
			// («было зелёным, стало красным» при зелёном pre, «red→red» при
			// красном, «pre неизвестен» без слова об отсутствии данных —
			// аудит D1-3). HS-unavailable — свой класс по причине продюсера:
			// ось НЕ ВЕРИФИЦИРОВАНА, голос отката СОХРАН (fail-closed,
			// зеркало bindings-образца и «осей не выполнялись»; исход
			// вердикта прежний — err-ветка метит все оси, bindings уже
			// голосует за откат).
			regress = append(regress, fmt.Sprintf("ось %s: HS не получен — осевых показаний нет, ось не верифицирована; fail-closed голос отката (%s)", ax.Name, firstLine(ax.Detail)))
			continue
		}
		if pre, ok := preOf(ax.Name); ok {
			if pre.OK {
				regress = append(regress, fmt.Sprintf("ось %s: было зелёным, стало красным (%s)", ax.Name, firstLine(ax.Detail)))
			} else {
				kept = append(kept, fmt.Sprintf("ось %s: red→red — была красной ДО деплоя (%s)", ax.Name, firstLine(ax.Detail)))
			}
			continue
		}
		regress = append(regress, fmt.Sprintf("ось %s: красная, pre неизвестен — fail-closed (%s)", ax.Name, firstLine(ax.Detail)))
	}
	// ось туннеля (proxy0+egress) при провале гейта: egress-база preAlive
	// есть ВСЕГДА (socks-проба, демону не нужна); proxy0 — из pre-осей.
	if !tunnelUp {
		if r.osc.preAlive {
			regress = append(regress, "ось egress: была жива ДО деплоя, гейт туннель не подтвердил")
		} else {
			kept = append(kept, "ось egress: red→red — не отвечала и ДО деплоя")
		}
		if pre, ok := preOf(osc.AxisProxy0); ok {
			if pre.OK {
				regress = append(regress, "ось proxy0: была поднята ДО деплоя, гейт туннель не подтвердил")
			} else {
				kept = append(kept, "ось proxy0: red→red — туннель был опущен ДО деплоя (деплой туннель не поднимает)")
			}
		}
	}
	return regress, kept, unprov
}

// oscRollbackSelfVerify — OSC-3 самоверификация отката деплоя (каскад D-5,
// качество F5 + дизайн F6): после restore+рестарта — bounded-окно повторных
// осей (те же attempt-сеамы gateProbeAttempts/gateProbePause) и сверка
// против PRE-осей (как toggle, фикс P1-1): post==pre (в т.ч. оба красные) →
// ROLLED BACK; post хуже pre (pre зелёный → post красный; egress умер при
// живой базе; биндинги снесены против HS) → ROLLBACK FAILED. Оси не ожили в
// окне → шаг «не доказано» честно (вердикт отката остаётся — доказан
// стадиями), manual несёт диагностику. Возвращает (шаги конверта, мир хуже
// pre, manual-строки).
func (r *Runner) oscRollbackSelfVerify() (steps []osc.RollStep, worse bool, manual []string) {
	if r.oscAxesFn == nil {
		// сеам осей не подан (старый вызывающий/тест): самоверификация
		// недоказуема честно — вердикт отката держится на стадиях
		return []osc.RollStep{{Desc: "самоверификация осей не выполнялась: сеам осей не подан (старый вызывающий)", Confirmed: false}},
			false,
			[]string{"оси после отката не проверены — сверь kgate status / kgate verify"}
	}
	var (
		snap  osc.Snapshot
		have  bool
		egOK  bool
		egHad bool
	)
	for attempt := 1; attempt <= gateProbeAttempts; attempt++ {
		if attempt > 1 {
			time.Sleep(gateProbePause)
		}
		if s, err := r.oscAxesFn(); err == nil {
			snap, have = s, true
			break
		}
		if r.oscEgressProbeF != nil {
			egOK, egHad = r.oscEgressProbeF(), true
		}
	}
	if !have {
		// оси не ожили: решает egress-нога. Сеам классификации (К7-A):
		// «жив» = canary через ТУННЕЛЬ (прямой ISP-путь живым egress не
		// считается — полевой класс Т-1А/Т-2); off-полутакт — ось suspended.
		if r.oscEgressClassifyF != nil {
			path, det := r.oscEgressClassifyF()
			switch {
			case !r.osc.preAlive:
				// off-полутакт: pre не был жив — прямой путь ожидаем, голоса нет
			case path == EgressDirect:
				return []osc.RollStep{{Desc: "самоверификация: оси демона не ожили в окне, egress отвечает с ПРЯМОГО ISP-пути — туннель трафик не несёт (" + det + ")", Confirmed: false}},
					true,
					[]string{"после отката egress жив только напрямую (класс поля Т-1А/Т-2) — прежний конфиг вернулся, но туннель не поднялся: kgate status (stack/proxy0), kgate verify; при необходимости kgate toggle on"}
			case path == EgressDead:
				return []osc.RollStep{{Desc: "самоверификация: оси демона не ожили в окне, egress не отвечает при живой pre-базе (" + det + ")", Confirmed: false}},
					true,
					[]string{"после отката egress не ожил — прежний конфиг вернулся, но туннель не поднялся: kgate status, kgate verify; при необходимости kgate toggle on"}
			}
			return []osc.RollStep{{Desc: "самоверификация осей НЕ доказана: health-snapshot не ожил в окне (демон перезапускается после отката)", Confirmed: false}},
				false,
				[]string{"оси после отката не доказаны — сверь kgate status / kgate verify"}
		}
		if r.oscEgressProbeF != nil {
			egOK, egHad = r.oscEgressProbeF(), true
		}
		if egHad && r.osc.preAlive && !egOK {
			return []osc.RollStep{{Desc: "самоверификация: оси демона не ожили в окне, egress мёртв при живой pre-базе", Confirmed: false}},
				true,
				[]string{"после отката egress не ожил — прежний конфиг вернулся, но туннель не поднялся: kgate status, kgate verify; при необходимости kgate toggle on"}
		}
		return []osc.RollStep{{Desc: "самоверификация осей НЕ доказана: health-snapshot не ожил в окне (демон перезапускается после отката)", Confirmed: false}},
			false,
			[]string{"оси после отката не доказаны — сверь kgate status / kgate verify"}
	}
	worseAxes, notes := []string{}, []string{}
	preOf := func(name string) (osc.Axis, bool) {
		if !r.osc.preAxesKnown {
			return osc.Axis{}, false
		}
		switch name {
		case osc.AxisDNSIn:
			return r.osc.preAxes.DNSIn, true
		case osc.AxisNdnProxy:
			return r.osc.preAxes.NdnProxy, true
		case osc.AxisNDM:
			return r.osc.preAxes.NDM, true
		case osc.AxisProxy0:
			return r.osc.preAxes.Proxy0, true
		}
		return osc.Axis{}, false
	}
	for _, pair := range []struct {
		name string
		post osc.Axis
	}{
		{osc.AxisDNSIn, snap.DNSIn},
		{osc.AxisNdnProxy, snap.NdnProxy},
		{osc.AxisNDM, snap.NDM},
		{osc.AxisProxy0, snap.Proxy0},
	} {
		if osc.AxisSentinel(pair.post.Detail) {
			notes = append(notes, "ось "+pair.name+" недоказуема (sentinel ndm)")
			continue
		}
		if pre, ok := preOf(pair.name); ok && pre.OK && !pair.post.OK {
			worseAxes = append(worseAxes, fmt.Sprintf("ось %s: было зелёным на pre, стало красным после отката (%s)", pair.name, firstLine(pair.post.Detail)))
		}
	}
	// биндинги: post против HS (pre оси биндингов = сам захват)
	if cur, rtOpen, ok := r.oscLiveBindings(); ok && !rtOpen {
		if wiped, _ := diffOscBindings(r.osc.bindings, cur); len(wiped) > 0 {
			worseAxes = append(worseAxes, fmt.Sprintf("биндинги снесены против HS после отката: %s", strings.Join(wiped, ", ")))
		}
	} else if !ok {
		notes = append(notes, "живые биндинги после отката не прочитаны — сверка с HS не доказана")
	}
	// egress: повторная проба (pre-база = preAlive). Сеам классификации
	// (К7-A, лег A-2а): on-полутакт (preAlive) — «жив» = canary через
	// ТУННЕЛЬ; прямой ISP-путь (socks-проба отвечает мимо туннеля) живым
	// egress НЕ считается (полевой факт Т-1А/Т-2: класс принимал прямой путь
	// за живой после toggle-off → self-revert ×3). Off-полутакт (!preAlive) —
	// ось SUSPENDED честной нотой: ожидание «мёртв» совпадает и с прямым
	// путём (альтернатива-минимум брифа), классификация не даёт голоса.
	if r.oscEgressClassifyF != nil {
		path, det := r.oscEgressClassifyF()
		switch {
		case !r.osc.preAlive:
			notes = append(notes, "ось egress suspended (off-полутакт: pre не был жив — прямой путь ожидаем, классификация не голосует; проба: "+path.String()+", "+det+")")
		case path == EgressDirect:
			worseAxes = append(worseAxes, "ось egress: отвечает с ПРЯМОГО ISP-пути после отката — туннель трафик не несёт ("+det+")")
		case path == EgressDead:
			worseAxes = append(worseAxes, "ось egress: была жива на pre, после отката не ожила ("+det+")")
		}
	} else {
		// старый bool-сеам (известная слепота к прямому пути — класс Т-1А/Т-2)
		if r.oscEgressProbeF != nil {
			egOK, egHad = r.oscEgressProbeF(), true
		}
		if egHad && r.osc.preAlive && !egOK {
			worseAxes = append(worseAxes, "ось egress: была жива на pre, после отката не ожила")
		}
	}
	steps = append(steps, osc.RollStep{
		Desc:      "самоверификация осей после отката: " + map[bool]string{true: "мир вернулся в pre (сверка против PRE-осей)", false: "мир ХУЖЕ pre"}[len(worseAxes) == 0],
		Confirmed: len(worseAxes) == 0,
	})
	if len(notes) > 0 {
		steps = append(steps, osc.RollStep{Desc: "замечания самоверификации: " + strings.Join(notes, "; "), Confirmed: true})
	}
	if len(worseAxes) > 0 {
		return steps, true, []string{"самоверификация отката: " + strings.Join(worseAxes, "; ")}
	}
	return steps, false, nil
}

// s99StartChain — ретрай-старт движка после отката (К7-A): БЕЗ stop-ноги
// (полный рестарт уже исполнила rollback-цепочка; повторный stop убил бы
// поднимающийся демон) — start + status (rc-гейт stepErr'ом).
const s99StartChain = `/opt/etc/init.d/S99kgate start && /opt/etc/init.d/S99kgate status`

// oscStackBootPause — пауза ретрай-старта стека: бут демона до mTLS API
// занимает десятки секунд (окно бута гейта gateBootDeadline ≤45s; здесь
// короче — гейт уже ждал бут после рестарта цепочки, ретрай стартует
// уже «тёплый» роутер). var — сеам тестов (нулевая пауза).
var oscStackBootPause = 20 * time.Second

// oscStackBootSleep — сеам паузы ретрай-старта (паттерн oscSettleSleep).
var oscStackBootSleep = time.Sleep

// oscStackRetryStarts — bounded retry-start стека после отката (бриф К7-A:
// ровно ×2 — бесконечные рестарты маскировали бы деградацию под «погоди»).
const oscStackRetryStarts = 2

// oscRollbackStackVerify — верификация ПОЛНОГО стека после restore+рестарта
// rollback-цепочки (К7-A, P1: класс подтверждён 2/2 эпизодами поля —
// rollback-без-демона 24.12, fallback-вступление 25.12; самоверификация осей
// vs PRE их не видела: оси мёртвого демона честно «не доказаны» и вердикт
// ROLLED BACK оставался при деградировавшем поле). Ноги лега: (а) демон жив
// (pid+API mTLS), (б) proxy0 up, (в) stack ≠ fallback, (г) dns отвечает.
// Деградация → bounded retry-start ×2 (s99StartChain, БЕЗ stop-ноги) →
// повторная проба. Возвращает (шаги конверта, причины деградации после
// ретраев; пустой список = стек жив). Сеам не подан (старый вызывающий) —
// недоказуемость честной нотой, вердикт держится на стадиях + осях.
func (r *Runner) oscRollbackStackVerify() ([]osc.RollStep, []string) {
	if r.stackHealthProbeF == nil {
		return []osc.RollStep{{Desc: "верификация полного стека не выполнялась: сеам пробы стека не подан (старый вызывающий) — вердикт держится на стадиях и осях", Confirmed: false}},
			nil
	}
	var steps []osc.RollStep
	h := r.stackHealthProbeF()
	if h.OK() {
		steps = append(steps, osc.RollStep{Desc: "верификация полного стека после отката: демон жив (API mTLS), proxy0 up, stack=proxy0, dns отвечает", Confirmed: true})
		return steps, nil
	}
	why := h.Why()
	fmt.Printf("  %s osc: стек после отката ДЕГРАДИРОВАЛ (%s) — bounded retry-start ×%d\n", r.warnMark(), why, oscStackRetryStarts)
	steps = append(steps, osc.RollStep{Desc: "верификация полного стека после отката: деградация (" + why + ")", Confirmed: false})
	for attempt := 1; attempt <= oscStackRetryStarts; attempt++ {
		err := r.stepErr(fmt.Sprintf("osc-откат: ретрай-старт %d/%d (S99kgate)", attempt, oscStackRetryStarts), s99StartChain)
		steps = append(steps, osc.RollStep{Desc: fmt.Sprintf("ретрай-старт %d/%d (S99kgate start)", attempt, oscStackRetryStarts), Confirmed: err == nil})
		oscStackBootSleep(oscStackBootPause)
		h = r.stackHealthProbeF()
		if h.OK() {
			steps = append(steps, osc.RollStep{Desc: "повторная проба стека: демон жив (API mTLS), proxy0 up, stack=proxy0, dns отвечает", Confirmed: true})
			return steps, nil
		}
	}
	final := h.Why()
	steps = append(steps, osc.RollStep{Desc: "повторные пробы стека после ретрай-стартов: деградация не снята (" + final + ")", Confirmed: false})
	return steps, []string{final}
}

// oscBridgeHost — host декларации моста (обратная распаковка id
// «udp:host:port»; id строится только из валидированного host —
// model.DNSBridgeHost, поэтому распаковка безопасна).
func (r *Runner) oscBridgeHost() string {
	i := strings.Index(r.osc.bridgeID, ":")
	if i < 0 {
		return r.osc.bridgeID
	}
	rest := r.osc.bridgeID[i+1:]
	if j := strings.LastIndex(rest, ":"); j >= 0 {
		return rest[:j]
	}
	return rest
}

// OscFinally — FINALLY-хвост (носитель хвоста — internal/deployer/stages.go
// рядом с ClearDeployEpoch, re-пин F2; до F2 — main.go): снятие
// артефакта osc-state + громкий конверт при зафиксированном вердикте
// (зелёный = ровно одна «✓ PV», не-зелёный = блок; rc≠0 несёт существующий
// путь DeployGateFailure).
func (r *Runner) OscFinally() {
	if r.dry {
		return
	}
	if r.osc.taken {
		if _, err := r.ssh.run(`rm -f ` + oscStateArtifact); err != nil {
			fmt.Printf("  %s osc: снятие артефакта не удалось (%v) — TTL+GC демона снимут его сами (≤270s)\n", r.warnMark(), err)
		}
	}
	if env := r.lastOSC; env != nil {
		fmt.Println(env.Render())
	}
}

// OscCAPreflight — guard инцидента x509 ПЕРЕД ConfigAndCerts: отпечаток
// (sha256) локального ca.crt vs роутерного. Расхождение или нечитаемость =
// отказ ДО upload/генерации (генерация отминтила бы чужой корень — класс
// certs-гарда §2); роутерный ca.crt отсутствует (чистая установка) = ок.
func (r *Runner) OscCAPreflight(localCA string) error {
	if r.dry {
		return nil
	}
	out, ok := r.readState(`if [ -f /opt/etc/kgate/ca.crt ]; then sha256sum /opt/etc/kgate/ca.crt; else echo KGATE_CA=absent; fi`)
	if !ok {
		return fmt.Errorf("CA-preflight: отпечаток роутерного ca.crt не прочитан — сверка не доказуема, upload/генерация отменены ДО изменений (fail-current)")
	}
	line := firstLine(policy.StripANSI(out))
	if strings.Contains(line, "KGATE_CA=absent") {
		fmt.Printf("  %s osc CA-preflight: роутерного ca.crt нет (чистая установка) — локальный корень поедет без конфликта\n", r.mark(true))
		return nil
	}
	fp := oscFPFromSum(line)
	if fp == "" {
		return fmt.Errorf("CA-preflight: вывод sha256sum не разобран (%q) — сверка не доказуема, upload/генерация отменены ДО изменений", line)
	}
	local, err := os.ReadFile(localCA)
	if err != nil {
		return fmt.Errorf("CA-preflight: локальный %s не читается (%v), а на роутере живёт чужой корень (fp %s…) — генерация отминтила бы его: разбери CA осознанно (скопируй роутерный ca.crt в локальный каталог или удали оба) и повтори", localCA, err, shortFP(fp))
	}
	sum := sha256.Sum256(local)
	localFP := hex.EncodeToString(sum[:])
	if localFP != fp {
		return fmt.Errorf("CA-preflight: отпечатки ca.crt РАСХОДЯТСЯ (локальный %s…, роутерный %s…) — upload перетёр бы чужой корень, клиентские серты перестали бы доверять демону (инцидент x509): отмена ДО upload; выровняй CA (скопируй роутерный /opt/etc/kgate/ca.crt в %s или удали оба осознанно)", shortFP(localFP), shortFP(fp), localCA)
	}
	fmt.Printf("  %s osc CA-preflight: отпечатки ca.crt сходятся (%s…)\n", r.mark(true), shortFP(localFP))
	return nil
}

// oscFPFromSum — первое поле вывода sha256sum (hex 64) или "".
func oscFPFromSum(line string) string {
	fields := strings.Fields(line)
	if len(fields) == 0 || len(fields[0]) != 64 {
		return ""
	}
	return fields[0]
}

// shortFP — голова отпечатка для логов (полная строка в сообщении не нужна).
func shortFP(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}

// liveVPNBindingsCount — H13 (поле 31.12, Netcraze): число живых привязок в
// VPN-классе по HS-захвату osc pre-HS (host-биндинги + сегментно-унаследованные,
// policy.CaptureRideThrough). VPN-класс = policy-v2 «VPN» + legacy VPN-семейство
// (kgatePolicyNameOrder purge.go); «NO-VPN»/«DIRECT-NOVPN»/«none» — не VPN.
// known=false — HS-захват не снят (osc.taken=false) или деградировал (bindErr):
// счётчик неизвестен → вызывающий остаётся fail-closed (verify не пропускается).
func (r *Runner) liveVPNBindingsCount() (n int, known bool) {
	if !r.osc.taken || r.osc.bindErr != "" {
		return 0, false
	}
	vpnClass := map[string]bool{"VPN": true, "VPN-TV": true, "VPN-Laptops-Phones": true}
	for _, pol := range r.osc.bindings {
		if vpnClass[pol] {
			n++
		}
	}
	return n, true
}
