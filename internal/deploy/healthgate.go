package deploy

// healthgate — post-swap health-gate CLI apply (тикет d28ee5d2, второй P1
// приёмки 19.12; едет с subscribe-bootstrap в v1.17.2). Корень: первый
// `subscribe add` на живом роутере сменил конфиг (swap+рестарт «готово»),
// туннель не поднялся (тогда — hostname без резолва; завтра — любой битый
// фид) → strict kill-switch закрыл LAN → интернет владельца умер до ручного
// вмешательства. Daemon-refresh путь имеет health-gate (2 зелёных / откат,
// internal/daemon/subscribe_refresh.go) — CLI apply не имел.
//
// Гейт (по образцу демона): (а) подтверждение подъёма через daemon mTLS API
// (client.WaitProxyUp, ≤90s — прецедент deploy-команды «ждём демона и подъём
// туннеля (до 90с)»); НЕДОСТУПНОСТЬ API вердиктом не является — решает
// egress-проба (ложный откат работающего конфига недопустим); (б) egress-
// проба через роутерный socks5 (client.FetchExitIP — «127.0.0.1 на роутере»
// с ноутбука недостижим, роутерный socks слушает LAN-адрес): 2 зелёных
// ПОДРЯД (зеркало subAdoptGreenStreak демона — гейт от единичного флапа),
// окно 4 попыток с паузой 5s. МЕРТВО → АВТОМАТИЧЕСКИЙ откат: config.json.bak
// (оставляет PushConfig) → атомарный возврат → верифицированный рестарт S99 →
// *GateFailure наружу; состояние подписки НЕ пишется (push-first доктрина
// wave-1 MAJOR-4: состояние отражает только подтверждённый факт). ЖИВО →
// состояние пишется (ApplyConfigWithGate).
//
// Зависимости: waitUp/probe — ОБЯЗАТЕЛЬНЫЕ сеамы, прод-замыкания подаёт
// main.go (client.WaitProxyUp / client.FetchExitIP): client импортирует
// deploy (doctor), обратная зависимость = цикл импортов, поэтому прод-ветки
// живут у вызывающего, а deploy несёт чистую логику гейта/отката (тесты
// подают моки тем же параметром).

import (
	"fmt"
	"strings"
	"time"
)

const (
	// GateWaitUpTimeout — потолок ожидания подтверждения подъёма (прецедент
	// deploy-команды, main.go «ждём демона и подъём туннеля (до 90с)»);
	// экспортный: прод-замыкание waitUp живёт в main.go.
	GateWaitUpTimeout = 90 * time.Second
	// gateGreenStreak — зелёных egress-проб ПОДРЯД для вердикта «жив»
	// (зеркало subAdoptGreenStreak демона: гейт от единичного флапа пробы).
	gateGreenStreak = 2
	// gateProbeAttempts — окно проб (streak + запас на флап/прогрев движка).
	gateProbeAttempts = 4
)

// gateProbePause — пауза между пробами; var — сеам тестов (нулевая пауза).
var gateProbePause = 5 * time.Second

// GateFailure — вердикт health-gate «НЕ ПРОЙДЕН»: конфиг был применён
// (swap+рестарт PushConfig состоялись), при возможности откачен на
// config.json.bak; состояние подписки НЕ записано. errors.As-различима от
// отказа PushConfig (роутер не тронут) — CLI рендерит разные тексты.
//
// ConfigKept — новый конфиг ОСТАЛСЯ на роутере (откат невозможен:
// config.json.bak отсутствовал; или возврат бэкапа не подтверждён): live на
// роутере = применённый merged. CLI обязан знать это ДО записи apply-копии
// (тикет f1e759e8, самострел порядка снятия копии): копия, отражающая живое,
// позволяет следующему deploy пройти гейт копии без ручной сверки; тихо
// устаревшая копия гарантированно роняла следующий deploy на «расхождении
// версий». Чистый откат и unconfirmed-restart (на диске прежний конфиг) —
// ConfigKept=false: копия обязана остаться прежней (= живому).
type GateFailure struct {
	Err        error
	ConfigKept bool
}

func (e *GateFailure) Error() string { return e.Err.Error() }
func (e *GateFailure) Unwrap() error { return e.Err }

// s99RestartChain — верифицирующий рестарт S99kgate (&&-цепочка с проверкой
// rc, cascade wave-2 QA): одна строка для PushConfig и для отката health-gate —
// рестарт отката обязан быть тем же ПОДТВЕРЖДЁННЫМ recycle, а не слепым start.
const s99RestartChain = `/opt/etc/init.d/S99kgate stop && { sleep 1; /opt/etc/init.d/S99kgate start; } && /opt/etc/init.d/S99kgate status`

// configBackupRestoreScript — атомарный возврат бэкапа, оставленного
// PushConfig (/opt/etc/sing-box/config.json.bak, условный: чистый роутер
// бэкапа не имеет). cp в .rollback + mv в том же каталоге = атомарная подмена
// (дисциплина writeConfigAtomic). Маркеры restored/NO-BACKUP парсит
// rollbackAfterSwap: пустой/мусорный вывод ( Entware-квирк транспорта) —
// НЕ успех, fail-loud.
const configBackupRestoreScript = `if [ -f /opt/etc/sing-box/config.json.bak ]; then cp -f /opt/etc/sing-box/config.json.bak /opt/etc/sing-box/config.json.rollback && mv -f /opt/etc/sing-box/config.json.rollback /opt/etc/sing-box/config.json && echo restored; else echo NO-BACKUP; fi`

// deployEpochScript — CLI-путь apply тоже рестартует движок, но штамп
// deploy.epoch писала только Services() полного деплоя (P1 ре-ревью
// d28ee5d2): демон с enabled auto_refresh мог фетчить+свапнуть конфиг ПОСРЕДИ
// CLI-apply/гейта (fast-path деградации стреляет на том же событии ротации) —
// ложные вердикты гейта в обе стороны; ложный зелёный записал бы state с
// FeedHash при чужом running-конфиге → no-change навсегда (тихая нулевая
// ротация). mkdir — порядок «subscribe до deploy»: на чистом роутере
// /opt/etc/kgate ещё нет.
const deployEpochScript = `mkdir -p /opt/etc/kgate && date +%s > /opt/etc/kgate/deploy.epoch`

// gateRemedy — remedy-строка в текстах GateFailure (P2 ре-ревью d28ee5d2):
// в красном окне супервизор мог adopt intent=down (stale startedAt — CLI
// рестарт не обновляет singboxStartedAt демона), flapSelfHeal уважает
// intent=down и Proxy0 сам не поднимется. Epoch-штамп гасит окно супервизора;
// если intent всё же принят ранее — оператор поднимает туннель toggle'ом.
const gateRemedy = "если туннель не поднялся — kgate toggle on (супервизор уважает intent=down)"

// ApplyConfigWithGate — apply подписки ЦЕЛИКОМ: PushConfig (check → backup →
// swap → рестарт) → post-swap health-gate → состояние подписки НА РОУТЕР
// (push-first: только после подтверждённого здоровья гейтом). МЕРТВО → откат
// уже выполнен, состояние НЕ пишется, *GateFailure наружу (CLI отличает от
// отказа PushConfig «роутер не тронут»). dry-run: ничего не применялось —
// гейт пропускается (90s ожидания и пробы на живом роутере впустую), передача
// состояния печатается как прежде. waitUp/probe — обязательные сеамы
// (прод-замыкания main.go / моки тестов); nil = отказ ДО любых действий:
// тихий пропуск гейта недопустим по построению.
func (r *Runner) ApplyConfigWithGate(merged, stateBytes []byte, waitUp, probe func() bool) error {
	if waitUp == nil || probe == nil {
		return fmt.Errorf("health-gate: сеамы waitUp/probe не поданы — гейт обязателен, тихий пропуск недопустим")
	}
	if !r.dry {
		// deploy-маркер ДО рестарта движка (P1 ре-ревью d28ee5d2): окно
		// deployInFlight ≤3 мин покрывает гейт (~110-130s); провал записи —
		// отмена apply ДО свопа: без маркера демон может вмешаться в окно.
		if err := r.stepErr("deploy-маркер: супервизор/автообновление молчат 3 мин (deploy.epoch)", deployEpochScript); err != nil {
			return fmt.Errorf("deploy-маркер deploy.epoch не записан — apply отменён ДО свопа (без маркера демон может вмешаться в окно CLI-apply/гейта): %w", err)
		}
	}
	if err := r.PushConfig(merged); err != nil {
		return err // не GateFailure: роутер не тронут (или честный отказ свопа)
	}
	if r.dry {
		fmt.Println("  (dry-run) health-gate пропущен — ничего не применялось")
	} else if err := r.PostSwapHealthGate(waitUp, probe); err != nil {
		return err // *GateFailure: откат выполнен (или задокументирован), состояние НЕ пишем
	}
	// состояние НА РОУТЕР (v1.17.0): владение прошлой подписки + hostname-пины
	// (subscribe-bootstrap) для daemon-side автообновления. Провал — не отмена
	// apply (конфиг применён и подтверждён гейтом), но громкий WARN:
	// автообновление останется в degraded-режиме до следующего apply.
	if err := r.PushSubscriptionState(stateBytes); err != nil {
		fmt.Println("WARN: состояние подписки не записано на роутер:", err)
		fmt.Println("      автообновление на роутере отложено (degraded) — повтори kgate subscribe apply позже")
	}
	return nil
}

// PostSwapHealthGate — гейт ПОСЛЕ свопа+рестарта: (а) подтверждение подъёма
// через daemon mTLS API (консультация, не вердикт), (б) egress-проба через
// роутерный socks5 — единственный решающий вердикт. Мертво → автоматический
// откат (rollbackAfterSwap) и *GateFailure. waitUp/probe — обязательные
// сеамы (см. ApplyConfigWithGate).
func (r *Runner) PostSwapHealthGate(waitUp, probe func() bool) error {
	if waitUp == nil || probe == nil {
		return fmt.Errorf("health-gate: сеамы waitUp/probe не поданы — гейт обязателен, тихий пропуск недопустим")
	}
	fmt.Printf("→ health-gate: жду подтверждение подъёма (daemon mTLS API, до %v)…\n", GateWaitUpTimeout)
	raised := waitUp()
	if !raised {
		fmt.Printf("  %s демон не подтвердил подъём за 90s (API недоступен или движок не поднялся) — решает egress-проба\n", r.warnMark())
	}
	fmt.Printf("→ health-gate: egress-проба через роутерный socks (%d зелёных подряд, окно %d попыток)…\n", gateGreenStreak, gateProbeAttempts)
	greens := 0
	for attempt := 1; attempt <= gateProbeAttempts; attempt++ {
		if attempt > 1 {
			time.Sleep(gateProbePause)
		}
		if probe() {
			greens++
			if greens >= gateGreenStreak {
				fmt.Println("  ✓ egress жив — health-gate пройден (конфиг подписки подтверждён)")
				return nil
			}
			continue
		}
		greens = 0 // стрик сбрасывается красной (зеркало гейта демона)
		fmt.Printf("  ✗ проба %d/%d: egress не отвечает — повтор через %v\n", attempt, gateProbeAttempts, gateProbePause)
	}
	why := fmt.Sprintf("egress-проба не дала %d зелёных подряд за %d попыток", gateGreenStreak, gateProbeAttempts)
	if !raised {
		why = "туннель не поднялся (демон не подтвердил) и " + why
	}
	kept, rerr := r.rollbackAfterSwap(why)
	return &GateFailure{Err: rerr, ConfigKept: kept}
}

// rollbackAfterSwap — автоматический откат применённого фида: возврат
// config.json.bak (оставляет PushConfig) + верифицированный рестарт S99.
// Бэкапа нет (первый конфиг на чистом роутере — до apply конфига не было) или
// возврат не подтверждён — fail-loud БЕЗ рестарта: слепой рестарт под видом
// отката оставил бы битый конфиг «успешно откаченным». Ошибка всегда
// ненулевая: гейт провален — CLI не пишет состояние подписки. Второе
// значение — kept: новый конфиг ОСТАЛСЯ на роутере (см. GateFailure.ConfigKept,
// тикет f1e759e8 — порядок снятия apply-копии).
func (r *Runner) rollbackAfterSwap(why string) (bool, error) {
	fmt.Printf("  %s health-gate провален: %s — откатываю на прежний конфиг\n", r.warnMark(), why)
	out := r.step("откат: возврат config.json.bak", configBackupRestoreScript)
	switch {
	case strings.Contains(out, "NO-BACKUP"):
		// kept=true: конфиг на роутере — применённый merged, CLI обязан
		// обновить apply-копию под живое
		return true, fmt.Errorf("ОТКАТ НЕВОЗМОЖЕН: config.json.bak отсутствует — это был ПЕРВЫЙ конфиг на роутере (до apply конфига не было), прежнего состояния вернуть нечем; новый конфиг ОСТАВЛЕН, туннель, вероятно, мёртв (%s); диагностика: kgate verify, kgate logs; возврат в статический дом: kgate subscribe remove + deploy; %s", why, gateRemedy)
	case !strings.Contains(out, "restored"):
		// kept=true: возврат не подтверждён — на роутере остался новый
		return true, fmt.Errorf("ОТКАТ НЕ УДАЛСЯ: возврат config.json.bak не подтверждён (пустой/мусорный вывод — транспорт или cp) — конфиг остался НОВЫМ, разберись руками: kgate verify, kgate logs (%s); %s", why, gateRemedy)
	}
	if err := r.stepErr("рестарт на прежнем конфиге (S99kgate)", s99RestartChain); err != nil {
		// kept=false: прежний конфиг на диске (live = прежний) — копия
		// остаётся прежней, синхронизация не нужна
		return false, fmt.Errorf("прежний конфиг возвращён НА ДИСК, но рестарт НЕ подтверждён — супервизор демона поднимет движок на нём сам; проверь kgate status (%s); %s", why, gateRemedy)
	}
	fmt.Println("  ✓ откат выполнен: прежний конфиг возвращён, движок перезапущен")
	return false, fmt.Errorf("туннель не подтверждён (%s) — прежний конфиг восстановлен и движок перезапущен; состояние подписки НЕ записано; диагностика: kgate verify, kgate logs; %s", why, gateRemedy)
}
