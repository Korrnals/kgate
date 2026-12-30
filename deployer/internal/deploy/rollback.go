package deploy

// ROLLBACK (нога C4a волны C, вишлист №5 68a885ef). Сегодняшний откат живого
// конфига движка — ssh руками по памяти о путях; одно-командный `kgate
// rollback` закрывает класс ночных инцидентов «новый конфиг убил туннель,
// вернуть прежний» за одну команду.
//
// Источник бэкапа уже есть: PushConfig при КАЖДОМ успешном свопе пишет
// config.json.bak (deploy.go swap-шаг) — прежнее поколение всегда на диске.
// РОЛЬ отката операторская (в отличие от rollbackAfterSwap healthgate.go:
// там откат — следствие провала гейта и его ошибка всегда ненулевая-полезная;
// здесь откат — САМО действие, а вердикт его результата отдельный).
//
// Полный круг RollbackConfig (нумерация ЕДИНАЯ — как в плане dry-run
// rollbackPlan(): шаг 0 = гейт, 1 = pre-probe, … 6 = verify; фикс-волна
// 5C quality P8: прежний докблок жил схемой «-1 гейт / 0 pre-probe» и
// расходился с планом и inline-комментариями):
//   0. гейт reinstall.window — живое окно переустановки отказывает откат ДО
//       первого скрипта (взаимное исключение rollback↔reinstall, фикс-волна
//       5A design F4: обратная дыра — живой window прежде не отказывал ни
//       apply, ни rollback, хотя владеет ndm/файлами стека);
//   1. pre-probe config.json.bak — бэкапа нет → громкий отказ ДО ЛЮБЫХ
//      мутаций (fail-closed: без бэкапа откатывать нечем, молча рестартнуть
//      «как будто откатили» недопустимо);
//   2. deploy-маркер deploy.epoch — супервизор/автообновление молчат ≤4.5 мин
//      (дисциплина ApplyConfigWithGate), FINALLY-снятие по ЛЮБОМУ вердикту
//      (clear-on-done, defer);
//   3. intent=up — урок gateRemedy: супервизор в красном окне мог adopt
//      intent=down (stale startedAt), flapSelfHeal уважает intent=down и
//      Proxy0 после рестарта сам не поднимется; штамп пишется ДО рестарта;
//   4. возврат config.json.bak → config.json — ТОТ ЖЕ атомарный скрипт
//      configBackupRestoreScript, что и у авто-отката (cp в .rollback + mv в
//      одной ФС); маркер restored обязателен, пустой/мусорный вывод = не
//      успех (Entware-квирк транспорта) — рестарт под видом отката не
//      выполняется;
//   5. верифицированный рестарт — ТОТ ЖЕ s99RestartChain (stop && start &&
//      status), что у PushConfig и авто-отката;
//   6. verify-вердикт — СУЩЕСТВУЮЩИЙ слой проб deploy-автогейта
//      (waitDaemonBoot → waitUp-консультация → gateAttempt: proxy0 PTY-read
//      + egress-стрик) с ОДНИМ автотоггл-ретраем и громким RollbackGateFailure.
//      Ничего из пробной механики не дублируется — оркестрация только склеивает
//      готовые методы слоя (контекст текстов — откат, не деплой; skip-семантика
//      staged/partial автогейта на этот путь не переносится: после
//      верифицированного рестарта «движок не поднялся вообще» = вердикт-ошибка,
//      а не тихий skip с rc=0).
//
// Гейт НЕ откатывает конфиг повторно и не пишет subscribe-state (оператор
// явно решил вернуть прежнее; sync локальной apply-копии — забота CLI).

import (
	"fmt"
	"strings"

	"kgate/internal/policy"
)

// RollbackGateFailure — вердикт verify отката «НЕ ПОДТВЕРЖДЁН»: конфиг
// восстановлен и движок перезапущен, но туннель прежним конфигом не
// подтверждён и после автотоггла. errors.As-различим в CLI — рендерит
// громкий итоговый блок с remedy.
type RollbackGateFailure struct{ Err error }

func (e *RollbackGateFailure) Error() string { return e.Err.Error() }
func (e *RollbackGateFailure) Unwrap() error { return e.Err }

// backupProbeScript — pre-probe «есть ли чем откатывать»: замкнутое
// множество маркеров KGATE_BAK=present|absent (паттерн gateStackProbeScript);
// пустой/мусорный вывод = отказ до мутаций (fail-closed).
const backupProbeScript = `if [ -f ` + liveConfigPath + `.bak ]; then echo KGATE_BAK=present; else echo KGATE_BAK=absent; fi`

// rollbackIntentScript — intent=up ДО рестарта (дисциплина toggleHandler:
// маршрутизатор интенций супервизора не обгоняется; урок gateRemedy —
// stale intent=down пережил бы рестарт и Proxy0 не поднялся бы сам).
const rollbackIntentScript = `mkdir -p /opt/etc/kgate
echo up > /opt/etc/kgate/intent
echo intent-ok`

// rollbackPlan — план dry-run (печатается, ничего не исполняется).
func rollbackPlan() []string {
	return []string{
		"=== план rollback (dry-run) ===",
		"  0. гейт reinstall.window (живое окно переустановки — отказ ДО первого скрипта; 5A design F4)",
		"  1. проверка config.json.bak (отказ ДО мутаций, если бэкапа нет)",
		"  2. deploy-маркер deploy.epoch — супервизор/автообновление молчат ≤4.5 мин (снятие по вердикту)",
		"  3. intent=up — супервизор поднимет туннель после рестарта",
		"  4. возврат config.json.bak → config.json (атомарный cp в .rollback + mv)",
		"  5. верифицированный рестарт S99kgate (stop && start && status)",
		"  6. verify: окно бута демона → proxy0 up + egress жив, ОДИН автотоггл-ретрай, иначе громкий FAIL",
	}
}

// RollbackConfig — операторский одно-командный откат живого конфига движка
// на config.json.bak: pre-probe → deploy-маркер → intent=up → restore →
// верифицированный рестарт → verify-вердикт (слой проб deploy-автогейта).
// daemonUp/waitUp/probe — обязательные сеамы verify (прод-замыкания internal/deployer,
// моки тестов; nil = отказ ДО действий — тихий пропуск verify недопустим).
// dry-run печатает план и не исполняет ничего.
func (r *Runner) RollbackConfig(daemonUp, waitUp, probe func() bool) error {
	if r.dry {
		for _, line := range rollbackPlan() {
			fmt.Println(line)
		}
		fmt.Println("(dry-run) — изменений не будет.")
		return nil
	}
	if daemonUp == nil || waitUp == nil || probe == nil {
		return fmt.Errorf("rollback: сеамы daemonUp/waitUp/probe не поданы — verify отката обязателен, тихий пропуск недопустим")
	}
	// фикс-волна 5A design F4: живой reinstall.window отказывает откат ДО
	// первого скрипта круга (маркер→intent→restore→рестарт) — та же дыра
	// семейства, что у apply: под живым окном reinstall откат трогает
	// ndm-скоуп и перезапускает стек, который гард может в этот момент
	// разворачивать обратно к blue. То же ядро, что на входе деплоя.
	if err := r.windowGate(rollbackWindowOp); err != nil {
		return err
	}
	// 1. pre-probe: бэкапа нет → громкий отказ ДО ЛЮБЫХ мутаций (fail-closed).
	out := r.step("проверка backup (config.json.bak)", backupProbeScript)
	switch {
	case strings.Contains(policy.StripANSI(out), "KGATE_BAK=absent"):
		return fmt.Errorf("ОТКАТ НЕВОЗМОЖЕН: config.json.bak отсутствует — прежнего состояния вернуть нечем (бэкап пишет PushConfig при каждом свопе; его нет = живой конфиг не менялся с последнего деплоя или это первый конфиг на роутере); роутер не тронут")
	case !strings.Contains(policy.StripANSI(out), "KGATE_BAK=present"):
		return fmt.Errorf("rollback: состояние backup не прочитано достоверно (%q) — отказ ДО мутаций (fail-closed), роутер не тронут; повтори позже или проверь транспорт руками", strings.TrimSpace(firstLine(out)))
	}
	// 2. deploy-маркер: окно тишины супервизора на время отката. Провал —
	// отмена ДО свопа: без маркера демон может вмешаться в окно рестарта.
	if err := r.stepErr("deploy-маркер: супервизор/автообновление молчат ≤4.5 мин (deploy.epoch)", deployEpochScript); err != nil {
		return fmt.Errorf("rollback: deploy-маркер deploy.epoch не записан — отмена ДО мутаций (без маркера супервизор может вмешаться в окно): %w", err)
	}
	r.deployEpochStamped = true
	defer r.ClearDeployEpoch()
	// 3. intent=up ДО рестарта (урок gateRemedy: stale intent=down пережил бы
	// рестарт — flapSelfHeal уважает его, Proxy0 не поднялся бы сам).
	if err := r.stepErr("intent=up (супервизор поднимет туннель после рестарта)", rollbackIntentScript); err != nil {
		return fmt.Errorf("rollback: intent=up не записан — отмена ДО свопа (после рестарта без интенции супервизор может не поднять туннель): %w", err)
	}
	// 4. возврат бэкапа: маркер restored обязателен (тот же скрипт, что у
	// авто-отката healthgate.go). Бэкап исчез между probe и restore (гонка) —
	// честный отказ БЕЗ рестарта: слепой рестарт под видом отката оставил бы
	// живой конфиг «откатенным».
	out = r.step("откат: возврат config.json.bak → config.json (атомарный)", configBackupRestoreScript)
	switch {
	case strings.Contains(policy.StripANSI(out), "NO-BACKUP"):
		return fmt.Errorf("ОТКАТ НЕ УДАЛСЯ: config.json.bak исчез между проверкой и возвратом (гонка) — живой конфиг НЕ тронут, рестарт НЕ выполнялся; проверь, кто пишет на роутер, и повтори")
	case !strings.Contains(policy.StripANSI(out), "restored"):
		return fmt.Errorf("ОТКАТ НЕ УДАЛСЯ: возврат config.json.bak не подтверждён (пустой/мусорный вывод — транспорт или cp) — живой конфиг НЕ тронут, рестарт НЕ выполнялся; разберись руками: kgate verify, kgate logs")
	}
	// 5. верифицированный recycle — тот же s99RestartChain, что у PushConfig
	// и авто-отката (&&-цепочка с честным rc, cascade wave-2 QA).
	if err := r.stepErr("рестарт на прежнем конфиге (S99kgate, верифицированный recycle)", s99RestartChain); err != nil {
		return fmt.Errorf("прежний конфиг возвращён НА ДИСК, но рестарт НЕ подтверждён — супервизор демона поднимет движок на нём сам; проверь kgate status; диагностика: kgate verify, kgate logs")
	}
	// 6. verify-вердикт — существующий слой проб deploy-автогейта.
	fmt.Println("→ verify отката: жду демона и подъём туннеля (proxy0 up + egress жив)")
	if !r.waitDaemonBoot(daemonUp) {
		return &RollbackGateFailure{fmt.Errorf("API демона не ожил за %v после верифицированного рестарта — движок не поднимается на прежнем конфиге; диагностика: kgate status, kgate logs, /opt/var/log/kgate-boot.log", gateBootDeadline)}
	}
	raised := waitUp()
	if !raised {
		fmt.Printf("  %s демон не подтвердил подъём за %v (API недоступен или движок не поднялся) — решают пробы verify отката\n", r.warnMark(), GateWaitUpTimeout)
	}
	first := r.gateAttempt(probe)
	if first.pass {
		r.rollbackVerdictPassed(&first)
		return nil
	}
	// ОДИН автотоггл-ретрай (тот же слой, что у deploy-автогейта: ровно то
	// действие, которое в поле делали руками — шторм toggles недопустим).
	fmt.Printf("  %s verify отката: туннель не подтверждён — авто-toggle on (ретрай 1/1)\n", r.warnMark())
	if err := r.gateToggleOn(); err != nil {
		return &RollbackGateFailure{fmt.Errorf("туннель не подтверждён на прежнем конфиге, автотоггл не удался: %w; intent=up записан; диагностика: kgate status, kgate verify, kgate logs", err)}
	}
	second := r.gateAttempt(probe)
	if second.pass {
		r.rollbackVerdictPassed(&second)
		return nil
	}
	// ГРОМКИЙ FAIL с честной атрибуцией причины (зеркало автогейта деплоя):
	// «неубедительное чтение» не подписывается как «proxy0 down».
	if first.state == "down" || second.state == "down" {
		return &RollbackGateFailure{fmt.Errorf("туннель НЕ подтверждён и после автотоггла: proxy0 прочитан down на ПРЕЖНЕМ конфиге (класс чтения ok), egress мёртв — прежний конфиг сам не поднимает туннель; конфиг восстановлен, движок перезапущен, intent=up записан; диагностика: kgate status, kgate verify, kgate logs")}
	}
	return &RollbackGateFailure{fmt.Errorf("туннель НЕ подтверждён и после автотоггла: состояние Proxy0 не прочитано достоверно (класс %s после %d свежих PTY-сессий) И egress мёртв — неубедительное чтение, вероятен флаг ndm-PTY (сверь pty_open/pty_total в kgate status); конфиг восстановлен, движок перезапущен, intent=up записан; диагностика: kgate status, kgate verify, kgate logs",
		second.quality, second.attempts)}
}

// rollbackVerdictPassed — зелёная строка вердикта (учёт недостоверного чтения
// Proxy0 — тот же класс ndm-PTY-флака, что у автогейта деплоя).
func (r *Runner) rollbackVerdictPassed(o *gateOutcome) {
	if o.state == "unknown" {
		fmt.Printf("  %s откат ПРОЙДЕН по финальной сверке с egress: чтение Proxy0 недостоверно (класс %s) — класс ndm-PTY-флака, зафиксирован в вердикте\n", r.warnMark(), o.quality)
		return
	}
	fmt.Println("  ✓ откат выполнен: прежний конфиг восстановлен, туннель подтверждён (proxy0 up, egress жив)")
}
