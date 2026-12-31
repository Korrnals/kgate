// router_yaml_backup.go — L7/H9 (волна H, срез v1.19.8): деплой не затирает
// ручные правки владельца «вслепую».
//
// Находка ре-деплоя 31.12 (KN-1810 поле): warnRouterYamlLosses (E4-F4)
// ГОВОРИЛА про деликты, но писала поверх — dns.upstreams 2→1 и
// dns.fallback.doh_tunnel 1→0 исчезли молча в момент записи: предупреждение
// без точки возврата. Здесь тот же дифф получает тело:
//
//   - перед записью роутерного kgate.yaml при НЕПУСТОМ списке деликтов —
//     обязательный бэкап затираемого файла:
//     /opt/etc/kgate/kgate.yaml.bak-wave-<UTCstamp> (0600), ротация —
//     последние routerYamlBakKeep штук (CREATE-THEN-TRIM, прецедент
//     backup.go: сначала новый файл, снос старых после; снос старого не
//     отменяет успешность бэкапа);
//   - путь бэкапа печатается в КАЖДОЙ WARN-строке деликта («правка владельца
//     исчезнет; бэкап: <путь>; вернуть: …»);
//   - tty без --yes: [y] перезаписать с бэкапом / [n] прервать деплой до
//     нуля мутаций стадии (бэкап при [n] НЕ создаётся — «бэкап для
//     галочки» запрещён тем же тестом порядка); non-tty / --yes —
//     бэкап + loud WARN без блокировки (автоматизация важнее, прецедент
//     auto-разрешения дрейфа);
//   - отказ бэкапа (rc, нечитаемый маркер, COLLIDE имени в ту же секунду) =
//     fail-loud ДО upload: запись без подтверждения бэкапа не случается.
//
// Почему нет [m] «пропустить запись yaml»: конфиг — глагол стадии config,
// и все последующие стадии (кэш routerCfg = выкатанный рендер, v1.19.2 D1b;
// Policies/DNSUpstreams; OSC-матрица «было/стало»; Services-рестарт с этой
// декларацией) работают от того, что rc ЛЕЖИТ на роутере. Пропуск записи
// оставил бы конвейер в непроверенном полусостоянии (половина деплоя
// рассинхронизирована с роутером). Легальный путь сохранить руки: внести
// правку в локальную декларацию (~/.kgate/kgate.yaml) или [n] и довести
// руками.
//
// Шов tty — PurgeConfirm(stdinTTY, in io.Reader) (прецедент purge.go):
// closed pipe = безопасная ветка (интерактив не вешается, запись НЕ
// выполняется). Тестовый шов источника ответов — SetPolicyStdin.

package deploy

import (
	"bufio"
	"fmt"
	"strings"
	"time"

	"kgate/internal/policy"
)

const (
	// routerYamlPath — роутерный kgate.yaml (тот же путь, что yamlReadScript
	// и upload стадии ConfigAndCerts).
	routerYamlPath = "/opt/etc/kgate/kgate.yaml"
	// routerYamlBakKeep — ротация волновых бэкапов: последних N (включая
	// только что созданный).
	routerYamlBakKeep = 3
	// waveYamlBakInfix — часть имени между yaml и штампом (glob ротации).
	waveYamlBakInfix = ".bak-wave-"
)

// waveYamlBackupNow — сеам штампа (тесты детерминируют UTC-время).
var waveYamlBackupNow = func() time.Time { return time.Now().UTC() }

// routerYamlBakPath — путь волнового бэкапа: kgate.yaml.bak-wave-<UTCstamp>
// (штамп — UTC секунда, форма 20060102T150405Z: сортируется по имени ==
// по времени, человекочитаема в отчётах).
func routerYamlBakPath(stamp string) string {
	return routerYamlPath + waveYamlBakInfix + stamp
}

// routerYamlBackupScript — бэкап + ротация ОДНИМ busybox-safe скриптом
// (нет stat -c/gawk — поле KN-1810; ls -1dt + счётчик). CREATE-THEN-TRIM:
// новый файл пишется до сноса старых; снос старого не отменяет бэкап
// (rm || true). COLLIDE: одно и то же имя уже занято (два выката в одну
// секунду) — честный rc=1, перезапись чужого бэкапа запрещена. ABSENT —
// затираемого файла уже нет (деплой-гонка с purge): бэкапить нечего,
// это не ошибка. Маркеры KGATE_YAML_BAK:* читаются продом как данные.
// Параметризована путями: прод зовёт с роутерными, Go-тест ротации — с
// временными (реальное исполнение /bin/sh на машине сборки).
func routerYamlBackupScript(yamlPath, bakPath string) string {
	glob := yamlPath + waveYamlBakInfix + "*"
	return fmt.Sprintf(`set -e
if [ ! -f %[1]s ]; then echo "KGATE_YAML_BAK:ABSENT"; exit 0; fi
if [ -e %[2]s ]; then echo "KGATE_YAML_BAK:COLLIDE %[2]s"; exit 1; fi
cp -f %[1]s %[2]s
chmod 600 %[2]s
i=0
for f in $(ls -1dt %[3]s 2>/dev/null); do
  i=$((i+1))
  if [ $i -gt %[4]d ]; then rm -f "$f" || true; fi
done
echo "KGATE_YAML_BAK:OK %[2]s (ротация: последних %[4]d)"`, yamlPath, bakPath, glob, routerYamlBakKeep)
}

// backupRouterYaml — исполнение бэкапа перед выкатом. Возвращает текст
// честного отказа ("" — успех/осознанный ABSENT). rc шага читается через
// failures-механику step (ssh-транспорт отдаёт ExitError на ненулевой rc);
// зелёный шаг БЕЗ читаемого маркера — отказ: подтверждение бэкапа — часть
// контракта («не бэкап для галочки»).
func (r *Runner) backupRouterYaml(bakPath string) string {
	before := r.failures
	out := r.step("бэкап затираемого kgate.yaml (ротация последних "+fmt.Sprint(routerYamlBakKeep)+", 0600)", routerYamlBackupScript(routerYamlPath, bakPath))
	clean := policy.StripANSI(out)
	switch {
	case r.failures > before, strings.Contains(clean, "KGATE_YAML_BAK:COLLIDE"):
		return fmt.Sprintf("бэкап затираемого %s НЕ подтверждён (%s) — запись kgate.yaml ОТМЕНЕНА до upload: роутер не тронут этим прогоном; повторить деплой в следующую секунду (COLLIDE = два выката в одну UTC-секунду) либо сохранить руки руками", routerYamlPath, firstLine(clean))
	case strings.Contains(clean, "KGATE_YAML_BAK:ABSENT"):
		fmt.Printf("  %s затираемый %s уже исчез (гонка с purge?) — бэкап не нужен, запись идёт по плану\n", r.warnMark(), routerYamlPath)
		return ""
	case strings.Contains(clean, "KGATE_YAML_BAK:OK"):
		fmt.Printf("  %s бэкап владельца: %s (вернуть: cp %s %s && /opt/etc/init.d/S99kgate restart)\n", r.mark(true), bakPath, bakPath, routerYamlPath)
		return ""
	default:
		return fmt.Sprintf("бэкап затираемого %s не подтверждён маркером (шаг зелёный, KGATE_YAML_BAK:* не читан — транспорт обрезал вывод?) — запись kgate.yaml ОТМЕНЕНА (fail-loud: без подтверждения бэкапа руки владельца не затираются)", routerYamlPath)
	}
}

// routerYamlLossConfirm — tty-гейт на деликтах (шов PurgeConfirm): ответ
// читается из r.stdin. ВСЁ, КРОМЕ y/yes/д/да — отмена (fail-safe: опечатка
// не затирает владельца); закрытый stdin (CI/пайп) — тоже отмена,
// интерактив не вешается. Возвращает true = «перезаписывать с бэкапом».
func (r *Runner) routerYamlLossConfirm(bakPath string) bool {
	fmt.Printf("  ? kgate.yaml роутера будет перезаписан: блоки владельца исчезнут (таблица выше). Перед записью — обязательный бэкап: %s\n", bakPath)
	fmt.Print("      [y] перезаписать с бэкапом / [n] прервать деплой (yaml роутера не пишется): ")
	if r.stdinScanner == nil {
		r.stdinScanner = bufio.NewScanner(r.stdin)
	}
	if !r.stdinScanner.Scan() {
		fmt.Printf("\n      %s stdin закрыт — считаю [n]: запись ОТМЕНЕНА, роутер не тронут (интерактив без источника ответов не угадывает)\n", r.warnMark())
		return false
	}
	switch strings.ToLower(strings.TrimSpace(r.stdinScanner.Text())) {
	case "y", "yes", "д", "да":
		return true
	default:
		fmt.Printf("      %s отменено — kgate.yaml роутера НЕ перезаписан (роутер цел); передумать — повторить kgate deploy\n", r.warnMark())
		return false
	}
}

// gateRouterYamlRewrite — гейт выката kgate.yaml (L7/H9): деликты → путь
// бэкапа в каждую WARN-строку → tty-вопрос (y/n) → ОБЯЗАТЕЛЬНЫЙ бэкап ДО
// upload. Пустой список деликтов — молчание и прежний путь (аддитивная
// правка терять нечего; «бэкап для галочки» на каждый деплой запрещён).
// Вызывается из ConfigAndCerts НЕМЕДЛЕННО перед upload рендера.
func (r *Runner) gateRouterYamlRewrite(yml []byte) {
	if r.dry || !r.routerCfgRead || r.routerCfgErr != nil || len(r.routerCfgRaw) == 0 {
		return
	}
	deltas := removedRouterSections(r.routerCfgRaw, yml)
	if len(deltas) == 0 {
		return
	}
	bakPath := routerYamlBakPath(waveYamlBackupNow().Format("20060102T150405Z"))
	// Таблица деликтов — ДО любых действий (tty-вопрос обязан показать, что
	// теряется; non-tty — loud WARN до записи, как пинил E4-F4).
	for _, d := range deltas {
		fmt.Printf("  %s deploy: yaml перезаписан, блок %s; бэкап: %s; вернуть: cp %s %s && /opt/etc/init.d/S99kgate restart\n",
			r.warnMark(), d.notice(), bakPath, bakPath, routerYamlPath)
	}
	if r.stdinTTY && !r.autoYes {
		if !r.routerYamlLossConfirm(bakPath) {
			r.fatal("деплой прерван по ответу [n]: kgate.yaml роутера не записан, блоки владельца целы, бэкап не создавался (затирать было нечего)")
		}
	}
	// non-tty / --yes сюда приходят БЕЗ вопроса: автоматизация важнее, но
	// бэкап обязателен и печатается так же громко (loud WARN выше).
	if msg := r.backupRouterYaml(bakPath); msg != "" {
		r.fatal(msg)
	}
}
