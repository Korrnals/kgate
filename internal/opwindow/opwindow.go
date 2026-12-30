// Package opwindow — единый дом контракта взаимного исключения операций
// (волна F Phase 3, ADR-0006; трек KGATE/P4): reinstall.window / deploy.epoch —
// TTL-границы живости, классификация тела штампа, манифест поколения свапа и
// verified-dead билдер стопа.
//
// До F3 контракт жил в internal/deploy, а internal/daemon держал
// сознательное зеркало-дубль (бинарь демона не должен зависеть от ssh-стека;
// парити пинилась test-only импортом daemon→deploy). Разнесение модулей
// (deploy переезжает в kgate/deployer) сделало бы такой импорт циклом
// root↔deployer — поэтому чистая (stdlib-only) часть контракта поднимена в
// корневой модуль: обе стороны — демон (root) и CLI-гейты (deployer) —
// потребляют ОДИН источник; deploy re-экспортирует алиасами (прецедент
// шва F1 internal/decl), зеркало демона остаётся зеркалом и парити-пины
// живы (daemon-константы сверяются с opwindow-первичником).
package opwindow

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ---- reinstall.window: TTL, классы, разбор ----

// ReinstallWindowTTL — окно live, пока возраст штампа < TTL. Зеркало TTL
// сторожа (reinstallSurvivorTTL в internal/daemon/reinstall_survivor.go;
// парити-пин TestReinstallSurvivor_TTLMatchesDeployMirror в pkg daemon —
// рассинхрон = дефект: классификация «живой/протухший» в CLI-гейтах
// разъедется со сторожем; каскад A1 #2).
const ReinstallWindowTTL = 12 * time.Minute

// ReinstallWindowStampOp — класс операции в штампе (TTL считает писатель по
// своему пути; разбор сверяет ключ op именно с этим значением).
const ReinstallWindowStampOp = "reinstall"

// Классы тела штампа (возврат ClassifyReinstallWindowBody).
const (
	WindowClassStrict = "strict" // штатная форма писателя (opened/op/blue)
	WindowClassLegacy = "legacy" // LEGACY-форма (opened/op, без blue) — тоже своё
	WindowClassBroken = "broken" // чужая/битая форма — класс операции неизвестен
)

// SafeReinstallWindowPath — безопасная форма пути blue-асайда: абсолютный,
// без «..», без управляющих/шелл-символов (тот же дух, что у писателя).
func SafeReinstallWindowPath(s string) bool {
	if s == "" || len(s) > 4096 || !strings.HasPrefix(s, "/") || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '-', r == '_', r == '/':
		default:
			return false
		}
	}
	return true
}

// ParseReinstallWindowStrict — strict-разбор тела (зеркало daemon-парсера):
// только key=value, без дублей, opened>0 unix-секунды, op=reinstall, blue —
// безопасный путь; неполный/чужой/битый = error.
func ParseReinstallWindowStrict(body string) (int64, error) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return 0, errors.New("штамп окна пуст (окно записи/обрыв) — чужая/битая форма")
	}
	var opened int64
	seen := map[string]bool{}
	for _, ln := range strings.Split(trimmed, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if !ok || k == "" || v == "" {
			return 0, fmt.Errorf("строка штампа %q вне формы key=value — чужая/битая форма", ln)
		}
		if seen[k] {
			return 0, fmt.Errorf("дублирующийся ключ %q в штампе — чужая/битая форма", k)
		}
		seen[k] = true
		switch k {
		case "opened":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 {
				return 0, fmt.Errorf("opened=%q не unix-секунда — чужая/битая форма", v)
			}
			opened = n
		case "op":
			if v != ReinstallWindowStampOp {
				return 0, fmt.Errorf("op=%q — чужой класс операции (жду %q)", v, ReinstallWindowStampOp)
			}
		case "blue":
			if !SafeReinstallWindowPath(v) {
				return 0, fmt.Errorf("blue=%q вне безопасной формы пути — чужая/битая форма", v)
			}
		default:
			return 0, fmt.Errorf("неизвестный ключ %q в штампе — чужая форма", k)
		}
	}
	if !seen["opened"] || !seen["op"] || !seen["blue"] {
		return 0, fmt.Errorf("штамп неполон (opened/op/blue: %v/%v/%v) — чужая/битая форма", seen["opened"], seen["op"], seen["blue"])
	}
	return opened, nil
}

// LegacyReinstallWindowOpened — LEGACY-форма (промежуточный P2-коммит: ровно
// opened+op=reinstall, blue ОТСУТСТВУЕТ, чужих ключей нет). Зеркало
// daemon-legacyReinstallWindowStampBody.
func LegacyReinstallWindowOpened(body string) (int64, bool) {
	var opened int64
	sawOpened, sawOp := false, false
	for _, ln := range strings.Split(strings.TrimSpace(body), "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		if !ok {
			return 0, false
		}
		switch k {
		case "opened":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 {
				return 0, false
			}
			opened, sawOpened = n, true
		case "op":
			if v != ReinstallWindowStampOp {
				return 0, false
			}
			sawOp = true
		case "blue":
			return 0, false // blue есть — это не legacy
		default:
			return 0, false // чужой ключ — broken, не legacy
		}
	}
	if !sawOpened || !sawOp {
		return 0, false
	}
	return opened, true
}

// ClassifyReinstallWindowBody — класс тела штампа + opened валидных форм.
// Экспортирована для парити-пина со стороны демона (первичник разбора;
// mirror-пинглеры CLI-гейтов и сторожа обязаны стоять на ней).
func ClassifyReinstallWindowBody(body string) (int64, string) {
	if opened, err := ParseReinstallWindowStrict(body); err == nil {
		return opened, WindowClassStrict
	}
	if opened, ok := LegacyReinstallWindowOpened(body); ok {
		return opened, WindowClassLegacy
	}
	return 0, WindowClassBroken
}

// ---- deploy.epoch: TTL, разбор, refresh-скрипт ----

// DeployInFlightTTL — окно живости deploy.epoch (270 с = деплой-круг +
// запас); ЭТОТ ЖЕ TTL считает сторож и симметричный CLI-гейт reinstall
// (взаимное исключение deploy↔reinstall, фикс-волна 4A design P2-1).
const DeployInFlightTTL = 270 * time.Second

// ParseDeployEpochBody — строгий разбор единственного целого (strict, без
// firstLine): живой штамп = целое unix-секунд; мусор/пусто/двустрочное =
// error. Семантика совпадает с daemon.deployInFlight (парити-пин
// TestDeployEpochParseParityWithDaemon в pkg daemon).
func ParseDeployEpochBody(body string) (int64, error) {
	s := strings.TrimSpace(body)
	if s == "" {
		return 0, errors.New("пустое тело deploy.epoch — не окно")
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("deploy.epoch %q не читается как единое целое — не окно", s)
	}
	return n, nil
}

// DeployEpochRefreshScript — REFRESH живого штампа (TTL-перезабив): атомарный
// tmp+mv с проверкой непустоты (колесо 8 design P3-1: голая truncate-запись
// при обрыве оставляла пустое тело = «не окно» — fail-open). Один текст на
// Services()-путь и verified-dead билдер (ниже).
const DeployEpochRefreshScript = `date +%s > /opt/etc/kgate/deploy.epoch.tmp.$$ && mv -f /opt/etc/kgate/deploy.epoch.tmp.$$ /opt/etc/kgate/deploy.epoch && grep -q '[0-9]' /opt/etc/kgate/deploy.epoch || { rm -f /opt/etc/kgate/deploy.epoch.tmp.$$; echo "deploy epoch refresh FAILED"; exit 1; }`

// ---- манифест поколения + verified-dead стоп ----

// ReinstallSwapPairs — МАНИФЕСТ ПОКОЛЕНИЯ = 4 файла (бинари, ndm-скрипт,
// init-скрипт): live → имя в blue-aside. Конфиги (config.json/kgate.yaml) и
// серты СЮДА НЕ ВХОДЯТ осознанно (config не поколение, CA MustReuse).
// ЛЮБОЕ изменение состава поколения правит ОБЕ стороны (демон держит
// зеркало reinstallSwapPairs, парити-пин TestReinstallSwapManifestParityWithDeploy
// в pkg daemon; каскад A1 #3).
var ReinstallSwapPairs = [][2]string{
	{"/opt/sbin/kgate", "kgate"},
	{"/opt/sbin/sing-box", "sing-box"},
	{"/opt/etc/ndm-commands.sh", "ndm-commands.sh"},
	{"/opt/etc/init.d/S99kgate", "S99kgate"},
}

// StackStopVerifiedDeadScript — ЕДИНЫЙ билдер верифицированной остановки
// стека (полная семантика и полевые уроки — в шапке deploy/purge.go;
// consumers: purge/destroy/reinstall-пути CLI И исполнитель демона —
// построчная парити TestReinstallSurvivor_StopScriptParityWithDeploy):
// pidof-guard fail-closed, stop, killall-скоуп по путям установки, цикл
// доказания смерти, НЕТ set -e в copy-пути демона (см. пин), deploy.epoch
// не трогается, кроме явного refresh.
func StackStopVerifiedDeadScript(phaseMarker string, refreshDeployEpoch bool) string {
	head := `echo "` + phaseMarker + `"
set -e
`
	if refreshDeployEpoch {
		// атомарный tmp+mv refresh — тот же DeployEpochRefreshScript, что у
		// Services(); голая truncate-запись при обрыве оставляла пустое
		// тело = «не окно» (fail-open).
		head += DeployEpochRefreshScript + "\n"
	}
	return head + `command -v pidof >/dev/null 2>&1 || { echo "FAILED: pidof недоступен — смерть стека недоказуема (fail-closed)"; exit 1; }
/opt/etc/init.d/S99kgate stop >/dev/null 2>&1 || true
sleep 1
KGSCOPE='[s]ing-box|[k]gate serve|[x]ray'
KGPATHS='/opt/etc/kgate|/opt/etc/sing-box|/opt/sbin/kgate|/opt/sbin/sing-box'
for p in $(ps w | grep -E "$KGSCOPE" | grep -E "$KGPATHS" | grep -v -e "^ *$$ " -e "grep -E" | awk '{print $1}'); do
  kill -9 "$p" 2>/dev/null || true
done
rm -f /opt/var/run/kgate-singbox.pid /opt/var/run/kgate-xray.pid /opt/var/run/singbox.pid /opt/var/run/kgate.pid
kgate_alive() {
  for p in $(pidof kgate sing-box xray 2>/dev/null); do
    CL=$(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null) || continue
    case "$CL" in *sing-box*|*"kgate serve"*|*xray*) ;; *) continue ;; esac
    case "$CL" in */opt/etc/kgate*|*/opt/etc/sing-box*|*/opt/sbin/kgate*|*/opt/sbin/sing-box*) return 0 ;; esac
  done
  return 1
}
i=0
while [ $i -lt 10 ]; do
  kgate_alive || break
  for p in $(ps w | grep -E "$KGSCOPE" | grep -E "$KGPATHS" | grep -v -e "^ *$$ " -e "grep -E" | awk '{print $1}'); do kill -9 "$p" 2>/dev/null || true; done
  sleep 1
  i=$((i+1))
done
if kgate_alive; then
  echo "FAILED: пережили killall (живой движок kgate-скоупа): $(pidof kgate sing-box xray 2>/dev/null)"
  exit 1
fi
echo "stack stopped (verified dead)"`
}
