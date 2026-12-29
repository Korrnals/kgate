// certs_guard.go — ssh-проба «роутер доступен и несёт свой корень» для
// guard'а kgate certs (спека OSC §2 строка certs + TL §8.4; инцидент x509).
// Отдельный файл: зона certs-гварда К3 не пересекается со стадиями деплоя
// (osc_deploy/autogate — срез К2). Один ssh-раунд БЕЗ ретраев — guard должен
// отказывать быстро (—offline = осознанный обход, недоступный роутер не
// повод ждать readStateRetrying).

package deploy

import (
	"strings"

	"kgate/internal/policy"
)

// rtCAMarker — маркер пробы (канон маркер-строки — FetchLiveSingBoxConfig:
// вывод без опознанного маркера = «роутер не отвечает осмысленно»).
const caProbeMarkerPresent = "KGATE_CA=present"
const caProbeMarkerAbsent = "KGATE_CA=absent"

// ProbeRouterCA — есть ли у роутера свой /opt/etc/kgate/ca.crt. reachable
// =false на транспорте И на неопознанном выводе (fail-closed: PreFlight
// трактует как RefuseNoRouter — генерация вслепую не стартует).
func (r *Runner) ProbeRouterCA() (present, reachable bool) {
	out, err := r.ssh.run(`if [ -f /opt/etc/kgate/ca.crt ]; then echo ` + caProbeMarkerPresent + `; else echo ` + caProbeMarkerAbsent + `; fi`)
	if err != nil {
		return false, false
	}
	line := firstLine(policy.StripANSI(out))
	switch {
	case strings.Contains(line, caProbeMarkerPresent):
		return true, true
	case strings.Contains(line, caProbeMarkerAbsent):
		return false, true
	}
	return false, false
}
