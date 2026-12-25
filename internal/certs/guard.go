// guard.go — pre-flight команды kgate certs (спека OSC docs/spec-osc-v1.md
// §2 строка certs + TL §8.4): guard инцидента x509. Генерация при пустом
// локальном каталоге минтит НОВЫЙ корень; если у живого роутера есть СВОЙ
// /opt/etc/kgate/ca.crt (чужой для этого ноутбука), новый корень его бы
// отминтил (инцидент: клиентские серты перестают доверять демону / чужой
// корень затирается). Решения:
//
//	Proceed            — локальный корень уже есть (переиспользование,
//	                     Ensure создаст максимум недостающие пары, НОВОГО
//	                     корня не будет); или явный --offline (осознанный
//	                     обход); или роутер жив, но своего корня НЕ несёт
//	                     (чужому нечего отминчивать — чистая установка);
//	RefuseForeignRoot  — каталог пуст от корня + роутер ДОСТУПЕН и несёт
//	                     свой ca.crt → отказ «окружение без деплоя: …»;
//	RefuseNoRouter     — каталог пуст от корня + роутер недоступен/не
//	                     отвечает осмысленно → голый certs отказ, разрешён
//	                     только --offline.
//
// Guard-by-refusal: отката не нужно — CA откатом не восстанавливается,
// отказ стоит ДО любых записей (PreFlight делает только os.Stat каталога).
package certs

import (
	"os"
	"path/filepath"
)

// Guard — исход pre-flight'а certs.
type Guard int

const (
	Proceed           Guard = iota // генерация разрешена (переиспользование / --offline / чистая установка)
	RefuseForeignRoot              // пустой каталог + живой роутер несёт свой корень — отказ
	RefuseNoRouter                 // пустой каталог + роутер недоступен — только --offline
)

// RouterCAProbe — сеам «роутер доступен и несёт свой /opt/etc/kgate/ca.crt»:
// present = корень на роутере есть, reachable = роутер ответил осмысленно
// (неопознанный вывод = недоступен — fail-closed). Прод: ssh-проба
// deploy.ProbeRouterCA; тесты — замыкание.
type RouterCAProbe func() (present, reachable bool)

// PreFlight — решение «генерировать нельзя» ДО любых записей. dir — локальный
// каталог сертов (каталог api.ca); «пуст от корня» = нет пары ca.crt+ca.key —
// ТО ЖЕ определение корня, что у Ensure (Ensure с живым корнем только
// дозгенерирует server/client пары, новый корень не создаёт — значит
// «переиспользование» печатается честно).
func PreFlight(dir string, offline bool, probe RouterCAProbe) (Guard, string) {
	_, crtErr := os.Stat(filepath.Join(dir, "ca.crt"))
	_, keyErr := os.Stat(filepath.Join(dir, "ca.key"))
	if crtErr == nil && keyErr == nil {
		return Proceed, "локальный корень на месте — переиспользование (нового корня не будет)"
	}
	if offline {
		return Proceed, "--offline: осознанная генерация без опроса роутера (защита ослаблена владельцем)"
	}
	if probe == nil {
		return RefuseNoRouter, "локального корня нет, проба роутера не задана — голая генерация вне деплоя запрещена: выполни deploy или повтори осознанно с --offline"
	}
	present, reachable := probe()
	switch {
	case reachable && present:
		return RefuseForeignRoot, "окружение без деплоя: генерация отминтила бы чужой корень; выполни deploy или удали осознанно (скопируй роутерный /opt/etc/kgate/ca.crt в " + dir + " или удали оба)"
	case reachable && !present:
		return Proceed, "роутер жив, своего корня не несёт (чистая установка) — чужому нечего отминчивать"
	default:
		return RefuseNoRouter, "локального корня нет, роутер недоступен/не отвечает осмысленно — голая генерация вне деплоя запрещена: выполни deploy или повтори осознанно с --offline"
	}
}

// String — словарь исхода (логи/тесты).
func (g Guard) String() string {
	switch g {
	case Proceed:
		return "proceed"
	case RefuseForeignRoot:
		return "refuse-foreign-root"
	case RefuseNoRouter:
		return "refuse-no-router"
	}
	return "unknown"
}
