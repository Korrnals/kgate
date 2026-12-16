// Транспортный seam route-engine (kgate-017). Engine не вызывает ip-вербы:
// живое состояние читается через interface routeTransport, мутации исполняет
// транспорт. Две реализации:
//
//	netlinkTransport — прод-путь по умолчанию: github.com/vishvananda/netlink
//	напрямую (pure Go, CGO_ENABLED=0). Повод — поле 16.12 (Ultra): Entware
//	busybox ip НЕ поддерживает table-семантику (`rule add … lookup 5401` →
//	invalid argument '5401' to 'table ID'; iproute2 в фиде нет) — sh-путь
//	оставлял бинарь-зависимость, которую поле не закрывает.
//	shTransport — легаси-путь sh-вербов /opt/sbin/ip: лаба с mock-ip
//	(KGATE_DAEMON_TRANSPORT=sh + KGATE_DAEMON_IP_BIN).
//
// Валюта свёрки — канонические строки: desired-правило рендерится в tail()
// (routes.go), живое правило приводится к той же канонической форме
// (canonicalRuleTail / canonRouteShow), идентичность = fam|pref|tail.
// Семантика идемпотентности прежнего applyPlan (kgate-008) сохранена 1:1:
// повторный apply того же desired = 0 операций.
package daemon

// Канонические сигнатуры содержимого таблиц kgate: и sh-, и netlink-транспорт
// канонизируют содержимое таблицы к этим строкам (первый default-маршрут).
const (
	tunSignature   = "default dev " + tunIface
	blockSignature = "unreachable default"
)

// liveSnapshot — живое состояние route-слоя на один проход свёрки: правила
// обоих семейств в канонической форме + канонические сигнатуры owned-таблиц.
type liveSnapshot struct {
	rules  []liveRule
	tables map[string]string // tableKey(fam, table) → сигнатура; ""/нет ключа = пусто
}

// tableKey — единая форма ключа таблицы в снапшоте (transport-независимая).
func tableKey(fam routeFamily, table string) string {
	return fam.flag() + "|" + table
}

// routeOpKind — род мутирующей операции.
type routeOpKind int

const (
	opTableReplace routeOpKind = iota // replace default dev utkg | unreachable default
	opTableFlush                      // flush таблицы (unused-owned sweep, rollback)
	opRuleAdd                         // rule add pref N tail
	opRuleDel                         // rule del pref N tail (идентичность дословно)
)

// routeOp — мутирующая операция плана; заполняется по роду. payload —
// структурная идентичность живого правила для del (netlink: *netlink.Rule —
// чужое правило удаляется точной структурой, эквивалент дословного повтора
// хвоста; nil — del строится из канонического хвоста).
type routeOp struct {
	kind    routeOpKind
	rule    routeRule  // opRuleAdd
	live    liveRule   // opRuleDel
	table   tableRoute // opTableReplace / opTableFlush
	payload any        // opRuleDel
}

// routeTransport — транспортный seam route-engine. Контракты:
//   - ReadLive ошибается ГРОМКО: неверное живое состояние не компенсируется
//     ремонтными вербами вслепую (состояние не доверяется), проход повторится
//     на следующем тике супервизора;
//   - Apply исполняет мутации ДО КОНЦА (отказ одной операции не глушит
//     остальные — дисциплина KGATE_FAIL-батча kgate-008), возвращает
//     (число исполненных операций, был ли отказ);
//   - Interface lookup (utkg, бридж-фолбэк) — на транспорте; ретрай появления
//     tun — цикл пересборки engine (тик супервизора, ≤5 с контракт).
type routeTransport interface {
	// ReadLive — снапшот: правила обоих семейств + сигнатуры owned-таблиц.
	ReadLive() (liveSnapshot, error)
	// Apply — мутации плана: (исполнено, был ли отказ).
	Apply(ops []routeOp, logger func(string)) (int, bool)
	// TunPresent — существует ли tun-интерфейс utkg (деградация без data-path).
	TunPresent() bool
	// Subnets — живые подсети интерфейса: v4 CIDR + v6 GUA/ULA CIDR
	// (единый источник подсетей с прежним readIfaceSubnets, мультиадресность
	// сохраняется, link-local/loopback отсеиваются).
	Subnets(iface string) (v4, v6 []string, err error)
	// TableNonEmpty — непуста ли таблица (ispBackup6OK: подтверждение v6-ноги
	// в ndm-таблице 16387 для kill_switch=backup).
	TableNonEmpty(fam routeFamily, table string) bool
}
