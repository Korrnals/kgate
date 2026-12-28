// Declarative static dns hosts (1.10.0): секция dns.hosts в kgate.yaml
// применяется стадией DNSHosts() ПОСЛЕ policies — полный структурный близнец
// policies-слоя: дельта в Go по живому running-config, исполнение только
// недостающих вербов, один save, детерминизм (сортировка ключей).
//
// Truth table 12.11 (живой роутер, KeeneticOS 4.x):
//   - BIND:   `ip host <fqdn> <ip>` — работает молча, запись появляется в
//     running-config top-level строкой `ip host <fqdn> <ip>`;
//   - UNBIND: `no ip host <fqdn>` — работает молча (форма со значением не нужна);
//   - running-config: строки top-level (без отступа) `ip host <fqdn> <ip4>`;
//     indented `host <mac> policy` внутри блока ip hotspot — ДРУГОЙ парсер
//     (policy.ParseHotspotBindings), не путать;
//   - вывод ndmc несёт ANSI \x1b[K и \r (PTY): парсить только после
//     policy.StripANSI.
package deploy

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// hostRecordRE выцепляет статические host-записи из running-config.
// Якорь ^ без отступа: только top-level строки; indented `host <mac> policy`
// внутри `ip hotspot` сюда не попадает по определению.
var hostRecordRE = regexp.MustCompile(`(?m)^ip host ([^ \t]+) ([0-9.]+)$`)

// parseHostRecords парсит running-config в map(fqdn → ip). Вызывается
// ТОЛЬКО на вычищенном (policy.StripANSI) тексте — ANSI-муусор ломает regex.
func parseHostRecords(runCfg string) map[string]string {
	out := map[string]string{}
	for _, m := range hostRecordRE.FindAllStringSubmatch(runCfg, -1) {
		out[m[1]] = m[2]
	}
	return out
}

// dnsVerb — один ndmc-верб дельты с человеческой подписью для консоли.
type dnsVerb struct {
	label string
	cmd   string
}

// DNSHostsPlan возвращает дельту: только недостающие/расходящиеся bind-вербы.
// fqdn есть, ip другой → re-bind той же формой (ndm перезапишет запись).
// Ключи обходятся по отсортированным fqdn — план детерминирован (одинаковый
// конфиг = одинаковый план, тестируемость и честный diff в логе). Уже
// сходящиеся записи вербов не порождают (no-op при повторном apply).
func DNSHostsPlan(runCfg string, want map[string]string) []dnsVerb {
	var plan []dnsVerb
	fqdns := make([]string, 0, len(want))
	for f := range want {
		fqdns = append(fqdns, f)
	}
	sort.Strings(fqdns)
	current := parseHostRecords(runCfg)
	for _, f := range fqdns {
		ip := want[f]
		if current[f] == ip {
			continue // уже сходится — ndmc-записи не будет
		}
		plan = append(plan, dnsVerb{
			label: fmt.Sprintf("dns-запись %s → %s", f, ip),
			cmd:   fmt.Sprintf("ip host %s %s", f, ip), // truth table 12.11
		})
	}
	return plan
}

// Барьеры билдеров unbind-скриптов — канонические обёртки model (каскад
// волна-3, дрейф-класс): fqdn — model.DNSFqdnOK (беллист доменной формы),
// токен — model.NdmVerbTokenOK (ndm/sh-чарсет). История: до волны-3 здесь
// жили байт-близнецы (локальные dnsFqdnRE/ndmVerbTokenOK) с дисциплиной
// «при расхождении чинить ОБА в одном коммите» — комментарий сохранён как
// история; теперь единственный источник — model, twin-тест
// TestTwinBarriers_ModelVsDeploy пинит совпадение вердиктов механически.
// Destroy-путь НЕ зовёт Config.Validate (model.Load не валидирует; полный
// Config.Validate — только serve-стадия, apply несёт секционные валидаторы
// DNS/Policies.Validate + bridge-host fail-loud) — барьер на билдере
// unbind-скрипта последняя линия против инъекции из декларации
// dns.hosts в root-sh (каскад волна-2 P2: fqdn с $/бэктиком/кавычкой в
// ДВОЙНЫХ кавычках верба = command substitution от root).

// dnsUpstreamVerbSafe — server upstream'а проходит ndm/sh-барьер. SNI/SPKI/
// format в no-верб НЕ рендерятся (model.RemoveVerb несёт только server и
// port-литерал) — барьер только на server; при расширении RemoveVerb новыми
// токенами барьер расширяется тем же коммитом.
func dnsUpstreamVerbSafe(up model.DNSUpstream) bool {
	return model.NdmVerbTokenOK(up.Server)
}

// dnsUnbindScript рендерит destroy-скрипт: снимает РОВНО декларированные
// записи (`no ip host <fqdn>` безопасен и на несуществующей записи),
// чтобы re-apply после destroy восстанавливал заявленное состояние с нуля.
// fqdn вне dnsFqdnRE — верб ПРОПУСКАЕТСЯ с громкой echo-строкой (не тихий
// skip: строка печатается в консоль step'ом; сами токены отвергнутого fqdn
// в скрипт не попадают ни в каком виде — ни вербом, ни диагностикой).
func dnsUnbindScript(hosts map[string]string) string {
	var b strings.Builder
	fqdns := make([]string, 0, len(hosts))
	for f := range hosts {
		fqdns = append(fqdns, f)
	}
	sort.Strings(fqdns)
	for i, f := range fqdns {
		if !model.DNSFqdnOK(f) {
			fmt.Fprintf(&b, "echo \"UNSAFE-SKIP dns-hosts: fqdn #%d вне беллиста доменной формы — верб снятия пропущен\"\n", i+1)
			continue
		}
		fmt.Fprintf(&b, "ndmc -c \"no ip host %s\"\n", f) // truth table 12.11: no-form без значения
	}
	b.WriteString("echo \"declarative dns hosts unbound\"\n")
	return b.String()
}

// dnsDeclared — есть ли хоть одна декларативная dns-запись.
func dnsDeclared(hosts map[string]string) bool {
	return len(hosts) > 0
}

// dnsUpstreamsUnbindScript рендерит destroy-скрипт снятия декларированных
// dns-апстримов (kgate-015): РОВНО декларированные записи, no-форма
// безопасна и на несуществующей (idempotent). Два семейства вербов: `no ip
// name-server <ip>` (udp) и `no dns-proxy tls/https upstream …` (dot/doh,
// truth table CLI 5.0 разд. 3.23.9–3.23.13). Health-добавления монитора тут
// не видны (они runtime-only, не декларация) — но без save переживают только
// до ребута; destroy снимает декларацию, остальное — перезагрузка/running-config.
// DNS-TUN (детур-режим): дополнительно снимается мост ndnproxy→dns-in
// (`no ip name-server <host>:<порт>`, host — LAN-адрес роутера; ndm не
// принимает loopback — см. model.DNSBridgeHost); per-upstream no-вербы
// остаются — вычищают легаси-хвосты конфига, жившего до перехода в детур.
// Барьеры (каскад волна-2 P2): destroy читает декларацию БЕЗ Config.Validate,
// поэтому (а) server вне ndm/sh-чарсета — верб пропускается ГРОМКО
// (`'` в одинарных кавычках верба рвал quoting до лишних команд от root —
// тот же класс, что bridgeHost в каскаде security P2); (б) пустой bridgeHost
// (DNSBridgeHost отказала) — мост-верб пропускается с громкой echo-строкой
// «мост НЕ снят декларационно»: мост с таким адресом kgate поставить не мог
// (DNSBridgeHost — тот же гейт, что при постановке), а осиротевший мост
// (испорченный в декларации ПОСЛЕ apply) подстраховывает структурный свип
// destroy-стадии (scanBridgeHosts по running-config, независимо от
// декларации).
func dnsUpstreamsUnbindScript(ups []model.DNSUpstream, bridgeHost string) string {
	var b strings.Builder
	if model.DetourModeOf(ups) {
		if bridgeHost != "" {
			fmt.Fprintf(&b, "ndmc -c '%s'\n", model.DNSInboundRemoveVerb(bridgeHost))
		} else {
			b.WriteString("echo \"UNSAFE-SKIP dns-bridge: мост НЕ снят декларационно — host декларации невалиден\"\n")
		}
	}
	// дедуп волна-Е (поле 28.12): purge строит множество как декларация ∪
	// применённый роутерный yaml ∪ Resolved (mergePurgeDeclSources) — один и
	// тот же dot/doh-сервер из двух источников давал ДВОЙНОЙ no-верб: второй
	// исполнялся по уже снятому объекту и шумел «Dns::Secure::ManagerDoh
	// error[22610920]: no such DNS-over-HTTPS server: …» (идемпотентность
	// верба не нарушена — финал чист, крик лишний). Ключ — рендеренный
	// RemoveVerb: идентичный верб = идентичный ndm-объект; разные порты/URL
	// (dot :853 vs :9999, doh-URL'ы) остаются разными ключами. UNSAFE-SKIP
	// эхо — по (proto|server), индекс #N — первое вхождение.
	seen := map[string]bool{}
	for i, up := range ups {
		if !dnsUpstreamVerbSafe(up) {
			k := "unsafe:" + up.Proto + "|" + up.Server
			if seen[k] {
				continue
			}
			seen[k] = true
			fmt.Fprintf(&b, "echo \"UNSAFE-SKIP dns-upstreams: апстрим #%d вне ndm-барьера токенов — верб снятия пропущен\"\n", i+1)
			continue
		}
		v := up.RemoveVerb()
		if seen[v] {
			continue
		}
		seen[v] = true
		fmt.Fprintf(&b, "ndmc -c '%s'\n", v)
	}
	b.WriteString("echo \"declarative dns upstreams unbound\"\n")
	return b.String()
}

// readStateRetrying — ретрай-ядро чтения show-состояния: до 3 попыток с
// бэкоффом 2s/4s; пустой (после StripANSI) вывод или ошибка ssh = провал
// попытки. После тяжёлых стадий (ndm-commands.sh = сотни ndmc-вызовов)
// роутер может кратко отдавать ПУСТОЙ вывод с nil-ошибкой ssh (полевой
// кейс 2026-11-12). Повтор идемпотентен, пауза даёт ndm выдохнуть.
func readStateRetrying(fetch func(string) (string, error), cmd string) (string, bool) {
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 2 * time.Second)
		}
		out, err := fetch(cmd)
		if err != nil || strings.TrimSpace(policy.StripANSI(out)) == "" {
			continue
		}
		return out, true
	}
	return "", false
}

// readState — чтение show-состояния через pty (усечённый non-tty вывод ndmc
// ломает парсинг) с ретраем и бэкоффом. Общий хелпер стадий Policies/DNSHosts.
func (r *Runner) readState(cmd string) (string, bool) {
	return readStateRetrying(r.ssh.ptyRun, cmd)
}

// ---- контент-гвард show-чтений (каскад волна-6/7 P2 + аддендум W6-sec) ----
// Полевой кейс волны-5 (окна деградации ndm-core 20.12 17:05–17:45): ndmc по
// ЛЮБОМУ каналу отдаёт ~196-байтный текст ошибки «unable to connect …
// (N retries)» с нулевой transport-ошибкой — старый readState принимал его
// как валидный образец, и греп-счётчики на тексте ошибки давали 0 →
// ложный зелёный cleanliness-гейт при живом осиротевшем мосте. Гвард
// поднят на уровень readState (аддендум W6-sec), а не внутрь
// cleanlinessGateScript: ОБА потребителя — гейт И структурный свип —
// наследуют валидацию. Нечитаемое/невалидное = провал попытки (тот же
// ретрай 2s/4s, что у транспорта) → громкая строка потребителя.
// Микро-раунд-7 (P2 + аддендум W8-quality): форма приемки — ПЕР-КОМАНДНАЯ
// (полевой зонд 20.12 18:06 UTC, здоровое окно): show ip route рендерится
// ТАБЛИЦЕЙ (bare-IP строки, шапка «Destination Gateway Interface», 11 строк
// данных, НОЛЬ ndm-секций) — общий конфиг-порог отвергал ЗДОРОВЫЙ рендер
// (destroy на здоровом роутере = 3 попытки бэкоффа + громкий красный всегда,
// класс «cry-wolf»); show running-config остаётся ndm-секционной конфиг-формой
// (поле: 20153Б/694 строк, секции ip/interface/system на месте). Декларативные
// стадии DNSHosts/DNSUpstreams мигрированы на readStateValidated тем же
// раундом (в окне клина голый readState принимал клин-текст → план на пустом
// парсе = полный дельта-apply с «зелёным» ack — см. ndmcAckWedgeFailed).
// Остаточные bare-чтения ndmc show: policies.go readPolicyState (split-сепараторы
// fail-closed), policies.go baseline-пост (poisoned-baseline — кандидат
// следующего состава, см. комментарий на сайте), /32-свип (shell-шаг с ndmc
// внутри; deploy.go cat-файловые чтения — другой класс, маркерная форма).
const (
	// ndmcRCMarker — маркер-строка, прикладываемая к выводу ТОЙ ЖЕ
	// ssh-инвокацией (`; echo "NDMC_RC=$?"`): exit-код ndmc едет в образце.
	// Канон маркер-строки — FetchLiveSingBoxConfig (маркер состояния в
	// выводе; вывод без маркера = сбой транспорта). Регистр верхний —
	// не путается с пин-грепом «ndmc» по рендеру гейта.
	ndmcRCMarker = "NDMC_RC="
	// ndmcGuardErrorSig — registry-набор сигнатур текста ошибки ndmc
	// (полевой кейс волны-5):Defense-in-depth против лживого/нормализующего
	// посредника, маскирующего rc.
	ndmcGuardErrorSig = `unable to connect|retries`
	// ndmSectionSig — признак настоящего ndm show-вывода конфиг-формы:
	// top-level строка ndm-секции (`ip route`, `ip name-server`, `system …`,
	// `interface …`). Микро-раунд-7: применяется ТОЛЬКО к show running-config
	// (и прочим конфиг-формам) — show ip route табличный, см. ndmRouteRowSig.
	ndmSectionSig = `^(ip |name-server |system |interface |nat |access-list |url-filter |components |opkg )`
	// ndmRouteRowSig — признак табличного рендера show ip route (полевой
	// зонд микро-раунда-7): строка данных начинается с dotted-quad
	// назначения с опциональным префиксом («0.0.0.0/0», «198.51.100.1/32»),
	// за ним пробел; шапка («===…», «Destination Gateway …») строк не даёт.
	ndmRouteRowSig = `^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]+)?[[:space:]]`
	// ndmMinConfigLines — минимальный порог строк здорового running-config
	// (полевой замер волны-5: 19406 байт / 692 строк; текст ошибки ~196
	// байт / 2-3 строки). Форма порога: «≥100 строк ИЛИ ≥1 ndm-секция» —
	// OR-форма защищает легитимные мини-конфиги от ложного отказа
	// (безмостовой one-liner тест-фикстуры, минималистичная прошивка),
	// текст ошибки валит ОБЕ ноги. Остаточный риск: клип здорового конфига
	// до секционной строки гвард не ловит (клип = транспортная аномалия,
	// канон ptyRun + поле-проба волны-5: A/B байт-идентичны).
	ndmMinConfigLines = 100
)

// ndmShowShape — форма приемки образца по команде (per-command acceptance,
// микро-раунд-7 P2): здоровые рендеры РАЗНЫХ show-команд имеют разные формы,
// общий конфиг-гвард на табличном show ip route был ложным красным.
type ndmShowShape int

const (
	ndmShapeConfig     ndmShowShape = iota // running-config: ndm-секции/порог
	ndmShapeRouteTable                     // show ip route: таблица bare-IP строк
)

// ndmShapeForCmd — registry команд → форма. Незнакомая команда = конфиг-форма
// (консервативное значение по умолчанию: порог OR-форма пропускает
// секционированные рендеры и мини-конфиги).
func ndmShapeForCmd(cmd string) ndmShowShape {
	if strings.Contains(cmd, "show ip route") {
		return ndmShapeRouteTable
	}
	return ndmShapeConfig
}

var (
	ndmcGuardErrRE = regexp.MustCompile(ndmcGuardErrorSig)
	ndmSectionRE   = regexp.MustCompile(ndmSectionSig)
	ndmRouteRowRE  = regexp.MustCompile(ndmRouteRowSig)
	ndmcRCLineRE   = regexp.MustCompile(`^NDMC_RC=[0-9]+$`)
)

// ndmcGuardErrorHit — ЕДИНАЯ нога сигнатуры ошибки ndmc над registry
// (ndmcGuardErrorSig): регистронезависимая (ToLower). Микро-раунд-8 W10-sec:
// прежде ack-нога (ndmcAckWedgeFailed) лоуэркейсила, а валидатор show-чтений
// матчил в сыром регистре — «единый registry» неедин: клин-текст «Unable to
// connect…» отклонялся ack-ногой, но проходил гвард show-чтений.
func ndmcGuardErrorHit(out string) bool {
	return ndmcGuardErrRE.MatchString(strings.ToLower(out))
}

// validNDMShowSample — per-command контент-гвард show-образца (ВХОД уже
// StripANSI). Валиден = (а) есть хвостовая маркер-строка NDMC_RC=<цифры>
// (последняя побеждает — echo прикладывается последним, спуфинг из тела
// отстаёт), (б) rc == 0, (в) нет сигнатуры ошибки ndmc (ndmcGuardErrorHit —
// единый с ack-ногой случай), (г) пороговая нога по форме команды (конфиг:
// ≥ndmMinConfigLines содержательных строк ИЛИ ≥1 ndm-секция; таблица
// маршрутов: ≥1 bare-IP строка данных — здоровый рендер полевого зонда =
// 11 строк, клин-текст = 0). Прежняя обёртка validNDMSample(s) с
// захардкоженной ndmShapeConfig снесена (микро-раунд-8 W10-design: единственный
// прод-потребитель гварда — readStateValidatedRetrying → validNDMShowSample;
// обёртку звали только тесты — два входа в гвард = будущий вызов обёртки для
// show ip route это cry-wolf класс) — матрица тестов пиннит консервативный
// дефолт registry явным ndmShapeConfig через РЕАЛЬНУЮ функцию.
func validNDMShowSample(stripped string, shape ndmShowShape) bool {
	lines := strings.Split(stripped, "\n")
	rc := ""
	content := 0
	sections := 0
	rows := 0
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if ndmcRCLineRE.MatchString(t) {
			rc = strings.TrimPrefix(t, ndmcRCMarker) // последняя маркер-строка
			continue
		}
		content++
		if ndmSectionRE.MatchString(t) {
			sections++
		}
		if shape == ndmShapeRouteTable && ndmRouteRowRE.MatchString(t) {
			rows++
		}
	}
	if rc == "" {
		return false // маркера нет — образец недоверенный (чей-то текст без rc)
	}
	if rc != "0" {
		return false // show отклонён ndm — текст ошибки образцом не служит
	}
	if ndmcGuardErrorHit(stripped) {
		return false // сигнатура ошибки при лживом rc=0 (нормализующий посредник)
	}
	if shape == ndmShapeRouteTable {
		return rows >= 1 // здоровая таблица всегда несёт ≥1 маршрут (default)
	}
	return content >= ndmMinConfigLines || sections >= 1
}

// readStateValidatedRetrying — readStateRetrying с контент-гвардом: команда
// дополняется `; echo "NDMC_RC=$?"` (exit-код ndmc прикладывается той же
// инвокацией), пустой вывод, ошибка ssh ИЛИ невалидный по гварду образец =
// провал попытки (тот же ретрай 2s/4s — итого 3 попытки, бэкофф 2s/4s).
// Форма приемки выбирается по команде (ndmShapeForCmd). Возвращает сырой
// вывод (гвард валидировал StripANSI-форму; вызывающий стрипает сам —
// канон вызова).
func readStateValidatedRetrying(fetch func(string) (string, error), cmd string) (string, bool) {
	marked := cmd + `; echo "` + ndmcRCMarker + `$?"`
	shape := ndmShapeForCmd(cmd)
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 2 * time.Second)
		}
		out, err := fetch(marked)
		if err != nil || !validNDMShowSample(policy.StripANSI(out), shape) {
			continue
		}
		return out, true
	}
	return "", false
}

// readStateValidated — чтение show-состояния с контент-гвардом (см. блок
// выше): текст ошибки ndmc, образец без маркера и «конфиг» без секций
// громко валят стадию, а не грепаются до нуля.
func (r *Runner) readStateValidated(cmd string) (string, bool) {
	return readStateValidatedRetrying(r.ssh.ptyRun, cmd)
}

// DNSHosts — декларативная стадия: считает дельту по живому running-config и
// исполняет ТОЛЬКО недостающие bind-вербы, затем один save (если было что
// писать). Вызывается сразу после Policies().
func (r *Runner) DNSHosts() {
	fmt.Println("→ deploy: static dns hosts (declarative)")
	if err := r.c.DNS.Validate(); err != nil {
		r.fatal("конфиг dns: " + err.Error())
	}
	if !dnsDeclared(r.c.DNS.Hosts) {
		fmt.Printf("  %s секция dns.hosts пуста — статические dns-записи не декларированы\n", r.mark(true))
		return
	}
	if r.dry {
		fmt.Printf("  %s dns.hosts (dry-run: %d записей декларировано — план не считается, роутер не трогается)\n",
			r.mark(true), len(r.c.DNS.Hosts))
		return
	}
	out, ok := r.readStateValidated(`ndmc -c "show running-config"`)
	if !ok {
		r.failures++
		fmt.Printf("  %s чтение живого состояния (show running-config) не удалось за 3 попытки (2 ретрая, бэкофф 2s/4s; контент-гвард: маркер NDMC_RC, rc=0, сигнатура ошибки, конфиг-форма) — план на нечитаемом состоянии запрещён (полный дельта-apply на клине = ложный зелёный), транспорт или ndmc перегружены\n", r.mark(false))
		return
	}
	plan := DNSHostsPlan(policy.StripANSI(out), r.c.DNS.Hosts)
	if len(plan) == 0 {
		fmt.Printf("  %s состояние сходится — ndmc-записей не было (no-op, flash не тронут)\n", r.mark(true))
		return
	}
	applied := 0
	for _, v := range plan {
		vo, err := r.ssh.run(`ndmc -c '` + v.cmd + `'`)
		if err != nil || ndmcVerbFailed(vo) {
			r.failures++
			fmt.Printf("  %s %s: верб отклонён ndm (rc/verbal): %v %q\n", r.mark(false), v.label, err, strings.TrimSpace(vo))
			continue
		}
		applied++
		fmt.Printf("  %s %s\n", r.mark(true), v.label)
	}
	if applied == 0 {
		return // все вербы провалились — save бессмысленен
	}
	if so, err := r.ssh.run(`ndmc -c "system configuration save"`); err != nil || ndmcSaveFailed(so) {
		r.failures++
		fmt.Printf("  %s system configuration save — dns-записи НЕ зафиксированы (воскреснут при ребуте)\n", r.mark(false))
	}
}
