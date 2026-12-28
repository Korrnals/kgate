package daemon

// security_chains — скрипты supervisor-цепочек KILLSWITCH4/6 (kgate-009/014,
// ADR-0002 п.6b/8/3): DoS-гард FORWARD для tun-сегментов (класс CWE-400 —
// неограниченное потребление ресурсов на 1 ГБ ОЗУ), fail-fast v6-блок (п.3)
// и kill-направление слоя (b) — REJECT WAN-egress (kgate-014).
//
// Слой (a) двуслойного kill-switch — ядерный (route-engine kgate-008: смерть
// tun → purge маршрутов utkg → lookup 7900 пуст → 8000 unreachable).
// Слой (b) закрывает окно route-drift: дрейф ndm снёс правила 7850/7900/8000
// → трафик tun-сегментов падает в main → уходит на физический WAN с домашним
// IP. Внутри KILLSWITCH4/6: ACCEPT -o utkg (живой туннель — легитимный путь),
// следом REJECT -o WAN — без исключений, КРОМЕ ndm-fwmark: устройства,
// привязанные ndm к NO-VPN (per-device), несут марку ndm-политики (ip rule
// prio 100–105) и маршрутизируются мимо tun — их REJECT'ить нельзя, иначе
// сегментный kill-switch зачёркивает per-device политику. Значения марок
// статически неизвестны — их приносит discovery живого состояния на тик
// (routes.go: discoverNdmMarks / discoverWanIface); без найденных марок
// исключение пустое + WARN (fail-closed: значения не выдумываются;
// верификация реальных марок на роутере и наличия mark/connlimit-модулей
// в Entware-iptables — пробы M1, kgate-011/014). Цепочки по source-subnet
// иммунны к route-drift ndm (п.6b); позиция 1 сверяется фактом КАЖДЫЙ тик
// и чинится при расхождении (гейт G2 в форме волна-Е E1: не unconditional
// apply, а killProbeScript-сверка + ремонт при дрейфе — steady-тик
// read-only, внешний снос озвучен пере-apply того же тика; поле 28.12
// «снос без единой строки в логе»).
//
// kill-направление слоя (b) действует ТОЛЬКО при kill_switch=strict (каскад
// P1): backup — это осознанный ISP-fallback (ADR-0002 п.6: правило 8000 →
// ndm-таблица 16387; утечка домашнего IP документируется) — слой (b) с
// REJECT'ом WAN-egress зачеркнул бы смысл backup, поэтому в backup ставятся
// только DoS-лимиты и ACCEPT живого туннеля.
//
// INPUT-accept tun data-path (поле 16.12, M1): sing-box tun inbound
// stack=mixed (TCP=system-стек) релеит клиентский TCP через ЛОКАЛЬНЫЙ
// слушатель на адресе tun-интерфейса (10.54.1.1:<эфемерный>; в туне видны
// пакеты 10.54.1.2.x → 10.54.1.1.<порт> — NAT system-стека). INPUT policy
// DROP Keenetic без accept для -i utkg ронял SYN к слушателю → SYN-ACK не
// рождался → клиентский TCP висел с таймаутом при живом UDP (gvisor-нога
// слушателя INPUT не требует). Верб без порта — слушатель эфемерный;
// перезакладка каждый тик (гейт G2) — flush INPUT со стороны ndm
// восстанавливается сам. Поле-верификация 16.12: TCP 9.9.9.9 через tun
// 404 за 0.3s (connect 1.7ms) после верба, 8–10s тишина до; INPUT-accept
// пережил kill -9 движка (iptables персистентен — снятие в
// killswitchRemoveScript + ghost-детект downgrade-пути, routes.go).
//
// Дисциплина 2>/dev/null + маркеры отказа (ADR-0002 п.8, каскад P1): глушатся
// ТОЛЬКО идемпотентные пробы (-N создание существующей цепочки, -D/-C снятие
// отсутствующего правила); мутирующие вербы (-F/-A/-I) — громкие ДВАЖДЫ: sh-код
// возврата (ERR-префикс при exec-сбое) и маркер `|| echo KGATE_FAIL:<i>` на
// каждый мутирующий верб — iptables-отказ (модуль отсутствует, кривой верб)
// не валит sh-скрипт (без set -e) и раньше молчал, теперь вызывающий
// (tunApply) ловит подстроку KGATE_FAIL: и логирует log-once.
// nf_conntrack.max скриптом НЕ применяется — sysctl на ядре 4.9-ndm может не
// примениться, честный вербальный статус в echo (ручной шаг пробы M1, kgate-011).

import (
	"sort"
	"strconv"
	"strings"

	"kgate/internal/model"
)

// Лимиты DoS-гарда (ADR-0002 п.8). icmp-limits ключуются на echo-request —
// NDP (icmp6 133–136) link-local и не форвардится, лимит его не задевает
// по построению.
const (
	ksIcmpRate  = "30/second" // flood-вектор echo-request per-srcip
	ksIcmpBurst = "10"
	ksConnRate  = "120/minute" // новых конн на источник (hashlimit)
	ksConnBurst = "40"
	ksConnCap   = "256" // одновременных TCP-конн на источник (connlimit)
	ksConnMask  = "32"  // per-srcip v4
	ksConnMask6 = "128" // per-srcip v6 (каскад P2: маска 32 на v6-адресе срезала адрес до /32 — весь сегмент считался одним источником)
	ksChain4    = "KILLSWITCH4"
	ksChain6    = "KILLSWITCH6"
	// Тело INPUT-accept tun data-path (поле 16.12, M1): без порта — слушатель
	// system-стека эфемерный; тот же spec служит признаком призрака в
	// листинге INPUT downgrade-пути (routes.go downgradeKillChains).
	ksInputAccept = "-i " + tunIfaceName + " -j ACCEPT"
	ksRejectICMP  = "icmp-admin-prohibited"
	ksRejectICMP6 = "icmp6-adm-prohibited" // fail-fast v6 (ADR-0002 п.3)
	// kill-направление слоя (b) (kgate-014): REJECT-with v4 — host-prohibited;
	// лимиты п.8 остаются на admin-prohibited/tcp-reset из 009.
	ksRejectHost4 = "icmp-host-prohibited"
)

// scriptEmitter — сборка iptables-скрипта с маркерами отказа (каскад P1).
// mut() вешает на мутирующий верб `|| echo "KGATE_FAIL:<i>"` — отказ верба
// не глушится и не остаётся незамеченным: sh-скрипт доезжает до конца
// (без set -e), а вызывающий ищет подстроку KGATE_FAIL: в выводе.
// probe()/raw() — строки без маркера (идемпотентные пробы с 2>/dev/null,
// комментарии, echo-статус).
type scriptEmitter struct {
	b strings.Builder
	i int
}

func (e *scriptEmitter) String() string { return e.b.String() }

func (e *scriptEmitter) raw(line string) { e.b.WriteString(line + "\n") }

// probe — идемпотентная проба (2>/dev/null внутри line — дисциплина ADR-0002 п.8).
func (e *scriptEmitter) probe(line string) { e.raw(line) }

// mut — мутирующий верб с маркером отказа KGATE_FAIL:<i>.
func (e *scriptEmitter) mut(verb string) {
	e.b.WriteString(verb + ` || echo "KGATE_FAIL:` + strconv.Itoa(e.i) + `"` + "\n")
	e.i++
}

// ksKill — kill-вход слоя (b): результат discovery живого состояния на тик
// (tun_apply.killInput → routes.go discover*). Wan — физический WAN-интерфейс
// (main default route), "" = не опознан; Marks — ndm-fwmark значения
// (ip rule prio 100–105), пусто = исключения нет (WARN у вызывающего);
// Strict — kill_switch=strict (слоя (b) REJECT'ит WAN-egress); false =
// backup — ISP-fallback, слой (b) не блокирует (ADR-0002 п.6, каскад P1).
type ksKill struct {
	Wan    string
	Marks  []string
	Strict bool
}

// wanOK — можно ли строить aim-верб REJECT на WAN: интерфейс опознан, не tun
// (REJECT на utkg запрещён по построению) и валидный linux-токен (данные из
// вывода ip — defense-in-depth перед sh-вербом).
func (k ksKill) wanOK() bool {
	return k.Wan != "" && k.Wan != tunIfaceName && ifaceTokenOK(k.Wan)
}

// markExclusion — фрагмент исключения ndm-fwmark: каждое значение своим
// negated `-m mark ! --mark X` (повтор -m mark в одном правиле валиден —
// multi-match; пакет REJECT'ится только если не совпала НИ одна марка —
// точное зеркало ip-rule селекторов 100–105). Пустой набор — пустой фрагмент
// (fail-closed контракт kgate-014). Валидация повторно здесь: данные внешние,
// в sh-верб проходит только консервативный токен; сортировка — детерминизм
// скрипта независимо от порядка discovery.
func markExclusion(marks []string) string {
	sorted := append([]string(nil), marks...)
	sort.Strings(sorted)
	var b strings.Builder
	for _, m := range sorted {
		if !markTokenOK(m) {
			continue
		}
		b.WriteString(" -m mark ! --mark " + m)
	}
	return b.String()
}

// killSection — kill-направление слоя (b): на каждый tun-сегмент и КАЖДУЮ его
// подсеть (каскад P2: подсети слайсами — мультиадресность/PD) —
// ACCEPT -o utkg (живой туннель — легитимный путь) и СЛЕДОМ REJECT -o WAN
// (окно route-drift; fail-fast REJECT, не тихий дроп). REJECT-ветка только
// при strict И опознанном WAN (backup = ISP-fallback, слой (b) не блокирует;
// Wan не опознан/равен tun/не-токен — REJECT-ветка не генерится, aim-верб
// строить нельзя), ACCEPT-ветка остаётся. cidrs решает сегмент-фильтр:
// v4 — все подсети сегмента; v6 — только tunnel-сегменты с префиксами
// (block-сегменты уже убиты fail-fast -i REJECT в голове цепочки — до
// kill-секции не доезжают).
func killSection(e *scriptEmitter, segs []tunSegmentInput, kill ksKill, bin, chain, rejectWith string, cidrs func(tunSegmentInput) []string) {
	for _, seg := range sortSegments(segs) {
		for _, c := range cidrs(seg) {
			e.raw("# kill (b): " + seg.Name + " " + c)
			e.mut(bin + " -t filter -A " + chain + " -s " + c + " -o " + tunIfaceName + " -j ACCEPT")
			if kill.Strict && kill.wanOK() {
				e.mut(bin + " -t filter -A " + chain + " -s " + c + " -o " + kill.Wan +
					markExclusion(kill.Marks) + " -j REJECT --reject-with " + rejectWith)
			}
		}
	}
}

// killswitchScript4 — v4-гард: clamp-mss-to-pmtu на tun-интерфейсе (оба
// направления форварда) + per-segment лимиты (icmp per-srcip, hashlimit новых
// конн per-srcip mask 32, connlimit mask 32) + kill-секция слоя (b) перед
// -D+-I FORWARD: clamp обязан увидеть SYN до терминального ACCEPT (иначе
// MTU-чёрная дыра), лимиты сохраняют DoS-гард и на utkg-путе. Позиция:
// -D+-I FORWARD 1 — ПЕРЕД ndm-цепочками, детерминированно (паттерн SBREDIRECT).
func killswitchScript4(segs []tunSegmentInput, kill ksKill, hashlimit bool) string {
	var e scriptEmitter
	e.raw(`# KILLSWITCH4 (ADR-0002 п.6b/8): supervisor-гард FORWARD для tun-сегментов:
# DoS-лимиты (п.8) + kill-направление слоя (b) — REJECT WAN-egress при route-drift.`)
	e.probe("/opt/sbin/iptables -t filter -N " + ksChain4 + " 2>/dev/null")
	e.mut("/opt/sbin/iptables -t filter -F " + ksChain4)
	// clamp-mss-to-pmtu на tun-интерфейсе, оба направления форварда (стоит
	// ДО терминального kill-ACCEPT — иначе SYN минует clamp, MTU-чёрная дыра)
	e.mut("/opt/sbin/iptables -t filter -A " + ksChain4 + " -o " + tunIfaceName + " -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu")
	e.mut("/opt/sbin/iptables -t filter -A " + ksChain4 + " -i " + tunIfaceName + " -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu")
	for _, seg := range sortSegments(segs) {
		for _, c := range seg.CIDR4s {
			e.raw("# " + seg.Name + " " + c)
			if hashlimit {
				e.mut("/opt/sbin/iptables -t filter -A " + ksChain4 + " -s " + c +
					" -p icmp --icmp-type echo-request -m hashlimit --hashlimit-above " + ksIcmpRate +
					" --hashlimit-burst " + ksIcmpBurst +
					" --hashlimit-mode srcip --hashlimit-name kgate_ks4_icmp -j REJECT --reject-with " + ksRejectICMP)
				e.mut("/opt/sbin/iptables -t filter -A " + ksChain4 + " -s " + c +
					" -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-above " + ksConnRate +
					" --hashlimit-burst " + ksConnBurst +
					" --hashlimit-mode srcip --hashlimit-srcip-mask " + ksConnMask +
					" --hashlimit-name kgate_ks4_tcp -j REJECT --reject-with tcp-reset")
			} else {
				// xt_hashlimit недоступен (capability-проба, поле 16.12): честная
				// деградация — rate-лимиты пропущены, DoS-гард несёт connlimit.
				e.raw("# rate-limits skipped: xt_hashlimit unavailable (capability probe)")
			}
			e.mut("/opt/sbin/iptables -t filter -A " + ksChain4 + " -s " + c +
				" -p tcp -m connlimit --connlimit-above " + ksConnCap +
				" --connlimit-mask " + ksConnMask + " -j REJECT --reject-with tcp-reset")
		}
	}
	killSection(&e, segs, kill, "/opt/sbin/iptables", ksChain4, ksRejectHost4,
		func(s tunSegmentInput) []string { return s.CIDR4s })
	e.probe("/opt/sbin/iptables -t filter -D FORWARD -j " + ksChain4 + " 2>/dev/null")
	e.mut("/opt/sbin/iptables -t filter -I FORWARD 1 -j " + ksChain4)
	// INPUT-accept tun data-path (поле 16.12, M1 — см. шапку файла): локальный
	// слушатель system-стека на адресе tun-интерфейса обязан получать SYN;
	// та же -D+-I дисциплина позиции 1, что и у FORWARD-jump выше
	e.probe("/opt/sbin/iptables -t filter -D INPUT " + ksInputAccept + " 2>/dev/null")
	e.mut("/opt/sbin/iptables -t filter -I INPUT 1 " + ksInputAccept)
	e.raw(`echo "killswitch4-applied kill-wan=` + kill.echo() + ` ndm-marks=` + strconv.Itoa(len(kill.Marks)) +
		` nf_conntrack.max=not-applied(M1-manual,ADR-0002.8)"`)
	return e.String()
}

// killswitchScript6 — v6-гард: fail-fast REJECT v6-форварда block-сегментов
// (ADR-0002 п.3: REJECT, не тихий дроп; эволюция SBREDIR6-паттерна — сам
// SBREDIR6 DNS-блок сохраняется без изменений) + per-segment лимиты по
// source-subnet (mask 128 — per-srcip честный на v6, каскад P2) + kill-секция
// слоя (b) после clamp-mss (перед -D+-I FORWARD). Ключ block-правила — входной
// мост сегмента: правило префикс-независимо (PD-ротация безопасна) и накрывает
// link-local тоже.
func killswitchScript6(segs []tunSegmentInput, kill ksKill) string {
	var e scriptEmitter
	e.raw(`# KILLSWITCH6 (ADR-0002 п.6b/8/3): v6-гард FORWARD — fail-fast REJECT
# v6-форварда block-сегментов, лимиты tun-сегментов по source-subnet,
# kill-направление слоя (b) — REJECT WAN-egress при route-drift.`)
	e.probe("/opt/sbin/ip6tables -t filter -N " + ksChain6 + " 2>/dev/null")
	e.mut("/opt/sbin/ip6tables -t filter -F " + ksChain6)
	for _, seg := range sortSegments(segs) {
		if seg.IPv6 == model.IPv6Block {
			e.raw("# fail-fast v6-block: " + seg.Name + " (via " + seg.Iface + ")")
			e.mut("/opt/sbin/ip6tables -t filter -A " + ksChain6 + " -i " + seg.Iface +
				" -j REJECT --reject-with " + ksRejectICMP6)
		}
	}
	for _, seg := range sortSegments(segs) {
		for _, c := range seg.CIDR6s {
			e.raw("# " + seg.Name + " " + c)
			e.mut("/opt/sbin/ip6tables -t filter -A " + ksChain6 + " -s " + c +
				" -p ipv6-icmp --icmpv6-type echo-request -m hashlimit --hashlimit-above " + ksIcmpRate +
				" --hashlimit-burst " + ksIcmpBurst +
				" --hashlimit-mode srcip --hashlimit-name kgate_ks6_icmp -j REJECT --reject-with " + ksRejectICMP6)
			e.mut("/opt/sbin/ip6tables -t filter -A " + ksChain6 + " -s " + c +
				" -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-above " + ksConnRate +
				" --hashlimit-burst " + ksConnBurst +
				" --hashlimit-mode srcip --hashlimit-srcip-mask " + ksConnMask6 +
				" --hashlimit-name kgate_ks6_tcp -j REJECT --reject-with " + ksRejectICMP6)
			e.mut("/opt/sbin/ip6tables -t filter -A " + ksChain6 + " -s " + c +
				" -p tcp -m connlimit --connlimit-above " + ksConnCap +
				" --connlimit-mask " + ksConnMask6 + " -j REJECT --reject-with " + ksRejectICMP6)
		}
	}
	e.mut("/opt/sbin/ip6tables -t filter -A " + ksChain6 + " -o " + tunIfaceName + " -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu")
	e.mut("/opt/sbin/ip6tables -t filter -A " + ksChain6 + " -i " + tunIfaceName + " -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu")
	killSection(&e, segs, kill, "/opt/sbin/ip6tables", ksChain6, ksRejectICMP6,
		func(s tunSegmentInput) []string {
			if s.IPv6 != model.IPv6Tunnel {
				return nil // block-сегмент уже убит fail-fast -i REJECT
			}
			return s.CIDR6s
		})
	e.probe("/opt/sbin/ip6tables -t filter -D FORWARD -j " + ksChain6 + " 2>/dev/null")
	e.mut("/opt/sbin/ip6tables -t filter -I FORWARD 1 -j " + ksChain6)
	// v6-симметрия INPUT-accept (поле 16.12): utkg несёт и v6 адрес
	// (fd5a:…::1/126); v6-форвард сейчас убит таблицей 5404 (unreachable) —
	// accept спит вместе с v6 data-path, но поверхность INPUT консистентна
	// с v4 и оживёт без нового поля
	e.probe("/opt/sbin/ip6tables -t filter -D INPUT " + ksInputAccept + " 2>/dev/null")
	e.mut("/opt/sbin/ip6tables -t filter -I INPUT 1 " + ksInputAccept)
	e.raw(`echo "killswitch6-applied kill-wan=` + kill.echo() + ` ndm-marks=` + strconv.Itoa(len(kill.Marks)) +
		` nf_conntrack.max=not-applied(M1-manual,ADR-0002.8)"`)
	return e.String()
}

// ---- наблюдаемый факт (волна-Е E1, поле 28.12: «снос без единой строки») ----
//
// killProbeScript — read-only свёрка обеих filter-таблиц ОДНИМ sh-вызовом:
// полные листинги `iptables/ip6tables -t filter -S` с внутренним
// разделителем. Из одного листинга читаются ВСЕ наблюдаемые факты гарда:
// наличие цепочки, гард -o utkg в её содержимом, kill-REJECT на WAN,
// джуп FORWARD на ПОЗИЦИИ 1 (гейт G2 сверяется фактом, а не вербой:
// прежняя сигнатура смотрела только листинг цепочки и не видела снос
// джупа/INPUT-accept — поле 28.12) и INPUT-accept tun data-path.
// iptables-чтение — ядро, не ndm: шторм ndmc (полевые флапки discovery)
// его не блокирует, свёрка живёт при мёртвом ndm.
const ksProbeSplitMark = "KGATE-KS-SPLIT"

func killProbeScript() string {
	return "/opt/sbin/iptables -t filter -S 2>/dev/null\n" +
		"echo " + ksProbeSplitMark + "\n" +
		"/opt/sbin/ip6tables -t filter -S 2>/dev/null"
}

// killProbeFamilies — разбор combined-пробы на семьи; ok=false — проба
// не читается (транзиент: UNKNOWN, не «пусто» — разрушающие решения по
// неизвестному не принимаются, латч-канон 48c03179).
func killProbeFamilies(out string) (f4, f6 string, ok bool) {
	i := strings.Index(out, ksProbeSplitMark)
	if i < 0 {
		return "", "", false
	}
	return out[:i], out[i+len(ksProbeSplitMark):], true
}

// ksFamilyBits — наблюдаемые биты одной kill-цепочки из листинга таблицы.
type ksFamilyBits struct {
	chainPresent bool // "-N KILLSWITCHn"
	guardOK      bool // правило цепочки содержит "-o utkg"
	killOK       bool // строгий слой (b): REJECT "-o <WAN>" в цепочке
	jumpPos1     bool // ПЕРВОЕ правило FORWARD — "-A FORWARD -j KILLSWITCHn"
	inputOK      bool // "-A INPUT -i utkg -j ACCEPT"
	fwdSeen      bool
	wantKill     bool // desired этой семьи эмитит kill-REJECT (reqKill)
}

// good — обязанность гарда на этом тике: структура цела; kill-REJECT
// требуется только когда desired-скрипт семьи его вообще эмитит
// (reqKill=strict+WAN-опознан+есть сегментная нога в этой семье — та же
// асимметрия предиката, что в kgate-014: backup — осознанный ISP-fallback;
// block/non-tunnel сегменты REJECT-ветки не несут, v6-нога без tunnel-CIDR
// не обязана показывать то, чего в desired нет).
func (b ksFamilyBits) good(kill ksKill) bool {
	return b.chainPresent && b.guardOK && b.jumpPos1 && b.inputOK &&
		(!b.wantKill || b.killOK)
}

// killParseFamily — разбор полного `-S` листинга одной таблицы. iptables -S
// перечисляет правила в ядреном порядке: первое "-A FORWARD" = позиция 1.
// reqKill — обязанность kill-REJECT в этой семье (caller вычисляет по
// desired-скрипту: strings.Contains(want, "-o "+kill.Wan+" ")).
func killParseFamily(listing, chain string, kill ksKill, reqKill bool) ksFamilyBits {
	var b ksFamilyBits
	b.wantKill = reqKill
	for _, line := range strings.Split(listing, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "-N "+chain:
			b.chainPresent = true
		case strings.HasPrefix(line, "-A "+chain+" "):
			if strings.Contains(line, "-o "+tunIfaceName) {
				b.guardOK = true
			}
			if reqKill && strings.Contains(line, "-o "+kill.Wan+" ") &&
				strings.Contains(line, "-j REJECT") {
				b.killOK = true
			}
		case strings.HasPrefix(line, "-A FORWARD"):
			if !b.fwdSeen {
				b.fwdSeen = true
				b.jumpPos1 = line == "-A FORWARD -j "+chain
			}
		case strings.HasPrefix(line, "-A INPUT ") && strings.Contains(line, ksInputAccept):
			b.inputOK = true
		}
	}
	return b
}

// verdict — вербальный бит семьи для loud-строк и статуса: absent (цепочки
// нет вовсе — снос) | present | drift(...) — что именно рассогласовано.
func (b ksFamilyBits) verdict(chain string, kill ksKill) string {
	if !b.chainPresent {
		return chain + "=absent"
	}
	var bad []string
	if !b.guardOK {
		bad = append(bad, "guard -o utkg")
	}
	if !b.jumpPos1 {
		bad = append(bad, "FORWARD-jump(pos1)")
	}
	if !b.inputOK {
		bad = append(bad, "INPUT-accept")
	}
	if b.wantKill && !b.killOK {
		bad = append(bad, "kill-REJECT "+kill.Wan)
	}
	if len(bad) == 0 {
		return chain + "=present"
	}
	return chain + "=drift(" + strings.Join(bad, ", ") + ")"
}

// killGhostClasses — классы kill-призраков по листингам таблиц (downgrade/
// SIGTERM-пост-проверка): цепочка или INPUT-accept tun-эпохи живы.
func killGhostClasses(f4, f6 string) []string {
	var g []string
	if strings.Contains(f4, "-N "+ksChain4) {
		g = append(g, ksChain4)
	}
	if strings.Contains(f6, "-N "+ksChain6) {
		g = append(g, ksChain6)
	}
	if strings.Contains(f4, "-A INPUT "+ksInputAccept) {
		g = append(g, "INPUT-accept v4")
	}
	if strings.Contains(f6, "-A INPUT "+ksInputAccept) {
		g = append(g, "INPUT-accept v6")
	}
	return g
}

// echo — честный вербальный статус kill-слоя в echo-строке скрипта (M1
// прогоняет скрипт руками и видит, на что рассчитан apply): aim-интерфейс,
// none (WAN не опознан) или off(backup) — слой (b) сознательно выключен.
func (k ksKill) echo() string {
	if !k.Strict {
		return "off(backup)"
	}
	if k.wanOK() {
		return k.Wan
	}
	return "none"
}

// killswitchRemoveScript — снятие цепочек и INPUT-accept (SIGTERM / переход
// в легаси; consumers: rollbackScript + downgradeKillChains в routes.go):
// все вербы — снятие возможно-отсутствующих артефактов, т.е. идемпотентные
// пробы. INPUT-accept убирается тем же скриптом — он переживает kill -9
// так же, как цепочки (iptables персистентен; поле 16.12).
// No-masquerade исключение KGEXITNAT (v1.18.10, exit_nat.go) снимается
// здесь же: nat-цепочка tun-эпохи переживает смерть демона так же, как
// kill-цепочки, — выход из tun data-path обязан убрать и её (иначе LAN-src
// exit-устройств навсегда останется без маскарада на utkg).
func killswitchRemoveScript() string {
	return `/opt/sbin/iptables -t filter -D FORWARD -j ` + ksChain4 + ` 2>/dev/null
/opt/sbin/iptables -t filter -F ` + ksChain4 + ` 2>/dev/null
/opt/sbin/iptables -t filter -X ` + ksChain4 + ` 2>/dev/null
/opt/sbin/ip6tables -t filter -D FORWARD -j ` + ksChain6 + ` 2>/dev/null
/opt/sbin/ip6tables -t filter -F ` + ksChain6 + ` 2>/dev/null
/opt/sbin/ip6tables -t filter -X ` + ksChain6 + ` 2>/dev/null
/opt/sbin/iptables -t filter -D INPUT ` + ksInputAccept + ` 2>/dev/null
/opt/sbin/ip6tables -t filter -D INPUT ` + ksInputAccept + ` 2>/dev/null
/opt/sbin/iptables -t nat -D POSTROUTING -j ` + exitNatChain + ` 2>/dev/null
/opt/sbin/iptables -t nat -F ` + exitNatChain + ` 2>/dev/null
/opt/sbin/iptables -t nat -X ` + exitNatChain + ` 2>/dev/null
echo killswitch-removed
`
}
