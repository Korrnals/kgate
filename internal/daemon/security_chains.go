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
				// C4/N6 (security): опция называлась `--hashlimit-srcip-mask`;
				// в mainline libxt_hashlimit (1.8.11 extensions) такой НЕТ,
				// только `--hashlimit-srcmask`. На Entware Netcraze xt_hashlimit
				// недоступен (cap-проба отсекает ветку), на KN его нет — дефект
				// был латентным; на хосте с живым модулем rate-верб KGATE_FAIL'ил
				// бы вечно (модуль есть, опция неизвестна — cap-проба её не
				// проверяла). Исправлено имя + cap-проба теперь покрывает srcmask.
				e.mut("/opt/sbin/iptables -t filter -A " + ksChain4 + " -s " + c +
					" -p icmp --icmp-type echo-request -m hashlimit --hashlimit-above " + ksIcmpRate +
					" --hashlimit-burst " + ksIcmpBurst +
					" --hashlimit-mode srcip --hashlimit-name kgate_ks4_icmp -j REJECT --reject-with " + ksRejectICMP)
				e.mut("/opt/sbin/iptables -t filter -A " + ksChain4 + " -s " + c +
					" -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-above " + ksConnRate +
					" --hashlimit-burst " + ksConnBurst +
					" --hashlimit-mode srcip --hashlimit-srcmask " + ksConnMask +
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
				" --hashlimit-mode srcip --hashlimit-srcmask " + ksConnMask6 +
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

// Per-family rc-маркеры (фикс-подсрез C1, quality F-1). Прежняя форма давала
// ОДИН rc sh на две семьи: KN-хост без ip6tables (класс KN, IPv6 off) —
// sh rc=127 → sh() клеит ERR(...) на весь вывод → обе семьи «нечитаемы»,
// призраки v4 не сносятся никогда (регресс), a живой v4 гоняет мутационный
// apply каждый тик; симметрично v4-rc≠0 при живом ip6tables (rc=0, ERR нет)
// читался как ложный «absent». Теперь каждая семья объявляет СВОЙ rc строкой
// KGFAMn-RC:<rc>; rc sh остаётся транспорт-гейтом (timeout/kill — общий
// unknown). busybox ash: `$?` после `; echo` — rc предыдущей команды.
const (
	ksFam4RCMark = "KGFAM4-RC:"
	ksFam6RCMark = "KGFAM6-RC:"
)

func killProbeScript() string {
	return "/opt/sbin/iptables -t filter -S 2>/dev/null; echo \"" + ksFam4RCMark + "$?\"\n" +
		"echo " + ksProbeSplitMark + "\n" +
		"/opt/sbin/ip6tables -t filter -S 2>/dev/null; echo \"" + ksFam6RCMark + "$?\""
}

// killProbeFamilies — разбор combined-пробы на семьи: листинги + признак
// ЧИТАЕМОСТИ каждой семьи (F-1). Транспорт (execFailed/нет разделителя) —
// обе семьи нечитаемы; иначе семья нечитаема, когда её rc-маркер отсутствует,
// непарсим или rc≠0 (бинарь/модуль семьи на хосте может не жить — это НЕ
// «пусто» и НЕ снос). rc=0 + пустой листинг — читаемый «пусто» (absent).
func killProbeFamilies(out string) (f4, f6 string, ok4, ok6 bool) {
	if execFailed(out) {
		return "", "", false, false // транспорт: весь probe нечитаем
	}
	// C5 (W2-3/V-5): режем по ПОЛНОЙ СТРОКЕ = маркеру (первое вхождение).
	// Прежний strings.Index резал и по подстроке ВНУТРИ текста правила
	// (чужое `-m comment --comment "KGATE-KS-SPLIT"` разрывало секции:
	// хвост v4-листинга утекал в v6 и наоборот, v6-факты контаминировались
	// — пин TestC5_SplitMarker_CommentLookalikeDoesNotSplit).
	idx := -1
	lines := strings.Split(out, "\n")
	for i, l := range lines {
		if strings.TrimSpace(l) == ksProbeSplitMark {
			idx = i
			break
		}
	}
	if idx < 0 {
		return "", "", false, false
	}
	f4, ok4 = ksTakeFamilyRC(strings.Join(lines[:idx], "\n"), ksFam4RCMark)
	f6, ok6 = ksTakeFamilyRC(strings.Join(lines[idx+1:], "\n"), ksFam6RCMark)
	return f4, f6, ok4, ok6
}

// ksTakeFamilyRC — вынуть rc-маркер семьи из секции; возвращает листинг без
// маркерной строки и читаемость (rc==0).
func ksTakeFamilyRC(section, mark string) (listing string, ok bool) {
	rc := -1
	keep := make([]string, 0, 8)
	for _, l := range strings.Split(section, "\n") {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, mark) {
			if n, err := strconv.Atoi(strings.TrimPrefix(t, mark)); err == nil {
				rc = n
				continue
			}
		}
		keep = append(keep, l)
	}
	return strings.TrimSpace(strings.Join(keep, "\n")), rc == 0
}

// ---- структурный разбор листинга (фикс-подсрез C1, security S3 + quality F-2;
// фикс-итерация C4: N1 канонизация неявных протокольных модулей + values) ----
//
// Прежний парсер жил на Contains-подстроках: чужое правило с
// `-m comment --comment "-o utkg -j ACCEPT"` подделывало гард/INPUT-accept
// (observed врал present), а текст «-N KILLSWITCH4» в комментарии чужой
// цепочки раздувал ghost-детект downgrade-пути (снос фантомов). Теперь поля
// разбираются по ksFields: `-o`/`-i`/`-j`/`-s`/`-p`/`-m` — ОТДЕЛЬНЫЕ токены
// со следующим значением (кавычки comment-масок ломают совпадение токенов —
// маска перестает читаться правилом; C4/N2: экранированная кавычка `\"` —
// тоже содержимое, т.к. реальный xtables печатает comment с backslash-экраном
// "a\" -i utkg -j ACCEPT"). Полнота контента (F-2): desired `-A <chain>`-вербы
// сверяются множеством по КАНОНИЧЕСКОМУ КЛЮЧУ, не полным текстом.
//
// C4/N1 (capture iptables-nft 1.8.11, доказан security-ногой): РЕАЛЬНАЯ
// печать `-S` отличается от desired-литералов эмиттера систематически:
//   - неявные протокольные модули: `-p tcp --tcp-flags ...` печатается как
//     `-p tcp -m tcp --tcp-flags ...` (nft вставляет при опциях протокола,
//     legacy — безусловно для каждого match, см. iptables.c do_output_rule);
//     `-p icmp --icmp-type` → `-p icmp -m icmp`, `-p ipv6-icmp --icmpv6-type`
//     → `-p ipv6-icmp -m icmp6`;
//   - --icmp-type echo-request → 8, --icmpv6-type echo-request → 128;
//   - rate hashlimit печатается по print_rate (libxt_hashlimit.c): таблица
//     единиц day/hour/min/sec (КОРОТКИЕ спеллинги обеих ветвей 1.8.11),
//     величина выбирается в грубейшую целую единицу: desired 120/minute
//     возвращается печатью «120/min», 30/second — «30/sec» (capture
//     W3-QA; прежняя формулировка «→ 2/sec» была выдумкой фикстуры).
//     ksCanonicalRate приводит любой спеллинг/единицу к пакетам/сек; а
//     --hashlimit-srcmask = default семьи (32/128) ЭЛИДИРУЕТСЯ из печати.
// Прежний ключ сверял mods как напечатанные → на живом железе missing[] не
// сходился никогда → applyKillChain каждый тик (перма-флап) + drift врал.
// Канонизация обеих сторон: неявный протокольный модуль при совпадающем -p
// эквивалентен его отсутствию; значения опций нормализуются (числа icmp-типов,
// rate к секундам, списки к sorted CSV).
//
// C4/QA-Q-4: ключ несёт СЕМАНТИЧЕСКИЕ значения (--ctstate, --tcp-flags,
// --hashlimit-above/-burst/-mode, --icmp-type/--icmpv6-type), иначе подмена
// лимита (30/sec→30000/sec) или ослабление матчей читается present.
// ЗНАЧЕНИЯ --mark остаются вне ключа (арбитраж брифа: volatile-значения уже
// вне — приходят из discovery живого ip rule каждый тик; их рассинхрон
// ловится fp-каналомdesired и переприменением того же тика, а печать формы
// `0x…/0x…` на разных backend-ах в ключе дала бы перма-drift). В ключе —
// СТРУКТУРА исключений: число `-m mark`-матчей и число инверсий `!`
// (флип `! --mark X` → `--mark X` инвертирует per-device исключение —
// семантика kill-слоя обязана быть наблюдаема).
//
// C5 (колесо-3, QA F-1 + security S3 + QA V-2/W3q-4) — три дыри ключа:
//   - capture nft 1.8.11 печатает connlimit ПОД ПРОТОКОЛЬНЫМ АЛИАСОМ
//     (`-p tcp -m tcp --connlimit-above …`, см. verbatim-ряд в
//     TestC4_SetCompare_RealNFTListing), тогда как desired/legacy печатают
//     имя модуля. Ключ выводит модуль ИЗ ФЛАГОВ: `--connlimit-*` ⇒
//     connlimit, `--hashlimit-*` ⇒ hashlimit; печатаемый алиас незначим.
//     голая `-m connlimit/-m hashlimit` БЕЗ опций остаётся в ключе
//     (структурно другой match);
//   - инверсии и кратность: `-p/-m/--ctstate/--hashlimit-*/--connlimit-*`
//     с `!` и повторные match-инстансы ранее схлопывались в desired-ключ
//     (зонд /tmp/kgate_c4_leg/probe1: 8 «KEY EQUALS DESIRED», вкл.
//     `-s CIDR ! -p tcp … -j REJECT`, которое никогда не матчит). Теперь
//     каждое поле — МУЛЬТИСЕТ вхождений с negation-битом по образцу `mk=`:
//     `--ctstate A --ctstate B` из двух `-m conntrack` ≠ `{A}`;
//   - `--hashlimit-srcmask` В КЛЮЧЕ (тампер 32→24/0 читался present).
//     Печать обеих ветвей ЭЛИДИРУЕТ default семьи (hashlimit_mt_save /
//     print-путь nft: «srcmask != dmask»), поэтому канон: отсутствие
//     == default семьи (32 v4 / 128 v6, семья — по цепочке правила).
//
// C8 (колесо-4, security W4-1 + QA W4-1) — whitelist-слепота закрыта
// полем `rs=`: всё, что разбор НЕ обработал (неразобранные токены
// `-d`/`-f`/`--dport`/неизвестные опции модулей, висячие `!`), входит в
// ключ отсортированным мультисетом после quoted-strip; значения
// РАЗОБРАННЫХ опций в остаток не текут (volatile/canon-семантика
// сохранена). `!` перед --clamp — neg-бит мультисета clamp (снятый
// кламп читался present). Зонд QA на 5ceb2e3 (guard с `-d 127.0.0.1`
// /`-f`: missing=[], good=true) теперь даёт drift по подменённой вербе.

const (
	// ksOccSep — разделитель вхождений мультисет-полей: значение control-
	// класса, физически невозможное в печатаемом токен iptables (имена
	// модулей/опций ограничены регистром библиотек, адреса/rate —
	// символами xtables; кавычное содержимое в эти поля не попадает —
	// ksFields). «+» не годился: легитимен в чужих --hashlimit-name.
	ksOccSep = "\x01"
	// ksNegMark — префикс-маркер инверсии вхождения (`!` перед опцией).
	ksNegMark = "!"
)

type ksRuleLine struct {
	verb  string // "-N" | "-A"
	chain string
	in    string // значение отдельного токена -i ("" = нет)
	out   string // значение отдельного токена -o
	proto string // -p
	// protoNeg — C5 (S3): инверсия `-p` («! -p tcp» матчит ВСЁ, кроме tcp:
	// REJECT-ряд, никогда не стреляющий, но present-вердикт при схлопывании).
	protoNeg bool
	src      string // -s
	target   string // явный -j
	// C5 (S3): кейдовые опции — МУЛЬТИСЕТЫ вхождений (разделитель
	// ksOccSep, каждый элемент с "!"-префиксом при инверсии), канонизи-
	// руются ksOccCanon в key(). Кратность инстанса match и negation-бит
	// наблюдаемы; желаемые эмиттером ряды содержат по одному вхождению.
	mods    string // -m (алиас-модули сняты/выведены в canonMods)
	hlName  string // --hashlimit-name (идентификатор rate-вербов)
	clAbove string // --connlimit-above
	clMask  string // --connlimit-mask
	rejWith string // --reject-with
	// clamp — C8 (security W4-1): мультисет --clamp-mss-to-pmtu с neg-битом
	// ("!" при инверсии): булев бит терял знак — `! --clamp-mss-to-pmtu`
	// (снятый кламп = PMTU-дыра) читался present.
	clamp string // --clamp-mss-to-pmtu ("mss"; "!mss" — инверсное вхождение)
	// C4 (QA Q-4): семантические значения опций (см. шапку блока).
	tcpFlags string // --tcp-flags: "mask|cmp" (списки отсортированы)
	ctstate  string // --ctstate (sorted CSV)
	icmpType string // --icmp-type/--icmpv6-type (канон: число)
	hlAbove  string // --hashlimit-above/-upto: "a|u"+канон packets-per-second
	hlBurst  string // --hashlimit-burst (целое)
	hlMode   string // --hashlimit-mode (sorted CSV)
	hlSrc    string // --hashlimit-srcmask (канон: отсутствие = default семьи)
	marks    string // --mark структура: "<инверсий>i/<всего>" (значения — volatile, вне ключа)
	// resid — C8 (security W4-1 + QA W4-1): остаток НЕРАЗБРАННЫХ токенов
	// после quoted-strip (sorted; мультисет через ksOccSep). Прежний whitelist
	// разбора молча глотал всё вне ksFields: `-d 127.0.0.1`/`-f`/`--dport 53`/
	// неизвестные опции модулей сузили guard-вербу до мёртвой, а ключ читал
	// её present (red-проба QA-ноги на 5ceb2e3: missing=[] good=true).
	// Значения РАЗОБРАННЫХ опций в остаток не попадают (mark-маска и
	// rate-спеллинг остаются volatile/canon — иначе rs= вернул бы перма-flap,
	// который лечила канонизация N1).
	resid string
	norm  string // строка после ksFields (для логов/missing-форм)
}

// ksOccAdd — добавить вхождение опции в мультисет-поле (neg — был ли токен
// preceded "!", val — уже канонизированное значение).
func ksOccAdd(field *string, neg bool, val string) {
	if neg {
		val = ksNegMark + val
	}
	if *field == "" {
		*field = val
		return
	}
	*field += ksOccSep + val
}

// ksOccCanon — канон мультисета: сортировка вхождений (разные match-инстансы
// печатаются в ядреном порядке, который не обязан совпадать с порядком
// объявления; смысл — набор с кратностью).
func ksOccCanon(s string) string {
	if s == "" {
		return s
	}
	parts := strings.Split(s, ksOccSep)
	sort.Strings(parts)
	return strings.Join(parts, ksOccSep)
}

// key — канонический ключ правила для set-сверки (см. шапку блока).
func (r ksRuleLine) key() string {
	p := r.proto
	if r.protoNeg {
		p = ksNegMark + p
	}
	return strings.Join([]string{
		r.verb, r.chain, "i=" + r.in, "o=" + r.out, "p=" + p, "s=" + r.src,
		"j=" + r.target, "m=" + r.canonMods(), "hl=" + ksOccCanon(r.hlName),
		"cl=" + ksOccCanon(r.clAbove) + "/" + ksOccCanon(r.clMask),
		"rw=" + ksOccCanon(r.rejWith),
		"clamp=" + ksOccCanon(r.clamp),
		"tf=" + ksOccCanon(r.tcpFlags), "cs=" + ksOccCanon(r.ctstate), "ic=" + ksOccCanon(r.icmpType),
		"ha=" + ksOccCanon(r.hlAbove), "hb=" + ksOccCanon(r.hlBurst), "hm=" + ksOccCanon(r.hlMode),
		"hs=" + r.canonSrcMask(), "mk=" + r.marks, "rs=" + r.resid,
	}, " ")
}

// ksProtoMod сообщает, что match-модуль mod неявно подразумевается протоколом
// proto и потому эквивалентен своему отсутствию в печати обеих веток
// (nft 1.8.11 вставляет при опциях, legacy печатает безусловно). esp/ah для
// полноты списка брифа (v4-имена и v6-алитасы esp6/ah6). tcp6/udp6 — алиасы
// до-1.6 libip6t-семейства (capture-байтов v6 нет — W3q-5; сворачиваем
// defense-in-depth: desired алиасом не печатает, а чужая legacy-v6 сборка
// печатью «-m tcp6» не обязана ломать сверку). Инверсия протокола —
// отдельный бит (protoNeg), на снятие алиаса не влияет: главное различие
// несёт поле p=.
func ksProtoMod(proto, mod string) bool {
	switch proto {
	case "tcp":
		return mod == "tcp" || mod == "tcp6"
	case "udp":
		return mod == "udp" || mod == "udp6"
	case "icmp":
		return mod == "icmp"
	case "ipv6-icmp", "icmpv6":
		return mod == "icmp6" || mod == "icmpv6"
	case "esp":
		return mod == "esp" || mod == "esp6"
	case "ah":
		return mod == "ah" || mod == "ah6"
	}
	return false
}

// ksDerivedMod — модуль, идентифицируемый СВОИМИ ОПЦИЯМИ независимо от
// печатаемого имени: capture nft 1.8.11 печатает connlimit под протокольным
// алиасом («-p tcp -m tcp --connlimit-above …»), legacy — «-m connlimit»,
// desired — тоже «-m connlimit». Опции --connlimit-*/--hashlimit-* уникальны
// в своих модулях, поэтому печатаемое имя-модуля избыточно и снимается из
// канона, ТОЛЬКО если соответствующие опции в правиле есть; голое
// «-m connlimit/-m hashlimit» без опций остаётся (структурно другой match).
func (r ksRuleLine) ksDerivedMod(mod string) bool {
	switch mod {
	case "connlimit":
		return r.clAbove != "" || r.clMask != ""
	case "hashlimit":
		return r.hlPresent()
	}
	return false
}

// hlPresent — есть ли хоть одно hashlimit-вхождение (опции или имя).
func (r ksRuleLine) hlPresent() bool {
	return r.hlName != "" || r.hlAbove != "" || r.hlBurst != "" || r.hlMode != "" || r.hlSrc != ""
}

// canonSrcMask — канон --hashlimit-srcmask: отсутствие == default семьи
// (печать обеих ветвей элидирует default — hashlimit_mt_save «srcmask !=
// dmask», nft-путь так же; см. capture). Семья — по цепочке правила:
// KILLSWITCH6 — v6 (128), иначе v4 (32).
func (r ksRuleLine) canonSrcMask() string {
	if r.hlSrc != "" {
		return ksOccCanon(r.hlSrc)
	}
	if r.hlPresent() || strings.Contains(r.mods, "hashlimit") {
		if r.chain == ksChain6 {
			return ksConnMask6
		}
		return ksConnMask
	}
	return ""
}

// canonMods — mods к канону: снять неявные протокольные модули и имена,
// выведенные из опций (C5), дедуп (кратность match'ей наблюдается
// мультисетами полей опций), сортировка (много-match семантика не зависит
// от порядка объявления). Инверсия «!» в токене — отдельный канон-элемент
// (не инвертируется и не снимается как алиас: `! -m tcp` ≠ отсутствию).
func (r ksRuleLine) canonMods() string {
	if r.mods == "" {
		return ""
	}
	seen := map[string]bool{}
	var keep []string
	for _, m := range strings.Split(r.mods, ksOccSep) {
		if m == "" || seen[m] {
			continue
		}
		if !strings.HasPrefix(m, ksNegMark) {
			if ksProtoMod(r.proto, m) || r.ksDerivedMod(m) {
				continue
			}
		}
		seen[m] = true
		keep = append(keep, m)
	}
	sort.Strings(keep)
	return strings.Join(keep, "+")
}

// ksCanonInt — числовая канонизация целых опций (маски/burst/srcmask):
// ведущие нули сняты, не-число остаётся как есть (обе стороны печатают
// одинаково).
func ksCanonInt(v string) string {
	if n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64); err == nil {
		return strconv.FormatUint(n, 10)
	}
	return v
}

// ksSortedCSV — "b,a" → "a,b" (списки iptables печатает не всегда в
// порядке ввода; смысл — множество).
func ksSortedCSV(s string) string {
	if s == "" {
		return ""
	}
	parts := strings.Split(s, ",")
	for i := range parts {
		parts[i] = strings.ToUpper(strings.TrimSpace(parts[i]))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// ksCanonicalIcmpType — --icmp-type/--icmpv6-type к канону-числу
// (echo-request→8 в v4, →128 в v6; число остаётся числом; «type/code» —
// код сохраняется). Неизвестное имя остаётся строчным литералом (совпадение
// обеих сторон, если обе его печатают).
func ksCanonicalIcmpType(tok string, v6 bool) string {
	ty, code, hasCode := strings.Cut(tok, "/")
	num := func(s string) (string, bool) {
		if n, err := strconv.Atoi(s); err == nil {
			return strconv.Itoa(n), true
		}
		return "", false
	}
	if n, ok := num(ty); ok {
		if hasCode {
			return n + "/" + code
		}
		return n
	}
	table := map[string]int{
		"echo-reply": 0, "echo-request": 8, "destination-unreachable": 3,
		"source-quench": 4, "redirect": 5, "router-advertisement": 9,
		"router-solicitation": 10, "time-exceeded": 11, "parameter-problem": 12,
		"timestamp": 13, "timestamp-reply": 14, "information-request": 15,
		"information-reply": 16, "address-mask-request": 17, "address-mask-reply": 18,
	}
	if v6 {
		table = map[string]int{
			"destination-unreachable": 1, "packet-too-big": 2, "time-exceeded": 3,
			"parameter-problem": 4, "echo-request": 128, "echo-reply": 129,
			"router-renumbering": 138, "router-solicitation": 133,
			"router-advertisement": 134, "neighbour-solicitation": 135,
			"neighbour-advertisement": 136, "inverse-nd-solicitation": 141,
		}
	}
	if n, ok := table[strings.ToLower(ty)]; ok {
		if hasCode {
			return strconv.Itoa(n) + "/" + code
		}
		return strconv.Itoa(n)
	}
	return strings.ToLower(ty)
}

// ksCanonicalRate — «30/second»/«30/sec»/«120/minute»/«120/min»/«2/sec» →
// канон пакет в секунду. print_rate libxt_hashlimit.c 1.8.11 печатает
// unit-ы sec|min|hour|day, выбирая грубейшую ЦЕЛУЮ единицу (capture:
// 120/minute возвращается как «120/min», не «2/sec»); старые сборки —
// длинные спеллинги — та же величина. Пересчёт сюда единицу не меняет:
// канонизация к pps делает все спеллинги одной точки данных равными.
// Парсинг не удался — строка как есть (обе стороны печатают её одинаково).
func ksCanonicalRate(tok string) string {
	v, u, ok := strings.Cut(tok, "/")
	if !ok {
		return tok
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil || n <= 0 {
		return tok
	}
	var div float64
	switch strings.ToLower(strings.TrimSpace(u)) {
	case "s", "sec", "second":
		div = 1
	case "m", "min", "minute":
		div = 60
	case "h", "hour":
		div = 3600
	case "d", "day":
		div = 86400
	default:
		return tok
	}
	return strconv.FormatFloat(n/div, 'g', -1, 64) + "/sec"
}

// ksFields — shell-aware токенизатор строки `iptables -S`: двойные кавычки
// (единственные, что печатает iptables для --comment) склеивают содержимое в
// один токен; для каждого токена помнится, был ли он ПОЛНОСТЬЮ quoted.
// Наивный strings.Fields разбивал `--comment "kill -o eth3 "` в `-o`/`eth3`
// отдельными полями и маска снова подделывала верб (S3) — с quoted-флагом
// текстовое содержимое комментария не участвует в разборе ни как опция, ни
// как значение.
//
// C4/N2 (security): реальный xtables экранирует кавычки ВНУТРИ comment
// (libxtables xtables_save_string: escape_chars = "\"\\'" → печать
// "a\" -i utkg -j ACCEPT"). Прежний сканер на `\"` тогглил кавотацию —
// хвост комментария выходил НЕкавычным и подделывал guard/kill/input-биты
// и key set-сверки (S3-рецидив). Теперь при inQ обратный слэш делает
// СЛЕДУЮЩИЙ символ литеральным. Третий возврат — unbalanced: строка,
// оборванная на открытой кавычке (legacy-печать сырого `"` печатает
// неэкранированно → нечётное число кавычек), НЕ разбивается полями вовсе:
// ни одна легитимная `-S`-строка не может «закантоваться в кавычке», а
// нечитаемое состояние — не источник present-вердикта (fail-safe).
func ksFields(line string) (fields []string, quoted []bool, unbalanced bool) {
	rs := []rune(line)
	var cur strings.Builder
	inQ, wasQ := false, false
	flush := func() {
		if cur.Len() > 0 {
			fields = append(fields, cur.String())
			quoted = append(quoted, wasQ && cur.Len() > 0)
			cur.Reset()
		}
		wasQ = false
	}
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case inQ && r == '\\':
			// xtables-экран: следующий символ литерален, кавотация НЕ
			// тогглится (N2); висячий бэкслэш в конце — литерал.
			if i+1 < len(rs) {
				cur.WriteRune(rs[i+1])
				i++
			} else {
				cur.WriteRune(r)
			}
		case r == '"':
			if cur.Len() == 0 && !inQ {
				wasQ = true // токен начался с кавычки — весь кавычный
			}
			inQ = !inQ
		case r == ' ' || r == '\t':
			if inQ {
				cur.WriteRune(r)
			} else {
				flush()
			}
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return fields, quoted, inQ
}

// ksParseRules — разбор `-S`-листинга в структурированные строки правил.
// Строки вне формата (-P, мусор, comment-тексты) не матчатся ни одному
// ключевому шаблону — их подделка невозможна по построению разбора;
// quoted-токены (тексты --comment, включая N2-экранированные) опциями/
// значениями не считаются; строки с РАЗОРВАННОЙ кавотацией (нечётное число
// кавычек — legacy-сырая печать, физически невозможная для легитимного
// `-S`) выбрасываются целиком (fail-safe: unknown ≠ present).
func ksParseRules(listing string) []ksRuleLine {
	var out []ksRuleLine
	for _, raw := range strings.Split(listing, "\n") {
		f, q, unbalanced := ksFields(strings.TrimSpace(raw))
		if unbalanced || len(f) < 2 || q[0] || (f[0] != "-N" && f[0] != "-A") {
			continue
		}
		r := ksRuleLine{verb: f[0], chain: f[1], norm: strings.Join(f, " ")}
		val := func(i int) (string, bool) {
			if i+1 >= len(f) || q[i+1] {
				return "", false // значение — кавычный текст: не поле верба
			}
			return f[i+1], true
		}
		// C5 (S3): neg-бит снимается следующим опционным токеном; каждое
		// кейдовое значение ложится в мультисет СВОИМ вхождением (префикс
		// "!" при инверсии) — инверсия и кратность match'ей наблюдаемы.
		// C8 (W4-1): токены, которые разбор ОБРАБОТАЛ (опция + её значения
		// + применённый к обработанной опции "!"), помечаются consumed; всё
		// остальное непустое/некавычное уходит в resid (rs=) — молчаливая
		// whitelist-слепота к `-d`/`-f`/`--dport`/чужим опциям модулей
		// стоила того, что сузилка guard-вербы читалась present. C9 (quality
		// P3-2): «обработан» = опция плюс ПРОЧИТАННОЕ значение — mark вызывается
		// только внутри успеха val(), висячий хвост (`-p` в конце вербы без
		// значения) течёт в rs= целым токеном вместе со своим `!`.
		// C10 (quality P3-5) — оговорка к канону: у `--tcp-flags` с
		// Непрочитанной парой значений (меньше двух аргументов / кавычное
		// значение) сама опция маркируется mark(i, 0) в else-ветке (см.
		// case "--tcp-flags") — вне успеха val(). Значения при этом в rs=
		// остаются видимы, слепоты к содержимому нет; в канон-формуле
		// «mark только внутри val» это задокументированный резидуум, не
		// фикс (иначе опция-обрубком удваивала бы resid-шум).
		neg := false
		negIdx := -1
		markTotal, markInv := 0, 0
		consumed := make([]bool, len(f))
		consumed[0], consumed[1] = true, true // verb, chain
		mark := func(i, nvals int) {
			consumed[i] = true
			for k := 1; k <= nvals; k++ {
				j := i + k
				if j >= len(f) || q[j] {
					break // кавычное/отсутствующее значение — не поле разобранной опции
				}
				consumed[j] = true
			}
			if neg && negIdx >= 0 {
				consumed[negIdx] = true // "!" применён к обработанному токену
			}
		}
		for i := 2; i < len(f); i++ {
			if q[i] {
				continue
			}
			tok := f[i]
			if tok == "!" {
				neg = true
				negIdx = i
				continue
			}
			negOf := func(v string) string {
				if neg {
					return "!" + v // инверсия адреса/направления — другая семантика правила
				}
				return v
			}
			switch tok {
			case "-i":
				if v, ok := val(i); ok {
					r.in = negOf(v)
					mark(i, 1)
				}
			case "-o":
				if v, ok := val(i); ok {
					r.out = negOf(v)
					mark(i, 1)
				}
			case "-p":
				if v, ok := val(i); ok {
					r.proto, r.protoNeg = v, neg
					mark(i, 1)
				}
			case "-s":
				if v, ok := val(i); ok {
					r.src = negOf(v)
					mark(i, 1)
				}
			case "-j":
				if v, ok := val(i); ok {
					r.target = v
					mark(i, 1)
				}
			case "-m":
				if v, ok := val(i); ok {
					ksOccAdd(&r.mods, neg, v)
					mark(i, 1)
				}
			case "--hashlimit-name":
				if v, ok := val(i); ok {
					ksOccAdd(&r.hlName, neg, v)
					mark(i, 1)
				}
			case "--connlimit-above":
				if v, ok := val(i); ok {
					ksOccAdd(&r.clAbove, neg, ksCanonInt(v))
					mark(i, 1)
				}
			case "--connlimit-mask":
				if v, ok := val(i); ok {
					ksOccAdd(&r.clMask, neg, ksCanonInt(v))
					mark(i, 1)
				}
			case "--reject-with":
				if v, ok := val(i); ok {
					ksOccAdd(&r.rejWith, neg, v)
					mark(i, 1)
				}
			case "--clamp-mss-to-pmtu":
				// C8 (W4-1): neg-бит — `! --clamp-mss-to-pmtu` ≠ «кламп есть».
				ksOccAdd(&r.clamp, neg, "mss")
				mark(i, 0)
			case "--tcp-flags": // ДВА значения: маска проверяемых флагов + сравнение
				if i+2 < len(f) && !q[i+1] && !q[i+2] {
					ksOccAdd(&r.tcpFlags, neg, ksSortedCSV(f[i+1])+"|"+ksSortedCSV(f[i+2]))
					mark(i, 2)
					i += 2
				} else {
					mark(i, 0)
				}
			case "--ctstate":
				if v, ok := val(i); ok {
					ksOccAdd(&r.ctstate, neg, ksSortedCSV(v))
					mark(i, 1)
				}
			case "--icmp-type":
				if v, ok := val(i); ok {
					ksOccAdd(&r.icmpType, neg, ksCanonicalIcmpType(v, false))
					mark(i, 1)
				}
			case "--icmpv6-type":
				if v, ok := val(i); ok {
					ksOccAdd(&r.icmpType, neg, ksCanonicalIcmpType(v, true))
					mark(i, 1)
				}
			case "--hashlimit-above", "--hashlimit-upto":
				if v, ok := val(i); ok {
					flag := "a"
					if tok == "--hashlimit-upto" {
						flag = "u"
					}
					ksOccAdd(&r.hlAbove, neg, flag+ksCanonicalRate(v))
					mark(i, 1)
				}
			case "--hashlimit-burst":
				if v, ok := val(i); ok {
					ksOccAdd(&r.hlBurst, neg, ksCanonInt(v))
					mark(i, 1)
				}
			case "--hashlimit-mode":
				if v, ok := val(i); ok {
					ksOccAdd(&r.hlMode, neg, strings.ToLower(ksSortedCSV(v)))
					mark(i, 1)
				}
			case "--hashlimit-srcmask":
				if v, ok := val(i); ok {
					ksOccAdd(&r.hlSrc, neg, ksCanonInt(v))
					mark(i, 1)
				}
			case "--mark":
				// ЗНАЧЕНИЕ вне ключа (volatile-discovery, см. шапку
				// блока), в ключе — пара счётчиков: всего `-m mark`-матчей
				// и сколько из них инверсны (`!` = исключение-исключение vs
				// совпадение — семантика kill-слоя наблюдаема). Значение
				// помечается consumed и в resid НЕ течёт (C8: иначе
				// volatile-маска печати ломала бы сверку, TestC4_Key-
				// VolatileMarkValue).
				if _, ok := val(i); ok {
					markTotal++
					if neg {
						markInv++
					}
					mark(i, 1)
				}
			}
			neg = false
			negIdx = -1
		}
		var res []string
		for i := 2; i < len(f); i++ {
			if consumed[i] || q[i] {
				continue
			}
			res = append(res, f[i])
		}
		sort.Strings(res)
		r.resid = strings.Join(res, ksOccSep)
		r.marks = strconv.Itoa(markInv) + "i/" + strconv.Itoa(markTotal)
		out = append(out, r)
	}
	return out
}

// ksDesiredRules — множество желаемых `-A <chain>` вербов desired-скрипта
// (литералы scriptEmitter.mut: без префикса бинаря, без хвостов
// `|| echo KGATE_FAIL`/`2>/dev/null`) в разобранном виде (F-2).
func ksDesiredRules(script, chain string) []ksRuleLine {
	var l []string
	for _, raw := range strings.Split(script, "\n") {
		i := strings.Index(raw, "-A "+chain+" ")
		if i < 0 {
			continue
		}
		line := raw[i:]
		if j := strings.Index(line, ` || echo "KGATE_FAIL:`); j >= 0 {
			line = line[:j]
		}
		l = append(l, strings.TrimSpace(line))
	}
	return ksParseRules(strings.Join(l, "\n"))
}

// ksFamilyBits — наблюдаемые биты одной kill-цепочки из листинга таблицы.
type ksFamilyBits struct {
	chainPresent bool // отдельная строка "-N KILLSWITCHn"
	guardOK      bool // правило цепочки с ОТДЕЛЬНЫМ токеном -o utkg
	killOK       bool // строгий слой (b): REJECT с отдельным -o <WAN>
	jumpPos1     bool // ПЕРВОЕ правило FORWARD — "-A FORWARD -j KILLSWITCHn"
	inputOK      bool // "-A INPUT -i utkg -j ACCEPT" (поля, не подстрока)
	fwdSeen      bool
	wantKill     bool     // desired этой семьи эмитит kill-REJECT (reqKill)
	missing      []string // desired `-A <chain>`-вербы, отсутствующие в листинге (F-2)
}

// good — обязанность гарда на этом тике: структура цела И контент полон;
// kill-REJECT требуется только когда desired-скрипт семьи его вообще эмитит
// (reqKill=strict+WAN-опознан+есть сегментная нога в этой семье — та же
// асимметрия предиката, что в kgate-014: backup — осознанный ISP-fallback;
// block/non-tunnel сегменты REJECT-ветки не несут, v6-нога без tunnel-CIDR
// не обязана показывать то, чего в desired нет). F-2: без set-сверки
// desired-вербов частичный снос (TCPMSS-клампы, DoS-лимиты) читался
// зелёным — тихая MTU-дыра/DoS-дыра до конца эпохи.
func (b ksFamilyBits) good(kill ksKill) bool {
	return b.chainPresent && b.guardOK && b.jumpPos1 && b.inputOK &&
		len(b.missing) == 0 && (!b.wantKill || b.killOK)
}

// killParseFamily — разбор полного `-S` листинга одной таблицы (S3 — полями,
// F-2 — множеством desired-вербов). iptables -S перечисляет правила в
// ядреном порядке: первое "-A FORWARD" = позиция 1.
// reqKill — обязанность kill-REJECT в этой семье (caller вычисляет по
// desired-скрипту: strings.Contains(want, "-o "+kill.Wan+" ")).
// wantScript — текст desired-скрипта семьи (пустой = контентная сверка не
// требуется: путь без снимка сегментов).
func killParseFamily(listing, chain string, kill ksKill, reqKill bool, wantScript string) ksFamilyBits {
	var b ksFamilyBits
	b.wantKill = reqKill
	rules := ksParseRules(listing)
	for _, r := range rules {
		switch {
		case r.verb == "-N" && r.chain == chain:
			b.chainPresent = true
		case r.verb == "-A" && r.chain == chain:
			if r.out == tunIfaceName {
				b.guardOK = true
			}
			if reqKill && r.out == kill.Wan && r.target == "REJECT" {
				b.killOK = true
			}
		case r.verb == "-A" && r.chain == "FORWARD":
			if !b.fwdSeen {
				b.fwdSeen = true
				b.jumpPos1 = r.norm == "-A FORWARD -j "+chain
			}
		case r.verb == "-A" && r.chain == "INPUT":
			if r.in == tunIfaceName && r.target == "ACCEPT" {
				b.inputOK = true
			}
		}
	}
	// F-2: set-сверка desired -A вербов vs листинг цепочки. Ключ —
	// канонический (см. шапку блока), printing-нормализация iptables -S
	// (--icmp-type echo-request → 8, rate → 30/sec) не штормит ремонтом.
	have := make(map[string]bool)
	for _, r := range rules {
		if r.verb == "-A" && r.chain == chain {
			have[r.key()] = true
		}
	}
	for _, w := range ksDesiredRules(wantScript, chain) {
		if !have[w.key()] {
			b.missing = append(b.missing, w.norm)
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
	if len(b.missing) > 0 {
		bad = append(bad, "missing["+strings.Join(b.missing, " | ")+"]")
	}
	if len(bad) == 0 {
		return chain + "=present"
	}
	return chain + "=drift(" + strings.Join(bad, ", ") + ")"
}

// killGhostClasses — классы kill-призраков по листингам таблиц (downgrade/
// SIGTERM-пост-проверка): цепочка или INPUT-accept tun-эпохи живы. Поля, не
// подстроки (S3): текст класса в чужом -m comment призраком не считается.
// Нечитаемая семья (ok=false) в детект НЕ входит: unknown ≠ призрак и
// unknown ≠ чисто — рапортует caller отдельно (F-1).
func killGhostClasses(f4, f6 string, ok4, ok6 bool) []string {
	var g []string
	if ok4 {
		g = append(g, ksGhostClassesOf(f4, ksChain4, "INPUT-accept v4")...)
	}
	if ok6 {
		g = append(g, ksGhostClassesOf(f6, ksChain6, "INPUT-accept v6")...)
	}
	return g
}

func ksGhostClassesOf(listing, chain, inputClass string) []string {
	var g []string
	for _, r := range ksParseRules(listing) {
		if r.verb == "-N" && r.chain == chain {
			g = append(g, chain)
		} else if r.verb == "-A" && r.chain == "INPUT" &&
			r.in == tunIfaceName && r.target == "ACCEPT" {
			g = append(g, inputClass)
		}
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
