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
// верификация реальных марок на роутере и наличия mark/conntrack-модулей
// в Entware-iptables — пробы M1, kgate-011/014). Цепочки по source-subnet
// иммунны к route-drift ndm (п.6b) и восстанавливают позицию 1 каждый тик
// (гейт G2).
//
// Дисциплина 2>/dev/null (ADR-0002 п.8): глушатся ТОЛЬКО идемпотентные пробы
// (-N создание существующей цепочки, -D/-C снятие отсутствующего правила);
// мутирующие вербы (-F/-A/-I) — громкие: отказ виден в sh-выводе (ERR-префикс
// поднимается вызывающим в лог). nf_conntrack.max скриптом НЕ применяется —
// sysctl на ядре 4.9-ndm может не примениться, честный вербальный статус в
// echo (ручной шаг пробы M1, kgate-011).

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
	ksIcmpRate    = "30/second" // flood-вектор echo-request per-srcip
	ksIcmpBurst   = "10"
	ksConnRate    = "120/minute" // новых конн на источник (hashlimit)
	ksConnBurst   = "40"
	ksConnCap     = "256" // одновременных TCP-конн на источник (connlimit)
	ksConnMask    = "32"  // per-srcip
	ksChain4      = "KILLSWITCH4"
	ksChain6      = "KILLSWITCH6"
	ksRejectICMP  = "icmp-admin-prohibited"
	ksRejectICMP6 = "icmp6-adm-prohibited" // fail-fast v6 (ADR-0002 п.3)
	// kill-направление слоя (b) (kgate-014): REJECT-with v4 — host-prohibited;
	// лимиты п.8 остаются на admin-prohibited/tcp-reset из 009.
	ksRejectHost4 = "icmp-host-prohibited"
)

// ksKill — kill-вход слоя (b): результат discovery живого состояния на тик
// (tun_apply.killInput → routes.go discover*). Wan — физический WAN-интерфейс
// (main default route), "" = не опознан; Marks — ndm-fwmark значения
// (ip rule prio 100–105), пусто = исключения нет (WARN у вызывающего).
type ksKill struct {
	Wan   string
	Marks []string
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

// killSection — kill-направление слоя (b): на каждый tun-сегмент —
// ACCEPT -o utkg (живой туннель — легитимный путь) и СЛЕДОМ REJECT -o WAN
// (окно route-drift; fail-fast REJECT, не тихий дроп). Wan не опознан/равен
// tun/не-токен — REJECT-ветка не генерится (aim-верб строить нельзя),
// ACCEPT-ветка остаётся. cidr решает сегмент-фильтр: v4 — все сегменты с
// подсетью; v6 — только tunnel-сегменты с префиксом (block-сегменты уже
// убиты fail-fast -i REJECT в голове цепочки — до kill-секции не доезжают).
func killSection(segs []tunSegmentInput, kill ksKill, bin, chain, rejectWith string, cidr func(tunSegmentInput) (string, bool)) string {
	var b strings.Builder
	for _, seg := range sortSegments(segs) {
		c, ok := cidr(seg)
		if !ok {
			continue
		}
		b.WriteString("# kill (b): " + seg.Name + " " + c + "\n")
		b.WriteString(bin + " -t filter -A " + chain + " -s " + c + " -o " + tunIfaceName + " -j ACCEPT\n")
		if kill.wanOK() {
			b.WriteString(bin + " -t filter -A " + chain + " -s " + c + " -o " + kill.Wan +
				markExclusion(kill.Marks) + " -j REJECT --reject-with " + rejectWith + "\n")
		}
	}
	return b.String()
}

// killswitchScript4 — v4-гард: clamp-mss-to-pmtu на tun-интерфейсе (оба
// направления форварда) + per-segment лимиты (icmp per-srcip, hashlimit новых
// конн per-srcip mask 32, connlimit mask 32) + kill-секция слоя (b) перед
// -D+-I FORWARD: clamp обязан увидеть SYN до терминального ACCEPT (иначе
// MTU-чёрная дыра), лимиты сохраняют DoS-гард и на utkg-путе. Позиция:
// -D+-I FORWARD 1 — ПЕРЕД ndm-цепочками, детерминированно (паттерн SBREDIRECT).
func killswitchScript4(segs []tunSegmentInput, kill ksKill) string {
	var b strings.Builder
	b.WriteString(`# KILLSWITCH4 (ADR-0002 п.6b/8): supervisor-гард FORWARD для tun-сегментов:
# DoS-лимиты (п.8) + kill-направление слоя (b) — REJECT WAN-egress при route-drift.
/opt/sbin/iptables -t filter -N ` + ksChain4 + ` 2>/dev/null
/opt/sbin/iptables -t filter -F ` + ksChain4 + `
/opt/sbin/iptables -t filter -A ` + ksChain4 + ` -o ` + tunIfaceName + ` -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
/opt/sbin/iptables -t filter -A ` + ksChain4 + ` -i ` + tunIfaceName + ` -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
`)
	for _, seg := range sortSegments(segs) {
		if seg.CIDR4 == "" {
			continue // resolver пустую подсеть не пропускает — страховка
		}
		b.WriteString("# " + seg.Name + " " + seg.CIDR4 + "\n")
		b.WriteString("/opt/sbin/iptables -t filter -A " + ksChain4 + " -s " + seg.CIDR4 +
			" -p icmp --icmp-type echo-request -m hashlimit --hashlimit-above " + ksIcmpRate +
			" --hashlimit-burst " + ksIcmpBurst +
			" --hashlimit-mode srcip --hashlimit-name kgate_ks4_icmp -j REJECT --reject-with " + ksRejectICMP + "\n")
		b.WriteString("/opt/sbin/iptables -t filter -A " + ksChain4 + " -s " + seg.CIDR4 +
			" -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-above " + ksConnRate +
			" --hashlimit-burst " + ksConnBurst +
			" --hashlimit-mode srcip --hashlimit-srcip-mask " + ksConnMask +
			" --hashlimit-name kgate_ks4_tcp -j REJECT --reject-with tcp-reset\n")
		b.WriteString("/opt/sbin/iptables -t filter -A " + ksChain4 + " -s " + seg.CIDR4 +
			" -p tcp -m connlimit --connlimit-above " + ksConnCap +
			" --connlimit-mask " + ksConnMask + " -j REJECT --reject-with tcp-reset\n")
	}
	b.WriteString(killSection(segs, kill, "/opt/sbin/iptables", ksChain4, ksRejectHost4,
		func(s tunSegmentInput) (string, bool) { return s.CIDR4, s.CIDR4 != "" }))
	b.WriteString(`/opt/sbin/iptables -t filter -D FORWARD -j ` + ksChain4 + ` 2>/dev/null
/opt/sbin/iptables -t filter -I FORWARD 1 -j ` + ksChain4 + `
echo "killswitch4-applied kill-wan=` + kill.echo() + ` ndm-marks=` + strconv.Itoa(len(kill.Marks)) +
		` nf_conntrack.max=not-applied(M1-manual,ADR-0002.8)"
`)
	return b.String()
}

// killswitchScript6 — v6-гард: fail-fast REJECT v6-форварда block-сегментов
// (ADR-0002 п.3: REJECT, не тихий дроп; эволюция SBREDIR6-паттерна — сам
// SBREDIR6 DNS-блок сохраняется без изменений) + per-segment лимиты по
// source-subnet + kill-секция слоя (b) после clamp-mss (перед -D+-I FORWARD).
// Ключ block-правила — входной мост сегмента: правило префикс-независимо
// (PD-ротация безопасна) и накрывает link-local тоже.
func killswitchScript6(segs []tunSegmentInput, kill ksKill) string {
	var b strings.Builder
	b.WriteString(`# KILLSWITCH6 (ADR-0002 п.6b/8/3): v6-гард FORWARD — fail-fast REJECT
# v6-форварда block-сегментов, лимиты tun-сегментов по source-subnet,
# kill-направление слоя (b) — REJECT WAN-egress при route-drift.
/opt/sbin/ip6tables -t filter -N ` + ksChain6 + ` 2>/dev/null
/opt/sbin/ip6tables -t filter -F ` + ksChain6 + `
`)
	for _, seg := range sortSegments(segs) {
		if seg.IPv6 == model.IPv6Block {
			b.WriteString("# fail-fast v6-block: " + seg.Name + " (via " + seg.Iface + ")\n")
			b.WriteString("/opt/sbin/ip6tables -t filter -A " + ksChain6 + " -i " + seg.Iface +
				" -j REJECT --reject-with " + ksRejectICMP6 + "\n")
		}
	}
	for _, seg := range sortSegments(segs) {
		if seg.CIDR6 == "" {
			continue // v6-префикс не резолвился — лимиты сегмента честно не генерятся
		}
		b.WriteString("# " + seg.Name + " " + seg.CIDR6 + "\n")
		b.WriteString("/opt/sbin/ip6tables -t filter -A " + ksChain6 + " -s " + seg.CIDR6 +
			" -p ipv6-icmp --icmpv6-type echo-request -m hashlimit --hashlimit-above " + ksIcmpRate +
			" --hashlimit-burst " + ksIcmpBurst +
			" --hashlimit-mode srcip --hashlimit-name kgate_ks6_icmp -j REJECT --reject-with " + ksRejectICMP6 + "\n")
		b.WriteString("/opt/sbin/ip6tables -t filter -A " + ksChain6 + " -s " + seg.CIDR6 +
			" -p tcp -m conntrack --ctstate NEW -m hashlimit --hashlimit-above " + ksConnRate +
			" --hashlimit-burst " + ksConnBurst +
			" --hashlimit-mode srcip --hashlimit-srcip-mask " + ksConnMask +
			" --hashlimit-name kgate_ks6_tcp -j REJECT --reject-with " + ksRejectICMP6 + "\n")
		b.WriteString("/opt/sbin/ip6tables -t filter -A " + ksChain6 + " -s " + seg.CIDR6 +
			" -p tcp -m connlimit --connlimit-above " + ksConnCap +
			" --connlimit-mask " + ksConnMask + " -j REJECT --reject-with " + ksRejectICMP6 + "\n")
	}
	b.WriteString(`/opt/sbin/ip6tables -t filter -A ` + ksChain6 + ` -o ` + tunIfaceName + ` -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
/opt/sbin/ip6tables -t filter -A ` + ksChain6 + ` -i ` + tunIfaceName + ` -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
`)
	b.WriteString(killSection(segs, kill, "/opt/sbin/ip6tables", ksChain6, ksRejectICMP6,
		func(s tunSegmentInput) (string, bool) {
			return s.CIDR6, s.CIDR6 != "" && s.IPv6 == model.IPv6Tunnel
		}))
	b.WriteString(`/opt/sbin/ip6tables -t filter -D FORWARD -j ` + ksChain6 + ` 2>/dev/null
/opt/sbin/ip6tables -t filter -I FORWARD 1 -j ` + ksChain6 + `
echo "killswitch6-applied kill-wan=` + kill.echo() + ` ndm-marks=` + strconv.Itoa(len(kill.Marks)) +
		` nf_conntrack.max=not-applied(M1-manual,ADR-0002.8)"
`)
	return b.String()
}

// echo — честный вербальный статус kill-слоя в echo-строке скрипта (M1
// прогоняет скрипт руками и видит, на что рассчитан apply): aim-интерфейс
// или none, число найденных ndm-марок.
func (k ksKill) echo() string {
	if k.wanOK() {
		return k.Wan
	}
	return "none"
}

// killswitchRemoveScript — снятие цепочек (SIGTERM / переход в легаси): все
// вербы — снятие возможно-отсутствующих артефактов, т.е. идемпотентные пробы.
func killswitchRemoveScript() string {
	return `/opt/sbin/iptables -t filter -D FORWARD -j ` + ksChain4 + ` 2>/dev/null
/opt/sbin/iptables -t filter -F ` + ksChain4 + ` 2>/dev/null
/opt/sbin/iptables -t filter -X ` + ksChain4 + ` 2>/dev/null
/opt/sbin/ip6tables -t filter -D FORWARD -j ` + ksChain6 + ` 2>/dev/null
/opt/sbin/ip6tables -t filter -F ` + ksChain6 + ` 2>/dev/null
/opt/sbin/ip6tables -t filter -X ` + ksChain6 + ` 2>/dev/null
echo killswitch-removed
`
}
