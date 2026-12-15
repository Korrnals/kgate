package daemon

// security_chains — скрипты supervisor-цепочек KILLSWITCH4/6 (kgate-009,
// ADR-0002 п.6b/8): DoS-гард FORWARD для tun-сегментов (класс CWE-400 —
// неограниченное потребление ресурсов на 1 ГБ ОЗУ) + fail-fast v6-блок (п.3).
//
// Слой (a) двуслойного kill-switch — ядерный (route-engine kgate-008: смерть
// tun → purge маршрутов utkg → lookup 7900 пуст → 8000 unreachable);
// kill-направление REJECT WAN-egress с исключением ndm-fwmark (per-device
// NO-VPN) требует fwmark-контракта kgate-008 — здесь НЕ изобретается.
// Цепочки по source-subnet иммунны к route-drift ndm (п.6b) и восстанавливают
// позицию 1 каждый тик (гейт G2).
//
// Дисциплина 2>/dev/null (ADR-0002 п.8): глушатся ТОЛЬКО идемпотентные пробы
// (-N создание существующей цепочки, -D/-C снятие отсутствующего правила);
// мутирующие вербы (-F/-A/-I) — громкие: отказ виден в sh-выводе (ERR-префикс
// поднимается вызывающим в лог). nf_conntrack.max скриптом НЕ применяется —
// sysctl на ядре 4.9-ndm может не примениться, честный вербальный статус в
// echo (ручной шаг пробы M1, kgate-011).

import (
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
)

// killswitchScript4 — v4-гард: clamp-mss-to-pmtu на tun-интерфейсе (оба
// направления форварда) + per-segment лимиты (icmp per-srcip, hashlimit новых
// конн per-srcip mask 32, connlimit mask 32). Позиция: -D+-I FORWARD 1 —
// ПЕРЕД ndm-цепочками, детерминированно (паттерн SBREDIRECT).
func killswitchScript4(segs []tunSegmentInput) string {
	var b strings.Builder
	b.WriteString(`# KILLSWITCH4 (ADR-0002 п.6b/8): supervisor-гард FORWARD для tun-сегментов.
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
	b.WriteString(`/opt/sbin/iptables -t filter -D FORWARD -j ` + ksChain4 + ` 2>/dev/null
/opt/sbin/iptables -t filter -I FORWARD 1 -j ` + ksChain4 + `
echo "killswitch4-applied nf_conntrack.max=not-applied(M1-manual,ADR-0002.8)"
`)
	return b.String()
}

// killswitchScript6 — v6-гард: fail-fast REJECT v6-форварда block-сегментов
// (ADR-0002 п.3: REJECT, не тихий дроп; эволюция SBREDIR6-паттерна — сам
// SBREDIR6 DNS-блок сохраняется без изменений) + per-segment лимиты по
// source-subnet. Ключ block-правила — входной мост сегмента: правило
// префикс-независимо (PD-ротация безопасна) и накрывает link-local тоже.
func killswitchScript6(segs []tunSegmentInput) string {
	var b strings.Builder
	b.WriteString(`# KILLSWITCH6 (ADR-0002 п.6b/8/3): v6-гард FORWARD — fail-fast REJECT
# v6-форварда block-сегментов + лимиты tun-сегментов по source-subnet.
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
/opt/sbin/ip6tables -t filter -D FORWARD -j ` + ksChain6 + ` 2>/dev/null
/opt/sbin/ip6tables -t filter -I FORWARD 1 -j ` + ksChain6 + `
echo "killswitch6-applied nf_conntrack.max=not-applied(M1-manual,ADR-0002.8)"
`)
	return b.String()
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
