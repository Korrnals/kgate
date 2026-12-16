package daemon

// Тесты СТРУКТУРЫ netlink-вербов route-engine (kgate-017). Default-маршрут
// через dev без шлюза обязан нести ЯВНЫЙ zero-dst: vishvananda/netlink
// отклоняет Route без Dst/Src/Gw ("either Dst.IP, Src.IP or Gw must be set" —
// поле 16.12, live). Живая нога вербов — routes_netlink_live_test.go
// (root + KGATE_NETLINK_LIVE=1), здесь — чистая структура.

import (
	"encoding/binary"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// TestZeroRouteDst — zero-префикс обоих семейств: IP unspecified, маска /0.
func TestZeroRouteDst(t *testing.T) {
	v4 := zeroRouteDst(famV4)
	if !v4.IP.Equal(net.IPv4zero) {
		t.Fatalf("v4: dst %v, хочу 0.0.0.0", v4.IP)
	}
	if ones, bits := v4.Mask.Size(); ones != 0 || bits != 32 {
		t.Fatalf("v4: маска %v (ones=%d bits=%d), хочу /0 на 32", v4.Mask, ones, bits)
	}
	v6 := zeroRouteDst(famV6)
	if !v6.IP.Equal(net.IPv6zero) {
		t.Fatalf("v6: dst %v, хочу ::", v6.IP)
	}
	if ones, bits := v6.Mask.Size(); ones != 0 || bits != 128 {
		t.Fatalf("v6: маска %v (ones=%d bits=%d), хочу /0 на 128", v6.Mask, ones, bits)
	}
}

// TestReplaceRouteStructure — вербы таблиц-собственности несут явный zero-dst
// обоих семейств: tun (default dev utkg, RTN_UNICAST, с LinkIndex) и block
// (unreachable default, RTN_UNREACHABLE, без LinkIndex).
func TestReplaceRouteStructure(t *testing.T) {
	tun := tunReplaceRoute(7, 5401, famV4)
	if tun.LinkIndex != 7 || tun.Table != 5401 {
		t.Fatalf("tun v4: link/table %d/%d, хочу 7/5401", tun.LinkIndex, tun.Table)
	}
	if tun.Type != unix.RTN_UNICAST {
		t.Fatalf("tun v4: type %d, хочу RTN_UNICAST", tun.Type)
	}
	if !isZeroNet(tun.Dst) || !tun.Dst.IP.Equal(net.IPv4zero) {
		t.Fatalf("tun v4: dst %v, хочу явный 0.0.0.0/0", tun.Dst)
	}
	tun6 := tunReplaceRoute(9, 5403, famV6)
	if !isZeroNet(tun6.Dst) || !tun6.Dst.IP.Equal(net.IPv6zero) {
		t.Fatalf("tun v6: dst %v, хочу явный ::/0", tun6.Dst)
	}

	block := blockReplaceRoute(5402, famV4)
	if block.Table != 5402 || block.LinkIndex != 0 {
		t.Fatalf("block v4: table/link %d/%d, хочу 5402/0", block.Table, block.LinkIndex)
	}
	if block.Type != unix.RTN_UNREACHABLE {
		t.Fatalf("block v4: type %d, хочу RTN_UNREACHABLE", block.Type)
	}
	if !isZeroNet(block.Dst) || !block.Dst.IP.Equal(net.IPv4zero) {
		t.Fatalf("block v4: dst %v, хочу явный 0.0.0.0/0", block.Dst)
	}
	block6 := blockReplaceRoute(5404, famV6)
	if block6.Type != unix.RTN_UNREACHABLE || !isZeroNet(block6.Dst) || !block6.Dst.IP.Equal(net.IPv6zero) {
		t.Fatalf("block v6: type/dst %d/%v, хочу RTN_UNREACHABLE + явный ::/0", block6.Type, block6.Dst)
	}
}

// TestIsZeroNet — свёрка default в обеих формах: nil (dump без RTA_DST) и
// явный zero-префикс; не-default (подсеть, host, /32) — false.
func TestIsZeroNet(t *testing.T) {
	cases := []struct {
		name string
		cidr string // "" = nil-нетворк
		want bool
	}{
		{"nil", "", true},
		{"v4-default", "0.0.0.0/0", true},
		{"v6-default", "::/0", true},
		{"v4-subnet", "192.168.1.0/24", false},
		{"v4-host-zero", "0.0.0.0/32", false},
		{"v6-subnet", "2001:db8::/32", false},
		{"v6-host", "::1/128", false},
	}
	for _, c := range cases {
		var n *net.IPNet
		if c.cidr != "" {
			n = testCIDR(c.cidr)
		}
		if got := isZeroNet(n); got != c.want {
			t.Fatalf("%s: isZeroNet(%q) = %v, хочу %v", c.name, c.cidr, got, c.want)
		}
	}
}

// TestScanNetlinkAddrs_OverflowBounds — каскад 16.12 P2 (security leg):
// кривой nlmsg_len (0x7FFFFFFF) в unicast-датаграмме от локального процесса
// на mipsle (int32) уводил off в отрицательное → паника демона. Обязан
// вернуть без паники и без событий.
func TestScanNetlinkAddrs_OverflowBounds(t *testing.T) {
	ch := make(chan struct{}, 8)
	buf := make([]byte, 64)
	binary.LittleEndian.PutUint32(buf[0:4], 0x7FFFFFFF) // кривая «длина»
	binary.LittleEndian.PutUint16(buf[4:6], unix.RTM_NEWADDR)
	scanNetlinkAddrs(buf, ch) // без паники
	if len(ch) != 0 {
		t.Fatal("кривой datagram не должен генерировать события")
	}
	// усечённый хвост: len не кратно align — тоже тихий return
	buf2 := make([]byte, 24)
	binary.LittleEndian.PutUint32(buf2[0:4], 24)
	binary.LittleEndian.PutUint16(buf2[4:6], unix.RTM_NEWADDR)
	scanNetlinkAddrs(buf2[0:20], ch)
	if len(ch) != 0 {
		t.Fatal("усечённый datagram не должен генерировать события")
	}
}
