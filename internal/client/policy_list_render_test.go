package client

// policy_list_render_test — P2-6: host rows show the SEGMENT-EFFECTIVE
// policy. An unbound host inherits its segment's binding (ndm
// `ip hotspot policy <segment> <name>`), so the old unconditional
// "(дефолт: напрямую)" lied whenever the segment overrode (field case:
// Home=VPN rendered as "direct"). MACs are fictional (RFC 7084-style,
// policy_drift_test discipline).

import (
	"io"
	"os"
	"strings"
	"testing"
)

// captureStdout runs fn with os.Stdout redirected into a pipe and returns
// what was written (tabwriter captures the writer at call time — replace
// os.Stdout BEFORE fn runs).
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = old }()
	fn()
	w.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPolicyPrintHosts_SegmentEffective(t *testing.T) {
	hosts := []policyHostView{
		// unbound host in a BOUND segment → effective = segment policy
		{Hostname: "tv", IP: "192.168.1.40", MAC: "5c:eb:f6:aa:bb:01", Segment: "Home"},
		// own binding WINS over the segment (explicit beats inherited)
		{Hostname: "nas", IP: "192.168.1.50", MAC: "5c:eb:f6:aa:bb:02", Segment: "Home", Policy: "NO-VPN"},
		// unbound host in an UNBOUND segment → honest direct default
		{Hostname: "prn", IP: "192.168.1.60", MAC: "5c:eb:f6:aa:bb:03", Segment: "IoT"},
		// no segment info at all → honest direct default
		{Hostname: "esp", IP: "192.168.1.70", MAC: "5c:eb:f6:aa:bb:04"},
	}
	segs := []policySegmentView{
		{Name: "Home", Policy: "VPN"},
		{Name: "IoT", Policy: ""},
	}
	out := captureStdout(t, func() { policyPrintHosts(hosts, segs) })

	cases := []struct {
		name string
		want string
	}{
		{"segment-inherited", "(сегмент Home: VPN)"},
		{"own-binding-plain", "NO-VPN"},
		{"unbound-segment-default", "(дефолт: напрямую)"},
		{"no-segment-default", "(дефолт: напрямую)"},
	}
	for _, c := range cases {
		if !strings.Contains(out, c.want) {
			t.Errorf("%s: в выводе нет %q:\n%s", c.name, c.want, out)
		}
	}
	// the inherited marker must appear exactly once (only the unbound Home host)
	if n := strings.Count(out, "(сегмент Home: VPN)"); n != 1 {
		t.Errorf("(сегмент Home: VPN) встречается %d раз, ожидался 1:\n%s", n, out)
	}
	// the direct default must appear exactly twice (IoT + no-segment hosts)
	if n := strings.Count(out, "(дефолт: напрямую)"); n != 2 {
		t.Errorf("(дефолт: напрямую) встречается %d раз, ожидалось 2:\n%s", n, out)
	}
	// the host with own binding must NOT be rendered as inherited/default
	tvLine := strings.Contains(out, "tv") // header presence sanity
	if !tvLine {
		t.Fatalf("хост tv потерян из вывода:\n%s", out)
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "nas") && (strings.Contains(line, "сегмент") || strings.Contains(line, "дефолт")) {
			t.Errorf("host nas has own binding but rendered as inherited/default: %q", line)
		}
	}
}

func TestPolicyPrintHosts_EmptySegments(t *testing.T) {
	// no segments in the reply (legacy daemon shape) → every unbound host
	// falls back to the direct default, no panic on the empty map
	hosts := []policyHostView{
		{Hostname: "tv", IP: "192.168.1.40", MAC: "5c:eb:f6:aa:bb:01", Segment: "Home"},
	}
	out := captureStdout(t, func() { policyPrintHosts(hosts, nil) })
	if !strings.Contains(out, "(дефолт: напрямую)") {
		t.Errorf("пустой список сегментов должен давать честный дефолт:\n%s", out)
	}
}
