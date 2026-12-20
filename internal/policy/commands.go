package policy

import (
	"fmt"
	"strings"
)

// Command generators for the ndm verbs of the policy-v2 model. Every generated
// string is embedded by the daemon into `ndmc -c "<cmd>"` (daemon.go escapes
// the outer quotes) — generators still reject quote-bearing tokens at the
// boundary so no ndm parse error / injection can pass through.

func checkName(what, name string) error {
	if !ValidPolicyName(name) {
		return fmt.Errorf("%s: %q недопустимо для ndm (буквы/цифры/_/-)", what, name)
	}
	return nil
}

// ValidVerbToken — канонический чарсет-барьер ndm/sh-токена ЧУЖИХ sh-вербов:
// пустое или любой sh-живой символ (" ' ` $ ; & | < > \ \n \r \t пробел) —
// отказ. КАНОН живёт здесь, в листовом package policy (каскад волна-4:
// policy — домен генерации ndm-вербов и нижний слой зависимостей — model
// импортирует policy, обратное невозможно import-циклом); model.NdmVerbTokenOK
// и его отрицание model.ndmUnsafeName — делегации сюда, независимых тел нет.
// До волны-4 checkToken нёс собственную копию чарсета БЕЗ \r — дрейф от
// канона, найденный байт-compare (третий барьер семейства).
func ValidVerbToken(s string) bool {
	return s != "" && !strings.ContainsAny(s, "\"'`$;&|<>\\\n\r\t ")
}

func checkToken(what, s string) error {
	if !ValidVerbToken(s) {
		return fmt.Errorf("%s: %q содержит недопустимые символы", what, s)
	}
	return nil
}

// BindDeviceCmd: `ip hotspot host <MAC> policy <NAME>`; name "" (or "none" is
// resolved by the caller) → the prefix no-form `no ip hotspot host <MAC>
// policy` (truth table 08.11, live router: the suffix form `ip hotspot host
// <MAC> no policy` is an argument parse error [7405602]).
func BindDeviceCmd(mac, name string) (string, error) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !ValidMAC(mac) {
		return "", fmt.Errorf("mac: %q не похож на MAC (aa:bb:cc:dd:ee:ff)", mac)
	}
	if name == "" {
		return "no ip hotspot host " + mac + " policy", nil
	}
	if err := checkName("policy", name); err != nil {
		return "", err
	}
	return "ip hotspot host " + mac + " policy " + name, nil
}

// BindSegmentCmd: `ip hotspot policy <segment> <NAME>` (truth table 08.11,
// live router: `ip hotspot <segment> policy <NAME>` is "no such command"
// [7405600]); name "" → the prefix no-form `no ip hotspot policy <segment>`
// ("Interface X policy cleared"; the value form `no ip hotspot policy <seg>
// <NAME>` is a parse error [7405602]).
func BindSegmentCmd(segment, name string) (string, error) {
	if err := checkToken("segment", segment); err != nil {
		return "", err
	}
	if name == "" {
		return "no ip hotspot policy " + segment, nil
	}
	if err := checkName("policy", name); err != nil {
		return "", err
	}
	return "ip hotspot policy " + segment + " " + name, nil
}

// CreatePolicyCmd: `ip policy <NAME>` — bare object, routes are added separately.
func CreatePolicyCmd(name string) (string, error) {
	if err := checkName("policy", name); err != nil {
		return "", err
	}
	return "ip policy " + name, nil
}

// PolicyDescriptionCmd: `ip policy <NAME> description "<text>"`. The text is
// ndm-quoted here; the daemon's ndmc() escapes it once more for the shell.
// Descriptions are free text (spaces, Cyrillic) — only quote/backslash and
// shell-dangerous characters are rejected.
func PolicyDescriptionCmd(name, desc string) (string, error) {
	if err := checkName("policy", name); err != nil {
		return "", err
	}
	if desc == "" || strings.ContainsAny(desc, "\"\\`$\n\r\t") {
		return "", fmt.Errorf("description: %q содержит недопустимые символы", desc)
	}
	return fmt.Sprintf("ip policy %s description \"%s\"", name, desc), nil
}

// PolicyPermitCmd(permit=false → deny): `ip policy <NAME> [no ]permit global <iface>`
// — the escape/tunnel recipe from the design (escape = permit ISP + no permit
// Proxy0; tunnel = permit Proxy0 + no permit ISP).
func PolicyPermitCmd(name, iface string, permit bool) (string, error) {
	if err := checkName("policy", name); err != nil {
		return "", err
	}
	if err := checkToken("interface", iface); err != nil {
		return "", err
	}
	verb := "permit"
	if !permit {
		verb = "no permit"
	}
	return fmt.Sprintf("ip policy %s %s global %s", name, verb, iface), nil
}

// DeletePolicyCmd: `no ip policy <NAME>`. Callers must re-point bindings first
// (design back-compat rule) — ndm refuses deletion while bindings remain.
func DeletePolicyCmd(name string) (string, error) {
	if err := checkName("policy", name); err != nil {
		return "", err
	}
	return "no ip policy " + name, nil
}

// Show verbs and friends (fixed strings, no parameters — no validation needed).
const (
	ShowHotspotCmd = "show ip hotspot"
	ShowPolicies   = "show ip policy"
	// ShowRunningConfigCmd is the binding SOURCE OF TRUTH on KeeneticOS 4.x:
	// `show ip hotspot` renders `policy:` EMPTY for bound hosts (field E2E
	// 2026-11-11), the per-host show renders it but needs one call per host;
	// running-config carries `host <MAC> policy <NAME>` for every binding in
	// a single call.
	ShowRunningConfigCmd = "show running-config"
	SaveCmd              = "system configuration save"
)

// SetGlobalPriorityCmd: `interface Proxy0 ip global <prio>` — policy-v2 sets
// 1200 so ISP (1000) stays the honest default and bind decides everything.
func SetGlobalPriorityCmd(priority int) string {
	return fmt.Sprintf("interface Proxy0 ip global %d", priority)
}
