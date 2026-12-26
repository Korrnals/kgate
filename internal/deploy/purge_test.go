// purge_test.go — тесты kgate purge (C7): полнота плана по инвентарю,
// confirm-гейт (TTY/--yes), dry-run отказ, идемпотентность, байт-инварианты
// do-not-touch, бэкап-до-удалений, свип-вердикт, критерий openssh-server,
// kernel-чистка, атрибуция диффа running-config. Роутер — in-memory
// эмулятор purgeRouter (транспортный сеам; консольная механика Runner
// продовая — прецедент revRouter/setup_revision_test.go).
package deploy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	"kgate/internal/model"
)

// ---- эмулятор роутера ----

// purgeRouter — in-memory роутер: файловая система, ndm running-config/route,
// iptables/ip-правила, процессы, opkg. Скрипты диспетчируются по фазовым
// маркерам purge (echo "phase:kgate-purge-…"), неизвестный скрипт = fail-loud.
type purgeRouter struct {
	t             *testing.T
	files         map[string]string
	dirs          map[string]bool
	events        []string
	runningCfg    []string            // строки show running-config
	routeRows     []string            // строки show ip route
	ipt4nat       []string            // specs nat
	ipt4filter    []string            // specs filter
	ipt6filter    []string            // specs filter ip6tables
	ipRules       []string            // строки ip rule show
	ipTables      map[string][]string // таблица → маршруты
	utkg          bool
	psLines       []string // строки ps w
	installed     []string // opkg list-installed (имена)
	listening2222 bool
	failBackup    bool
	rcUnslung     int             // kgate-строки в rc.unslung (0 = чисто)
	noRm          map[string]bool // пути, сопротивляющиеся удалению (свип-фейк)
}

func newPurgeRouter(t *testing.T) *purgeRouter {
	return &purgeRouter{
		t:        t,
		files:    map[string]string{},
		dirs:     map[string]bool{},
		noRm:     map[string]bool{},
		ipTables: map[string][]string{},
	}
}

func (rr *purgeRouter) event(e string) { rr.events = append(rr.events, e) }

func (rr *purgeRouter) saw(e string) bool {
	for _, x := range rr.events {
		if x == e {
			return true
		}
	}
	return false
}

func (rr *purgeRouter) eventIndex(e string) int {
	for i, x := range rr.events {
		if x == e {
			return i
		}
	}
	rr.t.Fatalf("событие %q не найдено", e)
	return -1
}

func (rr *purgeRouter) putFile(p, content string) { rr.files[p] = content }
func (rr *purgeRouter) putDir(p string)           { rr.dirs[p] = true }

// seedInstalled — РОУТЕР ПОСЛЕ ПОЛНОЙ УСТАНОВКИ (все фазы setup+deploy).
func (rr *purgeRouter) seedInstalled() {
	// ipk-payload (filesUntarScript)
	rr.putFile("/opt/sbin/kgate", "kgate-binary")
	rr.putFile("/opt/sbin/sing-box", "sing-box-binary")
	rr.putFile("/opt/etc/ndm-commands.sh", "#!/bin/sh\n")
	rr.putFile("/opt/etc/init.d/S99kgate", "#!/bin/sh\n")
	// ревизия (setup_revision.go)
	rr.putFile("/opt/etc/init.d/S45sshd-kgate", "#!/bin/sh\n")
	rr.putFile("/opt/etc/kgate/sshd_config_kgate", "Port 2222\n")
	rr.putFile("/opt/etc/kgate/kgate_authorized_keys", "ssh-ed25519 AAAA kgate-managed")
	// /opt/etc/kgate утилита
	yml, _ := yamlMarshal(seedClientConfig())
	rr.putFile("/opt/etc/kgate/kgate.yaml", string(yml))
	rr.putFile("/opt/etc/kgate/deploy.epoch", "1")
	rr.putFile("/opt/etc/kgate/intent", "up")
	rr.putFile("/opt/etc/kgate/subscribe-state.json", `{"resolved":{"nas.local":"192.168.1.55"}}`)
	rr.putFile("/opt/etc/kgate/policy-baseline.json", `{"devices":{},"segments":{}}`)
	rr.putFile("/opt/etc/kgate/deploy.result", "{}")
	rr.putFile("/opt/etc/kgate/engine.pin", "version=1")
	rr.putFile("/opt/etc/kgate/engine.guard-state", "x")
	rr.putFile("/opt/etc/kgate/osc-state-deploy.json", "{}")
	rr.putFile("/opt/etc/kgate/ca.crt", "ca")
	// движок
	rr.putFile("/opt/etc/sing-box/config.json", "{}")
	rr.putFile("/opt/etc/sing-box/rulesets/geosite.srs", "srs")
	// логи
	rr.putFile("/opt/var/log/kgate.log", "log")
	rr.putFile("/opt/var/log/kgate-boot.log", "boot")
	rr.putFile("/opt/var/log/singbox.log", "sb")
	// run-state
	rr.putFile("/opt/var/run/kgate.pid", "111")
	rr.putFile("/opt/var/run/sshd_kgate.pid", "222")
	rr.putFile("/opt/var/run/kgate-singbox.pid", "333")
	// учётный мир (владельческие строки — байт-инвариант)
	rr.files["/opt/etc/passwd"] = "root:x:0:0:root:/root:/bin/sh\nsshd:x:100:100:sshd:/opt/etc/ssh:/bin/false\nkgate:!:1001:1001:kgate sftp channel:/opt/home/kgate:/bin/false\n"
	rr.files["/opt/etc/group"] = "root:x:0:\nsshd:x:100:\nkgate:x:1001:\n"
	rr.putDir("/opt/home/kgate")
	rr.putDir("/opt/var/spool/kgate")
	rr.putDir("/opt/var/log/kgate")
	rr.putDir("/opt/etc/kgate")
	rr.putDir("/opt/etc/sing-box")
	// владельческие ключи (do-not-touch)
	rr.putFile("/opt/etc/ssh/authorized_keys", "ssh-ed25519 OWNER-KEY-1 comment-owner")
	rr.putFile("/root/.ssh/authorized_keys", "ssh-ed25519 OWNER-KEY-2 root")
	// процессы: наш инстанс :2222 + ЧУЖОЙ dropbear :222 (владельческий)
	rr.psLines = []string{
		" 222 pts/0 S 0:01 /opt/sbin/sshd -f /opt/etc/kgate/sshd_config_kgate",
		" 333 ? Ss 0:10 dropbear -p 222 -A /opt/etc/dropbear/passwd",
	}
	rr.listening2222 = true
	rr.installed = []string{"openssh-server", "iptables", "kmod-usb-storage"}
	// ndm-объекты (running-config): kgate + владельческий SNX-статик
	rr.runningCfg = []string{
		"ip host nas.local 192.168.1.55",
		"ip host owner-static.example 10.10.0.9", // владельческая запись — НЕ трогается
		"ip name-server 8.8.8.8",                 // владельческий name-server — НЕ декларация kgate
		"ip name-server 77.88.8.8",               // декларированный апстрим kgate
		"ip name-server 192.168.1.1:5354",        // мост dns-in kgate
		"ip route 203.0.113.77 192.168.1.254",    // пин kgate (GW-форма)
		"ip route 185.98.80.138 ISP",             // SNX-статик владельца — НЕ трогается
		"ip policy VPN",
		"ip policy VPN description \"Туннель\"",
		"ip policy NO-VPN",
		"interface Proxy0",
		"    description \"HYST VPN (sing-box)\"",
		"    security-level public",
		"    ip global 1200",
		"    proxy protocol socks5",
		"    proxy upstream 127.0.0.1 1090",
	}
	rr.routeRows = []string{
		"0.0.0.0/0 192.168.1.254 ISP",
		"0.0.0.0/0 Proxy0",
		"203.0.113.77/32 192.168.1.254 ISP", // пин kgate
		"203.0.113.99/32 192.168.1.254 ISP", // daemon-era /32 (Resolved подписки)
		"185.98.80.138/32 0.0.0.0 ISP",      // SNX-статик владельца — НЕ трогается
	}
	// kernel-артефакты демона
	rr.ipt4nat = []string{
		"-N KGEXITNAT",
		"-A POSTROUTING -j KGEXITNAT",
		"-N SBREDIRECT",
		"-A PREROUTING -j SBREDIRECT",
		"-A OUTPUT -p udp -d 127.0.0.1 --dport 53 ! --sport 5398 -j REDIRECT --to-ports 5399",
	}
	rr.ipt4filter = []string{"-N KILLSWITCH4", "-A FORWARD -j KILLSWITCH4", "-A INPUT -i utkg -j ACCEPT"}
	rr.ipt6filter = []string{"-N KILLSWITCH6", "-A FORWARD -j KILLSWITCH6"}
	rr.ipRules = []string{"96:\tfrom 192.168.1.55 lookup main", "97:\tfrom 192.168.1.55 lookup 5401", "7850:\tfrom 192.168.1.0/24 to 192.168.1.0/24 lookup main", "7900:\tfrom 192.168.1.0/24 lookup 5401", "8000:\tfrom 192.168.1.0/24 lookup 5402"}
	rr.ipTables["5401"] = []string{"default dev utkg"}
	rr.ipTables["5402"] = []string{"unreachable"}
	rr.utkg = true
}

// seedClientConfig — ноутбучный конфиг (декларации purge).
func seedClientConfig() *model.Config {
	c := &model.Config{
		Host:     "emulated-router",
		SSHPort:  222,
		SSHUser:  "root",
		ServerIP: "203.0.113.77",
	}
	c.DNS.Hosts = map[string]string{"nas.local": "192.168.1.55"}
	c.DNS.Upstreams = []model.DNSUpstream{{Server: "77.88.8.8"}}
	return c
}

func (rr *purgeRouter) ownerPasswdNoKgate() string {
	s := rr.files["/opt/etc/passwd"]
	lines := []string{}
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(l, "kgate:") {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "\n")
}

func shaOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// kernelLeftCount — счётчик остатков (зеркало probe-скрипта).
func (rr *purgeRouter) kernelLeftCount() int {
	n := 0
	for _, s := range rr.ipt4nat {
		if strings.Contains(s, "KILLSWITCH") || strings.Contains(s, "KGEXITNAT") || strings.Contains(s, "SBREDIRECT") {
			n++
		}
	}
	for _, s := range rr.ipt4filter {
		if strings.Contains(s, "KILLSWITCH") || strings.Contains(s, "utkg") {
			n++
		}
	}
	for _, s := range rr.ipt6filter {
		if strings.Contains(s, "KILLSWITCH") || strings.Contains(s, "utkg") {
			n++
		}
	}
	for _, r := range rr.ipRules {
		for _, pref := range []string{"96:", "97:", "7850:", "7900:", "8000:"} {
			if strings.HasPrefix(r, pref) {
				n++
			}
		}
	}
	for _, t := range []string{"5401", "5402", "5403", "5404"} {
		n += len(rr.ipTables[t])
	}
	if rr.utkg {
		n++
	}
	return n
}

// probeOutput — вывод purgeProbeScript.
func (rr *purgeRouter) probeOutput() string {
	var b strings.Builder
	paths := purgePaths()
	for _, p := range paths {
		if _, ok := rr.files[p]; ok {
			fmt.Fprintf(&b, "P:1:%s\n", p)
		} else if rr.dirs[p] {
			fmt.Fprintf(&b, "P:1:%s\n", p)
		} else {
			fmt.Fprintf(&b, "P:0:%s\n", p)
		}
	}
	// лог-глоб kgate*.log
	for f := range rr.files {
		if strings.HasPrefix(f, "/opt/var/log/kgate") && strings.HasSuffix(f, ".log") {
			fmt.Fprintf(&b, "P:1:%s\n", f)
		}
	}
	// run-state (lock/движковые pid)
	for _, f := range []string{"/opt/var/run/kgate.init.lock", "/opt/var/run/kgate.init.lock.5.broken", "/opt/var/run/kgate-xray.pid", "/opt/var/run/singbox.pid"} {
		if _, ok := rr.files[f]; ok {
			fmt.Fprintf(&b, "P:1:%s\n", f)
		}
	}
	o := 0
	for _, l := range strings.Split(rr.files["/opt/etc/passwd"], "\n") {
		if strings.HasPrefix(l, "kgate:") {
			o++
		}
	}
	g := 0
	for _, l := range strings.Split(rr.files["/opt/etc/group"], "\n") {
		if strings.HasPrefix(l, "kgate:") {
			g++
		}
	}
	fmt.Fprintf(&b, "RCU_LEFT=%d\n", rr.rcUnslung)
	fmt.Fprintf(&b, "KERNEL_LEFT=%d\n", rr.kernelLeftCount())
	fmt.Fprintf(&b, "ACCT:opt=%d group=%d\n", o, g)
	if rr.listening2222 {
		b.WriteString("CHAN:listening\n")
	} else {
		b.WriteString("CHAN:notlistening\n")
	}
	for _, l := range rr.psLines {
		fmt.Fprintf(&b, "PS:%s\n", l)
	}
	for _, f := range []string{"/opt/etc/ssh/authorized_keys", "/root/.ssh/authorized_keys"} {
		if c, ok := rr.files[f]; ok {
			fmt.Fprintf(&b, "OWNERKEY:%s:%s\n", f, shaOf(c))
		} else {
			fmt.Fprintf(&b, "OWNERKEY:%s:\n", f)
		}
	}
	return b.String()
}

// removeRow — удалить строку (если есть) из среза.
func removeRow(list []string, match func(string) bool) []string {
	out := []string{}
	for _, l := range list {
		if !match(l) {
			out = append(out, l)
		}
	}
	return out
}

// dispatch — семантика каждого скрипта purge на эмуляторе.
func (rr *purgeRouter) dispatch(script string) (string, error) {
	switch {
	case strings.Contains(script, purgePhaseMarker+"probe"):
		return rr.probeOutput(), nil

	case strings.Contains(script, purgePhaseMarker+"stack"):
		rr.psLines = removeRow(rr.psLines, func(l string) bool {
			return strings.Contains(l, "sing-box") || strings.Contains(l, "kgate serve")
		})
		rr.event("stack-stop")
		return "stack stopped (verified dead)", nil

	case strings.Contains(script, purgePhaseMarker+"kernel"):
		rr.ipt4nat = nil
		rr.ipt4filter = nil
		rr.ipt6filter = nil
		rr.ipRules = nil
		for t := range rr.ipTables {
			rr.ipTables[t] = nil
		}
		rr.utkg = false
		rr.event("kernel-clean")
		return "kernel cleanup issued", nil

	case strings.Contains(script, purgePhaseMarker+"chan"):
		if rr.listening2222 {
			rr.listening2222 = false
			delete(rr.files, "/opt/var/run/sshd_kgate.pid")
			rr.event("chan-stop")
			return "chan:stopped-verified", nil
		}
		rr.event("chan-stop-clean")
		return "chan:stopped-verified", nil

	case strings.Contains(script, purgePhaseMarker+"backup"):
		rr.event("backup")
		if rr.failBackup {
			return "PURGE_BACKUP=FAILED", fmt.Errorf("tar failed")
		}
		any := false
		for p := range rr.files {
			if strings.HasPrefix(p, "/opt/etc/kgate") || strings.HasPrefix(p, "/opt/etc/sing-box") ||
				strings.HasPrefix(p, "/opt/var/log/") || p == "/opt/etc/passwd" || p == "/opt/etc/group" {
				any = true
				break
			}
		}
		if !any {
			return "PURGE_BACKUP=NONE (нечего бэкапить)", nil
		}
		return "PURGE_BACKUP=/tmp/kgate-purge-backup-20261227-000000.tar.gz size=20480", nil

	case strings.Contains(script, purgePhaseMarker+"account"):
		passwd := rr.files["/opt/etc/passwd"]
		if strings.Contains(passwd, "\nkgate:") || strings.HasPrefix(passwd, "kgate:") {
			rr.files["/opt/etc/passwd"] = rr.ownerPasswdNoKgate()
			rr.event("acct:passwd")
		} else {
			rr.event("acct:clean")
		}
		group := rr.files["/opt/etc/group"]
		if strings.Contains(group, "\nkgate:") || strings.HasPrefix(group, "kgate:") {
			lines := []string{}
			for _, l := range strings.Split(group, "\n") {
				if !strings.HasPrefix(l, "kgate:") {
					lines = append(lines, l)
				}
			}
			rr.files["/opt/etc/group"] = strings.Join(lines, "\n")
			rr.event("acct:group")
		}
		delete(rr.dirs, "/opt/home/kgate")
		delete(rr.dirs, "/opt/var/spool/kgate")
		rr.event("acct:done")
		return "acct:done removed=1", nil

	case strings.Contains(script, purgePhaseMarker+"files"):
		// rm -rf семантика: каталоги инвентаря сносят содержимое
		dirTargets := []string{"/opt/etc/kgate", "/opt/etc/sing-box", "/opt/home/kgate", "/opt/var/spool/kgate", "/opt/var/log/kgate"}
		plainTargets := append(purgePaths(), []string{"/opt/var/log/kgate.log", "/opt/var/log/kgate-boot.log", "/opt/var/log/singbox.log", "/opt/var/log/xray.log", "/opt/var/run/kgate.init.lock", "/opt/var/run/kgate-singbox.pid"}...)
		removeDir := func(d string) bool {
			if rr.noRm[d] {
				return false
			}
			for f := range rr.files {
				if strings.HasPrefix(f, d+"/") {
					delete(rr.files, f)
				}
			}
			delete(rr.dirs, d)
			return true
		}
		for _, d := range dirTargets {
			removeDir(d)
		}
		for _, p := range plainTargets {
			if rr.noRm[p] {
				continue
			}
			delete(rr.files, p)
			delete(rr.dirs, p)
		}
		rr.event("files-rm")
		return "files removed", nil

	case strings.Contains(script, purgePhaseMarker+"pins"):
		// verb-driven эмуляция ndm: удаляем ТОЛЬКО маршруты, чьи IP названы
		// в no-вербах скрипта (SNX-статик владельца в скрипте не назван —
		// остаётся)
		targets := ndmNoRouteTargets(script)
		rr.routeRows = removeRow(rr.routeRows, func(row string) bool {
			prefix := strings.Fields(row)[0]
			ip := strings.TrimSuffix(prefix, "/32")
			return targets[ip] || (targets["0.0.0.0/0"] && strings.Contains(row, "Proxy0"))
		})
		rr.runningCfg = removeRow(rr.runningCfg, func(l string) bool {
			f := strings.Fields(l)
			if len(f) >= 3 && f[0] == "ip" && f[1] == "route" {
				if targets[f[2]] || (targets["0.0.0.0/0"] && f[2] == "Proxy0") {
					return true
				}
			}
			return false
		})
		rr.event("pins-revert")
		return "pins reverted", nil

	case strings.Contains(script, purgePhaseMarker+"dns"):
		hosts, nss := ndmNoDnsTargets(script)
		rr.runningCfg = removeRow(rr.runningCfg, func(l string) bool {
			f := strings.Fields(l)
			if len(f) >= 3 && f[0] == "ip" && f[1] == "host" && hosts[f[2]] {
				return true
			}
			if len(f) >= 2 && f[0] == "name-server" && (nss[f[1]] || hosts[f[1]]) {
				return true
			}
			if len(f) >= 3 && f[0] == "ip" && f[1] == "name-server" && (nss[f[2]] || hosts[f[2]]) {
				return true
			}
			return false
		})
		rr.event("dns-revert")
		return "dns reverted", nil

	case strings.Contains(script, purgePhaseMarker+"ndm-objects"):
		policies := map[string]bool{}
		delProxy0 := false
		for _, m := range ndmVerbArgs(script, "no ip policy ") {
			policies[m] = true
		}
		delProxy0 = strings.Contains(script, "no interface Proxy0")
		out := []string{}
		inProxy0 := false
		for _, l := range rr.runningCfg {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "ip policy ") {
				f := strings.Fields(t)
				if policies[f[2]] {
					continue
				}
			}
			if strings.HasPrefix(t, "interface Proxy0") {
				inProxy0 = true
				if delProxy0 {
					continue
				}
			}
			if inProxy0 && (strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t")) {
				if delProxy0 {
					continue
				}
			}
			inProxy0 = false
			out = append(out, l)
		}
		rr.runningCfg = out
		rr.event("ndm-objects-revert")
		return "ndm objects reverted", nil

	case strings.Contains(script, "KERNEL_LEFT="):
		return fmt.Sprintf("KERNEL_LEFT=%d", rr.kernelLeftCount()), nil

	case strings.Contains(script, "structural dns-in bridge sweep done"):
		_, nss := ndmNoDnsTargets(script)
		rr.runningCfg = removeRow(rr.runningCfg, func(l string) bool {
			f := strings.Fields(l)
			if len(f) >= 3 && f[0] == "ip" && f[1] == "name-server" && nss[f[2]] {
				return true
			}
			return false
		})
		rr.event("bridge-sweep")
		return "structural dns-in bridge sweep done", nil

	case strings.Contains(script, "no ip hotspot"):
		rr.event("policy-bindings-revert")
		return "policy bindings unbound", nil

	case strings.Contains(script, "OWNERKEY:"):
		var b strings.Builder
		for _, f := range []string{"/opt/etc/ssh/authorized_keys", "/root/.ssh/authorized_keys"} {
			if c, ok := rr.files[f]; ok {
				fmt.Fprintf(&b, "OWNERKEY:%s:%s\n", f, shaOf(c))
			}
		}
		return b.String(), nil

	case strings.Contains(script, "opkg remove openssh-server"):
		out := []string{}
		for _, p := range rr.installed {
			if p != "openssh-server" {
				out = append(out, p)
			}
		}
		rr.installed = out
		rr.event("openssh-remove")
		return "openssh-server removed", nil

	case strings.Contains(script, "opkg list-installed"):
		var b strings.Builder
		for _, p := range rr.installed {
			fmt.Fprintf(&b, "%s - 1.0\n", p)
		}
		return b.String(), nil

	case strings.Contains(script, "system configuration save"):
		rr.event("ndm-save")
		return "saved", nil

	case strings.Contains(script, "cat /opt/etc/kgate/policy-baseline.json"):
		return rr.files["/opt/etc/kgate/policy-baseline.json"], nil

	case strings.Contains(script, "KGATE_YAML_ABSENT"):
		if c, ok := rr.files["/opt/etc/kgate/kgate.yaml"]; ok {
			return c, nil
		}
		return "KGATE_YAML_ABSENT", nil

	case strings.Contains(script, "KGATE_SUB_STATE="):
		if c, ok := rr.files["/opt/etc/kgate/subscribe-state.json"]; ok {
			return "KGATE_SUB_STATE=present\n" + c, nil
		}
		return "KGATE_SUB_STATE=absent", nil

	case strings.Contains(script, "ps w"):
		var b strings.Builder
		for _, l := range rr.psLines {
			b.WriteString(l + "\n")
		}
		return b.String(), nil

	}
	rr.t.Fatalf("эмулятор: неизвестный скрипт (первые 120 байт): %.120q", script)
	return "", nil
}

func (rr *purgeRouter) run(script string) (string, error) {
	out, err := rr.dispatch(script)
	if err != nil {
		return out, err
	}
	return out, nil
}

func (rr *purgeRouter) ptyRun(script string) (string, error) {
	switch {
	case strings.Contains(script, "show running-config"):
		return strings.Join(rr.runningCfg, "\n") + "\nNDMC_RC=0", nil
	case strings.Contains(script, "show ip route"):
		return strings.Join(rr.routeRows, "\n") + "\nNDMC_RC=0", nil
	}
	return rr.dispatch(script)
}

func (rr *purgeRouter) upload(data []byte, remoteCmd string) error {
	rr.t.Fatalf("upload в purge не ожидается: %q", remoteCmd)
	return nil
}

func newPurgeTestRunner(t *testing.T, rr *purgeRouter, c *model.Config) *Runner {
	return &Runner{c: c, dry: false, color: false, ssh: rr}
}

// ndm apply-эмуляция для dns/pins ревербов — эффекты применяются прямо в
// семантике dispatch (строки runningCfg удаляются тестом через assert-хелперы).

// ndmVerbArgs — токены после префикса во всех ndmc-вербах скрипта (оба
// стиля кавычек: одиночные у dns/pins-скриптов, двойные у ndm-objects).
func ndmVerbArgs(script, prefix string) []string {
	out := []string{}
	for _, l := range strings.Split(script, "\n") {
		verb := ""
		if i := strings.Index(l, "ndmc -c '"); i >= 0 {
			rest := l[i+len("ndmc -c '"):]
			if j := strings.Index(rest, "'"); j >= 0 {
				verb = rest[:j]
			}
		} else if i := strings.Index(l, `ndmc -c "`); i >= 0 {
			rest := l[i+len(`ndmc -c "`):]
			if j := strings.Index(rest, `"`); j >= 0 {
				verb = rest[:j]
			}
		}
		if strings.HasPrefix(verb, prefix) {
			out = append(out, strings.TrimSpace(strings.TrimPrefix(verb, prefix)))
		}
	}
	return out
}

// ndmNoRouteTargets — множество IP из no ip route вербов.
func ndmNoRouteTargets(script string) map[string]bool {
	m := map[string]bool{}
	for _, t := range ndmVerbArgs(script, "no ip route ") {
		f := strings.Fields(t)
		if len(f) >= 1 {
			m[f[0]] = true
		}
	}
	return m
}

// ndmNoDnsTargets — множества fqdn и name-server из no-вербов dns-скрипта.
func ndmNoDnsTargets(script string) (map[string]bool, map[string]bool) {
	hosts := map[string]bool{}
	nss := map[string]bool{}
	for _, t := range ndmVerbArgs(script, "no ip host ") {
		hosts[t] = true
	}
	for _, t := range ndmVerbArgs(script, "no ip name-server ") {
		nss[t] = true
	}
	return hosts, nss
}

// ---- тесты ----

// TestPurge_PlanCoversInventory — план содержит КАЖДЫЙ путь/объект инвентаря;
// ключевые ids реестра запиннены (мандат: инвентарь полон).
func TestPurge_PlanCoversInventory(t *testing.T) {
	plan := PurgePlan(seedClientConfig())
	mustHave := []string{
		"/opt/sbin/kgate", "/opt/sbin/sing-box", "/opt/etc/ndm-commands.sh",
		"/opt/etc/init.d/S99kgate", "/opt/etc/init.d/S45sshd-kgate",
		"/opt/etc/kgate", "/opt/etc/sing-box",
		"/opt/home/kgate", "/opt/var/spool/kgate",
		"/opt/etc/passwd", "/opt/etc/group",
		"Proxy0", "policy VPN", "NO-VPN", "VPN-TV", "VPN-Laptops-Phones", "DIRECT-NOVPN",
		"KILLSWITCH", "KGEXITNAT", "SBREDIRECT", "utkg",
		"96/97/7850/7900/8000", "5401/5402/5403/5404",
		"openssh-server", "iptables",
		"185.98.80.138", // do-not-touch SNX упомянут в плане
		"kgate_authorized_keys", "sshd_config_kgate",
		"osc-state", "engine.pin", "engine.guard-state", "policy-baseline", "deploy.result",
		"subscribe-state", "kgate-boot.log", "singbox.log",
		"rc.unslung",
	}
	for _, m := range mustHave {
		if !strings.Contains(plan, m) {
			t.Errorf("план purge не содержит инвентарный элемент %q", m)
		}
	}
	// каждый элемент реестра имеет источник-установщик (file:line)
	for _, it := range purgeRegistry() {
		if it.Source == "" || (!strings.Contains(it.Source, ".go:") && !strings.Contains(it.Source, "S99kgate") && !strings.Contains(it.Source, "ndm-commands.sh:")) {
			t.Errorf("элемент %s без источника-установщика: %q", it.ID, it.Source)
		}
	}
}

// TestPurge_RegistryMustHaveIds — реестр не теряет критичные классы.
func TestPurge_RegistryMustHaveIds(t *testing.T) {
	reg := purgeRegistry()
	byID := map[string]bool{}
	for _, it := range reg {
		byID[it.ID] = true
	}
	for _, id := range []string{
		"bin-kgate", "bin-singbox", "init-s99kgate", "init-s45sshd-kgate",
		"sshd-config-kgate", "kgate-keys-file", "kgate-home", "kgate-spool",
		"acct-passwd-line", "acct-group-line", "kgate-dir", "singbox-dir",
		"ndm-proxy0", "ndm-policies", "ndm-dns-bridge", "kernel-killswitch",
		"kernel-exitnat", "kernel-sbredirect", "kernel-iprules", "kernel-tables",
		"pkg-openssh-server", "legacy-rc-unslung", "log-kgate", "log-singbox",
	} {
		if !byID[id] {
			t.Errorf("реестр purge потерял критичный id %q", id)
		}
	}
}

// TestPurge_ConfirmGate — без TTY и без --yes = отказ; typed-ответы.
func TestPurge_ConfirmGate(t *testing.T) {
	if _, err := PurgeConfirm(false, strings.NewReader("y\n")); err == nil {
		t.Fatal("non-TTY подтверждение должно отказать (для скриптов — --yes)")
	} else if !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("отказ без TTY обязан подсказывать --yes, got: %v", err)
	}
	for _, answer := range []string{"y\n", "yes\n", "д\n", "да\n", "  Y  \n"} {
		ok, err := PurgeConfirm(true, strings.NewReader(answer))
		if err != nil || !ok {
			t.Fatalf("ответ %q должен подтверждать: ok=%v err=%v", answer, ok, err)
		}
	}
	for _, answer := range []string{"n\n", "no\n", "purge\n", "\n"} {
		ok, err := PurgeConfirm(true, strings.NewReader(answer))
		if err != nil || ok {
			t.Fatalf("ответ %q должен отклонять (typed-гейт): ok=%v err=%v", answer, ok, err)
		}
	}
}

// TestPurge_DryRunRefuses — Purge() при dry отказывает ДО транспорта.
func TestPurge_DryRunRefuses(t *testing.T) {
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := &Runner{c: seedClientConfig(), dry: true, color: false, ssh: rr}
	if err := r.Purge(); err == nil {
		t.Fatal("Purge() при dry-run обязан отказать (конвенция deploy: dry не связывается с роутером)")
	}
	if len(rr.events) != 0 {
		t.Fatalf("dry-run не должен выполнять скриптов, события: %v", rr.events)
	}
}

// TestPurge_FullRun — полный прогон на установленном роутере: порядок фаз,
// свип чист, do-not-touch цел, openssh удалён (чужой демон отсутствует
// НЕ бывает — в seed есть dropbear, значит пакет ОСТАЁТСЯ).
func TestPurge_FullRun(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	ownerKeySha := shaOf(rr.files["/opt/etc/ssh/authorized_keys"])
	ownerPasswd := rr.ownerPasswdNoKgate()

	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge() вернул ошибку: %v (failures=%d)", err, r.Failures())
	}
	if r.Failures() != 0 {
		t.Fatalf("failures=%d, ожидался чистый прогон", r.Failures())
	}
	// порядок: бэкап ДО учётки и файлов; стоп стека первый
	backup := rr.eventIndex("backup")
	if backup > rr.eventIndex("acct:done") || backup > rr.eventIndex("files-rm") {
		t.Fatalf("бэкап обязан идти до удалений: events=%v", rr.events)
	}
	if rr.eventIndex("stack-stop") != 0 {
		t.Fatalf("первая фаза = стоп стека: %v", rr.events)
	}
	// инвентарь удалён
	for _, p := range []string{"/opt/sbin/kgate", "/opt/sbin/sing-box", "/opt/etc/ndm-commands.sh",
		"/opt/etc/init.d/S99kgate", "/opt/etc/init.d/S45sshd-kgate", "/opt/etc/kgate",
		"/opt/etc/sing-box", "/opt/home/kgate", "/opt/var/spool/kgate", "/opt/var/log/kgate.log",
		"/opt/var/run/sshd_kgate.pid"} {
		if _, ok := rr.files[p]; ok {
			t.Errorf("файл %s остался после purge", p)
		}
		if rr.dirs[p] {
			t.Errorf("каталог %s остался после purge", p)
		}
	}
	// учётка удалена, чужие строки байт-инвариантны
	if strings.Contains(rr.files["/opt/etc/passwd"], "kgate:") {
		t.Error("строка kgate осталась в passwd")
	}
	if got := rr.ownerPasswdNoKgate(); got != ownerPasswd {
		t.Errorf("чужие строки passwd изменились:\nожидалось %q\nполучено %q", ownerPasswd, got)
	}
	if strings.Contains(rr.files["/opt/etc/group"], "kgate:") {
		t.Error("строка kgate осталась в group")
	}
	// do-not-touch: владельческие ключи байт-инвариантны
	if shaOf(rr.files["/opt/etc/ssh/authorized_keys"]) != ownerKeySha {
		t.Error("владельческий /opt/etc/ssh/authorized_keys изменился!")
	}
	// do-not-touch: SNX-статик владельца жив в show ip route
	for _, row := range rr.routeRows {
		if strings.HasPrefix(row, "185.98.80.138/32") {
			return // найден — цел
		}
	}
	t.Errorf("SNX-статик владельца 185.98.80.138/32 исчез из show ip route (do-not-touch!): %v", rr.routeRows)
	// do-not-touch: чужие записи running-config живы
	rc := strings.Join(rr.runningCfg, "\n")
	for _, ownerLine := range []string{"ip host owner-static.example", "ip name-server 8.8.8.8", "185.98.80.138"} {
		if !strings.Contains(rc, ownerLine) {
			t.Errorf("владельческая строка running-config %q исчезла (do-not-touch!)", ownerLine)
		}
	}
	// kernel чист
	if n := rr.kernelLeftCount(); n != 0 {
		t.Errorf("kernel-остатки после purge: %d", n)
	}
	// канал остановлен, openssh-server ОСТАВЛЕН (чужой dropbear жив)
	if rr.listening2222 {
		t.Error(":2222 слушает после purge")
	}
	if rr.saw("openssh-remove") {
		t.Error("openssh-server удалён при живом чужом dropbear — нарушение критерия!")
	}
}

// TestPurge_OpensshCriterion — критерий удаления пакета: чужой демон = оставить.
func TestPurge_OpensshCriterion(t *testing.T) {
	remove, reason := opensshCriterion([]string{
		"PS: 333 ? Ss 0:10 dropbear -p 222 -A /opt/etc/dropbear/passwd",
	})
	if remove {
		t.Fatalf("живой dropbear = пакет остаётся, got remove (%s)", reason)
	}
	if !strings.Contains(reason, "dropbear") {
		t.Errorf("причина должна называть чужого демона: %s", reason)
	}
	remove, reason = opensshCriterion([]string{
		"PS: 444 ? Ss 0:10 /opt/sbin/sshd", // plain sshd = не kgate-конфиг = чужой
	})
	if remove {
		t.Fatalf("живой plain sshd = пакет остаётся, got remove (%s)", reason)
	}
	remove, _ = opensshCriterion([]string{
		"PS: 222 pts/0 S 0:01 /opt/sbin/sshd -f /opt/etc/kgate/sshd_config_kgate", // только наш
	})
	if !remove {
		t.Fatalf("только kgate-инстанс = пакет удаляется")
	}
	remove, _ = opensshCriterion(nil)
	if !remove {
		t.Fatalf("нет живых ssh-демонов = пакет удаляется (установщик — только kgate)")
	}
}

// TestPurge_KernelLeftoverCleanup — остатки kernel после стопа снимаются
// явной чисткой и верифицируются re-probe.
func TestPurge_KernelLeftoverCleanup(t *testing.T) {
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	if rr.kernelLeftCount() == 0 {
		t.Fatal("seed обязан содержать kernel-артефакты")
	}
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.purgeKernelPhase(); err != nil {
		t.Fatalf("kernel-фаза провалена: %v", err)
	}
	if !rr.saw("kernel-clean") {
		t.Error("явная чистка kernel не выполнялась при остатках")
	}
	if n := rr.kernelLeftCount(); n != 0 {
		t.Errorf("kernel-остатки после чистки: %d", n)
	}
}

// TestPurge_BackupFailAborts — провал бэкапа останавливает purge ДО удалений.
func TestPurge_BackupFailAborts(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.failBackup = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err == nil {
		t.Fatal("провал бэкапа обязан прервать purge (fail-loud)")
	}
	if rr.saw("acct:done") || rr.saw("files-rm") {
		t.Fatalf("удаления начались при провальном бэкапе: %v", rr.events)
	}
	if _, ok := rr.files["/opt/etc/kgate/kgate.yaml"]; !ok {
		t.Error("файлы удалены при провальном бэкапе!")
	}
}

// TestPurge_SweepVerdictLeftovers — незатёртый остаток красит свип (fail-loud).
func TestPurge_SweepVerdictLeftovers(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.noRm["/opt/etc/kgate"] = true // каталог сопротивляется удалению
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		// Purge возвращает ошибку do-not-touch/sweep — легитимно; главное failures>0
		t.Logf("purge вернул ошибку (ожидаемо): %v", err)
	}
	if r.Failures() == 0 {
		t.Fatal("остаток /opt/etc/kgate обязан покрасить свип (failures>0)")
	}
}

// TestPurge_RcUnslungLeftover — kgate-строки в rc.unslung (verify-only элемент
// реестра, deploy.go:529 Migrate) красят свип: контент невосстановим, но
// молча пропустить остаток нельзя.
func TestPurge_RcUnslungLeftover(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.rcUnslung = 2
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Logf("purge вернул ошибку (ожидаемо): %v", err)
	}
	if r.Failures() == 0 {
		t.Fatal("kgate-строки в rc.unslung обязаны покрасить свип (failures>0)")
	}
}

// TestPurge_IdempotentSecondRun — повтор на чистом роутере: probe не находит
// работы (шорткат main.go), прогон без мутаций, свип чист.
func TestPurge_IdempotentSecondRun(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	// 1. чистый роутер: HasWork=false (running-config/route НЕ пустые —
	// реальный ndm несёт владельческий контент; пустой образец = ретраи гварда)
	clean := newPurgeRouter(t)
	clean.putFile("/opt/etc/ssh/authorized_keys", "ssh-ed25519 OWNER-KEY-1 comment-owner")
	clean.files["/opt/etc/passwd"] = "root:x:0:0:root:/root:/bin/sh\nsshd:x:100:100:sshd:/opt/etc/ssh:/bin/false\n"
	clean.files["/opt/etc/group"] = "root:x:0:\nsshd:x:100:\n"
	clean.runningCfg = []string{"ip name-server 8.8.8.8", "ip route 185.98.80.138 ISP"}
	clean.routeRows = []string{"0.0.0.0/0 192.168.1.254 ISP", "185.98.80.138/32 0.0.0.0 ISP"}
	clean.psLines = []string{" 333 ? Ss 0:10 dropbear -p 222 -A /opt/etc/dropbear/passwd"}
	probe := parsePurgeProbe(clean.probeOutput())
	if probe.HasWork() {
		t.Fatalf("чистый роутер определён как «есть работа»: present=%v kernel=%d acct=%d/%d chan=%v",
			probe.present, probe.Kernel, probe.AcctOpt, probe.AcctGroup, probe.ChanList)
	}
	// 2. полный Purge на чистом роутере — все фазы no-op, свип чист
	r := newPurgeTestRunner(t, clean, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("повторный purge на чистом роутере обязан пройти: %v", err)
	}
	if r.Failures() != 0 {
		t.Fatalf("повторный purge с failures=%d", r.Failures())
	}
	// ничьи объекты не повреждены
	if shaOf(clean.files["/opt/etc/ssh/authorized_keys"]) != shaOf("ssh-ed25519 OWNER-KEY-1 comment-owner") {
		t.Error("владельческий ключ повреждён при no-op прогоне")
	}
}

// TestPurge_AttributeRemovedLines — атрибуция диффа running-config: kgate-
// строки (в т.ч. Proxy0-блок с телом) атрибутуются; владельческие удалённые
// строки = нарушение.
func TestPurge_AttributeRemovedLines(t *testing.T) {
	st := &purgeState{
		kgateIPs:   map[string]bool{"203.0.113.77": true, "77.88.8.8": true},
		kgateHosts: map[string]string{"nas.local": "192.168.1.55"},
		upstreams:  []model.DNSUpstream{{Server: "77.88.8.8"}},
	}
	before := strings.Join([]string{
		"ip host nas.local 192.168.1.55",
		"ip host owner-static.example 10.10.0.9",
		"name-server 192.168.1.1:5354",
		"name-server 77.88.8.8",
		"name-server 1.1.1.1",
		"ip route 203.0.113.77 192.168.1.254",
		"ip route 185.98.80.138 ISP",
		"ip policy VPN",
		"interface Proxy0",
		"    description \"HYST VPN (sing-box)\"",
		"    proxy protocol socks5",
		"ip policy NO-VPN",
	}, "\n")
	// корректный after: kgate-строки ушли, владельческие на месте
	after := strings.Join([]string{
		"ip host owner-static.example 10.10.0.9",
		"name-server 1.1.1.1",
		"ip route 185.98.80.138 ISP",
	}, "\n")
	if bad := attributeRemovedLines(before, after, st); len(bad) != 0 {
		t.Fatalf("корректный дифф помечен как нарушение: %v", bad)
	}
	// повреждение: владельческая строка исчезла
	afterBad := strings.Join([]string{
		"name-server 1.1.1.1",
	}, "\n")
	bad := attributeRemovedLines(before, afterBad, st)
	found := false
	for _, l := range bad {
		if strings.Contains(l, "185.98.80.138") || strings.Contains(l, "owner-static.example") {
			found = true
		}
	}
	if !found {
		t.Fatalf("исчезновение владельческих строк не поймано: %v", bad)
	}
}

// TestPurge_CleanlinessCounting — счётчики остатков считают ТОЛЬКО kgate-
// атрибутуемые строки (SNX-статик владельца не считается остатком).
func TestPurge_CleanlinessCounting(t *testing.T) {
	st := &purgeState{
		kgateIPs:   map[string]bool{"203.0.113.77": true},
		kgateHosts: map[string]string{"nas.local": "192.168.1.55"},
		upstreams:  []model.DNSUpstream{{Server: "77.88.8.8"}},
	}
	rc := strings.Join([]string{
		"ip route 185.98.80.138 ISP",            // владелец
		"ip name-server 8.8.8.8",                // владелец
		"ip host owner-static.example 10.1.1.9", // владелец
	}, "\n")
	rq := "185.98.80.138/32 0.0.0.0 ISP\n0.0.0.0/0 192.168.1.254 ISP"
	c := checkPurgeCleanliness(rc, rq, st)
	if !c.clean() {
		t.Fatalf("владельческие строки посчитаны как kgate-остатки: %s", c.describe())
	}
	rcDirty := "ip policy VPN\nip name-server 192.168.1.1:5354\nip host nas.local 192.168.1.55"
	rqDirty := "203.0.113.77/32 192.168.1.254 ISP"
	c = checkPurgeCleanliness(rcDirty, rqDirty, st)
	if c.clean() {
		t.Fatal("kgate-остатки не посчитаны")
	}
}

// TestPurge_PinsScriptDataDriven — скрипт пинов содержит ВЕРБЫ только для
// множества kgate; SNX-статик владельца в скрипт не попадает.
func TestPurge_PinsScriptDataDriven(t *testing.T) {
	st := &purgeState{
		serverIP:    "203.0.113.77",
		kgateIPs:    map[string]bool{"203.0.113.77": true, "203.0.113.99": true, "77.88.8.8": true},
		kgateHosts:  map[string]string{},
		routeBefore: "203.0.113.77/32 192.168.1.254 ISP\n203.0.113.99/32 192.168.1.254 ISP\n185.98.80.138/32 0.0.0.0 ISP",
	}
	s := st.purgePinsScript()
	for _, want := range []string{"no ip route 203.0.113.77 ISP", "no ip route 203.0.113.77 192.168.1.254", "no ip route 203.0.113.99", "no ip route 77.88.8.8", "no ip route 0.0.0.0/0 Proxy0"} {
		if !strings.Contains(s, want) {
			t.Errorf("скрипт пинов не содержит верб %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "185.98.80.138") {
		t.Errorf("скрипт пинов затрагивает SNX-статик владельца (do-not-touch!):\n%s", s)
	}
}
