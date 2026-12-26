// purge.go — kgate purge (C7, wave C): ПОЛНОЕ удаление ВСЕХ следов kgate
// с роутера (destroy-класс, recovery/destroy-семантика) с интерактивным
// подтверждением, бэкапом перед удалениями и финальным свипом.
//
// Отличия от Destroy (deploy.go): Destroy снимает СТЕК (файлы + ndm), но не
// знает о ревизии ADR-0004 (учётка kgate, канал :2222, openssh-server),
// kernel-артефактах демона (KILLSWITCH4/6, KGEXITNAT, SBREDIRECT, ip rules),
// osc-state/engine-guard/policy-baseline артефактах, логах демона и лего
// миграции (.disabled). Purge закрывает ПОЛНЫЙ инвентарь (см. purgeRegistry)
// и НЕИЗМЕННО держит do-not-touch список владельческих поверхностей.
//
// Порядок исполнения (мандат C7 §4):
//  1. стоп стека (verified dead) →
//  2. kernel: iptables/ip rules чистятся стопом стека — верифицируем,
//     остатки снимаем явными вербами →
//  3. ndm-ревербы (каждый с verify; пины/записи снимаются ТОЛЬКО по
//     data-driven множеству kgate — NVRAM-статики владельца неприкосновенны,
//     blanket /32-свип destroy здесь ЗАПРЕЩЁН) →
//  4. стоп инстанса :2222 → критерий openssh-server (удалить/оставить) →
//  5. БЭКАП-тар в /tmp (до ЛЮБЫХ удалений, включая passwd/group) →
//  6. удаление учётки (passwd/group с md5-инвариантом, home, spool) →
//  7. удаление файлов →
//  8. финальный свип: каждый элемент инвентаря = отсутствует; каждый
//     do-not-touch = цел (sha256/tcp/атрибуция диффа running-config).
//
// Идемпотентность: все rm/no-формы идемпотентны; на чистом роутере прогон
// репортует «уже чисто» и не выполняет мутаций. fail-loud на каждом шаге.
package deploy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"

	"kgate/internal/model"
	"kgate/internal/policy"
)

// ---- инвентарь (единый источник: план, свип, тест полноты) ----

// purgeKind — класс объекта инвентаря.
type purgeKind string

const (
	purgeFile    purgeKind = "файл/каталог"
	purgeInit    purgeKind = "init-скрипт"
	purgeLog     purgeKind = "лог"
	purgeRun     purgeKind = "run-state"
	purgeAccount purgeKind = "учётка"
	purgeNdm     purgeKind = "ndm-объект"
	purgeKernel  purgeKind = "kernel"
	purgePackage purgeKind = "пакет opkg"
	purgeVerify  purgeKind = "verify-only"
)

// purgeItem — элемент инвентаря: путь/верб + источник-установщик (file:line).
type purgeItem struct {
	ID     string    // стабильный id (свип/тесты)
	Kind   purgeKind // класс
	Path   string    // путь на роутере или ndm-описание
	Source string    // источник-установщик "file:line"
	Note   string    // нюанс вердикта (условность/оставляемое)
}

// purgeRegistry — ПОЛНЫЙ инвентарь того, что kgate ставит/меняет на роутере.
// Тест полноты (purge_test.go) пиннит ключевые id; план и свип рендерятся
// из этого же списка (одна истина).
func purgeRegistry() []purgeItem {
	return []purgeItem{
		// --- ipk-payload / filesUntarScript ---
		{ID: "bin-kgate", Kind: purgeFile, Path: "/opt/sbin/kgate", Source: "internal/deploy/deploy.go:458"},
		{ID: "bin-singbox", Kind: purgeFile, Path: "/opt/sbin/sing-box", Source: "internal/deploy/deploy.go:459"},
		{ID: "ndm-commands", Kind: purgeFile, Path: "/opt/etc/ndm-commands.sh", Source: "internal/deploy/deploy.go:460"},
		{ID: "init-s99kgate", Kind: purgeInit, Path: "/opt/etc/init.d/S99kgate", Source: "internal/deploy/deploy.go:461"},
		{ID: "init-s99kgate-disabled", Kind: purgeInit, Path: "/opt/etc/init.d/S99kgate.disabled", Source: "internal/deploy/deploy.go:526 (legacy retire)"},
		// --- ревизия ADR-0004 (setup_revision.go) ---
		{ID: "init-s45sshd-kgate", Kind: purgeInit, Path: "/opt/etc/init.d/S45sshd-kgate", Source: "internal/deploy/setup_revision.go:68"},
		{ID: "init-s45sshd-kgate-bak", Kind: purgeInit, Path: "/opt/etc/init.d/S45sshd-kgate.bak", Source: "internal/deploy/setup_revision.go:275 (commit-бэкап)"},
		{ID: "sshd-config-kgate", Kind: purgeFile, Path: "/opt/etc/kgate/sshd_config_kgate", Source: "internal/deploy/setup_revision.go:65"},
		{ID: "sshd-config-kgate-bak", Kind: purgeFile, Path: "/opt/etc/kgate/sshd_config_kgate.bak", Source: "internal/deploy/setup_revision.go:265 (commit-бэкап)"},
		{ID: "kgate-keys-file", Kind: purgeFile, Path: "/opt/etc/kgate/kgate_authorized_keys", Source: "internal/deploy/setup_revision.go:94"},
		{ID: "kgate-keys-file-bak", Kind: purgeFile, Path: "/opt/etc/kgate/kgate_authorized_keys.bak", Source: "internal/deploy/setup_revision.go:336 (key-install-бэкап)"},
		{ID: "sshd-kgate-pid", Kind: purgeRun, Path: "/opt/var/run/sshd_kgate.pid", Source: "internal/deploy/setup_revision.go:70"},
		{ID: "kgate-home", Kind: purgeAccount, Path: "/opt/home/kgate", Source: "internal/deploy/setup_revision.go:61"},
		{ID: "kgate-spool", Kind: purgeAccount, Path: "/opt/var/spool/kgate", Source: "internal/deploy/setup_revision.go:74"},
		{ID: "kgate-logdir", Kind: purgeLog, Path: "/opt/var/log/kgate", Source: "internal/deploy/setup_revision.go:75"},
		{ID: "acct-passwd-line", Kind: purgeAccount, Path: "/opt/etc/passwd: строка kgate:...", Source: "internal/deploy/setup_revision.go:128-156"},
		{ID: "acct-group-line", Kind: purgeAccount, Path: "/opt/etc/group: строка kgate:x:<uid>:", Source: "internal/deploy/setup_revision.go:144"},
		// --- /opt/etc/kgate (конфиг, стейты, серты, osc, engine-guard, baseline) ---
		{ID: "kgate-dir", Kind: purgeFile, Path: "/opt/etc/kgate/", Source: "internal/deploy/deploy.go:507,575 (весь каталог утилиты)", Note: "включает kgate.yaml, ca-bundle.crt (deploy.go:512), mTLS-сертификаты ca/client/server (deploy.go:600-611, панель panel.go:124), deploy.epoch (deploy.go:870), intent (deploy.go:850), subscribe-state.json (deploy.go:1057), deploy.result (internal/bindings/baseline.go:37), engine.pin (internal/engineguard/engineguard.go:39), engine-backup/ (engineguard.go:43), engine.guard-state (engineguard.go:48), policy-baseline.json (internal/deploy/policies.go:513), osc-state-*.json (internal/daemon/osc_state.go:4)"},
		// --- движок sing-box ---
		{ID: "singbox-dir", Kind: purgeFile, Path: "/opt/etc/sing-box/", Source: "internal/deploy/deploy.go:462-497", Note: "включает config.json, config.json.bak/.new, rulesets/*.srs"},
		// --- legacy-миграция (Migrate) ---
		{ID: "legacy-routerctl", Kind: purgeInit, Path: "/opt/etc/init.d/S99routerctl.disabled", Source: "internal/deploy/deploy.go:526 (Migrate)"},
		{ID: "legacy-s99singbox", Kind: purgeInit, Path: "/opt/etc/init.d/S99sing-box.disabled", Source: "internal/deploy/deploy.go:528 (Migrate)"},
		{ID: "legacy-s24xray", Kind: purgeInit, Path: "/opt/etc/init.d/S24xray.disabled", Source: "internal/deploy/deploy.go:531 (Migrate)"},
		{ID: "legacy-rc-unslung", Kind: purgeVerify, Path: "/opt/etc/init.d/rc.unslung", Source: "internal/deploy/deploy.go:529 (Migrate вычистил kgate-строки)", Note: "verify-only: kgate-строки обязаны отсутствовать; прежний контент невосстановим"},
		// --- логи ---
		{ID: "log-kgate", Kind: purgeLog, Path: "/opt/var/log/kgate*.log", Source: "examples/S99kgate (LOG/BOOTLOG) + internal/update/update.go:966", Note: "kgate.log, kgate-boot.log"},
		{ID: "log-singbox", Kind: purgeLog, Path: "/opt/var/log/singbox.log", Source: "internal/deploy/deploy.go:1278"},
		{ID: "log-xray", Kind: purgeLog, Path: "/opt/var/log/xray.log", Source: "internal/deploy/deploy.go:531,872 (legacy xray эпохи)"},
		// --- run-state ---
		{ID: "run-kgate-pid", Kind: purgeRun, Path: "/opt/var/run/kgate.pid", Source: "examples/S99kgate (PIDFILE)"},
		{ID: "run-kgate-lock", Kind: purgeRun, Path: "/opt/var/run/kgate.init.lock(.broken/.new)", Source: "examples/S99kgate (LOCK) + acquire_lock"},
		{ID: "run-engine-pids", Kind: purgeRun, Path: "/opt/var/run/{kgate-singbox,kgate-xray,singbox}.pid", Source: "internal/deploy/deploy.go:873"},
		// --- ndm-объекты (ndm-commands.sh / configgen / daemon) ---
		{ID: "ndm-proxy0", Kind: purgeNdm, Path: "no interface Proxy0 (socks5 upstream 127.0.0.1:1090, ip global 1200)", Source: "examples/ndm-commands.sh:26-42,110"},
		{ID: "ndm-standby-route", Kind: purgeNdm, Path: "no ip route 0.0.0.0/0 Proxy0", Source: "examples/ndm-commands.sh:118"},
		{ID: "ndm-route-pins", Kind: purgeNdm, Path: "no ip route <kgate-IP> (ISP/GW/dev-формы; ТОЛЬКО из data-driven множества)", Source: "examples/ndm-commands.sh:50-87 + deploy.go:1365 (daemon-era /32)", Note: "мандат C7: blanket /32-свип запрещён — SNX-статики владельца не трогаются"},
		{ID: "ndm-policies", Kind: purgeNdm, Path: "no ip policy VPN, NO-VPN (+legacy VPN-TV, VPN-Laptops-Phones, DIRECT-NOVPN)", Source: "examples/ndm-commands.sh:125-136,174 + deploy.go:1353-1358"},
		{ID: "ndm-policy-bindings", Kind: purgeNdm, Path: "снятие ip hotspot привязок (декларация ∪ baseline)", Source: "internal/deploy/policies.go:626 (policiesUnbindScript)"},
		{ID: "ndm-dns-hosts", Kind: purgeNdm, Path: "no ip host <fqdn> (декларация dns.hosts + Resolved подписки)", Source: "internal/deploy/dnshosts.go:103-119"},
		{ID: "ndm-dns-upstreams", Kind: purgeNdm, Path: "no ip name-server / no dns-proxy tls/https upstream (декларация)", Source: "internal/deploy/dnshosts.go:147-165"},
		{ID: "ndm-dns-bridge", Kind: purgeNdm, Path: "no ip name-server <host>:5354 (структурный свип мостов dns-in)", Source: "internal/deploy/dnsupstreams.go:87-125"},
		// --- kernel-артефакты демона ---
		{ID: "kernel-killswitch", Kind: purgeKernel, Path: "iptables filter KILLSWITCH4/6 (+FORWARD jumps, INPUT -i utkg)", Source: "internal/daemon/security_chains.go:73-77,213"},
		{ID: "kernel-exitnat", Kind: purgeKernel, Path: "iptables nat KGEXITNAT (+POSTROUTING jump)", Source: "internal/daemon/exit_nat.go:53,99-106"},
		{ID: "kernel-sbredirect", Kind: purgeKernel, Path: "iptables nat SBREDIRECT (+PREROUTING jump, OUTPUT REDIRECT dport 53)", Source: "internal/daemon/dnsfilter.go + examples/S99kgate (stop-restore)"},
		{ID: "kernel-iprules", Kind: purgeKernel, Path: "ip rule del pref 96/97/7850/7900/8000", Source: "internal/daemon/routes.go:83-88"},
		{ID: "kernel-tables", Kind: purgeKernel, Path: "ip route flush table 5401/5402/5403/5404", Source: "internal/daemon/routes.go:94-97", Note: "16387 — ndm-таблица ISP, НЕ наша"},
		{ID: "kernel-utkg", Kind: purgeKernel, Path: "tun-интерфейс utkg", Source: "internal/daemon/routes_netlink.go:250 + daemon tun data-path"},
		// --- пакеты opkg ---
		{ID: "pkg-openssh-server", Kind: purgePackage, Path: "opkg remove openssh-server (УСЛОВНО)", Source: "internal/deploy/deploy.go:448 + internal/deploy/setup_revision.go:243", Note: "критерий: чужой ssh-демон (dropbear :222 / plain sshd) → пакет ОСТАЁТСЯ"},
		{ID: "pkg-iptables", Kind: purgePackage, Path: "iptables — ОСТАВЛЯЕТСЯ", Source: "internal/deploy/deploy.go:448", Note: "решение C7: общий зависимость Entware, не след kgate (цепочки KGEXITNAT/KILLSWITCH/SBREDIRECT снимаются отдельно)"},
	}
}

// ---- do-not-touch (владельческое — байт-инвариант) ----

// purgeDoNotTouch — поверхности, которые purge НИКОГДА не трогает. Каждый
// пункт верифицируется после исполнения (свип) и печатается в плане.
func purgeDoNotTouch() []string {
	return []string{
		"NVRAM-статики владельца (SNX: 185.98.80.138 ISP + корп-сети) — снятие маршрутов ТОЛЬКО из data-driven множества kgate + атрибуция диффа running-config",
		"firmware ssh :22 (админ-дверь прошивки)",
		"dropbear :222 пароль-аут и владельческие authorized_keys (/opt/etc/ssh/authorized_keys, root ~/.ssh/authorized_keys — sha256 байт-инвариант)",
		"пакет iptables и /opt/etc/ssh/* (host-ключи, конфиги Entware openssh — общий namespace с владельческим каналом)",
		"чужие пакеты Entware и всё NVRAM вне kgate-объектов (purge не выполняет blanket-rm: удаляются ТОЛЬКО пути из инвентаря)",
		"16387 (ndm-таблица ISP, kill-switch backup — читается, не пишется)",
		"клиентские файлы ноутбука (~/.kgate, ~/.local/bin/kgate) — purge скоупится роутером",
	}
}

// ---- план (static; dry-run не связывается с роутером — конвенция deploy) ----

// PurgePlan рендерит ПОЛНЫЙ план purge: каждый путь/объект/вердикт +
// порядок + do-not-touch. Pure-функция (без ssh) — конвенция dry-run destroy.
func PurgePlan(c *model.Config) string {
	var b strings.Builder
	pins := c.ServerIP
	if pins == "" {
		pins = "—"
	}
	fmt.Fprintf(&b, `План ПОЛНОГО удаления kgate с роутера %s (destroy-класс):
Порядок: стоп стека (verified) → kernel-остатки (iptables/ip rules) →
ndm-ревербы (каждый с verify; маршруты/записи — ТОЛЬКО из data-driven
множества kgate: server_ip %s + Resolved подписки + 77.88.8.8) →
стоп инстанса :2222 → критерий openssh-server → бэкап-тар в /tmp →
удаление учётки (passwd/group/home/spool) → удаление файлов → финальный свип.

ИНВЕНТАРЬ (удаляется / реверсится / верифицируется):
`, c.Host, pins)
	kindOrder := []purgeKind{purgeFile, purgeInit, purgeLog, purgeRun, purgeAccount, purgeNdm, purgeKernel, purgePackage, purgeVerify}
	for _, k := range kindOrder {
		fmt.Fprintf(&b, "  [%s]\n", k)
		for _, it := range purgeRegistry() {
			if it.Kind != k {
				continue
			}
			note := ""
			if it.Note != "" {
				note = " — " + it.Note
			}
			fmt.Fprintf(&b, "    - %s (%s)%s\n", it.Path, it.Source, note)
		}
	}
	b.WriteString("\nНИКОГДА НЕ ТРОГАЕТСЯ (владельческое):\n")
	for _, s := range purgeDoNotTouch() {
		fmt.Fprintf(&b, "    - %s\n", s)
	}
	b.WriteString(`
После исполнения: отчёт «удалено / сохранено / НЕ тронуто (владельческое)» +
бэкап /tmp/kgate-purge-backup-<ts>.tar.gz (исчезнет при ребуте — tmpfs).
Останется: firmware sshd, Entware, владельческий канал :222; клиентские
файлы ноутбука (~/.kgate, ~/.local/bin/kgate) — руками, если клиент не нужен.
`)
	return b.String()
}

// ---- confirm (typed; прецедент destroy/rollback) ----

// PurgeConfirm — гейт подтверждения purge. Без TTY и без --yes = отказ
// (скриптовая инвокация обязана передать --yes явно). Читает ответ из in.
func PurgeConfirm(stdinTTY bool, in io.Reader) (bool, error) {
	if !stdinTTY {
		return false, errors.New("stdin — не терминал: подтверждение purge невозможно; для скриптов добавь --yes")
	}
	fmt.Print("\nПОЛНОЕ УДАЛЕНИЕ kgate с роутера (обратимо только из бэкапа /tmp). Введи y для продолжения: ")
	answer, _ := io.ReadAll(io.LimitReader(in, 128))
	s := strings.ToLower(strings.TrimSpace(string(answer)))
	if s != "y" && s != "yes" && s != "д" && s != "да" {
		fmt.Println("отменено — ничего не изменено")
		return false, nil
	}
	return true, nil
}

// PurgeProbeLive — живая проба состояния (read-only): используется main.go
// для идемпотентного шортката «уже чисто» ДО запроса подтверждения.
func (r *Runner) PurgeProbeLive() (*purgeProbe, error) {
	out, err := r.ssh.run(purgeProbeScript())
	if err != nil {
		return nil, err
	}
	return parsePurgeProbe(policy.StripANSI(out)), nil
}

// ---- live-состояние (probe) ----

// purgePaths — плоский список путей инвентаря для probe/свипа (файлы/каталоги).
func purgePaths() []string {
	paths := []string{
		"/opt/sbin/kgate", "/opt/sbin/sing-box", "/opt/etc/ndm-commands.sh",
		"/opt/etc/init.d/S99kgate", "/opt/etc/init.d/S99kgate.disabled",
		"/opt/etc/init.d/S45sshd-kgate", "/opt/etc/init.d/S45sshd-kgate.bak",
		"/opt/etc/kgate", "/opt/etc/sing-box",
		"/opt/home/kgate", "/opt/var/spool/kgate", "/opt/var/log/kgate",
		"/opt/etc/init.d/S99routerctl.disabled", "/opt/etc/init.d/S99sing-box.disabled", "/opt/etc/init.d/S24xray.disabled",
		"/opt/var/run/sshd_kgate.pid",
	}
	return append(paths, []string{"/opt/var/log/kgate.log", "/opt/var/log/kgate-boot.log", "/opt/var/log/singbox.log", "/opt/var/log/xray.log"}...)
}

// purgeProbeScript — ЕДИНЫЙ probe-скрипт живого состояния: маркеры на каждый
// путь + kernel-остатки + ps + слушание :2222 + openssh-критерий + владельческие
// sha256. Одна ssh-инвокация обслуживает и живой план, и финальный свип.
func purgeProbeScript() string {
	var b strings.Builder
	fmt.Fprintln(&b, `echo "phase:kgate-purge-probe"
for p in \`)
	for i, p := range purgePaths() {
		tail := " \\"
		if i == len(purgePaths())-1 {
			tail = "; do"
		}
		fmt.Fprintf(&b, "  %s%s\n", p, tail)
	}
	fmt.Fprintln(&b, `  [ -e "$p" ] && echo "P:1:$p" || echo "P:0:$p"; done`)
	fmt.Fprintln(&b, `# логи kgate*.log (kgate.log, kgate-boot.log) — glob-ветка
for f in /opt/var/log/kgate*.log; do [ -e "$f" ] && echo "P:1:$f"; done; true
# run-state файлы
for f in /opt/var/run/kgate.init.lock /opt/var/run/kgate.init.lock.*.broken /opt/var/run/kgate.init.lock.*.new /opt/var/run/kgate-singbox.pid /opt/var/run/kgate-xray.pid /opt/var/run/singbox.pid; do
  [ -e "$f" ] && echo "P:1:$f"; done; true
# kernel-остатки
L=0
if [ -x /opt/sbin/iptables ]; then
  N=$(/opt/sbin/iptables -t nat -S 2>/dev/null | grep -cE "KILLSWITCH|KGEXITNAT|SBREDIRECT"); [ -n "$N" ] || N=0; L=$((L+N))
  N=$(/opt/sbin/iptables -t filter -S 2>/dev/null | grep -cE "KILLSWITCH|utkg"); [ -n "$N" ] || N=0; L=$((L+N))
fi
if command -v /opt/sbin/ip6tables >/dev/null 2>&1; then
  N=$(/opt/sbin/ip6tables -t filter -S 2>/dev/null | grep -cE "KILLSWITCH|utkg"); [ -n "$N" ] || N=0; L=$((L+N))
fi
if [ -x /opt/sbin/ip ]; then
  N=$(/opt/sbin/ip rule show 2>/dev/null | grep -cE "^(96|97|7850|7900|8000):"); [ -n "$N" ] || N=0; L=$((L+N))
  for t in 5401 5402 5403 5404; do
    R=$(/opt/sbin/ip route show table $t 2>/dev/null | wc -l); [ -n "$R" ] || R=0; L=$((L+R))
  done
fi
[ -d /sys/class/net/utkg ] && L=$((L+1))
echo "KERNEL_LEFT=$L"
# учётка
O=$(grep -c "^kgate:" /opt/etc/passwd 2>/dev/null); [ -n "$O" ] || O=0
G=$(grep -c "^kgate:" /opt/etc/group 2>/dev/null); [ -n "$G" ] || G=0
echo "ACCT:opt=$O group=$G"
# слушание :2222 и ssh-процессы (критерий openssh-server)
netstat -tln 2>/dev/null | grep -q ':2222 ' && echo "CHAN:listening" || echo "CHAN:notlistening"
ps w 2>/dev/null | grep -E "[s]shd|[d]ropbear" | awk '{print "PS:" $0}'
# владельческие sha256 (байт-инвариант do-not-touch)
for f in /opt/etc/ssh/authorized_keys /root/.ssh/authorized_keys; do
  S=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1); echo "OWNERKEY:$f:$S"
done
true`)
	return b.String()
}

// purgeProbe — результат probe-скрипта.
type purgeProbe struct {
	present   map[string]bool // путь → существует
	Kernel    int             // остатки kernel-артефактов
	rcUnslung int             // kgate-строки в rc.unslung (verify-only)
	AcctOpt   int             // строк kgate в /opt/etc/passwd
	AcctGroup int             // строк kgate в /opt/etc/group
	ChanList  bool            // :2222 слушает
	SshdLines []string        // строки ssh/dropbear процессов
	ownerSha  map[string]string
}

// parsePurgeProbe разбирает вывод purgeProbeScript (после StripANSI).
func parsePurgeProbe(out string) *purgeProbe {
	p := &purgeProbe{present: map[string]bool{}, ownerSha: map[string]string{}}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimRight(l, "\r")
		switch {
		case strings.HasPrefix(l, "P:1:"):
			p.present[strings.TrimPrefix(l, "P:1:")] = true
		case strings.HasPrefix(l, "P:0:"):
			p.present[strings.TrimPrefix(l, "P:0:")] = false
		case strings.HasPrefix(l, "KERNEL_LEFT="):
			if n, err := strconv.Atoi(strings.TrimPrefix(l, "KERNEL_LEFT=")); err == nil {
				p.Kernel = n
			}
		case strings.HasPrefix(l, "ACCT:opt="):
			for _, kv := range strings.Fields(strings.TrimPrefix(l, "ACCT:")) {
				parts := strings.SplitN(kv, "=", 2)
				if len(parts) != 2 {
					continue
				}
				n, err := strconv.Atoi(parts[1])
				if err != nil {
					continue
				}
				if parts[0] == "opt" {
					p.AcctOpt = n
				} else if parts[0] == "group" {
					p.AcctGroup = n
				}
			}
		case l == "CHAN:listening":
			p.ChanList = true
		case strings.HasPrefix(l, "PS:") && (strings.Contains(l, "sshd") || strings.Contains(l, "dropbear")):
			p.SshdLines = append(p.SshdLines, l)
		case strings.HasPrefix(l, "RCU_LEFT="):
			if n, err := strconv.Atoi(strings.TrimPrefix(l, "RCU_LEFT=")); err == nil && n > 0 {
				p.rcUnslung = n
			}
		case strings.HasPrefix(l, "OWNERKEY:"):
			parts := strings.SplitN(strings.TrimPrefix(l, "OWNERKEY:"), ":", 2)
			if len(parts) == 2 {
				p.ownerSha[parts[0]] = parts[1]
			}
		}
	}
	return p
}

// HasWork — есть ли что удалять (идемпотентность: чистый роутер = false).
func (p *purgeProbe) HasWork() bool {
	for _, present := range p.present {
		if present {
			return true
		}
	}
	return p.Kernel > 0 || p.AcctOpt > 0 || p.AcctGroup > 0 || p.ChanList || p.rcUnslung > 0
}

// PresentCount — сколько путей инвентаря существует (живой план).
func (p *purgeProbe) PresentCount() int {
	n := 0
	for _, present := range p.present {
		if present {
			n++
		}
	}
	return n
}

// ---- состояние прогона (data-driven множества + снапшоты инвариантов) ----

type purgeState struct {
	serverIP    string
	kgateIPs    map[string]bool     // маршруты, принадлежащие kgate (data-driven)
	kgateHosts  map[string]string   // fqdn → ip (декларация + Resolved)
	upstreams   []model.DNSUpstream // декларированные апстримы
	bridgeHost  string              // LAN-адрес моста dns-in
	rcBefore    string              // running-config до ndm-ревербов
	routeBefore string              // show ip route до ndm-ревербов
	ownerSha    map[string]string   // sha256 владельческих authorized_keys до
	listenPort  string              // dns_filter_listen порт (для отчёта)
}

// collectPurgeState — чтение ВСЕХ data-driven источников ДО удаления файлов:
// kgate.yaml (server_ip, dns.hosts, upstreams, bridge), subscribe-state.json
// (Resolved), running-config/show ip route (снапшоты), sha256 владельческих
// ключей. Мандат: инвентарь из кода + данные роутера определяют, ЧТО снимаем;
// всё вне множества — владельческое, не трогается.
func (r *Runner) collectPurgeState() (*purgeState, error) {
	st := &purgeState{kgateIPs: map[string]bool{"77.88.8.8": true}, kgateHosts: map[string]string{}}
	// server_ip валидируется ДО интерполяции в root-shell скрипты (wave-1 B3)
	st.serverIP = r.serverIPOrFatal()
	if st.serverIP != "" {
		st.kgateIPs[st.serverIP] = true
	}
	// декларации dns: ОБЪЕДИНЕНИЕ роутерного yaml (источник применённого) и
	// локального конфига (источник оператора) — recovery-класс: секция,
	// известная любому из источников, это объект kgate. Целиком-не-парсящийся
	// роутерный yaml даёт lenient-секции (ru_exit/policies — dns-секций там
	// нет), локальный источник закрывает дыру (прецедент «deploy теряет
	// поля»: роутерный yaml мог быть от старой версии).
	if cur, err := r.routerConfig(); err == nil && cur != nil {
		for f, ip := range cur.DNS.Hosts {
			st.kgateHosts[f] = ip
		}
		st.upstreams = append(st.upstreams, cur.DNS.Upstreams...)
		if bh, berr := cur.DNSBridgeHost(); berr == nil {
			st.bridgeHost = bh
		}
		if cur.Daemon.DNSFilterListen != "" {
			if p := strings.TrimPrefix(cur.Daemon.DNSFilterListen, ":"); p != "" {
				if _, err := strconv.Atoi(p); err == nil {
					st.listenPort = p
				}
			}
		}
	}
	for f, ip := range r.c.DNS.Hosts {
		if _, ok := st.kgateHosts[f]; !ok {
			st.kgateHosts[f] = ip
		}
	}
	st.upstreams = append(st.upstreams, r.c.DNS.Upstreams...)
	// subscribe-state.json: Resolved пины (hostname→IP) — тоже kgate-объекты
	if raw, err := r.FetchSubscriptionState(); err == nil && len(raw) > 0 {
		var rs struct {
			Resolved map[string]string `json:"resolved"`
		}
		if jerr := json.Unmarshal(raw, &rs); jerr == nil {
			for h, ip := range rs.Resolved {
				if net.ParseIP(ip) != nil && model.DNSFqdnOK(h) {
					st.kgateHosts[h] = ip
					st.kgateIPs[ip] = true
				}
			}
		}
	}
	// снапшоты для атрибуции диффа (do-not-touch NVRAM) — readStateValidated
	if rc, ok := r.readStateValidated(`ndmc -c "show running-config"`); ok {
		st.rcBefore = policy.StripANSI(rc)
	}
	if rq, ok := r.readStateValidated(`ndmc -c "show ip route"`); ok {
		st.routeBefore = policy.StripANSI(rq)
	}
	// владельческие ключи: sha256 до мутаций
	if out, err := r.ssh.run(`for f in /opt/etc/ssh/authorized_keys /root/.ssh/authorized_keys; do S=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1); echo "OWNERKEY:$f:$S"; done; true`); err == nil {
		st.ownerSha = parsePurgeProbe(out).ownerSha
	}
	return st, nil
}

// ---- фазы исполнения ----

const purgePhaseMarker = "phase:kgate-purge-"

// purgeTCPAlive — сеам tcp-проб владельческих каналов (:22/:222) для тестов
// (прод — setup.tcpAlive; эмулятор не диалит сеть).
var purgeTCPAlive = tcpAlive

// purgeStopStackScript — стоп стека с verified-dead ассертом (зеркало
// destroy-скриптов deploy.go:1254-1272; stop стека снимает kernel-артефакты
// gracefulRestore/downgrade-путями демона и S99kgate).
func purgeStopStackScript() string {
	return `echo "` + purgePhaseMarker + `stack"
/opt/etc/init.d/S99kgate stop >/dev/null 2>&1 || true
sleep 1
killall -9 kgate sing-box xray 2>/dev/null || true
rm -f /opt/var/run/kgate-singbox.pid /opt/var/run/kgate-xray.pid /opt/var/run/singbox.pid /opt/var/run/kgate.pid
i=0
while [ $i -lt 10 ]; do
  P=$(ps w | grep -E "[s]ing-box|[k]gate serve" | wc -l)
  [ "$P" -eq 0 ] && break
  killall -9 kgate sing-box 2>/dev/null || true
  sleep 1
  i=$((i+1))
done
P=$(ps w | grep -E "[s]ing-box|[k]gate serve" | wc -l)
[ "$P" -eq 0 ] || { echo "FAILED: пережили killall: $P процессов"; exit 1; }
echo "stack stopped (verified dead)"`
}

// purgeKernelCleanScript — снятие остатков kernel-артефактов (стек уже
// остановлен; остаток = crash/kill -9 эпоха). Идемпотентные -D/-F/-X/del.
// 16387 НЕ трогается (ndm-таблица ISP).
func purgeKernelCleanScript() string {
	return `echo "` + purgePhaseMarker + `kernel"
if [ -x /opt/sbin/iptables ]; then
  /opt/sbin/iptables -t filter -D FORWARD -j KILLSWITCH4 2>/dev/null || true
  /opt/sbin/iptables -t filter -F KILLSWITCH4 2>/dev/null || true
  /opt/sbin/iptables -t filter -X KILLSWITCH4 2>/dev/null || true
  /opt/sbin/iptables -t filter -D INPUT -i utkg -j ACCEPT 2>/dev/null || true
  /opt/sbin/iptables -t nat -D POSTROUTING -j KGEXITNAT 2>/dev/null || true
  /opt/sbin/iptables -t nat -F KGEXITNAT 2>/dev/null || true
  /opt/sbin/iptables -t nat -X KGEXITNAT 2>/dev/null || true
  /opt/sbin/iptables -t nat -D PREROUTING -j SBREDIRECT 2>/dev/null || true
  /opt/sbin/iptables -t nat -F SBREDIRECT 2>/dev/null || true
  /opt/sbin/iptables -t nat -X SBREDIRECT 2>/dev/null || true
  # OUTPUT REDIRECT dport 53 — удаление по точному spec из -S (порт листенера
  # варьируется 5398/5399/кастом — awk доказан, sed-free дисциплина)
  for spec in $(/opt/sbin/iptables -t nat -S OUTPUT 2>/dev/null | awk '/--dport 53/ && /REDIRECT/ {sub(/^-A OUTPUT /,""); print}'); do
    /opt/sbin/iptables -t nat -D OUTPUT $spec 2>/dev/null || true
  done
fi
if command -v /opt/sbin/ip6tables >/dev/null 2>&1; then
  /opt/sbin/ip6tables -t filter -D FORWARD -j KILLSWITCH6 2>/dev/null || true
  /opt/sbin/ip6tables -t filter -F KILLSWITCH6 2>/dev/null || true
  /opt/sbin/ip6tables -t filter -X KILLSWITCH6 2>/dev/null || true
  /opt/sbin/ip6tables -t filter -D INPUT -i utkg -j ACCEPT 2>/dev/null || true
fi
if [ -x /opt/sbin/ip ]; then
  for pref in 96 97 7850 7900 8000; do /opt/sbin/ip rule del pref $pref 2>/dev/null || true; done
  for t in 5401 5402 5403 5404; do /opt/sbin/ip route flush table $t 2>/dev/null || true; done
  /opt/sbin/ip link del utkg 2>/dev/null || true
fi
echo "kernel cleanup issued"`
}

// purgeChanStopScript — стоп инстанса :2222 (ревизия): init stop + kill по
// СВОЕМУ pidfile + assert не-слушания. Владельческие :22/:222 не трогаются.
func purgeChanStopScript() string {
	return `echo "` + purgePhaseMarker + `chan"
[ -f /opt/etc/init.d/S45sshd-kgate ] && /opt/etc/init.d/S45sshd-kgate stop 2>/dev/null || true
[ -f /opt/var/run/sshd_kgate.pid ] && { kill "$(cat /opt/var/run/sshd_kgate.pid 2>/dev/null)" 2>/dev/null || true; rm -f /opt/var/run/sshd_kgate.pid; }
sleep 1
if netstat -tln 2>/dev/null | grep -q ':2222 '; then echo "chan:ERR-still-listening"; exit 1; fi
echo "chan:stopped-verified"`
}

// opensshCriterion — вердикт по пакету openssh-server (мандат C7: «если его
// тянул ТОЛЬКО kgate — удалять; если был до нас — оставить»). Критерий из
// инвентаря: единственные установщики пакета — kgate (deploy.go:448,
// setup_revision.go:243). Чужой потребитель = живой ssh-демон, НЕ работающий
// с конфигом kgate (dropbear, plain sshd). Проба — ПОСЛЕ стопа :2222: наш
// инстанс не участвует.
func opensshCriterion(sshdLines []string) (remove bool, reason string) {
	foreign := []string{}
	for _, l := range sshdLines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if strings.Contains(l, "/opt/sbin/sshd") {
			if strings.Contains(l, "sshd_config_kgate") {
				continue // наш инстанс (уже остановлен — на всякий случай игнорируем)
			}
			foreign = append(foreign, "openssh sshd (не kgate-конфиг): "+l)
			continue
		}
		if strings.Contains(l, "dropbear") {
			foreign = append(foreign, "dropbear: "+l)
		}
	}
	if len(foreign) > 0 {
		return false, "чужой ssh-демон жив — пакет обслуживает владельческий канал, остаётся: " + strings.Join(foreign, "; ")
	}
	return true, "живых чужих ssh-демонов нет; установщики пакета — только kgate (deploy.go:448, setup_revision.go:243)"
}

// purgeBackupScript — бэкап-тар в /tmp ДО ЛЮБЫХ удалений (мандат §4: passwd/
// group уезжают в бэкап до правки учётки; логи — в бэкап, потом удалить).
// Бинари /opt/sbin НЕ включаются (воспроизводимы из payload; в тар идут
// конфиги/стейты/логи/учётный мир). Провал тара = fail-loud (удаления
// не начинаются).
func purgeBackupScript() string {
	return `echo "` + purgePhaseMarker + `backup"
ts=$(date +%Y%m%d-%H%M%S)
bk=/tmp/kgate-purge-backup-$ts.tar.gz
p=""
for x in /opt/etc/kgate /opt/etc/sing-box /opt/etc/ndm-commands.sh \
         /opt/etc/init.d/S99kgate /opt/etc/init.d/S99kgate.disabled \
         /opt/etc/init.d/S45sshd-kgate /opt/etc/init.d/S45sshd-kgate.bak \
         /opt/etc/init.d/S99routerctl.disabled /opt/etc/init.d/S99sing-box.disabled /opt/etc/init.d/S24xray.disabled \
         /opt/home/kgate /opt/var/spool/kgate /opt/var/log/kgate \
         /opt/var/log/kgate*.log /opt/var/log/singbox.log /opt/var/log/xray.log \
         /opt/etc/passwd /opt/etc/group /opt/var/run/sshd_kgate.pid; do
  for f in $x; do [ -e "$f" ] && p="$p $f"; done
done
if [ -n "$p" ]; then
  tar -czf "$bk" $p || { echo "PURGE_BACKUP=FAILED"; exit 1; }
  sz=$(wc -c < "$bk" 2>/dev/null) || sz=0
  [ "$sz" -gt 100 ] 2>/dev/null || { echo "PURGE_BACKUP=EMPTY"; exit 1; }
  echo "PURGE_BACKUP=$bk size=$sz"
else
  echo "PURGE_BACKUP=NONE (нечего бэкапить)"
fi`
}

// purgeAccountScript — удаление учётки: строки kgate из passwd/group
// (с md5-инвариантом «ушла ровно kgate-строка»), home и spool. Чужие строки
// неприкосновенны (байт-инвариант — скриптовый fail-loud).
func purgeAccountScript() string {
	return `echo "` + purgePhaseMarker + `account"
p=/opt/etc/passwd
g=/opt/etc/group
removed=0
if grep -q "^kgate:" "$p" 2>/dev/null; then
  pre=$(grep -v "^kgate:" "$p" | md5sum | cut -d' ' -f1)
  n1=$(wc -l < "$p")
  grep -v "^kgate:" "$p" > "$p.purge" || { echo "acct:ERR-filter"; exit 1; }
  n2=$(wc -l < "$p.purge")
  d=$((n1 - n2))
  [ "$d" -le 1 ] || { echo "acct:ERR-multiline (d=$d)"; rm -f "$p.purge"; exit 1; }
  cat "$p.purge" > "$p"
  rm -f "$p.purge"
  post=$(md5sum < "$p" | cut -d' ' -f1)
  [ "$pre" = "$post" ] || { echo "acct:ERR-INVARIANT (чужие строки изменились!)"; exit 1; }
  echo "acct:passwd-removed ($d строк)"
  removed=1
else
  echo "acct:passwd-clean"
fi
if grep -q "^kgate:" "$g" 2>/dev/null; then
  pre=$(grep -v "^kgate:" "$g" | md5sum | cut -d' ' -f1)
  grep -v "^kgate:" "$g" > "$g.purge" || { echo "acct:ERR-filter-group"; exit 1; }
  cat "$g.purge" > "$g"
  rm -f "$g.purge"
  post=$(md5sum < "$g" | cut -d' ' -f1)
  [ "$pre" = "$post" ] || { echo "acct:ERR-INVARIANT-GROUP"; exit 1; }
  echo "acct:group-removed"
  removed=1
else
  echo "acct:group-clean"
fi
rm -rf /opt/home/kgate /opt/var/spool/kgate
echo "acct:done removed=$removed"`
}

// purgeFilesScript — удаление файлов инвентаря (после верифицированного
// бэкапа). Только перечисленные пути — никакого blanket-rm.
func purgeFilesScript() string {
	return `echo "` + purgePhaseMarker + `files"
rm -f  /opt/etc/init.d/S99kgate /opt/etc/init.d/S99kgate.disabled
rm -f  /opt/etc/init.d/S45sshd-kgate /opt/etc/init.d/S45sshd-kgate.bak
rm -f  /opt/etc/init.d/S99routerctl.disabled /opt/etc/init.d/S99sing-box.disabled /opt/etc/init.d/S24xray.disabled
rm -f  /opt/etc/ndm-commands.sh /opt/sbin/kgate /opt/sbin/sing-box
rm -rf /opt/etc/kgate /opt/etc/sing-box /opt/home/kgate /opt/var/spool/kgate /opt/var/log/kgate
rm -f  /opt/var/log/kgate*.log /opt/var/log/singbox.log /opt/var/log/xray.log
rm -f  /opt/var/run/kgate.init.lock /opt/var/run/kgate.init.lock.*.broken /opt/var/run/kgate.init.lock.*.new
rm -f  /opt/var/run/kgate-singbox.pid /opt/var/run/kgate-xray.pid /opt/var/run/singbox.pid /opt/var/run/sshd_kgate.pid
rm -rf /tmp/kgate-migrate.* 2>/dev/null || true
echo "files removed"`
}

// ---- ndm-ревербы (data-driven) ----

// purgePinsScript — снятие маршрутов kgate ТОЛЬКО из data-driven множества:
// для каждого IP — no-формы ISP/GW/dev по фактическим строкам show ip route
// (routeBefore) + standby-дефолт через Proxy0. Пустое множество = только
// standby-верб. ВЕРБЫ ПО IP — из множества kgate; SNX-статики владельца не
// попадают в скрипт никогда.
func (st *purgeState) purgePinsScript() string {
	var b strings.Builder
	b.WriteString("echo " + purgePhaseMarkerQuote("pins") + "\n")
	ips := make([]string, 0, len(st.kgateIPs))
	for ip := range st.kgateIPs {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	// формы каждого пина — из фактических строк routeBefore (ISP/GW/dev-токены)
	tokens := map[string][]string{}
	for _, row := range strings.Split(st.routeBefore, "\n") {
		row = strings.TrimSpace(row)
		prefix := ""
		if i := strings.IndexByte(row, ' '); i > 0 {
			prefix = row[:i]
		} else {
			prefix = row
		}
		if !strings.Contains(prefix, "/32") {
			continue
		}
		ip := strings.TrimSuffix(prefix, "/32")
		if !st.kgateIPs[ip] {
			continue // владельческий /32 — не наш, не трогаем
		}
		for _, tok := range strings.Fields(row)[1:] {
			if tok == ip || tok == "" {
				continue
			}
			if isRouteTargetToken(tok) && !tokensContain(tokens[ip], tok) {
				tokens[ip] = append(tokens[ip], tok)
			}
		}
	}
	for _, ip := range ips {
		fmt.Fprintf(&b, "ndmc -c 'no ip route %s ISP' 2>/dev/null\n", ip) // legacy on-link форма (ndm-commands.sh:59-60)
		for _, tok := range tokens[ip] {
			fmt.Fprintf(&b, "ndmc -c 'no ip route %s %s' 2>/dev/null\n", ip, tok)
		}
	}
	b.WriteString("ndmc -c 'no ip route 0.0.0.0/0 Proxy0' 2>/dev/null\n")
	b.WriteString("echo \"pins reverted\"\n")
	return b.String()
}

func purgePhaseMarkerQuote(phase string) string {
	return `"` + purgePhaseMarker + phase + `"`
}

// isRouteTargetToken — токен строки маршрута, годный в no-форму: IP-шлюз или
// имя интерфейса (ISP/ppp*/t2s*/eth*/wg* — те же семейства, что
// ndm-commands.sh DEFIF-скан; только [A-Za-z0-9] — барьер инъекции).
func isRouteTargetToken(tok string) bool {
	if tok == "" {
		return false
	}
	if net.ParseIP(tok) != nil {
		return true
	}
	for _, ch := range tok {
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')) {
			return false
		}
	}
	return true
}

func tokensContain(list []string, tok string) bool {
	for _, t := range list {
		if t == tok {
			return true
		}
	}
	return false
}

// purgeDnsScript — снятие декларированных dns-объектов (hosts + upstreams +
// Resolved-хосты). Барьеры dnshosts.go (DNSFqdnOK/NdmVerbTokenOK) наследуются
// через dnsUnbindScript/dnsUpstreamsUnbindScript.
func (st *purgeState) purgeDnsScript() string {
	var b strings.Builder
	b.WriteString("echo " + purgePhaseMarkerQuote("dns") + "\n")
	// хосты: декларация + Resolved подписки (единый st.kgateHosts)
	fqdns := make([]string, 0, len(st.kgateHosts))
	for f := range st.kgateHosts {
		fqdns = append(fqdns, f)
	}
	sort.Strings(fqdns)
	unbound := 0
	for _, f := range fqdns {
		if !model.DNSFqdnOK(f) {
			fmt.Fprintf(&b, "echo \"UNSAFE-SKIP purge dns-hosts: fqdn вне беллиста — верб пропущен\"\n")
			continue
		}
		fmt.Fprintf(&b, "ndmc -c 'no ip host %s' 2>/dev/null\n", f) // truth table 12.11 (dnshosts.go:9)
		unbound++
	}
	// апстримы: декларационные no-формы (dnshosts.go:147) + мост :5354
	b.WriteString(dnsUpstreamsUnbindScript(st.upstreams, st.bridgeHost))
	fmt.Fprintf(&b, "echo \"dns reverted (%d host-вербов)\"\n", unbound)
	return b.String()
}

// purgeNdmObjectsScript — политики (после снятия привязок) + Proxy0.
// Привязки D∪B рендерит policiesUnbindScript (Вызывающий препровождает
// baseline ДО удаления /opt/etc/kgate).
func purgeNdmObjectsScript() string {
	return `echo ` + purgePhaseMarkerQuote("ndm-objects") + `
ndmc -c "no ip policy VPN" 2>/dev/null
ndmc -c "no ip policy NO-VPN" 2>/dev/null
ndmc -c "no ip policy VPN-TV" 2>/dev/null
ndmc -c "no ip policy VPN-Laptops-Phones" 2>/dev/null
ndmc -c "no ip policy DIRECT-NOVPN" 2>/dev/null
ndmc -c "no interface Proxy0" 2>/dev/null
echo "ndm objects reverted"`
}

// ---- верификация ndm-чистоты (Go-сторона по pty-валидированным образцам) ----

// purgeCleanliness — счётчики остатков kgate в ndm после ревербов.
type purgeCleanliness struct {
	policyLeft int               // Proxy0/policy-остатки в running-config
	pinsLeft   int               // /32-маршруты из множества kgate
	proxyRoute int               // 0.0.0.0/0 via Proxy0
	bridge35   int               // name-server *:5354
	nsLeft     map[string]string // name-server из декларации → строка
	hostLeft   map[string]string // ip host из множества → строка
}

// checkPurgeCleanliness считает остатки по StripANSI-образцам. Считаются
// ТОЛЬКО kgate-атрибутуемые строки (владельческие не считаются).
func checkPurgeCleanliness(rc, rq string, st *purgeState) purgeCleanliness {
	c := purgeCleanliness{nsLeft: map[string]string{}, hostLeft: map[string]string{}}
	for _, l := range strings.Split(rc, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if strings.Contains(l, "Proxy0") ||
			strings.Contains(l, "policy VPN") || strings.Contains(l, "policy NO-VPN") ||
			strings.Contains(l, "VPN-TV") || strings.Contains(l, "VPN-Laptops-Phones") || strings.Contains(l, "DIRECT-NOVPN") {
			c.policyLeft++
		}
		if strings.Contains(l, ":5354") && strings.Contains(l, "name-server") {
			c.bridge35++
		}
		for f := range st.kgateHosts {
			if strings.HasPrefix(l, "ip host "+f+" ") {
				c.hostLeft[f] = l
			}
		}
		if nsLine, ok := strings.CutPrefix(l, "ip name-server "); ok {
			// running-config renders `ip name-server ...` top-level
			for _, up := range st.upstreams {
				if up.Server != "" && strings.HasPrefix(nsLine, up.Server) {
					c.nsLeft[up.Server] = l
				}
			}
		} else if strings.HasPrefix(l, "name-server ") {
			for _, up := range st.upstreams {
				if up.Server != "" && strings.Contains(l, up.Server) {
					c.nsLeft[up.Server] = l
				}
			}
		}
	}
	for _, row := range strings.Split(rq, "\n") {
		row = strings.TrimSpace(row)
		if strings.Contains(row, "Proxy0") {
			c.proxyRoute++
		}
		if i := strings.IndexByte(row, ' '); i > 0 {
			prefix := row[:i]
			if strings.HasSuffix(prefix, "/32") {
				ip := strings.TrimSuffix(prefix, "/32")
				if st.kgateIPs[ip] {
					c.pinsLeft++
				}
			}
		}
	}
	return c
}

// clean — нет ли остатков.
func (c purgeCleanliness) clean() bool {
	return c.policyLeft == 0 && c.pinsLeft == 0 && c.proxyRoute == 0 && c.bridge35 == 0 && len(c.nsLeft) == 0 && len(c.hostLeft) == 0
}

func (c purgeCleanliness) describe() string {
	parts := []string{
		fmt.Sprintf("policy/proxy0=%d pins=%d proxy-route=%d bridge5354=%d name-server=%d ip-host=%d",
			c.policyLeft, c.pinsLeft, c.proxyRoute, c.bridge35, len(c.nsLeft), len(c.hostLeft)),
	}
	for _, l := range c.nsLeft {
		parts = append(parts, "осталось: "+l)
	}
	for _, l := range c.hostLeft {
		parts = append(parts, "осталось: "+l)
	}
	return strings.Join(parts, "; ")
}

// ---- атрибуция диффа running-config (do-not-touch NVRAM байт-инвариант) ----

// attributeRemovedLines — ВСЕ строки running-config, исчезнувшие после purge,
// обязаны быть kgate-атрибутуемыми. Возвращает список НЕатрибутуемых
// (владельческих) удалённых строк — непустой = нарушение do-not-touch.
// Атрибуция: kgate-паттерны (политики kgate, ip host множества, name-server
// декларации/моста, маршруты множества) + целостный Proxy0-блок (top-level
// `interface Proxy0` и его отступ-тело исчезают вместе при `no interface Proxy0`).
func attributeRemovedLines(before, after string, st *purgeState) []string {
	bad := []string{}
	afterSet := map[string]bool{}
	for _, l := range strings.Split(after, "\n") {
		afterSet[strings.TrimRight(l, "\r")] = true
	}
	inRemovedProxy0 := false
	for _, raw := range strings.Split(before, "\n") {
		l := strings.TrimRight(raw, "\r")
		if l == "" {
			continue
		}
		removed := !afterSet[l]
		indented := strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t")
		t := strings.TrimSpace(l)
		if !indented {
			// top-level строка: Proxy0-блок начинается/заканчивается здесь
			if strings.HasPrefix(t, "interface Proxy0") {
				inRemovedProxy0 = removed // блок уходит целиком при `no interface Proxy0`
			} else {
				inRemovedProxy0 = false
			}
			if removed && !isKgateRCLine(t, st) {
				bad = append(bad, l)
			}
			continue
		}
		// отступ-строка: атрибутуемая внутри УДАЛЁННОГО Proxy0-блока,
		// иначе — только по явным kgate-паттернам
		if removed && !inRemovedProxy0 && !isKgateRCLine(t, st) {
			bad = append(bad, l)
		}
	}
	return bad
}

// isKgateRCLine — строка running-config атрибутуемая kgate (по инвентарю).
func isKgateRCLine(t string, st *purgeState) bool {
	if strings.Contains(t, "Proxy0") ||
		strings.Contains(t, "policy VPN") || strings.Contains(t, "policy NO-VPN") ||
		strings.Contains(t, "VPN-TV") || strings.Contains(t, "VPN-Laptops-Phones") || strings.Contains(t, "DIRECT-NOVPN") {
		return true
	}
	if strings.HasPrefix(t, "ip host ") {
		f := strings.Fields(t)
		if len(f) >= 3 && st.kgateHosts[f[2]] != "" {
			return true
		}
		return false // ip host вне множества = владельческая — НЕ атрибутуемая
	}
	if nsLine, ok := strings.CutPrefix(t, "ip name-server "); ok {
		// running-config renders `ip name-server ...` top-level
		if strings.Contains(nsLine, ":5354") {
			return true
		}
		for _, up := range st.upstreams {
			if up.Server != "" && strings.HasPrefix(nsLine, up.Server) {
				return true
			}
		}
		return false
	}
	if strings.HasPrefix(t, "name-server ") {
		if strings.Contains(t, ":5354") {
			return true
		}
		for _, up := range st.upstreams {
			if up.Server != "" && strings.Contains(t, up.Server) {
				return true
			}
		}
		return false
	}
	if strings.HasPrefix(t, "ip route ") {
		f := strings.Fields(t)
		if len(f) >= 3 {
			if f[2] == "Proxy0" {
				return true
			}
			ip := strings.TrimSuffix(f[2], "/32")
			if st.kgateIPs[ip] {
				return true
			}
		}
		return false
	}
	return false
}

// ---- orchestration ----

// Purge — ПОЛНЫЙ прогон (после подтверждения). dry-run не вызывает Purge
// (конвенция deploy: dry не связывается с роутером); прямые вызовы с dry —
// громкий отказ. Шаги репортятся консольной механикой step/ndmStep.
func (r *Runner) Purge() error {
	if r.dry {
		return errors.New("purge: dry-run не исполняется (конвенция deploy: dry не связывается с роутером); план — kgate purge --dry-run")
	}
	// --- фаза 1: стоп стека (verified dead) ---
	fmt.Println("→ purge: стоп стека")
	if out, err := r.ssh.run(purgeStopStackScript()); err != nil || !strings.Contains(out, "stack stopped (verified dead)") {
		r.failures++
		fmt.Printf("  %s стоп стека не подтвердил смерть процессов (%v) — purge прерван (fail-loud: полумёртвый стек под purge недопустим)\n", r.mark(false), err)
		return fmt.Errorf("purge: стоп стека не подтверждён")
	}
	fmt.Printf("  %s стек остановлен (verified dead)\n", r.mark(true))

	// --- фаза 2: kernel-остатки (probe → cleanup → re-probe) ---
	fmt.Println("→ purge: kernel-артефакты (iptables/ip rules/utkg)")
	if err := r.purgeKernelPhase(); err != nil {
		r.failures++
		fmt.Printf("  %s %v\n", r.mark(false), err)
		return fmt.Errorf("purge: kernel-остатки не сняты: %w", err)
	}

	// --- фаза 3: ndm-ревербы (data-driven; каждый с verify) ---
	fmt.Println("→ purge: ndm-ревербы")
	st, serr := r.collectPurgeState()
	if serr != nil {
		r.failures++
		fmt.Printf("  %s инвентарное чтение состояния не удалось (%v) — purge прерван (снимать ndm на неизвестных данных запрещено)\n", r.mark(false), serr)
		return fmt.Errorf("purge: состояние не собрано: %w", serr)
	}
	// привязки политик (D∪B) — ДО удаления политик (ndm-контракт: ndm
	// отказывается удалять политику с активными привязками); baseline читается
	// ДО удаления /opt/etc/kgate (фаза 7) — один вызов, результат в переменной
	baseline := r.fetchBaselineForDestroy()
	if policiesDeclared(r.c.Policies) || !baseline.Empty() {
		r.step("снятие policies-привязок kgate (декларация ∪ baseline)", policiesUnbindScript(r.c.Policies, baseline))
	}
	r.step("снятие маршрутов kgate (data-driven множество, verify по show ip route)", st.purgePinsScript())
	r.step("снятие декларированных dns-объектов (hosts/upstreams/мост)", st.purgeDnsScript())
	// структурный свип мостов :5354 (независимо от декларации — прецедент
	// destroy deploy.go:1327-1342); ДО удаления политик, порядок destroy
	r.purgeBridgeSweep()
	r.step("удаление политик и интерфейса Proxy0", purgeNdmObjectsScript())
	// save фиксирует удаление (без save объекты воскресают при ребуте)
	if so, err := r.ssh.run(`ndmc -c "system configuration save" && echo saved`); err != nil || ndmcSaveFailed(policy.StripANSI(so)) {
		r.failures++
		fmt.Printf("  %s system configuration save — удаление НЕ зафиксировано (воскреснет при ребуте)\n", r.mark(false))
	}
	// verify: остатки считаются ТОЛЬКО по kgate-множеству
	rcAfter, okRC := r.readStateValidated(`ndmc -c "show running-config"`)
	rqAfter, okRQ := r.readStateValidated(`ndmc -c "show ip route"`)
	if !okRC || !okRQ {
		r.failures++
		fmt.Printf("  %s running-config/ip route не читаются после ревербов — свип-вердикт невозможен (fail-closed)\n", r.mark(false))
	} else {
		clean := checkPurgeCleanliness(policy.StripANSI(rcAfter), policy.StripANSI(rqAfter), st)
		if !clean.clean() {
			r.failures++
			fmt.Printf("  %s ndm-остатки kgate после purge: %s — проверь руками (fail-loud)\n", r.mark(false), clean.describe())
		} else {
			fmt.Printf("  %s ndm-ревербы верифицированы: %s\n", r.mark(true), clean.describe())
		}
		// do-not-touch: атрибуция исчезнувших строк running-config
		if st.rcBefore != "" {
			if bad := attributeRemovedLines(st.rcBefore, policy.StripANSI(rcAfter), st); len(bad) > 0 {
				r.failures++
				fmt.Printf("  %s do-not-touch: исчезли НЕатрибутуемые kgate строки running-config (%d) — владельческие объекты повреждены!\n", r.mark(false), len(bad))
				for i, l := range bad {
					if i >= 5 {
						break
					}
					fmt.Printf("      ВЛАДЕЛЬЧЕСКОЕ ИСЧЕЗЛО: %s\n", l)
				}
			} else {
				fmt.Printf("  %s do-not-touch: все исчезнувшие строки running-config атрибутуемы kgate (владельческое цело)\n", r.mark(true))
			}
		}
	}

	// --- фаза 4: инстанс :2222 + критерий openssh-server ---
	fmt.Println("→ purge: инстанс :2222 (ревизия ADR-0004)")
	if out, err := r.ssh.run(purgeChanStopScript()); err != nil || !strings.Contains(out, "chan:stopped-verified") {
		r.failures++
		fmt.Printf("  %s канал :2222 не остановлен/продолжает слушать (%v): %s\n", r.mark(false), err, strings.TrimSpace(out))
		return fmt.Errorf("purge: канал :2222 не остановлен")
	}
	fmt.Printf("  %s канал :2222 остановлен (verified: не слушает)\n", r.mark(true))
	psOut, _ := r.ssh.run("ps w 2>/dev/null")
	remove, reason := opensshCriterion(parsePurgeProbe(psOut).SshdLines)
	opkgHas := func() bool {
		out, err := r.ssh.run(`opkg list-installed 2>/dev/null | grep -q "^openssh-server " && echo yes || echo no`)
		return err == nil && strings.TrimSpace(out) == "yes"
	}
	switch {
	case remove && opkgHas():
		r.step("opkg remove openssh-server (критерий: тянул только kgate)", `opkg remove openssh-server && opkg list-installed | grep -q "^openssh-server " && { echo "PKG-STILL-INSTALLED"; exit 1; } || echo "openssh-server removed"`)
		fmt.Printf("  %s openssh-server удалён (%s)\n", r.mark(true), reason)
	case remove:
		fmt.Printf("  %s openssh-server не установлен — удалять нечего (%s)\n", r.mark(true), reason)
	default:
		fmt.Printf("  %s openssh-server ОСТАВЛЕН (%s)\n", r.warnMark(), reason)
	}

	// --- фаза 5: бэкап-тар (ДО любых удалений) ---
	fmt.Println("→ purge: бэкап (до удалений)")
	bkOut, err := r.ssh.run(purgeBackupScript())
	bkLine := ""
	for _, l := range strings.Split(bkOut, "\n") {
		if strings.HasPrefix(l, "PURGE_BACKUP=") {
			bkLine = strings.TrimSpace(l)
		}
	}
	if err != nil || strings.Contains(bkOut, "PURGE_BACKUP=FAILED") || strings.Contains(bkOut, "PURGE_BACKUP=EMPTY") {
		r.failures++
		fmt.Printf("  %s бэкап не создан (%v): %s — удаления ОТМЕНЕНЫ (fail-loud: без бэкапа файлы не трогаем)\n", r.mark(false), err, strings.TrimSpace(bkOut))
		return fmt.Errorf("purge: бэкап не создан")
	}
	if bkLine == "PURGE_BACKUP=NONE (нечего бэкапить)" {
		fmt.Printf("  %s бэкап: удалять нечего (роутер уже чист по файлам)\n", r.mark(true))
	} else {
		fmt.Printf("  %s %s\n", r.mark(true), bkLine)
	}

	// --- фаза 6: учётка (passwd/group/home/spool, md5-инвариант) ---
	fmt.Println("→ purge: учётка kgate (passwd/group/home/spool)")
	if out, err := r.ssh.run(purgeAccountScript()); err != nil || strings.Contains(out, "acct:ERR") {
		r.failures++
		fmt.Printf("  %s удаление учётки провалено (%v): %s — чужие строки passwd защищены md5-инвариантом, файл не повреждён\n", r.mark(false), err, strings.TrimSpace(out))
		return fmt.Errorf("purge: учётка не удалена")
	}
	fmt.Printf("  %s учётка удалена (passwd/group/home/spool; md5-инвариант чужих строк — ок)\n", r.mark(true))

	// --- фаза 7: файлы ---
	fmt.Println("→ purge: файлы")
	r.step("удаление файлов инвентаря (бинари, init, конфиги, логи, run-state)", purgeFilesScript())

	// --- фаза 8: финальный свип ---
	fmt.Println("→ purge: финальный свип")
	return r.purgeSweep(st, bkLine)
}

// purgeKernelPhase — probe → cleanup при остатках → re-probe (verify).
func (r *Runner) purgeKernelPhase() error {
	probe := func() (int, error) {
		out, err := r.ssh.run(`L=0
if [ -x /opt/sbin/iptables ]; then
  N=$(/opt/sbin/iptables -t nat -S 2>/dev/null | grep -cE "KILLSWITCH|KGEXITNAT|SBREDIRECT"); [ -n "$N" ] || N=0; L=$((L+N))
  N=$(/opt/sbin/iptables -t filter -S 2>/dev/null | grep -cE "KILLSWITCH|utkg"); [ -n "$N" ] || N=0; L=$((L+N))
fi
if command -v /opt/sbin/ip6tables >/dev/null 2>&1; then
  N=$(/opt/sbin/ip6tables -t filter -S 2>/dev/null | grep -cE "KILLSWITCH|utkg"); [ -n "$N" ] || N=0; L=$((L+N))
fi
if [ -x /opt/sbin/ip ]; then
  N=$(/opt/sbin/ip rule show 2>/dev/null | grep -cE "^(96|97|7850|7900|8000):"); [ -n "$N" ] || N=0; L=$((L+N))
  for t in 5401 5402 5403 5404; do
    R=$(/opt/sbin/ip route show table $t 2>/dev/null | wc -l); [ -n "$R" ] || R=0; L=$((L+R))
  done
fi
[ -d /sys/class/net/utkg ] && L=$((L+1))
echo "KERNEL_LEFT=$L"`)
		if err != nil {
			return 0, err
		}
		return parsePurgeProbe(out).Kernel, nil
	}
	left, err := probe()
	if err != nil {
		return fmt.Errorf("kernel-probe не выполнился: %w", err)
	}
	if left == 0 {
		fmt.Printf("  %s kernel чист после стопа стека (остатков нет)\n", r.mark(true))
		return nil
	}
	fmt.Printf("  %s kernel-остатки после стопа: %d — явная чистка (kgate stop чистит штатно; остаток = crash/kill -9 эпоха)\n", r.warnMark(), left)
	r.step("явное снятие kernel-остатков (KILLSWITCH/KGEXITNAT/SBREDIRECT/ip rules/tables/utkg)", purgeKernelCleanScript())
	left, err = probe()
	if err != nil {
		return fmt.Errorf("kernel re-probe не выполнился: %w", err)
	}
	if left != 0 {
		return fmt.Errorf("kernel-остатки остались после явной чистки (=%d) — ручной разбор: iptables -S | grep -E 'KILLSWITCH|KGEXITNAT|SBREDIRECT'; ip rule show", left)
	}
	fmt.Printf("  %s kernel верифицирован чистым (re-probe = 0)\n", r.mark(true))
	return nil
}

// purgeBridgeSweep — структурный свип мостов :5354 (зеркало destroy,
// deploy.go:1327-1342): scanBridgeHosts по running-config, no-формы независимо
// от декларации; skip>0 красит failures.
func (r *Runner) purgeBridgeSweep() {
	rc, ok := r.readStateValidated(`ndmc -c "show running-config"`)
	if !ok {
		r.failures++
		fmt.Printf("  %s running-config не читается — слепой свип мостов запрещён; осиротевший мост мог остаться (проверь: ndmc -c \"show running-config\" | grep 5354)\n", r.mark(false))
		return
	}
	hosts, skipped := scanBridgeHosts(policy.StripANSI(rc))
	if len(hosts) > 0 {
		r.step(fmt.Sprintf("структурное снятие мостов dns-in: %s", strings.Join(hosts, ", ")), dnsBridgeSweepScript(hosts))
	} else if skipped == 0 {
		fmt.Printf("  %s мостов dns-in в running-config нет\n", r.mark(true))
	}
	if skipped > 0 {
		r.failures++
		fmt.Printf("  %s %d candidate :5354-записей не свипается (форма хоста вне барьера) — проверь руками\n", r.mark(false), skipped)
	}
}

// purgeSweep — финальный свип: каждый элемент инвентаря = отсутствует,
// каждый do-not-touch = цел. Верdict печатается, failures красятся.
func (r *Runner) purgeSweep(st *purgeState, backupLine string) error {
	probe, err := func() (*purgeProbe, error) {
		out, perr := r.ssh.run(purgeProbeScript())
		if perr != nil {
			return nil, perr
		}
		return parsePurgeProbe(policy.StripANSI(out)), nil
	}()
	if err != nil {
		r.failures++
		return fmt.Errorf("purge: свип не выполнился: %w", err)
	}
	leftovers := []string{}
	// ЛЮБОЙ путь с маркером P:1 (включая лог-глоб kgate*.log и run-state
	// из probe-скрипта) — остаток
	for p, present := range probe.present {
		if present {
			leftovers = append(leftovers, p)
		}
	}
	// лог-глоб kgate*.log (probe печатает P:1 только для существующих)
	if probe.Kernel > 0 {
		leftovers = append(leftovers, fmt.Sprintf("kernel-остатки (%d)", probe.Kernel))
	}
	if probe.rcUnslung > 0 {
		leftovers = append(leftovers, fmt.Sprintf("rc.unslung kgate-строки (%d)", probe.rcUnslung))
	}
	if probe.ChanList {
		leftovers = append(leftovers, ":2222 слушает")
	}
	if probe.AcctOpt > 0 || probe.AcctGroup > 0 {
		leftovers = append(leftovers, fmt.Sprintf("учётка в passwd/group (opt=%d group=%d)", probe.AcctOpt, probe.AcctGroup))
	}
	verdict := "ЧИСТО: каждый элемент инвентаря отсутствует"
	if len(leftovers) > 0 {
		sort.Strings(leftovers)
		r.failures++
		verdict = fmt.Sprintf("ОСТАТКИ (%d): %s", len(leftovers), strings.Join(leftovers, ", "))
	}
	fmt.Printf("  %s свип инвентаря: %s\n", r.mark(len(leftovers) == 0), verdict)

	// do-not-touch верификация
	fmt.Println("→ purge: do-not-touch верификация")
	dtFail := false
	// (1) владельческие authorized_keys — sha256 байт-инвариант
	for f, before := range st.ownerSha {
		now := probe.ownerSha[f]
		if before != "" && now != "" && before != now {
			dtFail = true
			fmt.Printf("  %s do-not-touch: %s ИЗМЕНИЛСЯ после purge (sha256 %s… → %s…)!\n", r.mark(false), f, shortSha(before), shortSha(now))
		}
	}
	if len(st.ownerSha) == 0 {
		fmt.Printf("  %s владельческие authorized_keys не читались до purge (probe-провал) — свип их не верифицировал\n", r.warnMark())
	} else {
		fmt.Printf("  %s владельческие authorized_keys байт-инвариантны (sha256: %d файла)\n", r.mark(true), len(st.ownerSha))
	}
	// (2) владельческие каналы живы
	if purgeTCPAlive(r.c.Host, firmwareSSHPort) {
		fmt.Printf("  %s firmware ssh :22 жив (админ-дверь владельца)\n", r.mark(true))
	} else {
		dtFail = true
		fmt.Printf("  %s firmware ssh :22 НЕ отвечает после purge — recovery-дверь владельца недоступна!\n", r.mark(false))
	}
	if purgeTCPAlive(r.c.Host, r.c.SSHPort) {
		fmt.Printf("  %s владельческий канал :%d жив\n", r.mark(true), r.c.SSHPort)
	} else {
		dtFail = true
		fmt.Printf("  %s владельческий канал :%d мёртв после purge — lockout-риск!\n", r.mark(false), r.c.SSHPort)
	}
	// (3) учётный мир: чужие строки passwd/group не повреждены — md5-инвариант
	// исполнен в purgeAccountScript (fail-loud на месте); здесь повторный факт:
	if probe.AcctOpt == 0 && probe.AcctGroup == 0 {
		fmt.Printf("  %s учётный мир: строк kgate нет; чужие строки целы (md5-инвариант шага учётки)\n", r.mark(true))
	}
	if dtFail {
		r.failures++
		return fmt.Errorf("purge: do-not-touch верификация провалена")
	}
	// итоговый отчёт
	fmt.Println("\n=== ОТЧЁТ PURGE ===")
	fmt.Println("УДАЛЕНО/РЕНЕРСИРОВАНО: полный инвентарь (см. план выше) — свип " + verdict)
	fmt.Println("СОХРАНЕНО (решение C7): пакет iptables (общий зависимость Entware), openssh-server — по критерию (см. шаг выше)")
	fmt.Println("НЕ ТРОНУТО (владельческое): NVRAM-статики (атрибуция диффа — см. шаг ndm), authorized_keys (sha256-инвариант), :22/:222 (tcp-пробы), чужие пакеты, всё вне инвентаря")
	if backupLine != "" && !strings.Contains(backupLine, "NONE") {
		fmt.Println("БЭКАП: " + backupLine + " (tmpfs — исчезнет при ребуте; перенеси, если нужен дольше)")
	}
	return nil
}

func shortSha(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}
