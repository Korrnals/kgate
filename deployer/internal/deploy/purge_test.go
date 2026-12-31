// purge_test.go — тесты kgate purge (C7 + каскад-фикс волна): полнота плана
// по инвентарю, confirm-гейт (TTY/--yes), dry-run отказ, идемпотентность,
// байт-инварианты do-not-touch, бэкап-до-стопа/удалений (P1 ADR-0005:
// порядок-тест тар/снапшот-до-разрушений + abort нулевых вербов;
// 0600+integrity), свип-
// вердикт, критерий openssh-server (fail-closed, живой ps), kernel-чистка
// (OUTPUT REDIRECT по полной спецификации), атрибуция диффа running-config
// (hotspot ∪ dns-proxy множества), save-после-верификации, lease-лок,
// NVRAM-снапшот, fault-injection, parity реестр↔скрипты. Роутер — in-memory
// эмулятор purgeRouter (транспортный сеам; консольная механика Runner
// продовая — прецедент revRouter/setup_revision_test.go).
//
// РЕЕСТР СЛЕПЫХ ЗОН ЭМУЛЯТОРА (волна-3 P3-1 QA) — что эти тесты НЕ доказывают:
//  1. Shell-грэпы kernel-счётчика (purgeKernelCountScript: grep -cE
//     `--to-ports <p>( |$)` / `--dport 53( |$)`) верифицированы ПИНАМИ
//     (TestPurge_KernelCountParity — байт-в-байт паритет Go↔shell), НЕ
//     исполнением shell: dispatch исполняет Go-зеркало kernelLeftCount, и
//     именно ОНО авторитет в поведенческих тестах; дефект в самом
//     shell-грэпе эмулятор не поймает.
//  2. Netstat-гвард: rr.noNetstat — ветка фейка по маркеру
//     chan:ERR-no-netstat; реальный вывод `netstat -tln` не парсится
//     (listening2222 — булево поле).
//  3. Pty-канал: ptyRun == run (pty-нюансы рендера ndmc не моделируются).
//  4. Обрывы ssh-транспорта ПОСРЕДИ скрипта не эмулируются (fault-injection
//     только по фазовым маркерам: failBackup/failStack/failChanStop/
//     failOpkgRemove/failKgateRemove/crashAccountMv/noRm).
package deploy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"kgate/internal/dnsfixture"
	"kgate/internal/model"
)

// ---- эмулятор роутера ----

// purgeRouter — in-memory роутер: файловая система, ndm running-config/route,
// iptables/ip-правила, процессы, opkg. Скрипты диспетчируются по фазовым
// маркерам purge (echo "phase:kgate-purge-…"), неизвестный скрипт = fail-loud.
type purgeRouter struct {
	t          *testing.T
	files      map[string]string
	dirs       map[string]bool
	events     []string
	runningCfg []string            // строки show running-config
	routeRows  []string            // строки show ip route
	ipt4nat    []string            // specs nat
	ipt4filter []string            // specs filter
	ipt6filter []string            // specs filter ip6tables
	ipRules    []string            // строки ip rule show
	ipTables   map[string][]string // таблица → маршруты
	utkg       bool
	// --- v1.19.8 H5: netlink-верб `kgate routes purge-kernel` (модель) ---
	t2s0                bool     // /sys/class/net/t2s0 + netlink-линк (Proxy0 data-path)
	hevPids             []string // живые hev-socks5-tunnel (/proc)
	kernelDefLines      []string // main-default строки ядра (verb DefaultRoutes)
	verbMissing         bool     // старый kgate на роутере: глагола нет (unknown command)
	verbTablesUnread    bool     // ReadLive таблиц отказывает (unverified-класс)
	verbSweepRefuses    bool     // Apply flush/refused (смешанная пара plant)
	verbGateRefusal     bool     // нет purge-lease: глагол отказан
	verbCheckOnlyLeft   int      // M7 plant (wave-H close): финальный --check-only self-report KGPK=left=N при зелёном POST-дампе
	t2s0Survives        bool     // --del-link t2s0 не снимает линк (post-ndm residue, ГЭП-2 plant)
	procRouteReadable   *bool    // nil = читается; false — /proc/net/route закрыт (fallback-класс)
	psLines             []string // строки ps w (первый токен = pid)
	installed           []string // opkg list-installed (имена)
	listening2222       bool
	failBackup          bool
	failBackupIntegrity bool   // tar -tzf провален (каскад P2-6)
	failStack           bool   // процессы пережили killall (каскад P2-17)
	failChanStop        bool   // :2222 продолжает слушать (каскад P2-17)
	chanStopRaw         string // C8 F-2: сырое эхо стоп-фазы с control bytes (FAIL-ветка)
	acctErrRaw          string // C8 F-2: сырое эхо acct-фазы с passwd-мусором (ERR-ветка)
	// C9 P2-1 (каскад-Е колесо-5): сайтовые регресс-сиды — сырой эхо с
	// control bytes (ESC/OSC/BEL/DEL/C1) на сайтах purge-отчёта, не покрытых
	// C8 (lock-отказ, бэкап-провал, бэкап-успех tar-имя/retention, маркер).
	lockErrRaw         string          // lease refusal → эх «purge не начат»
	backupErrRaw       string          // backup creation fail → эх «бэкап не создан»
	backupRawName      string          // атакерский фрагмент имени тара → эх PURGE_BACKUP= + отчёт БЭКАП:
	backupRawRetention string          // атакерский хвост строки BK_RETENTION → эх «инвентарь тара»
	markerErrRaw       string          // эх записи post-purge маркера без PURGE-MARKER:OK
	failOpkgRemove     bool            // opkg remove openssh-server провален (каскад P2-13)
	failKgateRemove    bool            // opkg remove kgate провален (волна-2 P2-4)
	failPurgeMarker    bool            // E3-A: запись post-purge маркера отказала (громкий warn, purge НЕ краснеет)
	crashAccountMv     bool            // обрыв посреди атомарной записи passwd (волна-2 P3-13)
	refuseDnsUnbind    bool            // ndm не отпустил :5354-мост — строка живёт после ревербов (волна-2 P2-1)
	noNetstat          bool            // netstat отсутствует на роутере (волна-2 P3-11, fail-closed)
	noPidof            bool            // pidof отсутствует на роутере (поле 27.12: смерть недоказуема, fail-closed)
	dropOwnerRCLine    bool            // владельческая строка исчезает из rc (каскад P1-3)
	dropOwnerKeyOnChan bool            // ключ владельца исчезает посреди прогона (каскад P2-8)
	yamlErr            bool            // роутерный yaml не читается (каскад P2-10)
	detectOut          string          // эхо детекта платформы ("" = non-openwrt)
	redirectPorts      []string        // порты OUTPUT REDIRECT (зеркало purgeRedirectPorts: роутер ∪ локальный)
	rcUnslung          int             // kgate-строки в rc.unslung (0 = чисто)
	noRm               map[string]bool // пути, сопротивляющиеся удалению (свип-фейк)
	// --- P4 персистентный бэкап (backup.go; фейк-тар — Go-зеркало эффектов) ---
	backups            map[string]*fakeBackupTar // flash-модель таров (путь → члены/контент)
	staleBackupPaths   []string                  // «просроченные lifetime» тары — retention сносит
	corruptBackup      bool                      // тар подменён ПОСЛЕ создания (digest-mismatch)
	evilTarMembers     []string                  // traversal/charset-члены в листинге (whitelist-гвард)
	crashRestoreMv     bool                      // обрыв посреди mv хирургического restore
	tamperAtRecheck    bool                      // тар подменён МЕЖДУ digest-чеком и распаковкой: рвёт recheck УЧЁТКИ (TOCTOU-гвард F5, волна-2)
	tamperFilesRecheck bool                      // независимая подмена: account-шаг чист, рвёт СВОЙ recheck file-шаг (QA P2-1 — два самостоятельных окна, два флага)
	// --- волна 3B security P3-2: самогейт Runner.Purge по штампу окна reinstall ---
	windowStampBody string // тело reinstall.window, видимое пробе ("" = ABSENT)
	failWinprobe    bool   // ошибка транспорта пробы штампа (fail-closed пин design P3-4)
	// --- W9 security P3-5: второй самогейт Runner.Purge — живой штамп deploy.epoch ---
	deployEpochBody string // тело deploy.epoch, видимое пробе ("" = ABSENT)
	failEpochprobe  bool   // ошибка транспорта пробы штампа деплоя (fail-closed)
}

// fakeBackupTar — in-memory тар: листинг + контент членов. digest считается
// ПО ЧТЕНИЮ (fakeTarDigest — детерминированная сериализация), как это делает
// sha256sum на реальном файле: подмена контента после записи стейта = mismatch.
type fakeBackupTar struct {
	Members []string          // форма листинга tar -tzf: opt/etc/kgate/ca.crt
	Data    map[string]string // member → содержимое
}

func newPurgeRouter(t *testing.T) *purgeRouter {
	return &purgeRouter{
		t:             t,
		files:         map[string]string{},
		dirs:          map[string]bool{},
		noRm:          map[string]bool{},
		ipTables:      map[string][]string{},
		redirectPorts: []string{"5399"},
		backups:       map[string]*fakeBackupTar{},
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

// pidAlive — жив ли pid (зеркало kill -0): первый токен строки ps w.
func (rr *purgeRouter) pidAlive(pid string) bool {
	for _, l := range rr.psLines {
		f := strings.Fields(strings.TrimSpace(l))
		if len(f) > 0 && f[0] == pid {
			return true
		}
	}
	return false
}

// kgateProcMatcher — семантика purgeStopStackScript: процесс движка
// (sing-box/kgate serve/xray) С kgate-путём в cmdline; чужой движок
// владельца (другие конфиги) не совпадает (каскад P3-20).
func kgateProcMatcher(l string) bool {
	isEngine := strings.Contains(l, "sing-box") || strings.Contains(l, "kgate serve") || strings.Contains(l, "xray")
	kgatePath := strings.Contains(l, "/opt/etc/kgate") || strings.Contains(l, "/opt/etc/sing-box") ||
		strings.Contains(l, "/opt/sbin/kgate") || strings.Contains(l, "/opt/sbin/sing-box")
	return isEngine && kgatePath
}

// isPidToken — непустой чисто-числовой токен (killable-pid фильтр kill-фазы).
func isPidToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// killableKgateProc — killall-фаза стоп-скрипта: cmdline-матчер (fix1) на
// строке с ЧИСЛОВЫМ pid. Embedded-строки собственного sh -c argv стоп-скрипта
// матчат текст (KGPATHS-литерал несёт «sing-box» и «/opt/etc/kgate»), но их
// первый токен — мусор (`KGPATHS='...`), kill -9 уходит мимо, shell-шум
// выживает (поле 27.12: kill-loop скрипт не задевает; ассерт — отдельно).
func killableKgateProc(l string) bool {
	f := strings.Fields(strings.TrimSpace(l))
	if len(f) == 0 || !isPidToken(f[0]) {
		return false
	}
	return kgateProcMatcher(l)
}

// purgeEngineAlivePid — зеркало kgate_alive (verified-dead, поле 27.12):
// живой = ps-строка процесса (числовой pid + колонки) с ИМЕНЕМ движка
// (pidof: kgate/sing-box/xray — «sh» не имя движка, shell-шум нем) И
// kgate-скоупом по cmdline (kgateProcMatcher = имя-класс KGSCOPE ×
// путь-класс KGPATHS, зеркало /proc/$p/cmdline-проверки). Чужой движок
// владельца (имя совпало, путь нет) — не красит (P3-20). Возвращает pid
// выжившего ("" = смерть доказана).
func purgeEngineAlivePid(rows []string) string {
	for _, l := range rows {
		f := strings.Fields(strings.TrimSpace(l))
		if len(f) < 5 || !isPidToken(f[0]) {
			continue // не ps-строка процесса (embedded-шум sh -c argv)
		}
		name := f[4]
		if i := strings.LastIndexByte(name, '/'); i >= 0 {
			name = name[i+1:]
		}
		switch name {
		case "kgate", "sing-box", "xray":
		default:
			continue // pidof: имя ≠ движок
		}
		if !kgateProcMatcher(l) {
			continue // /proc-проверка: путь не kgate — чужой движок (P3-20)
		}
		return f[0]
	}
	return ""
}

// stopScriptNoiseRows — «шумный» ps (поле 27.12): как busybox `ps w`
// рендерит собственный cmdline стоп-скрипта (sh -c argv с литералами
// sing-box/kgate: embedded-строки текста скрипта). Matcher-матч есть,
// живого процесса по имени нет.
func stopScriptNoiseRows() []string {
	return []string{
		` 901 ? S 0:00 sh -c echo "phase:kgate-purge-stack"`,
		`/opt/etc/init.d/S99kgate stop >/dev/null 2>&1 || true`,
		`KGSCOPE='[s]ing-box|[k]gate serve|[x]ray'`,
		`KGPATHS='/opt/etc/kgate|/opt/etc/sing-box|/opt/sbin/kgate|/opt/sbin/sing-box'`,
		`rm -f /opt/var/run/kgate-singbox.pid /opt/var/run/kgate-xray.pid /opt/var/run/singbox.pid /opt/var/run/kgate.pid`,
	}
}

// seedInstalled — РОУТЕР ПОСЛЕ ПОЛНОЙ УСТАНОВКИ (все фазы setup+deploy).
func (rr *purgeRouter) seedInstalled() {
	// ipk-payload (filesUntarScript)
	rr.putFile("/opt/sbin/kgate", "kgate-binary")
	rr.putFile("/opt/sbin/sing-box", "sing-box-binary")
	rr.putFile("/opt/etc/ndm-commands.sh", "#!/bin/sh\n")
	rr.putFile("/opt/etc/init.d/S99kgate", "#!/bin/sh\n")
	rr.putFile("/opt/etc/init.d/S99kgate.disabled", "#!/bin/sh\n") // legacy retire (deploy.go:526)
	// ревизия (setup_revision.go) + commit/key-бэкапы
	rr.putFile("/opt/etc/init.d/S45sshd-kgate", "#!/bin/sh\n")
	rr.putFile("/opt/etc/init.d/S45sshd-kgate.bak", "#!/bin/sh\n")
	rr.putFile("/opt/etc/kgate/sshd_config_kgate", "Port 2222\n")
	rr.putFile("/opt/etc/kgate/sshd_config_kgate.bak", "Port 2222\n")
	rr.putFile("/opt/etc/kgate/kgate_authorized_keys", "ssh-ed25519 AAAA kgate-managed")
	rr.putFile("/opt/etc/kgate/kgate_authorized_keys.bak", "ssh-ed25519 AAAA kgate-managed")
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
	// логи (включая легаси xray-эпоху)
	rr.putFile("/opt/var/log/kgate.log", "log")
	rr.putFile("/opt/var/log/kgate-boot.log", "boot")
	rr.putFile("/opt/var/log/singbox.log", "sb")
	rr.putFile("/opt/var/log/xray.log", "xray")
	// run-state + tmpfs-миграция
	rr.putFile("/opt/var/run/kgate.pid", "111")
	rr.putFile("/opt/var/run/sshd_kgate.pid", "222")
	rr.putFile("/opt/var/run/kgate-singbox.pid", "333")
	rr.putFile("/tmp/kgate-migrate.2712.sh", "#!/bin/sh\n")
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
	// процессы: наш инстанс :2222, наш легаси-xray (умрёт), ЧУЖИЕ демоны
	// владельца (dropbear :222, чужой xray/sing-box на своих конфигах —
	// выживают; каскад P3-20: killall вслепую убивал чужие движки)
	rr.psLines = []string{
		" 222 pts/0 S 0:01 /opt/sbin/sshd -f /opt/etc/kgate/sshd_config_kgate",
		" 333 ? Ss 0:10 dropbear -p 222 -A /opt/etc/dropbear/passwd",
		" 444 ? S 0:05 xray -c /opt/etc/kgate/xray.json",
		" 555 ? S 0:05 xray -c /opt/home/owner/xray-own.json",
		" 777 ? S 0:05 sing-box -c /opt/home/owner/sb-own.json",
	}
	rr.listening2222 = true
	rr.installed = []string{"openssh-server", "iptables", "kmod-usb-storage", "kgate"}
	rr.putFile("/opt/lib/opkg/info/kgate.list", "kgate 1.19.5\n") // метаданные ipk-пакета (волна-2 P2-4)
	// ndm-объекты (running-config): kgate + владельческие (SNX-статик, чужие
	// name-server/записи, ЧУЖИЕ hotspot-привязки). Шапка рендера — поле 28.12
	// fidelity: ndm переписывает Last change/Md5 при любом изменении конфига
	// (реальный прогон красил именно эти две строки как «владельческое
	// исчезло» → вечный skip-save).
	rr.runningCfg = []string{
		"! $$0 4.2.1 [config]",
		"! $$$ Last change: Mon, 28 Dec 2026 12:44:35 GMT",
		"! $$$ Md5 checksum: f3b15f6ddf21021262359b4066657edb",
		"ip host nas.local 192.168.1.55",
		"ip host owner-static.example 10.10.0.9",             // владельческая запись — НЕ трогается
		"ip name-server 8.8.8.8",                             // владельческий name-server — НЕ декларация kgate
		"ip name-server 77.88.8.8",                           // декларированный апстрим kgate (udp)
		"dns-proxy tls upstream 1.1.1.1 853",                 // декларированный dot-апстрим kgate
		"ip name-server 192.168.1.1:5354",                    // мост dns-in kgate
		"ip hotspot policy lan VPN",                          // привязка kgate (сегмент lan ∈ декларация)
		"ip hotspot host aa:bb:cc:dd:ee:01 policy NO-VPN",    // привязка kgate (mac ∈ декларация)
		"ip hotspot policy ownseg OWNER-POL",                 // владельческая привязка — НЕ трогается
		"ip hotspot host 54:ae:bc:9c:de:ff policy OWNER-POL", // владельческая привязка — НЕ трогается
		"ip route 203.0.113.77 192.168.1.254",                // пин kgate (GW-форма)
		"ip route 185.98.80.138 ISP",                         // SNX-статик владельца — НЕ трогается
		"ip policy VPN",
		"ip policy VPN description \"Туннель\"",
		"ip policy VPN-TV description \"ТВ\"", // волна-4 пин: legacy-политика kgate — остаток (покрыта критерием «policy VPN»)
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
	// kernel-артефакты демона (+ ЧУЖОЙ OUTPUT-редирект владельца на другом
	// порту — каскад P3-19: не трогается и остатком НЕ считается)
	rr.ipt4nat = []string{
		"-N KGEXITNAT",
		"-A POSTROUTING -j KGEXITNAT",
		"-N SBREDIRECT",
		"-A PREROUTING -j SBREDIRECT",
		"-A OUTPUT -p udp -d 127.0.0.1 --dport 53 ! --sport 5398 -j REDIRECT --to-ports 5399",
		"-A OUTPUT -p tcp --dport 53 -j REDIRECT --to-ports 9999",
	}
	rr.ipt4filter = []string{"-N KILLSWITCH4", "-A FORWARD -j KILLSWITCH4", "-A INPUT -i utkg -j ACCEPT"}
	rr.ipt6filter = []string{"-N KILLSWITCH6", "-A FORWARD -j KILLSWITCH6"}
	rr.ipRules = []string{"96:\tfrom 192.168.1.55 lookup main", "97:\tfrom 192.168.1.55 lookup 5401", "7850:\tfrom 192.168.1.0/24 to 192.168.1.0/24 lookup main", "7900:\tfrom 192.168.1.0/24 lookup 5401", "8000:\tfrom 192.168.1.0/24 lookup 5402"}
	rr.ipTables["5401"] = []string{"default dev utkg"}
	rr.ipTables["5402"] = []string{"unreachable"}
	rr.utkg = true
	// v1.19.8 H5: Proxy0-данные живьём (ndm порождает t2s0 + hev-процесс);
	// kernel main-default ЗДОРОВ (policy-v2 штатно: standby ниже ISP) —
	// инцидентный флип моделируется отдельными фикстурами (def flip tests)
	rr.t2s0 = true
	rr.hevPids = []string{"911"}
	rr.kernelDefLines = []string{"default via 192.168.1.254 dev ppp0"} // канон verb-формы (canonicalDefaultLine)
}

// emuSubURLFromYAML — зеркало awk-барьера sharedBackupScript: url первой
// секции subscription: (Go-разбор вместо busybox awk — эмулятор shell не
// исполняет, прецедент opkgInstalledHas).
func emuSubURLFromYAML(y string) string {
	inSec := false
	for _, l := range strings.Split(y, "\n") {
		if strings.HasPrefix(l, "subscription:") {
			inSec = true
			continue
		}
		if inSec && strings.TrimSpace(l) != "" && !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t") {
			inSec = false
		}
		if inSec {
			t := strings.TrimSpace(l)
			if v, ok := strings.CutPrefix(t, "url:"); ok {
				return strings.TrimSpace(strings.ReplaceAll(v, `"`, ""))
			}
		}
	}
	return ""
}

// seedClientConfig — ноутбучный конфиг (декларации purge).
func seedClientConfig() *model.Config {
	c := &model.Config{
		Host:     "emulated-router",
		SSHPort:  222,
		SSHUser:  "root",
		ServerIP: "203.0.113.77",
	}
	// H5 ГЭП-5: реальный вид subscription URL в kgate.yaml ( unit-значения,
	// не секрет; домен за пределами example-барьера purgeSubURLOK)
	c.Subscription.URL = "https://feed.acme-units.test/s/7d99f2?token=UNITTEST-ONLY"
	c.DNS.Hosts = map[string]string{"nas.local": "192.168.1.55"}
	c.DNS.Upstreams = []model.DNSUpstream{{Server: "77.88.8.8"}, {Server: "1.1.1.1", Proto: "dot"}}
	c.Policies.Segments = map[string]string{"lan": "VPN"}
	c.Policies.Devices = []model.DevicePolicy{{MAC: "aa:bb:cc:dd:ee:01", Policy: "NO-VPN"}}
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

// declState — лёгкие data-driven множества для ndmLeftoverCount-тестов
// (волна-2 P2-3): тот же состав, что mergePurgeDeclSources, без транспорта.
func declState(serverIP string, hosts map[string]string, ups []model.DNSUpstream) *purgeState {
	st := &purgeState{
		serverIP:    serverIP,
		kgateIPs:    map[string]bool{purgeDNSPin: true},
		kgateHosts:  map[string]string{},
		hotspotSegs: map[string]bool{},
		hotspotMACs: map[string]bool{},
	}
	if serverIP != "" {
		st.kgateIPs[serverIP] = true
	}
	for f, ip := range hosts {
		st.kgateHosts[f] = ip
	}
	st.upstreams = ups
	return st
}

func shaOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// kernelLeftCount — счётчик остатков PRE-NDM семантики (зеркало
// purgeKernelCountScript + verbRuleTabLeft: iptables/utkg/правила/таблицы;
// порты — множество purgeRedirectPorts роутер ∪ локальный: чужие
// OUTPUT-редиректы НЕ считаются — каскад P1-4; ТОЧНАЯ граница токена
// --to-ports/--dport — волна-2 P2-2: substring матчил --to-ports 53990 под
// 5399 и --dport 5300 под 53). t2s0/hev сюда НЕ входят: до ndm-ревербов это
// легитимный штатный data-path Proxy0 (H5); пост-ndm остаток считает
// kernelLeftCountFull.
func (rr *purgeRouter) kernelLeftCount(ports ...string) int {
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
	for _, s := range rr.ipt4nat {
		t := strings.TrimSpace(s)
		if !strings.HasPrefix(t, "-A OUTPUT ") || !strings.Contains(t, "REDIRECT") {
			continue
		}
		if dp, ok := iptablesOptionValue(t, "--dport"); !ok || dp != "53" {
			continue
		}
		if tp, ok := iptablesOptionValue(t, "--to-ports"); ok && slices.Contains(ports, tp) {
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

// kernelLeftCountFull — пост-ndm взгляд (ГЭП-2): плюс t2s0-линк и живые
// hev-процессы (после сноса Proxy0 — остатки, не легитимность).
func (rr *purgeRouter) kernelLeftCountFull(ports ...string) int {
	n := rr.kernelLeftCount(ports...)
	if rr.t2s0 {
		n++
	}
	n += len(rr.hevPids)
	return n
}

// defStateClass — классификация main-default (зеркало роутерной: dev ∈
// {utkg,t2s0} либо via ∈ badVia-множества скрипта → kgate; пусто → none;
// иначе isp).
func (rr *purgeRouter) defStateClass(badVia []string) string {
	bad := map[string]bool{}
	for _, ip := range badVia {
		bad[ip] = true
	}
	for _, l := range rr.kernelDefLines {
		f := strings.Fields(l)
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "dev" && (f[i+1] == "utkg" || f[i+1] == "t2s0") {
				return "kgate"
			}
			if f[i] == "via" && bad[f[i+1]] {
				return "kgate"
			}
		}
	}
	if len(rr.kernelDefLines) == 0 {
		return "none"
	}
	return "isp"
}

// scriptBadVia — разбор --bad-via a,b,c из глагольного скрипта.
func scriptBadVia(script string) []string {
	i := strings.Index(script, "--bad-via ")
	if i < 0 {
		return nil
	}
	rest := strings.Fields(script[i+len("--bad-via "):])
	if len(rest) == 0 {
		return nil
	}
	return strings.Split(rest[0], ",")
}

// countScriptLines — зеркало purgeKernelCountScript (KLINK/KHEV/KPROC_RULES/
// KROUTEPROC/KERNEL_LEFT): ndmTorn=true включает t2s0/hev-остатки (post-ndm
// свип и fallback-чтения гейта), иначе KLINK=t2s0=legit.
func (rr *purgeRouter) countScriptLines(ndmTorn bool) string {
	var b strings.Builder
	if rr.utkg {
		b.WriteString("KLINK=utkg=present\n")
	} else {
		b.WriteString("KLINK=utkg=absent\n")
	}
	if ndmTorn {
		if rr.t2s0 {
			b.WriteString("KLINK=t2s0=present\n")
		} else {
			b.WriteString("KLINK=t2s0=absent\n")
		}
		for _, pid := range rr.hevPids {
			fmt.Fprintf(&b, "KHEVPID=%s\n", pid)
		}
		if len(rr.hevPids) > 0 {
			fmt.Fprintf(&b, "KHEV=running=%d\n", len(rr.hevPids))
		} else {
			b.WriteString("KHEV=absent\n")
		}
	} else {
		b.WriteString("KLINK=t2s0=legit\n")
	}
	nr := 0
	for _, r := range rr.ipRules {
		for _, pref := range []string{"96:", "97:", "7850:", "7900:", "8000:"} {
			if strings.HasPrefix(r, pref) {
				nr++
			}
		}
	}
	fmt.Fprintf(&b, "KPROC_RULES=%d\n", nr)
	if rr.procRouteReadable != nil && !*rr.procRouteReadable {
		b.WriteString("KROUTEPROC=unreadable\n")
	} else {
		b.WriteString("KROUTEPROC-BEGIN\n")
	}
	for _, l := range rr.kernelDefLines {
		// каноническая proc-форма: "<iface> <gwhex-LE>" (dev-only → 00000000)
		f := strings.Fields(l)
		iface, gw := "", "00000000"
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "dev" {
				iface = f[i+1]
			}
			if f[i] == "via" {
				gw = hexLEIPv4(f[i+1])
			}
		}
		fmt.Fprintf(&b, "%s %s\n", iface, gw)
	}
	if rr.procRouteReadable == nil || *rr.procRouteReadable {
		b.WriteString("KROUTEPROC-END\n")
	}
	n := rr.kernelLeftCount(rr.redirectPorts...)
	if ndmTorn {
		n = rr.kernelLeftCountFull(rr.redirectPorts...)
	}
	fmt.Fprintf(&b, "KERNEL_LEFT=%d\n", n)
	return b.String()
}

// hexLEIPv4 — gateway в формате /proc/net/route (little-endian hex).
func hexLEIPv4(ip string) string {
	f := strings.Split(ip, ".")
	if len(f) != 4 {
		return "00000000"
	}
	oct := make([]int, 4)
	for i, p := range f {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return "00000000"
		}
		oct[i] = n
	}
	return fmt.Sprintf("%02X%02X%02X%02X", oct[3], oct[2], oct[1], oct[0])
}

// kgpkVerbReport — модель вывода `kgate routes purge-kernel`: PRE-снимок →
// мутации по флагам (sweep: правила/таблицы/линки/hev; del/add default;
// fix-default — только дефолт) → POST-снимок → вердикт. Контракт строк —
// internal/daemon/routes_purgekernel.go emitFacts/RunPurgeKernel.
func (rr *purgeRouter) kgpkVerbReport(script string) string {
	pre := rr.kgpkSnapshot(script)
	var ops []string
	mut := func(cond bool, fn func()) {
		if cond {
			fn()
		}
	}
	sweep := strings.Contains(script, "--sweep")
	fixDef := strings.Contains(script, "--fix-default")
	postNDM := strings.Contains(script, "--post-ndm")
	mut(sweep, func() {
		if !rr.verbSweepRefuses {
			rr.ipRules = nil
			rr.ipTables = map[string][]string{}
		}
	})
	mut(sweep && strings.Contains(script, "--del-link utkg"), func() { rr.utkg = false })
	mut(sweep && postNDM && strings.Contains(script, "--del-link t2s0"), func() {
		if !rr.t2s0Survives {
			rr.t2s0 = false
		}
	})
	mut(sweep && postNDM && strings.Contains(script, "--kill-hev"), func() { rr.hevPids = nil })
	if sweep || fixDef {
		for {
			i := strings.Index(script, "--del-default '")
			if i < 0 {
				break
			}
			rest := script[i+len("--del-default '"):]
			j := strings.Index(rest, "'")
			if j < 0 {
				break
			}
			target := rest[:j]
			script = rest[j+1:]
			out := rr.kernelDefLines[:0]
			n := 0
			for _, l := range rr.kernelDefLines {
				if strings.TrimSpace(l) == target {
					n++
					continue
				}
				out = append(out, l)
			}
			rr.kernelDefLines = out
			ops = append(ops, fmt.Sprintf("KGPK-OP=default-del=%d %q", n, target))
		}
		via, dev := "", ""
		if i := strings.Index(script, "--default-via "); i >= 0 {
			via = strings.Fields(script[i+len("--default-via "):])[0]
		}
		if i := strings.Index(script, "--default-dev "); i >= 0 {
			dev = strings.Fields(script[i+len("--default-dev "):])[0]
		}
		if via != "" || dev != "" {
			line := "default"
			if via != "" {
				line += " via " + via
			}
			if dev != "" {
				line += " dev " + dev
			}
			rr.kernelDefLines = []string{line}
			ops = append(ops, fmt.Sprintf("KGPK-OP=default-add via=%q dev=%q", via, dev))
		}
	}
	if sweep {
		ops = append(ops, "KGPK-OP=rules/tables=refused(4)")
		if !rr.verbSweepRefuses {
			ops = ops[:len(ops)-1]
			ops = append(ops, "KGPK-OP=rules/tables=4")
		}
	}
	post := rr.kgpkSnapshot(script)
	var b strings.Builder
	b.WriteString("KGPK-REPORT v1\nKGPK-TRANSPORT=netlink\n")
	b.WriteString(pre.render("PRE"))
	for _, o := range ops {
		b.WriteString(o + "\n")
	}
	b.WriteString(post.render("POST"))
	for _, u := range post.unverified {
		b.WriteString("KGPK-UNVERIFIED=" + u + "\n")
	}
	vd := post.verdict(postNDM)
	// M7 (волна-H close): plant расхождения отчёта — self-report left=N при
	// зелёном POST-дампе; только финальный --check-only свип (мутирующий
	// вызов живёт по обычным правилам фикстуры).
	if rr.verbCheckOnlyLeft > 0 && strings.Contains(script, "--check-only") {
		vd = fmt.Sprintf("left=%d", rr.verbCheckOnlyLeft)
	}
	b.WriteString("KGPK=" + vd + "\nKGPK_RC=0\n")
	return b.String()
}

type kgpkSnapshot struct {
	def        string
	defLines   []string
	rules      string
	tables     map[string]string
	utkg, t2s0 bool
	hev        string
	unverified []string
}

func (rr *purgeRouter) kgpkSnapshot(script string) kgpkSnapshot {
	s := kgpkSnapshot{def: rr.defStateClass(scriptBadVia(script)), tables: map[string]string{}}
	s.defLines = append(s.defLines, rr.kernelDefLines...)
	if rr.verbReadLiveFails() {
		s.rules = "unreadable"
		s.unverified = append(s.unverified, "rules: RTNETLINK answers: transport down (mock)")
	} else {
		n := 0
		for _, r := range rr.ipRules {
			for _, pref := range []string{"96:", "97:", "7850:", "7900:", "8000:"} {
				if strings.HasPrefix(r, pref) {
					n++
				}
			}
		}
		s.rules = fmt.Sprint(n)
	}
	for _, id := range []string{"5401", "5402", "5403", "5404"} {
		if rr.verbTablesUnread {
			s.tables[id] = "unreadable"
			s.unverified = append(s.unverified, "таблица "+id+": Invalid argument to \"table ID\" (mock busybox)")
			continue
		}
		if n := len(rr.ipTables[id]); n == 0 {
			s.tables[id] = "empty"
		} else {
			s.tables[id] = fmt.Sprintf("left=%d", n)
		}
	}
	s.utkg = rr.utkg
	s.t2s0 = rr.t2s0
	switch {
	case len(rr.hevPids) > 0:
		s.hev = fmt.Sprintf("running=%d", len(rr.hevPids))
	default:
		s.hev = "absent"
	}
	return s
}

// verbReadLiveFails — модель ReadLive-отказа (mixed-pair plant): только при
// verbTablesUnread (sh-транспорт ReadLive рвётся таблицей; netlink-фейк —
// отдельный флаг ниже не нужен).
func (rr *purgeRouter) verbReadLiveFails() bool { return rr.verbTablesUnread }

func (s kgpkSnapshot) render(tag string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "KGPK-%s-DEF=%s\n", tag, s.def)
	for _, l := range s.defLines {
		fmt.Fprintf(&b, "KGPK-%s-KDEFLINE=%s\n", tag, l)
	}
	fmt.Fprintf(&b, "KGPK-%s-RULES=%s\n", tag, s.rules)
	for _, id := range []string{"5401", "5402", "5403", "5404"} {
		fmt.Fprintf(&b, "KGPK-%s-KTABT=%s=%s\n", tag, id, s.tables[id])
	}
	if s.rules == "unreadable" {
		fmt.Fprintf(&b, "KGPK-%s-TABLES=unreadable\n", tag)
	}
	st := "absent"
	if s.utkg {
		st = "present"
	}
	fmt.Fprintf(&b, "KGPK-%s-KLINK=utkg=%s\n", tag, st)
	st = "absent"
	if s.t2s0 {
		st = "present"
	}
	fmt.Fprintf(&b, "KGPK-%s-KLINK=t2s0=%s\n", tag, st)
	fmt.Fprintf(&b, "KGPK-%s-HEV=%s\n", tag, s.hev)
	return b.String()
}

func (s kgpkSnapshot) verdict(postNDM bool) string {
	if len(s.unverified) > 0 {
		return "unverified"
	}
	left := 0
	if s.rules != "unreadable" {
		if n, err := strconv.Atoi(s.rules); err == nil {
			left += n
		}
	}
	for _, v := range s.tables {
		if c, ok := strings.CutPrefix(v, "left="); ok {
			if n, err := strconv.Atoi(c); err == nil {
				left += n
			}
		}
	}
	if s.utkg {
		left++
	}
	if s.def == "kgate" {
		left++
	}
	if postNDM {
		if s.t2s0 {
			left++
		}
		if strings.HasPrefix(s.hev, "running=") {
			if n, err := strconv.Atoi(strings.TrimPrefix(s.hev, "running=")); err == nil {
				left += n
			}
		}
		if s.def == "none" {
			left++
		}
	}
	if left > 0 {
		return fmt.Sprintf("left=%d", left)
	}
	return "ok"
}

// probeOutput — вывод purgeProbeScript (pre-ndm взгляд; тесты, которым нужен
// пост-ndm, зовут probeOutputMode(true)).
func (rr *purgeRouter) probeOutput() string { return rr.probeOutputMode(false) }

func (rr *purgeRouter) probeOutputMode(ndmTorn bool) string {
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
	// run-state (lock/движковые pid/tmpfs-миграция)
	for _, f := range []string{"/opt/var/run/kgate.init.lock", "/opt/var/run/kgate.init.lock.5.broken", "/opt/var/run/kgate-xray.pid", "/opt/var/run/singbox.pid"} {
		if _, ok := rr.files[f]; ok {
			fmt.Fprintf(&b, "P:1:%s\n", f)
		}
	}
	for f := range rr.files {
		if strings.HasPrefix(f, "/tmp/kgate-migrate.") {
			fmt.Fprintf(&b, "P:1:%s\n", f)
		}
	}
	// метаданные opkg-пакета kgate (волна-2 P2-4: rm-фаза их не видит —
	// остаток видит свип)
	for f := range rr.files {
		if strings.HasPrefix(f, "/opt/lib/opkg/info/kgate.") {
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
	b.WriteString(rr.countScriptLines(ndmTorn))
	fmt.Fprintf(&b, "ACCT:opt=%d group=%d\n", o, g)
	switch {
	case rr.noNetstat:
		b.WriteString("CHAN:unknown\n") // netstat-гвард (волна-2 P3-11): недоказуемо ≠ чисто
	case rr.listening2222:
		b.WriteString("CHAN:listening\n")
	default:
		b.WriteString("CHAN:notlistening\n")
	}
	for _, l := range rr.psLines {
		if strings.Contains(l, "sshd") || strings.Contains(l, "dropbear") {
			fmt.Fprintf(&b, "PS:%s\n", strings.TrimSpace(l))
		}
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

// bumpRCMetaRows — поле 28.12 fidelity эмулятора: ndm переписывает шапку
// running-config (`! $$$ Last change: …`, `! $$$ Md5 checksum: …`) при любом
// изменении конфига — реальный purge-прогон красил ровно эти две изменённые
// строки как «ВЛАДЕЛЬЧЕСКОЕ ИСЧЕЗЛО» → skip-save навсегда. Идемпотентно
// (константные значения): второй бамп = нет дельты, паритет с
// TestPurge_IdempotentSecondRun.
func bumpRCMetaRows(rows []string) []string {
	out := append([]string(nil), rows...)
	for i, l := range out {
		switch {
		case strings.HasPrefix(l, "! $$$ Last change:"):
			out[i] = "! $$$ Last change: Mon, 28 Dec 2026 12:46:02 GMT"
		case strings.HasPrefix(l, "! $$$ Md5 checksum:"):
			out[i] = "! $$$ Md5 checksum: 00112233445566778899aabbccddeeff"
		}
	}
	return out
}

// outputDelArgv — argv каждой -D OUTPUT-строки kernel-скрипта (зеркало
// production-генерации purgeKernelCleanScript): сегмент после
// «-t nat -D OUTPUT » разбирается ПО shell-семантике одинарных кавычек.
// Волна-3 урок: прежний outputDelSpecs СНИМАЛ кавычки целиком и маскировал
// P1-регрессию слитого spec — эмулятор кавычки НЕ снимает, а РАЗДЕЛЯЕТ как
// sh. Слитый spec (одна пара кавычек на весь spec) = ОДИН argv-элемент:
// xtables такой аргумент отвергает («Bad rule»), -D не срабатывает —
// dispatch обязан это моделировать, иначе дефект прод-квотирования невидим.
// Экранированная кавычка идиомы — литерал ' (code-блок вербатимен: в прозе
// doc-комментария gofmt конвертирует TeX-пару кавычек в U+201D):
//
//	'\''
func outputDelArgv(script string) [][]string {
	argvs := [][]string{}
	for _, l := range strings.Split(script, "\n") {
		i := strings.Index(l, "-t nat -D OUTPUT ")
		if i < 0 {
			continue
		}
		rest := l[i+len("-t nat -D OUTPUT "):]
		if j := strings.Index(rest, " 2>/dev/null"); j >= 0 {
			rest = rest[:j]
		}
		if argv := shellArgv(strings.TrimSpace(rest)); len(argv) > 0 {
			argvs = append(argvs, argv)
		}
	}
	return argvs
}

// shellArgv — минимальный sh-токенизатор одинарных кавычек для генератов
// purge-скриптов (shellQuoteFields/shellSingleQuote): «'a' 'b c'» → [a, «b c»]
// (два argv), «'a b c'» → [«a b c»] (ОДИН argv — форма P1-дефекта волны 3).
func shellArgv(segment string) []string {
	argv := []string{}
	cur := ""
	inTok := false
	for i := 0; i < len(segment); {
		c := segment[i]
		switch {
		case c == '\'' && i+1 < len(segment):
			j := strings.IndexByte(segment[i+1:], '\'')
			if j < 0 {
				// незакрытая кавычка в генератах не бывает — литерал до конца
				cur += segment[i+1:]
				inTok = true
				i = len(segment)
				break
			}
			cur += segment[i+1 : i+1+j]
			inTok = true
			i += j + 2
		case c == '\\' && i+1 < len(segment) && segment[i+1] == '\'':
			// `\'` между кавычками (кусок идиомы '\'') — литеральная кавычка
			cur += "'"
			inTok = true
			i += 2
		case c == ' ' || c == '\t':
			if inTok {
				argv = append(argv, cur)
				cur, inTok = "", false
			}
			i++
		default:
			cur += string(c)
			inTok = true
			i++
		}
	}
	if inTok {
		argv = append(argv, cur)
	}
	return argv
}

// dispatch — семантика каждого скрипта purge на эмуляторе.
func (rr *purgeRouter) dispatch(script string) (string, error) {
	switch {
	// волна 3B security P3-2: проба штампа окна reinstall (самогейт
	// Runner.Purge сразу после dry-guard) — зеркало ветки reinstallRouter.
	case strings.Contains(script, reinstallPhaseMarker+"winprobe"):
		rr.event("window-probe")
		if rr.failWinprobe {
			return "", fmt.Errorf("transport broken")
		}
		if rr.windowStampBody != "" {
			return rr.windowStampBody + "\nREINSTALL_WINDOW:PRESENT", nil
		}
		return "REINSTALL_WINDOW:ABSENT", nil

	// W9 security P3-5: проба штампа деплоя (второй самогейт Runner.Purge,
	// сразу за reinstall-гейтом) — зеркало ветки reinstallRouter.
	case strings.Contains(script, reinstallPhaseMarker+"epochprobe"):
		rr.event("epoch-probe")
		if rr.failEpochprobe {
			return "", fmt.Errorf("transport broken")
		}
		if rr.deployEpochBody != "" {
			return rr.deployEpochBody + "\nDEPLOY_EPOCH:PRESENT", nil
		}
		return "DEPLOY_EPOCH:ABSENT", nil

	case strings.Contains(script, purgePhaseMarker+"probe"):
		return rr.probeOutputMode(strings.Contains(script, "/sys/class/net/t2s0")), nil

	case strings.Contains(script, purgePhaseMarker+"lock"):
		if rr.lockErrRaw != "" {
			// C9 P2-1: отказ lease с атакерские control bytes из роутера в эхо
			rr.event("lock-busy")
			return rr.lockErrRaw, fmt.Errorf("busy")
		}
		if pid, ok := rr.files["/opt/var/run/kgate-purge.lock"]; ok {
			if rr.pidAlive(strings.TrimSpace(pid)) {
				rr.event("lock-busy")
				return "LOCK:BUSY pid=" + strings.TrimSpace(pid) + " — purge уже идёт", fmt.Errorf("busy")
			}
			rr.event("lock-takeover")
		} else {
			rr.event("lock-acquired")
		}
		rr.files["/opt/var/run/kgate-purge.lock"] = "4242"
		return "LOCK:ACQUIRED pid=4242", nil

	case strings.Contains(script, "LOCK:RELEASED"):
		delete(rr.files, "/opt/var/run/kgate-purge.lock")
		rr.event("lock-released")
		return "LOCK:RELEASED", nil

	case strings.Contains(script, "/etc/openwrt_release"):
		if rr.detectOut != "" {
			return rr.detectOut, nil
		}
		return "non-openwrt", nil

	case strings.Contains(script, purgePhaseMarker+"stack"):
		if rr.noPidof {
			rr.event("stack-stop-failed")
			return "FAILED: pidof недоступен — смерть стека недоказуема (fail-closed)", fmt.Errorf("no pidof")
		}
		if !rr.failStack {
			// killall-фаза: cmdline-матчер (fix1, P3-20/22) по killable-строкам —
			// числовой pid. Embedded-строки собственного sh -c argv матчат текст,
			// но их «pid» — мусорный токен (kill -9 мимо, shell-шум выживает).
			rr.psLines = removeRow(rr.psLines, killableKgateProc)
		}
		rr.event("stack-stop")
		// verified-dead: pidof-механика — выживший нашёлся по имени+пути =
		// громкий отказ; пустой pidof (включая shell-шум в ps) = смерть.
		if alive := purgeEngineAlivePid(rr.psLines); alive != "" {
			rr.event("stack-stop-failed")
			return "FAILED: пережили killall (живой движок kgate-скоупа): " + alive, fmt.Errorf("killall failed")
		}
		return "stack stopped (verified dead)", nil

	// v1.19.8 H5: netlink-верб роутера `kgate routes purge-kernel` (чистка/
	// счёт правил ourPrefs, таблиц, main-default, t2s0/hev — директива
	// архкома: sh-вербы на этих поверхностях запрещены). Модель
	// исполняет мутации по флагам скрипта и печатает KGPK-* отчёт по
	// контракту internal/daemon/routes_purgekernel.go:emitFacts.
	case strings.Contains(script, purgePhaseMarker+"routes-verb"):
		if rr.verbMissing {
			rr.event("routes-verb-missing")
			return "Error: unknown command \"purge-kernel\" for \"kgate routes\"\nKGPK_RC=1", nil
		}
		mutating := strings.Contains(script, "--sweep") || strings.Contains(script, "--fix-default")
		if mutating && rr.verbGateRefusal {
			// копия прод-формы: гейт отказывает ДО отчёта (строк KGPK нет)
			rr.event("routes-verb-refused")
			return "Error: routes purge-kernel: живого purge-lease нет — мутирующий режим отказан\nKGPK_RC=1", nil
		}
		rr.event("routes-verb")
		return rr.kgpkVerbReport(script), nil

	case strings.Contains(script, purgePhaseMarker+"kernel"):
		// зеркальная семантика purgeKernelCleanScript (H5: ТОЛЬКО iptables
		// зона + линк utkg; правила ourPrefs/таблицы — netlink-верб выше):
		// цепочки демона сносятся целиком, OUTPUT-specs — по -D argv ПОСЛЕ
		// shell-разбора (см. outputDelArgv). Слитый argv (одна пара кавычек
		// на весь spec — P1-дефект волны 3) xtables отвергает: правило
		// ВЫЖИВАЕТ, re-probe красит — эмулятор моделирует отказ, а не
		// притворяется успешным -D.
		delArgv := outputDelArgv(script)
		nat := []string{}
		for _, s := range rr.ipt4nat {
			t := strings.TrimSpace(s)
			if strings.Contains(t, "KGEXITNAT") || strings.Contains(t, "SBREDIRECT") {
				continue // цепочка + её jumps (статическая часть скрипта)
			}
			if strings.HasPrefix(t, "-A OUTPUT ") {
				spec := strings.TrimSpace(strings.TrimPrefix(t, "-A OUTPUT "))
				drop := false
				for _, argv := range delArgv {
					if len(argv) == 1 {
						continue // слитый spec одним argv — «Bad rule», -D не сработал
					}
					if strings.Join(argv, " ") == spec {
						drop = true
						break
					}
				}
				if drop {
					continue
				}
			}
			nat = append(nat, s)
		}
		rr.ipt4nat = nat
		rr.ipt4filter = nil
		rr.ipt6filter = nil
		rr.utkg = false
		rr.event("kernel-clean")
		return "kernel cleanup issued", nil

	case strings.Contains(script, purgePhaseMarker+"chan"):
		if rr.chanStopRaw != "" {
			// C8 F-2: стоп не верифицирован, эх-строка идёт в терминал через
			// raw-echo ветку purge.go (sanitizer-пин F-2)
			rr.event("chan-stop-failed")
			return rr.chanStopRaw, fmt.Errorf("chan stop unverified")
		}
		if rr.noNetstat {
			// netstat-гвард (волна-2 P3-11): верификация нечитаема = громкий отказ
			rr.event("chan-no-netstat")
			return "chan:ERR-no-netstat", fmt.Errorf("netstat отсутствует")
		}
		if rr.listening2222 {
			if rr.failChanStop {
				rr.event("chan-stop-failed")
				return "chan:ERR-still-listening", fmt.Errorf("chan still listening")
			}
			rr.listening2222 = false
			delete(rr.files, "/opt/var/run/sshd_kgate.pid")
			rr.event("chan-stop")
			if rr.dropOwnerKeyOnChan {
				// «пропажа» ключа владельца посреди прогона (каскад P2-8)
				delete(rr.files, "/opt/etc/ssh/authorized_keys")
			}
			return "chan:stopped-verified", nil
		}
		rr.event("chan-stop-clean")
		return "chan:stopped-verified", nil

	case strings.Contains(script, purgePhaseMarker+"backup"):
		rr.event("backup")
		if rr.backupErrRaw != "" {
			// C9 P2-1: провал создания с атакерское эхо роутера (abort до разрушений)
			return rr.backupErrRaw, fmt.Errorf("tar failed")
		}
		if rr.failBackup {
			// create-then-trim (волна-2 F2): провал создания — retention НЕ
			// исполнялся, старые тары и стейт целы (abort до сноса)
			return "PURGE_BACKUP=FAILED", fmt.Errorf("tar failed")
		}
		if rr.failBackupIntegrity {
			return "PURGE_BACKUP=INTEGRITY (tar -tzf провален)", fmt.Errorf("tar -tzf failed")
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
			// create-then-trim: без нового тара старые НЕ трогаются; чистится
			// только мёртвый stale-стейт при нуле таров на диске
			if len(rr.backups) == 0 {
				delete(rr.files, backupStatePath)
			}
			return "PURGE_BACKUP=NONE (нечего бэкапить)", nil
		}
		// H5 ГЭП-5 зеркало sharedBackupScript: subscription URL → recovery-файл
		// (персистентный + staged-копия в таросостав) + строки стейта sub=/subfile=.
		subLine := "\nsub=absent\nsubfile="
		subMark := ""
		if u := purgeSubURLOK(emuSubURLFromYAML(rr.files["/opt/etc/kgate/kgate.yaml"])); u != "" {
			rec := "url: " + u + "\nsource: /opt/etc/kgate/kgate.yaml\n"
			subfile := backupPersistentDir + "/subscription.recovery"
			rr.files[subfile] = rec
			if rr.dirs["/opt/etc/kgate"] {
				rr.files["/opt/etc/kgate/subscription.recovery"] = rec
			}
			subLine = "\nsub=present\nsubfile=" + subfile
			subMark = "BK_SUBRECOVERY=present\n"
		}
		members, data := snapshotBackupInventory(rr)
		// C9 P2-1: backupRawName — атакерский фрагмент (control bytes) в имени
		// тара: едет в эх PURGE_BACKUP= и в итоговый отчёт БЭКАП:
		bk := backupPersistentDir + "/kgate-backup-20261227-000000" + rr.backupRawName + ".tar.gz"
		rr.dirs[backupPersistentDir] = true
		rr.backups[bk] = &fakeBackupTar{Members: members, Data: data}
		digest := fakeTarDigest(rr.backups[bk])
		rr.files[backupStatePath] = fmt.Sprintf("format=%s\nfloor=%s\ncreator=1.19.6-test\ncreated=1767000000\ntar=%s\ndigest=%s%s\n", backupStateFormat, backupFormatFloor, bk, digest, subLine)
		rr.event("backup-state")
		if rr.corruptBackup {
			// подмена тара ПОСЛЕ записи стейта — sha256sum на реальном роутере
			rr.backups[bk].Data["opt/etc/kgate/ca.crt"] = "TAMPERED-AFTER-PIN"
		}
		// P4 retention ПОСЛЕ digest+state нового (Go-зеркало create-then-trim,
		// волна-2 F2; слепая зона: реальная mtime-логика shell не исполняется —
		// staleBackupPaths задаёт «просроченные» сверх lifetime). kept — всего
		// таров на диске после retention (включая новый). Квота: новейший
		// предыдущий остаётся, старшие сносятся (лексика пути = хронология)
		kept, removed, expired := 1, 0, 0
		prev := ""
		for p := range rr.backups {
			if p != bk && (prev == "" || p > prev) {
				prev = p
			}
		}
		for p := range rr.backups {
			if p != bk && p != prev {
				delete(rr.backups, p)
				removed++
			}
		}
		for _, p := range rr.staleBackupPaths {
			if prev != "" && p == prev {
				delete(rr.backups, prev)
				expired++
			}
		}
		line := subMark + fmt.Sprintf("PURGE_BACKUP=%s size=20480 digest=%s", bk, digest)
		line += fmt.Sprintf("\nBK_RETENTION=kept=%d removed=%d expired=%d", kept, removed, expired) + rr.backupRawRetention
		return line, nil

	case strings.Contains(script, purgePhaseMarker+"account"):
		if rr.acctErrRaw != "" {
			// C8 F-2: ERR-ветка с passwd-содержимым — эх идёт в терминал
			// через raw-echo ветку purge.go (sanitizer-пин F-2)
			rr.event("acct:ERR-injected")
			return rr.acctErrRaw, nil
		}
		// волна-2 P3-13: обрыв посреди атомарной записи — filter выполнен
		// (passwd.purge на диске), mv порван; скрипт отвечает ERR-mv, purge
		// абортит, транзит остаётся видимым probe/свипу
		if rr.crashAccountMv {
			passwd := rr.files["/opt/etc/passwd"]
			if strings.Contains(passwd, "\nkgate:") || strings.HasPrefix(passwd, "kgate:") {
				rr.files["/opt/etc/passwd.purge"] = rr.ownerPasswdNoKgate()
				rr.event("acct:crash-mv")
				return "acct:ERR-mv", fmt.Errorf("mv interrupted (torn write)")
			}
		}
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
		// транзит *.purge чистится (кроме симуляции «сопротивляется» —
		// обрыв посреди фазы, свип обязан увидеть)
		if !rr.noRm["/opt/etc/passwd.purge"] {
			delete(rr.files, "/opt/etc/passwd.purge")
		}
		if !rr.noRm["/opt/etc/group.purge"] {
			delete(rr.files, "/opt/etc/group.purge")
		}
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
		for f := range rr.files {
			if strings.HasPrefix(f, "/tmp/kgate-migrate.") {
				delete(rr.files, f)
			}
		}
		rr.event("files-rm")
		return "files removed", nil

	case strings.Contains(script, "phase:kgate-purge-marker"):
		if rr.markerErrRaw != "" {
			// C9 P2-1: громкая строка отказа с атакерское эхо роутера (OK-маркер нет)
			rr.event("purge-marker-failed")
			return rr.markerErrRaw, nil
		}
		// E3-A: запись post-purge маркера (чистый свип). Симуляция честная:
		// read-back grep часть скрипта, но вердикт симулятора — по флагу
		// отказа (PURGE-MARKER:FAILED без записи файла).
		if rr.failPurgeMarker {
			rr.event("purge-marker-failed")
			return "PURGE-MARKER:FAILED", nil
		}
		stamp := scriptSingleQuotedAfter(script, "echo '")
		if !strings.HasPrefix(stamp, "purged-at: ") {
			rr.t.Fatalf("эмулятор: маркер-скрипт без штампа purged-at: %.200q", script)
		}
		rr.dirs[backupPersistentDir] = true
		rr.files[purgeMarkerPath] = stamp + "\n"
		rr.event("purge-marker")
		return "PURGE-MARKER:OK", nil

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
		hosts, nss, tlsUp, httpsUp := ndmNoDnsTargets(script)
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
			if len(f) >= 4 && f[0] == "dns-proxy" && f[1] == "tls" && f[2] == "upstream" && tlsUp[f[3]] {
				return true
			}
			if len(f) >= 4 && f[0] == "dns-proxy" && f[1] == "https" && f[2] == "upstream" && httpsUp[f[3]] {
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
		inRemoved := false // удаляемый kgate-блок (политика/Proxy0): тело и его `!` уходят с ним
		for _, l := range rr.runningCfg {
			t := strings.TrimSpace(l)
			indented := strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t")
			if !indented {
				if t == "!" {
					if inRemoved {
						continue // `!` удаляемого блока уходит с блоком (полевой рендер golden)
					}
					inRemoved = false
					out = append(out, l)
					continue
				}
				switch {
				case strings.HasPrefix(t, "interface Proxy0"):
					inRemoved = delProxy0
				case strings.HasPrefix(t, "ip policy "):
					f := strings.Fields(t)
					inRemoved = len(f) >= 3 && policies[f[2]]
				default:
					inRemoved = false
				}
				if inRemoved {
					continue
				}
				out = append(out, l)
				continue
			}
			if inRemoved {
				continue // отступное тело (description/permit) уходит с блоком — полевой рендер golden
			}
			out = append(out, l)
		}
		rr.runningCfg = bumpRCMetaRows(out)
		rr.event("ndm-objects-revert")
		return "ndm objects reverted", nil

	case strings.Contains(script, "KERNEL_LEFT="):
		return rr.countScriptLines(strings.Contains(script, "/sys/class/net/t2s0")), nil

	case strings.Contains(script, "iptables -t nat -S OUTPUT"):
		var b strings.Builder
		for _, s := range rr.ipt4nat {
			t := strings.TrimSpace(s)
			if strings.HasPrefix(t, "-A OUTPUT ") {
				b.WriteString(t + "\n")
			}
		}
		return b.String(), nil

	case strings.Contains(script, "structural dns-in bridge sweep done"):
		_, nss, _, _ := ndmNoDnsTargets(script)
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
		segs, macs := ndmNoHotspotTargets(script)
		rr.runningCfg = removeRow(rr.runningCfg, func(l string) bool {
			f := strings.Fields(l)
			if len(f) >= 4 && f[0] == "ip" && f[1] == "hotspot" && f[2] == "policy" && segs[f[3]] {
				return true
			}
			if len(f) >= 5 && f[0] == "ip" && f[1] == "hotspot" && f[2] == "host" && macs[strings.ToLower(f[3])] {
				return true
			}
			return false
		})
		rr.event("policy-bindings-revert")
		return "policy bindings unbound", nil

	case strings.Contains(script, "KGATE_SNAP_EOF"):
		rr.event("snapshot-persist")
		return "snapshot saved", nil

	case strings.Contains(script, "OWNERKEY:"):
		var b strings.Builder
		for _, f := range []string{"/opt/etc/ssh/authorized_keys", "/root/.ssh/authorized_keys"} {
			if c, ok := rr.files[f]; ok {
				fmt.Fprintf(&b, "OWNERKEY:%s:%s\n", f, shaOf(c))
			}
		}
		return b.String(), nil

	case strings.Contains(script, "opkg remove kgate"):
		// волна-2 P2-4 (паритет destroy deploy.go:1254): пакет kgate снимается
		// вместе с метаданными /opt/lib/opkg/info/kgate.*
		if rr.failKgateRemove {
			rr.event("kgate-remove-failed")
			return "KGPKG-REMOVE-FAILED rc=1", fmt.Errorf("opkg remove kgate failed")
		}
		out := []string{}
		for _, p := range rr.installed {
			if p != "kgate" {
				out = append(out, p)
			}
		}
		rr.installed = out
		for f := range rr.files {
			if strings.HasPrefix(f, "/opt/lib/opkg/info/kgate.") {
				delete(rr.files, f)
			}
		}
		rr.event("kgate-remove")
		return "kgate removed", nil

	case strings.Contains(script, "opkg remove openssh-server"):
		if rr.failOpkgRemove {
			rr.event("opkg-remove-failed")
			return "PKG-REMOVE-FAILED rc=1", fmt.Errorf("opkg remove failed")
		}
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
		if rr.yamlErr {
			return "", fmt.Errorf("transport down")
		}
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

	// --- P4 restore (backup.go): digest-стейт/digest/листинг/хирургия/файлы ---
	case strings.Contains(script, "phase:kgate-backup-restore-state"):
		rr.event("restore-state-read")
		if st, ok := rr.files[backupStatePath]; ok {
			return st, nil
		}
		return "BK_STATE=absent", nil

	case strings.Contains(script, "phase:kgate-backup-restore-digest"):
		rr.event("restore-digest-read")
		tar := scriptSingleQuotedAfter(script, "sha256sum '")
		bk, ok := rr.backups[tar]
		if !ok {
			// state указывает на тар, которого нет на флеше (снесён вручную)
			return "BK_DIGEST=unreadable", nil
		}
		return "BK_DIGEST=" + fakeTarDigest(bk), nil

	case strings.Contains(script, "phase:kgate-backup-restore-members"):
		rr.event("restore-members-read")
		bk := rr.backups[scriptSingleQuotedAfter(script, "tar -tzf '")]
		if bk == nil {
			return "BK_MEMBERS=unreadable", fmt.Errorf("tar broken")
		}
		listing := append(append([]string(nil), bk.Members...), rr.evilTarMembers...)
		return strings.Join(listing, "\n"), nil

	case strings.Contains(script, "phase:kgate-backup-restore-account"):
		rr.event("restore-account")
		// TOCTOU-гвард (F5): tamperAtRecheck = тар подменён между первым
		// digest-чеком и распаковкой УЧЁТКИ → повторная сверка в скрипте рвёт
		// RECHECK (окно file-шага — отдельный флаг tamperFilesRecheck ниже)
		if rr.tamperAtRecheck {
			return "BK_DIGEST=RECHECK-MISMATCH", fmt.Errorf("digest recheck failed")
		}
		tar := scriptSingleQuotedAfter(script, "tar -xzOf '")
		bk := rr.backups[tar]
		if bk == nil {
			return "acct:ERR-NOLINE-passwd (в таре нет строки kgate — restore учётки невозможен, разбирай тар руками)", fmt.Errorf("tar missing")
		}
		// passwd-ветка (зеркало surgical-скрипта: ровно одна строка kgate)
		kline := ""
		for _, l := range strings.Split(bk.Data["opt/etc/passwd"], "\n") {
			if strings.HasPrefix(l, "kgate:") {
				kline = l
				break
			}
		}
		if kline == "" {
			return "acct:ERR-NOLINE-passwd (в таре нет строки kgate — restore учётки невозможен, разбирай тар руками)", fmt.Errorf("no kgate line")
		}
		var out strings.Builder
		restored := 0
		pw := rr.files["/opt/etc/passwd"]
		if strings.Contains(pw, "\nkgate:") || strings.HasPrefix(pw, "kgate:") {
			out.WriteString("acct:passwd-present (строка уже есть — идемпотентно, не тронуто)\n")
		} else if rr.crashRestoreMv {
			rr.files["/opt/etc/passwd.restore"] = pw + "\n" + kline
			out.WriteString("acct:ERR-mv\n")
			return out.String(), fmt.Errorf("mv interrupted (torn write)")
		} else {
			sep := ""
			if pw != "" && !strings.HasSuffix(pw, "\n") {
				sep = "\n"
			}
			rr.files["/opt/etc/passwd"] = pw + sep + kline + "\n"
			out.WriteString("acct:passwd-restored\n")
			restored++
		}
		// group-ветка (член может отсутствовать — честный пропуск)
		gline := ""
		for _, l := range strings.Split(bk.Data["opt/etc/group"], "\n") {
			if strings.HasPrefix(l, "kgate:") {
				gline = l
				break
			}
		}
		if gline == "" {
			out.WriteString("acct:group-absent-in-tar (группа в таре отсутствует — пропущено)\n")
		} else {
			gw := rr.files["/opt/etc/group"]
			if strings.Contains(gw, "\nkgate:") || strings.HasPrefix(gw, "kgate:") {
				out.WriteString("acct:group-present (идемпотентно)\n")
			} else {
				sep := ""
				if gw != "" && !strings.HasSuffix(gw, "\n") {
					sep = "\n"
				}
				rr.files["/opt/etc/group"] = gw + sep + gline + "\n"
				out.WriteString("acct:group-restored\n")
				restored++
			}
		}
		delete(rr.files, "/opt/etc/passwd.restore")
		delete(rr.files, "/opt/etc/group.restore")
		out.WriteString(fmt.Sprintf("acct-restore:done restored=%d", restored))
		return out.String(), nil

	case strings.Contains(script, "phase:kgate-backup-restore-files"):
		rr.event("restore-files")
		// TOCTOU-гвард (F5): тот же recheck на второй линии обороны — СВОИМ
		// флагом, независимой подменой (QA P2-1: мутант «вырезать recheck из
		// file-скрипта» обязан краснеть на файловом окне, а не на учёткином)
		if rr.tamperFilesRecheck {
			return "BK_DIGEST=RECHECK-MISMATCH", fmt.Errorf("digest recheck failed")
		}
		b := scriptSingleQuotedAfter(script, "tar -xzOf '")
		var out strings.Builder
		// mkdir -p семантика скрипта (волна-2 F1/F5): whitelist-каталоги и
		// родительские каталоги файлов реально создаются на flash-модели
		for _, l := range strings.Split(script, "\n") {
			if p := scriptSingleQuotedAfter(l, "mkdir -p '"); p != "" {
				rr.dirs[p] = true
			}
		}
		for _, m := range extractRestoreMembers(script) {
			bk := rr.backups[b]
			content, ok := "", false
			if bk != nil {
				content, ok = bk.Data[m]
			}
			if !ok {
				out.WriteString(fmt.Sprintf("BK_FILE=ERR-extract:%s\n", m))
				continue
			}
			rr.files["/"+m] = content
			out.WriteString(fmt.Sprintf("BK_FILE=restored:%s\n", m))
		}
		out.WriteString("BK_FILES=done")
		return out.String(), nil

	}
	// H12 (поле 31.12): скан stale-правил по fib_rules. Дефолт эмулятора —
	// чистый роутер (ссылок в 5401-5404 нет: класс не представлен, гейт
	// проходит [OK]); del-ветка отвечает сведением счётчика к нулю (контент
	// мусорного роутера эмулятор не моделирует — см. TestH12_* на fakeTransport).
	if strings.Contains(script, "proc/net/fib_rules") {
		if strings.Contains(script, "rule del pref") {
			return "IPB=/opt/sbin/ip\nKSTALEA=0\n", nil
		}
		return "KSTALE=0\n", nil
	}
	rr.t.Fatalf("эмулятор: неизвестный скрипт (первые 120 байт): %.120q", script)
	return "", nil
}

// scriptSingleQuotedAfter — первый одинарно-квоченный аргумент после маркера
// (путь тара в restore-скриптах — Go-валидированный литерал).
func scriptSingleQuotedAfter(script, marker string) string {
	i := strings.Index(script, marker)
	if i < 0 {
		return ""
	}
	rest := script[i+len(marker):]
	if j := strings.Index(rest, "'"); j >= 0 {
		return rest[:j]
	}
	return ""
}

// extractRestoreMembers — члены file-restore-скрипта (пары tar -xzOf 'tar' 'member' > target).
func extractRestoreMembers(script string) []string {
	out := []string{}
	for _, l := range strings.Split(script, "\n") {
		if !strings.Contains(l, "tar -xzOf '") {
			continue
		}
		m := scriptSingleQuotedAfter(l, "' '")
		if m != "" {
			out = append(out, m)
		}
	}
	return out
}

// snapshotBackupInventory — члены/контент тара из текущих файлов роутера
// (инвентарь sharedBackupScript: конфиги/стейты/логи/учётный мир; бинарей нет).
func snapshotBackupInventory(rr *purgeRouter) ([]string, map[string]string) {
	members := []string{}
	data := map[string]string{}
	for p, c := range rr.files {
		ok := strings.HasPrefix(p, "/opt/etc/kgate/") || strings.HasPrefix(p, "/opt/etc/sing-box/") ||
			p == "/opt/etc/ndm-commands.sh" || strings.HasPrefix(p, "/opt/etc/init.d/") ||
			strings.HasPrefix(p, "/opt/var/log/") || p == "/opt/etc/passwd" || p == "/opt/etc/group"
		if !ok {
			continue
		}
		members = append(members, strings.TrimPrefix(p, "/"))
		data[strings.TrimPrefix(p, "/")] = c
	}
	sort.Strings(members)
	return members, data
}

// fakeTarDigest — детерминированный sha256 сериализации членов (модель
// sha256sum тар-файла: подмена контента = другой digest).
func fakeTarDigest(t *fakeBackupTar) string {
	h := sha256.New()
	for _, m := range t.Members {
		h.Write([]byte(m))
		h.Write([]byte{0})
		h.Write([]byte(t.Data[m]))
		h.Write([]byte{0x1e})
	}
	return hex.EncodeToString(h.Sum(nil))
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
		rows := append([]string(nil), rr.runningCfg...)
		// провокация P1-3: владельческая строка исчезает из AFTER-снимка
		// (после ndm-ревербов; rcBefore/bridge-sweep читки не затрагиваются)
		if rr.dropOwnerRCLine && rr.saw("ndm-objects-revert") {
			rows = removeRow(rows, func(l string) bool { return strings.Contains(l, "ip name-server 8.8.8.8") })
		}
		// провокация волна-2 P2-1: ndm не отпустил :5354-мост (верб ушёл,
		// запись живёт) — AFTER-снимок грязен по cleanliness, дифф-атрибуция
		// чиста (строка не исчезала)
		if rr.refuseDnsUnbind && rr.saw("dns-revert") {
			rows = append(rows, "ip name-server 192.168.1.1:5354")
		}
		return strings.Join(rows, "\n") + "\nNDMC_RC=0", nil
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

// ndmNoDnsTargets — множества fqdn/name-server/tls/https из no-вербов
// dns-скрипта (tls/https — dot/doh-апстримы, каскад P2-7).
func ndmNoDnsTargets(script string) (map[string]bool, map[string]bool, map[string]bool, map[string]bool) {
	hosts := map[string]bool{}
	nss := map[string]bool{}
	tlsUp := map[string]bool{}
	httpsUp := map[string]bool{}
	for _, t := range ndmVerbArgs(script, "no ip host ") {
		hosts[t] = true
	}
	for _, t := range ndmVerbArgs(script, "no ip name-server ") {
		nss[t] = true
	}
	for _, t := range ndmVerbArgs(script, "no dns-proxy tls upstream ") {
		if f := strings.Fields(t); len(f) >= 1 {
			tlsUp[f[0]] = true
		}
	}
	for _, t := range ndmVerbArgs(script, "no dns-proxy https upstream ") {
		if f := strings.Fields(t); len(f) >= 1 {
			httpsUp[f[0]] = true
		}
	}
	return hosts, nss, tlsUp, httpsUp
}

// ndmNoHotspotTargets — сегменты и mac из no ip hotspot вербов.
func ndmNoHotspotTargets(script string) (map[string]bool, map[string]bool) {
	segs := map[string]bool{}
	macs := map[string]bool{}
	for _, t := range ndmVerbArgs(script, "no ip hotspot policy ") {
		if f := strings.Fields(t); len(f) >= 1 {
			segs[f[0]] = true
		}
	}
	for _, t := range ndmVerbArgs(script, "no ip hotspot host ") {
		if f := strings.Fields(t); len(f) >= 1 {
			macs[strings.ToLower(f[0])] = true
		}
	}
	return segs, macs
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
		"opkg remove kgate", // волна-2 P2-4: паритет destroy (ipk-пакет)
		"185.98.80.138",     // do-not-touch SNX упомянут в плане
		"kgate_authorized_keys", "sshd_config_kgate",
		"osc-state", "engine.pin", "engine.guard-state", "policy-baseline", "deploy.result",
		"subscribe-state", "kgate-boot.log", "singbox.log",
		"rc.unslung",
		"kgate-migrate", "kgate.pid", // каскад P2-14: пропущенные были в реестре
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
	// каскад P3-21: допущение по фиксированным именам политик — в плане
	if !strings.Contains(plan, "ДОПУЩЕНИЕ") || !strings.Contains(plan, "БЕЗУСЛОВНО") {
		t.Error("план purge не раскрывает допущение по фиксированным именам политик")
	}
}

// TestPurge_RegistryMustHaveIds — реестр не теряет критичные классы
// (каскад P2-15: + .disabled/.bak-артефакты, tmpfs-миграция, транзит, lock).
func TestPurge_RegistryMustHaveIds(t *testing.T) {
	reg := purgeRegistry()
	byID := map[string]bool{}
	for _, it := range reg {
		byID[it.ID] = true
	}
	for _, id := range []string{
		"bin-kgate", "bin-singbox", "init-s99kgate", "init-s99kgate-disabled",
		"init-s45sshd-kgate", "init-s45sshd-kgate-bak",
		"sshd-config-kgate", "sshd-config-kgate-bak",
		"kgate-keys-file", "kgate-keys-file-bak",
		"legacy-routerctl", "legacy-s99singbox", "legacy-s24xray",
		"kgate-home", "kgate-spool",
		"acct-passwd-line", "acct-group-line",
		"acct-passwd-transit", "acct-group-transit",
		"kgate-dir", "singbox-dir",
		"ndm-proxy0", "ndm-policies", "ndm-dns-bridge", "kernel-killswitch",
		"kernel-exitnat", "kernel-sbredirect", "kernel-iprules", "kernel-tables",
		"pkg-openssh-server", "pkg-kgate", "legacy-rc-unslung", "log-kgate", "log-singbox",
		"run-kgate-pid", "tmp-kgate-migrate", "run-purge-lock",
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

// TestPurge_WindowStampRefusesDirectCall — волна 3B security P3-2 (паритет
// с Runner.Reinstall): гейт штампа окна reinstall переехал ВНУТРЬ Purge
// (сразу после dry-guard) — раньше он жил только на call-site в main.go, и
// прямой вызов Purge() в обход CLI проносил разрушения под живым окном.
// Отказывают все формы конфликта (живой/протухший/непарсируемый штамп +
// PARSEABLE-чужой класс операции, волна 4A QA P3-1 по образцу
// reinstall_survivor_test.go: «opened валиден, op≠reinstall» — не живое
// reinstall-окно, а битая/чужая форма: fail-closed с честной формулировкой),
// и отказ происходит ДО фаз: единственное событие — проба штампа.
func TestPurge_WindowStampRefusesDirectCall(t *testing.T) {
	for _, tc := range []struct{ name, body, wantErr string }{
		{"живой штамп", fmt.Sprintf("opened=%d\nop=reinstall\n", time.Now().Add(-time.Minute).Unix()), "ЖИВОЕ окно reinstall"},
		{"протухший штамп", fmt.Sprintf("opened=%d\nop=reinstall\n", time.Now().Add(-2*ReinstallWindowTTL).Unix()), "ПРОТУХШИЙ"},
		{"битая форма", "opened=не-число\n", "НЕПАРСИРУЕМЫЙ"},
		{"чужой op=deploy (parseable)", fmt.Sprintf("opened=%d\nop=deploy\nblue=/tmp/kgate-reinstall-blue-1\n", time.Now().Add(-time.Minute).Unix()), "битая/чужая форма"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := newPurgeRouter(t)
			rr.seedInstalled()
			rr.windowStampBody = tc.body
			r := newPurgeTestRunner(t, rr, seedClientConfig())
			err := r.Purge()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ожидался отказ по окну (%s), got: %v", tc.wantErr, err)
			}
			if !rr.saw("window-probe") {
				t.Fatal("Purge() не выполнил пробу штампа — самогейта нет")
			}
			for _, e := range rr.events {
				if e != "window-probe" {
					t.Fatalf("отказ произошёл не ДО фаз, а после начала: %v", rr.events)
				}
			}
		})
	}
}

// TestPurge_WindowStampTransportErrorRefuses — волна 3B design P3-4:
// транспортная ошибка пробы штампа для ДЕСТРУКТИВНОГО purge = отказ
// (fail-closed, паритет с daemon-сторожем reinstallWindowLive), а не
// fail-open как у координационной ветки reinstall. Сообщение честное:
// «отсутствие окна НЕ доказано» + хинт повтора; ложного кирпича нет —
// роутер нужен purge-фазам в любом случае.
func TestPurge_WindowStampTransportErrorRefuses(t *testing.T) {
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.failWinprobe = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	err := r.Purge()
	if err == nil || !strings.Contains(err.Error(), "не прочитан") || !strings.Contains(err.Error(), "повтори kgate purge") {
		t.Fatalf("ожидался отказ по ошибке транспорта с хинтом повтора, got: %v", err)
	}
	if r.Failures() == 0 {
		t.Error("отказ не окрашен в failures")
	}
	for _, e := range rr.events {
		if e != "window-probe" {
			t.Fatalf("ошибка транспорта пропустила фазы: %v", rr.events)
		}
	}
}

// TestPurge_FullRun — полный прогон на установленном роутере: порядок фаз,
// свип чист, do-not-touch цел, openssh ОСТАВЛЕН (чужой dropbear), save ПОСЛЕ
// верификации, снапшот записан, чужие процессы/правила/привязки выжили,
// .disabled/.bak-артефакты снесены.
func TestPurge_FullRun(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	// полевая улика #2 (27.12): собственный sh -c стоп-скрипта в ps —
	// стоп-фаза обязана остаться зелёной при пустом pidof (наш движок убит
	// kill-фазой, shell-шум — не живой процесс по имени)
	rr.psLines = append(rr.psLines, stopScriptNoiseRows()...)
	ownerKeySha := shaOf(rr.files["/opt/etc/ssh/authorized_keys"])
	ownerPasswd := rr.ownerPasswdNoKgate()

	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge() вернул ошибку: %v (failures=%d)", err, r.Failures())
	}
	if r.Failures() != 0 {
		t.Fatalf("failures=%d, ожидался чистый прогон", r.Failures())
	}
	// порядок (P1 ADR-0005): бэкап ДО стопа стека и удалений; стоп стека
	// после сбора состояния и снапшота; save — после ревербов, до стопа канала
	backup := rr.eventIndex("backup")
	if backup > rr.eventIndex("stack-stop") {
		t.Fatalf("бэкап обязан идти ДО стопа стека (P1 ADR-0005): events=%v", rr.events)
	}
	if backup > rr.eventIndex("acct:done") || backup > rr.eventIndex("files-rm") {
		t.Fatalf("бэкап обязан идти до удалений: events=%v", rr.events)
	}
	if rr.eventIndex("snapshot-persist") > rr.eventIndex("stack-stop") {
		t.Fatalf("NVRAM-снапшот обязан быть ДО стопа стека: %v", rr.events)
	}
	save := rr.eventIndex("ndm-save")
	if save < rr.eventIndex("ndm-objects-revert") || save > rr.eventIndex("chan-stop") {
		t.Fatalf("save обязан идти ПОСЛЕ ndm-ревербов и ДО фазы канала: %v", rr.events)
	}
	// lease: захвачен и снят
	if !rr.saw("lock-acquired") || !rr.saw("lock-released") {
		t.Fatalf("lease не захвачен/не снят: %v", rr.events)
	}
	if _, ok := rr.files["/opt/var/run/kgate-purge.lock"]; ok {
		t.Error("lease-лок остался после purge")
	}
	// инвентарь удалён (включая .disabled/.bak-артефакты и tmpfs-миграцию —
	// каскад P2-15)
	for _, p := range []string{"/opt/sbin/kgate", "/opt/sbin/sing-box", "/opt/etc/ndm-commands.sh",
		"/opt/etc/init.d/S99kgate", "/opt/etc/init.d/S99kgate.disabled",
		"/opt/etc/init.d/S45sshd-kgate", "/opt/etc/init.d/S45sshd-kgate.bak",
		"/opt/etc/init.d/S99routerctl.disabled", "/opt/etc/init.d/S99sing-box.disabled", "/opt/etc/init.d/S24xray.disabled",
		"/opt/etc/kgate", "/opt/etc/kgate/sshd_config_kgate.bak", "/opt/etc/kgate/kgate_authorized_keys.bak",
		"/opt/etc/sing-box", "/opt/home/kgate", "/opt/var/spool/kgate", "/opt/var/log/kgate.log",
		"/opt/var/log/xray.log", "/opt/var/run/sshd_kgate.pid", "/opt/var/run/kgate.pid",
		"/tmp/kgate-migrate.2712.sh"} {
		if _, ok := rr.files[p]; ok {
			t.Errorf("файл %s остался после purge", p)
		}
		if rr.dirs[p] {
			t.Errorf("каталог %s остался после purge", p)
		}
	}
	// транзит *.purge не остался
	if _, ok := rr.files["/opt/etc/passwd.purge"]; ok {
		t.Error("транзитный passwd.purge остался")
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
	snxAlive := false
	for _, row := range rr.routeRows {
		if strings.HasPrefix(row, "185.98.80.138/32") {
			snxAlive = true
			break
		}
	}
	if !snxAlive {
		t.Errorf("SNX-статик владельца 185.98.80.138/32 исчез из show ip route (do-not-touch!): %v", rr.routeRows)
	}
	// do-not-touch: чужие записи running-config живы
	rc := strings.Join(rr.runningCfg, "\n")
	for _, ownerLine := range []string{
		"ip host owner-static.example", "ip name-server 8.8.8.8", "185.98.80.138",
		"ip hotspot policy ownseg OWNER-POL",                 // чужая привязка (каскад P2-7)
		"ip hotspot host 54:ae:bc:9c:de:ff policy OWNER-POL", // чужая привязка (каскад P2-7)
	} {
		if !strings.Contains(rc, ownerLine) {
			t.Errorf("владельческая строка running-config %q исчезла (do-not-touch!)", ownerLine)
		}
	}
	// kgate-привязки/записи сняты
	for _, kgateLine := range []string{
		"ip hotspot policy lan VPN", "ip hotspot host aa:bb:cc:dd:ee:01 policy NO-VPN",
		"dns-proxy tls upstream 1.1.1.1", "ip name-server 192.168.1.1:5354", "interface Proxy0",
		"ip policy VPN-TV", // волна-4 пин: legacy-политика снята вербом no ip policy VPN-TV
	} {
		if strings.Contains(rc, kgateLine) {
			t.Errorf("kgate-строка running-config %q осталась после purge", kgateLine)
		}
	}
	// kernel чист (наш OUTPUT-редирект снят; H5: полный взгляд — t2s0/hev тоже)
	if n := rr.kernelLeftCountFull("5399"); n != 0 {
		t.Errorf("kernel-остатки после purge: %d", n)
	}
	// H5 ГЭП-2: Proxy0-данные сняты пост-ndm (t2s0-линк, hev-процесс)
	if rr.t2s0 {
		t.Error("t2s0 жив после purge (ГЭП-2)")
	}
	if len(rr.hevPids) > 0 {
		t.Errorf("hev-socks5-tunnel живы после purge: %v (ГЭП-2)", rr.hevPids)
	}
	// H5 ГЭП-1: main-default=ISP жив и подтверждён (И1)
	if len(rr.kernelDefLines) == 0 || strings.Contains(strings.Join(rr.kernelDefLines, " "), "dev t2s0") {
		t.Errorf("main-default после purge не ISP: %v", rr.kernelDefLines)
	}
	// H5 фикс 2: netlink-верб вызывался; G-ISP-D preflight — ДО стопа стека
	if !rr.saw("routes-verb") {
		t.Error("netlink-верб routes purge-kernel не вызывался за весь прогон (ГЭП-3/4 — sh не чистит таблицы)")
	}
	if rr.eventIndex("routes-verb") > rr.eventIndex("stack-stop") {
		t.Errorf("G-ISP-D preflight обязан идти ДО стопа стека (фикс 2): %v", rr.events)
	}
	// do-not-touch: ЧУЖОЙ OUTPUT-редирект владельца жив (каскад P3-19)
	foreignAlive := false
	for _, s := range rr.ipt4nat {
		if strings.Contains(s, "--to-ports 9999") {
			foreignAlive = true
		}
	}
	if !foreignAlive {
		t.Error("чужой OUTPUT REDIRECT (--to-ports 9999) удалён — каскад P3-19 нарушен")
	}
	// наш OUTPUT-редирект снят ПОЛНЫМ spec (13-словный не рвался, каскад P1-4)
	for _, s := range rr.ipt4nat {
		if strings.Contains(s, "--to-ports 5399") {
			t.Errorf("наш OUTPUT REDIRECT dport-53 выжил (word-split?): %q", s)
		}
	}
	// канал остановлен, openssh-server ОСТАВЛЕН (чужой dropbear жив)
	if rr.listening2222 {
		t.Error(":2222 слушает после purge")
	}
	if rr.saw("openssh-remove") {
		t.Error("openssh-server удалён при живом чужом dropbear — нарушение критерия!")
	}
	// чужие движки владельца выжили, наш легаси-xray мёртв (каскад P3-20/22)
	for _, pid := range []string{"333", "555", "777"} {
		if !rr.pidAlive(pid) {
			t.Errorf("чужой процесс владельца pid=%s убит (killall вслепую?)", pid)
		}
	}
	if rr.pidAlive("444") {
		t.Error("наш легаси xray (kgate-cmdline) пережил purge")
	}
}

// ---- E3-A: post-purge маркер (писатель финального свипа) ----

// Чистый свип → маркер записан во flash-области, ПЕРЕКРЫВАЮЩЕЙ порядок
// «после files-rm и свипа» (маркер — пост-фактум вердикт ЧИСТО, до него
// свип не должен видеть ни следа).
func TestPurge_MarkerWrittenAfterCleanSweep(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v (failures=%d)", err, r.Failures())
	}
	if !rr.saw("purge-marker") {
		t.Fatalf("чистый свип обязан оставить post-purge маркер: events=%v", rr.events)
	}
	if idxM, idxR := rr.eventIndex("purge-marker"), rr.eventIndex("files-rm"); idxM < idxR {
		t.Fatalf("маркер записан ДО files-rm (rm-фаза снесла бы его): marker=%d files=%d", idxM, idxR)
	}
	body := rr.files[purgeMarkerPath]
	if !strings.HasPrefix(strings.TrimSpace(body), "purged-at: ") {
		t.Fatalf("маркер без штампа purged-at: %q", body)
	}
	if _, err := time.Parse(time.RFC3339, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), "purged-at: "))); err != nil {
		t.Fatalf("штамп маркера не RFC3339: %q: %v", body, err)
	}
	// маркер — ВНЕ инвентаря (сосед персистентного тара): сам purge его
	// свипом не красит, и повторный purge перезаписывает свежим
	if !strings.HasPrefix(purgeMarkerPath, backupPersistentDir+"/") {
		t.Fatalf("маркер обязан жить в персистентном соседнем каталоге: %s", purgeMarkerPath)
	}
}

// Свип с остатками — enforce-дефолт следующего deploy был бы ложью
// («пусто не потому что purge, а потому что не дочистили»): маркер НЕ
// пишется, дефолт остаётся прежним (keep), в консоли — громкая строка.
func TestPurge_MarkerSkippedOnLeftovers(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.noRm["/opt/etc/kgate"] = true // каталог сопротивляется — свип с остатком
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	out := captureStdout(t, func() { _ = r.Purge() })
	if rr.saw("purge-marker") {
		t.Fatal("маркер записан при нечистом свипе — enforce следующего deploy будет ложью")
	}
	if r.Failures() == 0 {
		t.Fatal("прецедент SweepVerdictLeftovers сломан: остаток не покрасил прогон")
	}
	if !strings.Contains(out, "post-purge маркер НЕ записан") {
		t.Fatalf("нет честной строки о причинах отсутствия маркера:\n%s", out)
	}
}

// Отказ записи маркера НЕ красит purge (разрушение состоялось и
// верифицировано) — но громко называет remedy: первый deploy сохранит
// keep, энфорс вручную.
func TestPurge_MarkerFailWarnsNotRed(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.failPurgeMarker = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	var perr error
	out := captureStdout(t, func() { perr = r.Purge() })
	if perr != nil || r.Failures() != 0 {
		t.Fatalf("отказ записи маркера не имеет права красить чистый purge (err=%v, failures=%d):\n%s", perr, r.Failures(), out)
	}
	if !strings.Contains(out, "post-purge маркер НЕ записан") || !strings.Contains(out, "--enforce-declaration") {
		t.Fatalf("нет громкого remedy при отказе записи:\n%s", out)
	}
	if _, ok := rr.files[purgeMarkerPath]; ok {
		t.Fatal("отказавшая запись оставила файл")
	}
}

// Форма скрипта записи: фазовый маркер + read-back по собственному маркеру
// (rc=0 сам по себе ничего не доказывает — прецедент purgeOpensshRemoveScript)
// + chmod 600 (F4, security каскад-Е: доктрина backup.go P2-6 — файлы стейта
// kgate на роутере не world-readable; маркер — операторский факт, не публичный).
func TestPurge_MarkerScriptShape(t *testing.T) {
	s := purgeMarkerWriteScript("2026-12-28T13:00:00Z")
	for _, want := range []string{"phase:kgate-purge-marker", "purged-at: 2026-12-28T13:00:00Z", purgeMarkerPath, "grep -q", "PURGE-MARKER:OK", "PURGE-MARKER:FAILED"} {
		if !strings.Contains(s, want) {
			t.Fatalf("в скрипте нет %q:\n%s", want, s)
		}
	}
	// mode-ассерт: chmod 600 стоит между записью и read-back (после echo >,
	// до вердикта OK — иначе окно world-readable экранируется фактом чтения)
	chmodAt := strings.Index(s, "chmod 600 '"+purgeMarkerPath+"'")
	echoAt := strings.Index(s, "> '"+purgeMarkerPath+"'")
	grepAt := strings.Index(s, "grep -q '^purged-at: 2' '"+purgeMarkerPath+"'")
	if chmodAt < 0 {
		t.Fatalf("нет chmod 600 на маркере (доктрина backup.go P2-6):\n%s", s)
	}
	if !(echoAt >= 0 && echoAt < chmodAt && chmodAt < grepAt) {
		t.Fatalf("chmod 600 стоит не между записью и read-back (echo@%d chmod@%d grep@%d):\n%s", echoAt, chmodAt, grepAt, s)
	}
}

// F8 (design, каскад-Е): isRouteTargetToken фильтрует ТОЛЬКО цели v4-верба
// `no ip route`: IPv6-литерал (net.ParseIP проходит) в v4-верб тащит тот же
// Command::Base шум, что колоночные токены (28.12), а bare `eth` не матчится
// DEFIF-сканом (eth[0-9]+ — цифра обязательна, examples/ndm-commands.sh:72).
func TestRouteTargetToken_V4GateAndEthDigits(t *testing.T) {
	cases := []struct {
		tok  string
		want bool
	}{
		{"91.238.91.1", true},  // v4-шлюз
		{"0.0.0.0", false},     // on-link плейсхолдер
		{"2001:db8::1", false}, // IPv6-литерал — не цель v4-верба (To4-гейт)
		{"fe80::1", false},     // link-local v6
		{"::", false},          // v6 unspecified
		{"ISP", true},          // exact
		{"Proxy0", true},       // exact
		{"ppp0", true}, {"ppp", true},
		{"t2s0", true}, {"tun", true}, {"wg1", true},
		{"eth1", true}, {"eth12", true},
		{"eth", false}, // DEFIF-скан требует цифру — bare eth не токен
		{"Eth0", true}, {"Eth", false},
		{"usb0", true}, {"wan", true}, {"Wan1", true},
		{"U", false},    // колонка F
		{"1000", false}, // колонка Metric
		{"ethx", false},
		{"", false},
		{"203.0.113.10 ISP", false}, // токен целиком, не пара
	}
	for _, tc := range cases {
		if got := isRouteTargetToken(tc.tok); got != tc.want {
			t.Errorf("isRouteTargetToken(%q) = %v, want %v", tc.tok, got, tc.want)
		}
	}
}

// TestPurge_OpensshCriterion — критерий удаления пакета: чужой демон = оставить.
// Вход — СЫРЫЕ ps-строки (каскад P1-2: парсер ел только PS:-префикс, живой ps
// шёл без префикса — критерий всегда говорил «чужих нет»).
func TestPurge_OpensshCriterion(t *testing.T) {
	remove, reason := opensshCriterion([]string{
		"333 ? Ss 0:10 dropbear -p 222 -A /opt/etc/dropbear/passwd",
	})
	if remove {
		t.Fatalf("живой dropbear = пакет остаётся, got remove (%s)", reason)
	}
	if !strings.Contains(reason, "dropbear") {
		t.Errorf("причина должна называть чужого демона: %s", reason)
	}
	remove, reason = opensshCriterion([]string{
		"444 ? Ss 0:10 /opt/sbin/sshd", // plain sshd = не kgate-конфиг = чужой
	})
	if remove {
		t.Fatalf("живой plain sshd = пакет остаётся, got remove (%s)", reason)
	}
	remove, _ = opensshCriterion([]string{
		"222 pts/0 S 0:01 /opt/sbin/sshd -f /opt/etc/kgate/sshd_config_kgate", // только наш
	})
	if !remove {
		t.Fatalf("только kgate-инстанс = пакет удаляется")
	}
	remove, _ = opensshCriterion(nil)
	if !remove {
		t.Fatalf("нет живых ssh-демонов = пакет удаляется (установщик — только kgate)")
	}
}

// TestPurge_SshdProcessLines — единая точка разбора сырого ps: StripANSI +
// sshd/dropbear-фильтр (зеркало прод-префиксации PS:).
func TestPurge_SshdProcessLines(t *testing.T) {
	raw := "\x1b[0m 222 pts/0 S 0:01 /opt/sbin/sshd -f /opt/etc/kgate/sshd_config_kgate\r\n" +
		" 333 ? Ss 0:10 dropbear -p 222\r\n" +
		" 999 ? S 0:00 sleep 9999\r\n"
	lines := sshdProcessLines(raw)
	if len(lines) != 2 {
		t.Fatalf("ожидались 2 ssh-строки, got %d: %v", len(lines), lines)
	}
	if !strings.Contains(lines[0], "sshd") || !strings.Contains(lines[1], "dropbear") {
		t.Fatalf("не те строки: %v", lines)
	}
}

// TestPurge_OpkgInstalledHas — grep-семантика по выводу list-installed
// (каскад P1-2: shell-grep в эмуляторе невыполним — ветка remove была
// недостижима в тестах).
func TestPurge_OpkgInstalledHas(t *testing.T) {
	list := "iptables - 1.8.7\nopenssh-server - 9.2\nkmod-usb-storage - 5.10\n"
	if !opkgInstalledHas(list, "openssh-server") {
		t.Fatal("openssh-server в списке — не найден")
	}
	if opkgInstalledHas(list, "openssh-client") {
		t.Fatal("openssh-client не установлен — ложное срабатывание по префиксу")
	}
}

// TestPurge_OpensshRemoveWhenOnlyKgate — интеграционный тест Positive-ветки
// критерия: чужих ssh-демонов нет → openssh-remove ИСПОЛНЕН, пакет снят
// (каскад P1-2: до фикса ветка remove была недостижима в тестах).
func TestPurge_OpensshRemoveWhenOnlyKgate(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	// чужой dropbear и чужие движки владельца убраны из сидения: только наш
	// sshd (умирает вместе с каналом) — установщик пакета только kgate
	rr.psLines = removeRow(rr.psLines, func(l string) bool {
		return strings.Contains(l, "dropbear") || strings.Contains(l, "xray-own") || strings.Contains(l, "sb-own")
	})
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v (failures=%d)", err, r.Failures())
	}
	if !rr.saw("openssh-remove") {
		t.Fatal("критерий: чужих демонов нет — opkg remove обязан был исполниться")
	}
	for _, p := range rr.installed {
		if p == "openssh-server" {
			t.Fatal("openssh-server остался в list-installed после remove")
		}
	}
}

// TestPurge_OpkgRemoveFailLoud — провал opkg remove красится маркером, пакет
// остаётся (каскад P2-13: `A && B || C` глотал провал).
func TestPurge_OpkgRemoveFailLoud(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.psLines = removeRow(rr.psLines, func(l string) bool { return strings.Contains(l, "dropbear") })
	rr.failOpkgRemove = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Logf("purge вернул ошибку (ожидаемо, failures>0): %v", err)
	}
	if r.Failures() == 0 {
		t.Fatal("провал opkg remove обязан красить failures")
	}
	// ровно ОДИН краской (волна-3 P3: без дубль-инкремента ветки маркера)
	if r.Failures() != 1 {
		t.Fatalf("failures=%d — ровно один шаг отказал (дубль-инкремент вернулся?)", r.Failures())
	}
	if rr.saw("openssh-remove") {
		t.Fatal("эмулятор удалил пакет при failOpkgRemove")
	}
}

// TestPurge_OpkgRemoveScriptShape — remove-скрипт: явные if-маркеры, без
// глотающего `A && B || C` (каскад P2-13).
func TestPurge_OpkgRemoveScriptShape(t *testing.T) {
	s := purgeOpensshRemoveScript()
	for _, want := range []string{"PKG-REMOVE-FAILED", "PKG-STILL-INSTALLED"} {
		if !strings.Contains(s, want) {
			t.Errorf("remove-скрипт без маркера %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "|| echo \"openssh-server removed\"") {
		t.Fatal("глотающий `|| echo` остался — провал remove невидим (каскад P2-13)")
	}
}

// TestPurge_KernelLeftoverCleanup — остатки kernel после стопа снимаются
// явной чисткой и верифицируются re-probe.
func TestPurge_KernelLeftoverCleanup(t *testing.T) {
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	if rr.kernelLeftCount("5399") == 0 {
		t.Fatal("seed обязан содержать kernel-артефакты")
	}
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.purgeKernelPhase(&purgeState{redirectPorts: []string{"5399"}, kgateIPs: map[string]bool{purgeDNSPin: true, "203.0.113.77": true}}); err != nil {
		t.Fatalf("kernel-фаза провалена: %v", err)
	}
	if !rr.saw("kernel-clean") {
		t.Error("явная чистка kernel не выполнялась при остатках")
	}
	if n := rr.kernelLeftCount("5399"); n != 0 {
		t.Errorf("kernel-остатки после чистки: %d", n)
	}
}

// TestPurge_FilterRedirectSpecs — OUTPUT REDIRECT по полной спецификации
// (каскад P1-4 + P3-19): 13-словный spec вырезается ЦЕЛИКОМ (word-split
// раньше рвал правило), чужой порт НЕ отбирается.
func TestPurge_FilterRedirectSpecs(t *testing.T) {
	raw := strings.Join([]string{
		"-P OUTPUT ACCEPT",
		"-A OUTPUT -p udp -d 127.0.0.1 --dport 53 ! --sport 5398 -j REDIRECT --to-ports 5399",
		"-A OUTPUT -p tcp --dport 53 -j REDIRECT --to-ports 9999",
		"-A OUTPUT -m owner --uid-owner 99 -j MASQUERADE",
	}, "\n")
	specs := filterRedirectSpecs(raw, []string{"5399"})
	if len(specs) != 1 {
		t.Fatalf("ожидался 1 spec, got %d: %v", len(specs), specs)
	}
	want := "-p udp -d 127.0.0.1 --dport 53 ! --sport 5398 -j REDIRECT --to-ports 5399"
	if specs[0] != want {
		t.Fatalf("spec рваный/не тот:\n got: %q\nwant: %q", specs[0], want)
	}
	if got := filterRedirectSpecs(raw, []string{"5399"}); strings.Contains(strings.Join(got, "\n"), "9999") {
		t.Fatal("чужой редирект (--to-ports 9999) попал в удаление")
	}
	if len(filterRedirectSpecs(raw, []string{"9999"})) != 1 {
		t.Fatal("чужой порт должен отбираться только при своём ключе")
	}
	// множественный порт (роутер ∪ локальный — волна-2 P2-5): spec любого
	// порта множества отбирается
	if len(filterRedirectSpecs(raw, []string{"5399", "5599"})) != 1 {
		t.Fatal("множество портов сломало отбор своего spec")
	}
}

// TestPurge_KernelRedirectNotCountedAsForeign — счётчик остатков считает
// ТОЛЬКО our-port OUTPUT REDIRECT: чужой (--to-ports 9999) не считается и
// потому не вербается в удаление.
func TestPurge_KernelRedirectNotCountedAsForeign(t *testing.T) {
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	// изолируем только nat-OUTPUT: прочие kernel-классы обнуляем
	rr.ipt4nat = []string{"-A OUTPUT -p tcp --dport 53 -j REDIRECT --to-ports 9999"} // только чужой
	rr.ipt4filter = nil
	rr.ipt6filter = nil
	rr.ipRules = nil
	rr.ipTables = map[string][]string{}
	rr.utkg = false
	if n := rr.kernelLeftCount("5399"); n != 0 {
		t.Fatalf("чужой OUTPUT REDIRECT посчитан остатком (kernelLeft=%d) — purge бы вечно красил", n)
	}
	rr.ipt4nat = append(rr.ipt4nat, "-A OUTPUT -p udp -d 127.0.0.1 --dport 53 ! --sport 5398 -j REDIRECT --to-ports 5399")
	if n := rr.kernelLeftCount("5399"); n != 1 {
		t.Fatalf("наш OUTPUT REDIRECT не посчитан (kernelLeft=%d)", n)
	}
}

// TestPurge_BackupFailAborts — провал бэкапа останавливает purge ДО удалений.
// purgeDestructiveEvents — события эмулятора, означающие СТОП/ndm-верб/
// удаление (всё, чего при abort-е бэкапа не должно быть ни одного).
var purgeDestructiveEvents = []string{
	"stack-stop", "kernel-clean",
	"policy-bindings-revert", "pins-revert", "dns-revert", "bridge-sweep",
	"ndm-objects-revert", "ndm-save",
	"chan-stop", "chan-stop-clean", "openssh-remove",
	"acct:passwd", "acct:group", "acct:done",
	"kgate-remove", "files-rm",
}

// assertBackupAbortClean — abort-семантика P1 (ADR-0005): провал бэкапа на
// новой позиции (фаза 1, до стопа стека) обязан прервать purge с НУЛЁВЫМ
// числом стопов/ndm-вербов/удалений — ни стек, ни туннель (Proxy0), ни
// файлы не тронуты; lease снят defer'ом.
func assertBackupAbortClean(t *testing.T, rr *purgeRouter) {
	t.Helper()
	for _, e := range purgeDestructiveEvents {
		if rr.saw(e) {
			t.Fatalf("abort бэкапа (P1): разрушающий верб %q исполнен — события: %v", e, rr.events)
		}
	}
	if _, ok := rr.files["/opt/etc/kgate/kgate.yaml"]; !ok {
		t.Error("файлы удалены при провальном бэкапе!")
	}
	if got := rr.files["/opt/etc/passwd"]; !strings.Contains(got, "kgate:") {
		t.Error("passwd изменён при провальном бэкапе (строка kgate исчезла до фазы учётки)")
	}
	proxy0Alive := false
	for _, l := range rr.runningCfg {
		if strings.Contains(l, "interface Proxy0") {
			proxy0Alive = true
			break
		}
	}
	if !proxy0Alive {
		t.Error("Proxy0 снесён при провальном бэкапе — abort НЕ до разрушений (P1 нарушен)")
	}
	if !rr.saw("lock-released") {
		t.Error("lease не снят после abort бэкапа")
	}
}

// TestPurge_BackupFailAborts — провал тара на позиции P1 (фаза 1, ДО стопа
// стека) = честный ABORT: ноль стопов/ndm-вербов/удалений, туннель жив
// (сегодня-до-P1 abort приходил после сноса Proxy0 — в этом смысл P1).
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
	assertBackupAbortClean(t, rr)
}

// TestPurge_BackupIntegrityFailAborts — провал tar -tzf (integrity) тоже
// останавливает удаления (каскад P2-6: size>100 не доказывает читаемость)
// и на позиции P1 даёт ту же чистую abort-семантику.
func TestPurge_BackupIntegrityFailAborts(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.failBackupIntegrity = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err == nil {
		t.Fatal("провал integrity бэкапа обязан прервать purge")
	}
	assertBackupAbortClean(t, rr)
}

// TestPurge_BackupAndSnapshotBeforeAnyDestruction — ТЕСТ ПОРЯДКА P1
// (ADR-0005): на полном прогоне бэкап-тар и NVRAM-снапшот стоят строго ДО
// первого стопа (стек/канал), первого ndm-верба (привязки/пины/dns/мосты/
// политики/Proxy0/save) и первых удалений (учётка/пакеты/файлы).
func TestPurge_BackupAndSnapshotBeforeAnyDestruction(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v (failures=%d)", err, r.Failures())
	}
	// прогон полон — порядок проверяем на настоящей последовательности фаз
	for _, e := range []string{"backup", "snapshot-persist", "stack-stop", "ndm-objects-revert", "chan-stop", "files-rm"} {
		if !rr.saw(e) {
			t.Fatalf("полнота прогона: события %q нет: %v", e, rr.events)
		}
	}
	backup := rr.eventIndex("backup")
	snap := rr.eventIndex("snapshot-persist")
	firstDestructive := -1
	firstName := ""
	for i, e := range rr.events {
		if slices.Contains(purgeDestructiveEvents, e) {
			firstDestructive = i
			firstName = e
			break
		}
	}
	if firstDestructive < 0 {
		t.Fatalf("разрушающих событий нет вовсе — прогон неполный: %v", rr.events)
	}
	if backup > firstDestructive || snap > firstDestructive {
		t.Fatalf("P1 порядок нарушен: %q (idx %d) раньше бэкапа (idx %d) или снапшота (idx %d): %v",
			firstName, firstDestructive, backup, snap, rr.events)
	}
}

// TestPurge_BackupScriptShape — бэкап: 0600 (umask 077 + chmod), integrity
// tar -tzf, чистка частичного файла на всех провальных выходах (каскад P2-6).
func TestPurge_BackupScriptShape(t *testing.T) {
	s := sharedBackupScript()
	for _, want := range []string{"umask 077", "chmod 600", "tar -tzf", `rm -f "$bk"`} {
		if !strings.Contains(s, want) {
			t.Errorf("скрипт бэкапа без %q (каскад P2-6):\n%s", want, s)
		}
	}
	if !strings.Contains(s, `tar -czf "$bk" $p ) || { rm -f "$bk"`) {
		t.Error("провал tar не чистит частичный архив")
	}
}

// TestPurge_AccountScriptShape — атомарный mv (не truncate), wc-дельта в
// group-ветке, rm .purge на всех выходах (каскад P2-12).
func TestPurge_AccountScriptShape(t *testing.T) {
	s := purgeAccountScript()
	if !strings.Contains(s, `mv -f "$p.purge" "$p"`) || !strings.Contains(s, `mv -f "$g.purge" "$g"`) {
		t.Fatalf("замена passwd/group не атомарна (mv):\n%s", s)
	}
	if strings.Contains(s, `cat "$p.purge" > "$p"`) || strings.Contains(s, `cat "$g.purge" > "$g"`) {
		t.Fatal("truncate-запись passwd/group осталась (lockout при обрыве)")
	}
	for _, want := range []string{"ERR-filter-group", "ERR-multiline-group", `rm -f "$p.purge"`, `rm -f "$g.purge"`} {
		if !strings.Contains(s, want) {
			t.Errorf("скрипт учётки без %q:\n%s", want, s)
		}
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

// TestPurge_SweepVerdictTransitPurge — брошенный транзит *.purge (обрыв
// посреди фазы учётки) красит свип (каскад P2-12: свип обязан видеть).
func TestPurge_SweepVerdictTransitPurge(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	// обрыв посреди фазы учётки: транзитный файл остался на диске
	rr.files["/opt/etc/group.purge"] = "root:x:0:\nsshd:x:100:\n"
	rr.noRm["/opt/etc/group.purge"] = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Logf("purge вернул ошибку (ожидаемо): %v", err)
	}
	if r.Failures() == 0 {
		t.Fatal("транзитный group.purge обязан покрасить свип")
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
	probe.NdmLeft = ndmLeftoverCount(strings.Join(clean.runningCfg, "\n"), declState("203.0.113.77", nil, nil))
	if probe.HasWork() {
		t.Fatalf("чистый роутер определён как «есть работа»: present=%v kernel=%d acct=%d/%d chan=%v ndm=%d",
			probe.present, probe.Kernel, probe.AcctOpt, probe.AcctGroup, probe.ChanList, probe.NdmLeft)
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

// TestPurge_NdmShortcutAwareness — шорткат видит ndm-хвосты (каскад P2-9):
// «файлы снесены вручную, ndm жив» ⇒ HasWork=true; нечитаемый rc ⇒ NdmUnknown
// ⇒ тоже работа (fail-closed).
func TestPurge_NdmShortcutAwareness(t *testing.T) {
	rr := newPurgeRouter(t)
	rr.runningCfg = []string{"interface Proxy0", "ip policy VPN", "ip route 203.0.113.77/32 192.168.1.254 ISP", "ip name-server 192.168.1.1:5354"}
	rr.psLines = []string{" 333 ? Ss 0:10 dropbear -p 222"}
	probe := parsePurgeProbe(rr.probeOutput())
	if probe.HasWork() {
		t.Fatal("файловая проба без ndm-данных не должна сама решать «чисто»")
	}
	if n := ndmLeftoverCount(strings.Join(rr.runningCfg, "\n"), declState("203.0.113.77", nil, nil)); n < 4 {
		t.Fatalf("ndm-хвосты не посчитаны (%d): Proxy0/политика/пин/мост", n)
	}
	probe.NdmLeft = ndmLeftoverCount(strings.Join(rr.runningCfg, "\n"), declState("203.0.113.77", nil, nil))
	if !probe.HasWork() {
		t.Fatal("ndm жив при снесённых файлах — HasWork обязан быть true (каскад P2-9)")
	}
	// owner-only running-config — ndm-работы нет
	probe.NdmLeft = ndmLeftoverCount("ip name-server 8.8.8.8\nip route 185.98.80.138 ISP", declState("203.0.113.77", nil, nil))
	if probe.NdmLeft != 0 {
		t.Fatalf("владельческий running-config посчитан работой (%d)", probe.NdmLeft)
	}
	probe.NdmLeft = 0
	if probe.HasWork() {
		t.Fatal("owner-only роутер определён как «есть работа»")
	}
	// нечитаемый running-config = недоказуемо = работа
	probe.NdmUnknown = true
	if !probe.HasWork() {
		t.Fatal("NdmUnknown обязан давать HasWork=true (fail-closed)")
	}
}

// TestPurge_SaveSkippedOnOwnerLineLoss — неатрибутуемое исчезновение в диффе
// ⇒ save-верб НЕ исполнялся (каскад P1-3: save до верификации закреплял бы
// повреждение; skip-save = ребут восстановит NVRAM).
func TestPurge_SaveSkippedOnOwnerLineLoss(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.dropOwnerRCLine = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Logf("purge вернул ошибку (ожидаемо): %v", err)
	}
	if r.Failures() == 0 {
		t.Fatal("исчезновение владельческой строки обязано красить failures")
	}
	if rr.saw("ndm-save") {
		t.Fatal("save исполнен при нечистом диффе — каскад P1-3 нарушен")
	}
}

// TestPurge_OwnerKeyDisappearancePainted — УДАЛЕНИЕ владельческого ключа
// красится (каскад P2-8: `now == ""` раньше молча проходил байт-инвариант).
func TestPurge_OwnerKeyDisappearancePainted(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.dropOwnerKeyOnChan = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err == nil {
		t.Fatal("исчезновение владельческого ключа обязано валить do-not-touch")
	}
	if r.Failures() == 0 {
		t.Fatal("failures=0 при исчезнувшем владельческом ключе")
	}
}

// TestPurge_HotspotAttribution — cry-wolf-фикс (каскад P2-7): корректное
// снятие kgate hotspot-привязок НЕ красится «владельческое исчезло»;
// владельческие привязки выживают.
func TestPurge_HotspotAttribution(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("прогон с kgate-привязками обязан быть чистым (cry-wolf): %v", err)
	}
	if r.Failures() != 0 {
		t.Fatalf("failures=%d — корректная атрибуция hotspot сломана", r.Failures())
	}
}

// TestPurge_AttributeRemovedLines — атрибуция диффа running-config: kgate-
// строки (в т.ч. Proxy0-блок с телом, hotspot по D∪B, tls-апстрим) атрибутуются;
// владельческие удалённые строки = нарушение.
func TestPurge_AttributeRemovedLines(t *testing.T) {
	st := &purgeState{
		kgateIPs:    map[string]bool{"203.0.113.77": true, "77.88.8.8": true},
		kgateHosts:  map[string]string{"nas.local": "192.168.1.55"},
		upstreams:   []model.DNSUpstream{{Server: "77.88.8.8"}, {Server: "1.1.1.1", Proto: "dot"}},
		hotspotSegs: map[string]bool{"lan": true},
		hotspotMACs: map[string]bool{"aa:bb:cc:dd:ee:01": true},
	}
	before := strings.Join([]string{
		"ip host nas.local 192.168.1.55",
		"ip host owner-static.example 10.10.0.9",
		"name-server 192.168.1.1:5354",
		"name-server 77.88.8.8",
		"name-server 1.1.1.1",
		"dns-proxy tls upstream 1.1.1.1 853 sni dns.google",
		"ip hotspot policy lan VPN",
		"ip hotspot host aa:bb:cc:dd:ee:01 policy NO-VPN",
		"ip hotspot policy ownseg OWNER-POL",
		"ip hotspot host 54:ae:bc:9c:de:ff policy OWNER-POL",
		"ip route 203.0.113.77 192.168.1.254",
		"ip route 0.0.0.0/0 Proxy0",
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
		"ip hotspot policy ownseg OWNER-POL",
		"ip hotspot host 54:ae:bc:9c:de:ff policy OWNER-POL",
		"ip route 185.98.80.138 ISP",
	}, "\n")
	if bad := attributeRemovedLines(before, after, st); len(bad) != 0 {
		t.Fatalf("корректный дифф помечен как нарушение (cry-wolf): %v", bad)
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
	// hotspot вне множества (сегмент не в D∪B) — НЕ атрибууемая
	st2 := &purgeState{
		kgateIPs:    map[string]bool{},
		kgateHosts:  map[string]string{},
		hotspotSegs: map[string]bool{},
		hotspotMACs: map[string]bool{},
	}
	if isKgateRCLine("ip hotspot policy ownseg OWNER-POL", st2, "") {
		t.Fatal("чужая hotspot-привязка атрибутирована как kgate")
	}
	if !isKgateRCLine("ip hotspot policy lan VPN", st, "") {
		t.Fatal("kgate hotspot-привязка не атрибутирована (cry-wolf)")
	}
	if !isKgateRCLine("ip hotspot host aa:bb:cc:dd:ee:01 policy NO-VPN", st, "") {
		t.Fatal("kgate host-привязка не атрибутирована (cry-wolf)")
	}
	if !isKgateRCLine("dns-proxy tls upstream 1.1.1.1 853 sni dns.google", st, "") {
		t.Fatal("tls-апстрим из декларации не атрибутирован")
	}
	if isKgateRCLine("dns-proxy tls upstream 9.9.9.9 853", st, "") {
		t.Fatal("чужой tls-апстрим атрибутирован как kgate")
	}
	if !isKgateRCLine("ip route 0.0.0.0/0 Proxy0", st, "") {
		t.Fatal("standby-маршрут через Proxy0 не атрибутирован")
	}
}

// TestPurge_PolicyBodyAttribution — тела блоков ДОКТРИНАЛЬНЫХ политик kgate
// (description/permit полевого рендера: `ip policy VPN` + отступное тело +
// `!`, golden running-config) атрибутируются kgate при исчезновении блока.
// Поле 27.12 (purge 3): 10 «исчезновений» = метаданные+описания снятых
// политик (по 2 на политику: description + ISP-сторона permit), do-not-touch
// дифф красил их как «ВЛАДЕЛЬЧЕСКОЕ ИСЧЕЗЛО» → diffClean=false → skip-save +
// ложные «ПОСЛЕДСТВИЯ СВЯЗНОСТИ». Исчезновение тела ВЛАДЕЛЬЧЕСКОГО блока —
// по-прежнему нарушение (гвард от перерасширения атрибуции).
func TestPurge_PolicyBodyAttribution(t *testing.T) {
	st := &purgeState{
		kgateIPs:    map[string]bool{"203.0.113.77": true},
		kgateHosts:  map[string]string{},
		upstreams:   []model.DNSUpstream{},
		hotspotSegs: map[string]bool{},
		hotspotMACs: map[string]bool{},
	}
	before := strings.Join([]string{
		"ip route 185.98.80.138 ISP", // владельческий SNX-статик
		"ip policy VPN",
		"    description \"Туннель - весь трафик идет через VPN\"",
		"    permit global Proxy0",
		"    no permit global ISP",
		"!",
		"ip policy NO-VPN",
		"    description \"Напрямую - весь трафик идет через провайдера, минуя VPN\"",
		"    permit global ISP",
		"    no permit global Proxy0",
		"!",
		"ip policy OwnPol",
		"    description \"владельческая политика\"",
		"!",
		"interface Bridge0",
		"    description \"Домашняя сеть\"",
		"!",
	}, "\n")
	// корректный after: kgate-политики ушли ЦЕЛИКОМ (с телами и `!`),
	// владельческие блоки на месте
	after := strings.Join([]string{
		"ip route 185.98.80.138 ISP",
		"ip policy OwnPol",
		"    description \"владельческая политика\"",
		"!",
		"interface Bridge0",
		"    description \"Домашняя сеть\"",
		"!",
	}, "\n")
	if bad := attributeRemovedLines(before, after, st); len(bad) != 0 {
		t.Fatalf("тела kgate-политик покрашены как владельческие потери (false-positive атрибуции, поле 27.12): %v", bad)
	}
	// повреждение: тело владельческого блока исчезло — обязано быть нарушением
	afterBad := strings.Join([]string{
		"ip route 185.98.80.138 ISP",
		"interface Bridge0",
		"!",
	}, "\n")
	bad := attributeRemovedLines(before, afterBad, st)
	found := false
	for _, l := range bad {
		if strings.Contains(l, "владельческая политика") || strings.Contains(l, "Домашняя сеть") {
			found = true
		}
	}
	if !found {
		t.Fatalf("исчезновение тела владельческого блока не поймано: %v", bad)
	}
}

// TestPurge_FullRunBlockFormPolicies — полный прогон на БЛОЧНОЙ форме
// полевого рендера (golden running-config): тела политик уходят с `no ip
// policy` вербами, do-not-touch дифф обязан остаться чистым (не красить
// описания/permit как владельческие потери), save исполняется. Однострочные
// формы seedInstalled — слепая зона эмулятора (класс волны-3 P1).
func TestPurge_FullRunBlockFormPolicies(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.runningCfg = []string{
		"ip host owner-static.example 10.10.0.9", // владельческая запись
		"ip name-server 8.8.8.8",                 // владельческий name-server
		"ip hotspot policy ownseg OWNER-POL",     // владельческая привязка
		"ip route 185.98.80.138 ISP",             // SNX-статик владельца
		"ip policy VPN",
		"    description \"Туннель - весь трафик идет через VPN\"",
		"    permit global Proxy0",
		"    no permit global ISP",
		"!",
		"ip policy NO-VPN",
		"    description \"Напрямую - весь трафик идет через провайдера, минуя VPN\"",
		"    permit global ISP",
		"    no permit global Proxy0",
		"!",
		"interface Bridge0",
		"    description \"Домашняя сеть\"",
		"    include AccessPoint_0",
		"!",
		"interface Proxy0",
		"    description \"HYST VPN (sing-box)\"",
		"    proxy protocol socks5",
		"!",
	}
	rr.routeRows = []string{
		"0.0.0.0/0 192.168.1.254 ISP",
		"185.98.80.138/32 0.0.0.0 ISP", // SNX-статик владельца
	}

	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge() вернул ошибку: %v (failures=%d)", err, r.Failures())
	}
	if r.Failures() != 0 {
		t.Fatalf("failures=%d — блочные тела политик kgate покрашены как владельческие потери (false-positive атрибуции, поле 27.12)", r.Failures())
	}
	if !rr.saw("ndm-save") {
		t.Fatalf("save не исполнен — дифф покрашен нечистым (skip-save по ложным исчезновениям): events=%v", rr.events)
	}
	rc := strings.Join(rr.runningCfg, "\n")
	for _, gone := range []string{
		"Туннель - весь трафик идет через VPN", "Напрямую - весь трафик идет через провайдера",
		"permit global Proxy0", "ip policy VPN", "ip policy NO-VPN", "interface Proxy0",
	} {
		if strings.Contains(rc, gone) {
			t.Errorf("kgate-строка %q осталась после purge", gone)
		}
	}
	for _, ownerLine := range []string{
		"ip host owner-static.example", "ip name-server 8.8.8.8",
		"ip hotspot policy ownseg OWNER-POL", "185.98.80.138",
		"interface Bridge0", "Домашняя сеть", "include AccessPoint_0",
	} {
		if !strings.Contains(rc, ownerLine) {
			t.Errorf("владельческая строка %q исчезла (do-not-touch!)", ownerLine)
		}
	}
}

// TestPurge_CleanlinessCounting — счётчики остатков считают ТОЛЬКО kgate-
// атрибутуемые строки (SNX-статик владельца не считается остатком);
// dns-proxy tls-апстрим считается (симметрия атрибуции).
func TestPurge_CleanlinessCounting(t *testing.T) {
	st := &purgeState{
		kgateIPs:   map[string]bool{"203.0.113.77": true},
		kgateHosts: map[string]string{"nas.local": "192.168.1.55"},
		upstreams:  []model.DNSUpstream{{Server: "77.88.8.8"}, {Server: "1.1.1.1", Proto: "dot"}},
	}
	rc := strings.Join([]string{
		"ip route 185.98.80.138 ISP",            // владелец
		"ip name-server 8.8.8.8",                // владелец
		"ip host owner-static.example 10.1.1.9", // владелец
		"ip hotspot policy ownseg OWNER-POL",    // владелец
	}, "\n")
	rq := "185.98.80.138/32 0.0.0.0 ISP\n0.0.0.0/0 192.168.1.254 ISP"
	c := checkPurgeCleanliness(rc, rq, st)
	if !c.clean() {
		t.Fatalf("владельческие строки посчитаны как kgate-остатки: %s", c.describe())
	}
	rcDirty := "ip policy VPN\nip name-server 192.168.1.1:5354\nip host nas.local 192.168.1.55\ndns-proxy tls upstream 1.1.1.1 853"
	rqDirty := "203.0.113.77/32 192.168.1.254 ISP"
	c = checkPurgeCleanliness(rcDirty, rqDirty, st)
	if c.clean() {
		t.Fatal("kgate-остатки не посчитаны (включая tls-апстрим)")
	}
	// волна-4 пин свёртки политик: legacy-имя VPN-TV — kgate-остаток
	// (префикс-критерий «policy VPN», волна-3 P3: dead Contains сняты)
	if n := ndmLeftoverCount("ip policy VPN-TV", st); n != 1 {
		t.Fatalf("legacy-политика VPN-TV не посчитана остатком (%d)", n)
	}
	if !isKgateRCLine("ip policy VPN-TV", st, "") {
		t.Fatal("legacy-политика VPN-TV не атрибутирована kgate (исчезновение осталось бы незамеченным)")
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

// TestPurge_ProbeMarkerParity — изоморфизм прод-скрипта и парсера (каскад
// P1-5): каждый маркер, потребляемый parsePurgeProbe, эмитится
// purgeProbeScript (RCU_LEFT раньше эмитился только тестом), и каждый echo
// маркера скрипта имеет парсер-ветку.
func TestPurge_ProbeMarkerParity(t *testing.T) {
	script := purgeProbeScript([]string{"5399"}, false)
	// направление 1: парсер потребляет → скрипт эмитит
	for _, m := range []string{"P:1:", "P:0:", "KERNEL_LEFT=", "ACCT:opt=", "CHAN:", "PS:", "RCU_LEFT=", "OWNERKEY:"} {
		if !strings.Contains(script, m) {
			t.Errorf("прод probe-скрипт не эмитит маркер %q (парсер его потребляет — дрейф, каскад P1-5)", m)
		}
	}
	// направление 2: скрипт эмитит → парсер потребляет (echo без $-переменных
	// обязан иметь известный префикс)
	known := []string{"phase:kgate-purge-probe", "P:1:", "P:0:", "KERNEL_LEFT=", "ACCT:", "CHAN:", "PS:", "RCU_LEFT=", "OWNERKEY:"}
	for _, l := range strings.Split(script, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "echo \"") {
			continue
		}
		body := strings.TrimSuffix(strings.TrimPrefix(l, "echo \""), "\"")
		if strings.Contains(body, "$") {
			continue // маркер с переменной — форма, а не литерал
		}
		ok := false
		for _, k := range known {
			if strings.HasPrefix(body, k) {
				ok = true
				break
			}
		}
		if !ok {
			t.Errorf("echo %q без известного парсеру префикса — маркер не разбирается", body)
		}
	}
	// RCU_LEFT реально парсится (P1-5: прод эмитил — потреблял только тест)
	p := parsePurgeProbe("RCU_LEFT=3\nP:0:/x\n")
	if p.rcUnslung != 3 {
		t.Fatalf("RCU_LEFT=3 не разобран: %d", p.rcUnslung)
	}
}

// TestPurge_RcuLeftPaintsSweep — RCU_LEFT из живого probe красит свип
// (сквозной: эмулятор-семантика == парсер == свип).
func TestPurge_RcuLeftPaintsSweep(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.rcUnslung = 5
	probe := parsePurgeProbe(rr.probeOutput())
	if !probe.HasWork() || probe.rcUnslung != 5 {
		t.Fatalf("RCU_LEFT=5 потерян: rcUnslung=%d hasWork=%v", probe.rcUnslung, probe.HasWork())
	}
}

// TestPurge_OpenWrtRefused — purge на OpenWrt / мусорном эхе детекта =
// честный отказ ДО любых мутаций (каскад P2-11, прецедент destroy).
func TestPurge_OpenWrtRefused(t *testing.T) {
	for _, detect := range []string{"openwrt", "garbage-transport-noise"} {
		savedAlive := purgeTCPAlive
		purgeTCPAlive = func(string, int) bool { return true }
		rr := newPurgeRouter(t)
		rr.seedInstalled()
		rr.detectOut = detect
		r := newPurgeTestRunner(t, rr, seedClientConfig())
		err := r.Purge()
		purgeTCPAlive = savedAlive
		if err == nil {
			t.Fatalf("детект %q обязан валить purge (честный отказ)", detect)
		}
		for _, e := range rr.events {
			switch e {
			case "lock-acquired", "lock-takeover", "snapshot-persist", "stack-stop":
				t.Fatalf("мутации начались при отказе платформы (%q): %v", detect, rr.events)
			}
		}
	}
}

// TestPurge_LeaseLock — параллельный purge refused, stale-лок = takeover,
// успешный прогон снимает лок (каскад P2-18).
func TestPurge_LeaseLock(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	// BUSY: лок с живым pid (чужой живой процесс = PID-reuse класс)
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.files["/opt/var/run/kgate-purge.lock"] = "333" // живой dropbear
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err == nil {
		t.Fatal("живой лок обязан отказать purge")
	}
	if rr.saw("stack-stop") || rr.saw("files-rm") {
		t.Fatalf("purge пошёл при чужом lease: %v", rr.events)
	}
	// STALE: лок с мёртвым pid → takeover, прогон доводится
	rr2 := newPurgeRouter(t)
	rr2.seedInstalled()
	rr2.files["/opt/var/run/kgate-purge.lock"] = "99999" // мёртвый pid
	r2 := newPurgeTestRunner(t, rr2, seedClientConfig())
	if err := r2.Purge(); err != nil {
		t.Fatalf("stale-лок обязан сниматься takeover'ом: %v", err)
	}
	if !rr2.saw("lock-takeover") || !rr2.saw("lock-released") {
		t.Fatalf("takeover/release не отмечены: %v", rr2.events)
	}
}

// TestPurge_FailStackAborts — процессы пережили killall ⇒ abort ДО удалений
// (каскад P2-17). Бэкап на позиции P1 (до стопа) к этому моменту уже создан —
// это норма (тар до разрушений); канарейка abort-а — события УДАЛЕНИЙ.
func TestPurge_FailStackAborts(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.failStack = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err == nil {
		t.Fatal("полумёртвый стек обязан прервать purge")
	}
	for _, e := range []string{"acct:done", "files-rm", "kgate-remove"} {
		if rr.saw(e) {
			t.Fatalf("удаления начались при непроверенном стопе: %s в %v", e, rr.events)
		}
	}
}

// TestPurge_FailChanStopAborts — :2222 продолжает слушать ⇒ abort ДО
// удалений (каскад P2-17). Бэкап на позиции P1 (до стопа) уже создан —
// канарейка abort-а — события УДАЛЕНИЙ.
func TestPurge_FailChanStopAborts(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.failChanStop = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err == nil {
		t.Fatal("живой :2222 обязан прервать purge")
	}
	for _, e := range []string{"acct:done", "files-rm", "kgate-remove"} {
		if rr.saw(e) {
			t.Fatalf("удаления начались при живом канале: %s в %v", e, rr.events)
		}
	}
}

// TestPurge_DeadTCPFirmwareSSH — firmware :22 мёртв после purge ⇒ do-not-touch
// провален, failures>0 (каскад P2-17).
func TestPurge_DeadTCPFirmwareSSH(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(host string, port int) bool { return port != firmwareSSHPort }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err == nil {
		t.Fatal("мёртвый firmware :22 обязан валить do-not-touch верификацию")
	}
	if r.Failures() == 0 {
		t.Fatal("failures=0 при мёртвом :22")
	}
}

// TestPurge_DeadTCPOwnerChannel — владельческий :222 мёртв ⇒ lockout-риск
// красится (каскад P2-17).
func TestPurge_DeadTCPOwnerChannel(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(host string, port int) bool { return port == firmwareSSHPort }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err == nil {
		t.Fatal("мёртвый владельческий канал обязан валить do-not-touch")
	}
	if r.Failures() == 0 {
		t.Fatal("failures=0 при мёртвом :222 (lockout)")
	}
}

// TestPurge_AdvisoriesOnSwallowedSources — нечитаемый роутерный yaml сужает
// dns-множество: advisory печатается и собирается в st.advisories (каскад
// P2-10: молча проглоченный источник = незаметное сужение множества).
func TestPurge_AdvisoriesOnSwallowedSources(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.yamlErr = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	st, err := r.collectPurgeState()
	if err != nil {
		t.Fatalf("collectPurgeState: %v", err)
	}
	if len(st.advisories) == 0 {
		t.Fatal("сужение множества (yaml не читается) без advisory — каскад P2-10")
	}
	found := false
	for _, a := range st.advisories {
		if strings.Contains(a, "kgate.yaml") {
			found = true
		}
	}
	if !found {
		t.Fatalf("advisory не называет источник: %v", st.advisories)
	}
}

// TestPurge_SnapshotPersisted — NVRAM-снапшот пишется в /tmp ДО ревербов и
// попадает в отчёт (каскад P2-16: RAM-only снапшот = невосстановимо).
func TestPurge_SnapshotPersisted(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v", err)
	}
	if !rr.saw("snapshot-persist") {
		t.Fatal("NVRAM-снапшот не записан (каскад P2-16)")
	}
}

// TestPurge_StopStackScope — стоп-скрипт убивает ТОЛЬКО kgate-cmdline
// процессы, смотрит xray в verified-dead и доказывает смерть pidof-механикой
// (каскад P3-20/22 + поле 27.12: ps-греп-ассерт матчнул собственный sh -c).
func TestPurge_StopStackScope(t *testing.T) {
	s := purgeStopStackScript()
	if !strings.Contains(s, "[x]ray") || !strings.Contains(s, "pidof kgate sing-box xray") {
		t.Error("verified-dead ассерт не смотрит xray (каскад P3-22)")
	}
	if !strings.Contains(s, "/opt/etc/kgate|/opt/etc/sing-box") {
		t.Error("kill не скоупнут kgate-путями cmdline (чужой sing-box/xray умрёт — каскад P3-20)")
	}
	if strings.Contains(s, "killall -9") {
		t.Error("killall вслепую остался в стоп-скрипте (каскад P3-20)")
	}
	if !strings.Contains(s, "/proc/$p/cmdline") {
		t.Error("verified-dead не проверяет /proc/$p/cmdline — не зеркало kill-скоупа (поле 27.12)")
	}
	if strings.Contains(s, `grep -cE "$KGPATHS"`) {
		t.Error("verified-dead остался на ps-грепе — self-match собственного sh -c argv (поле 27.12)")
	}
	if !strings.Contains(s, `command -v pidof`) {
		t.Error("нет pidof-гварда — без pidof смерть недоказуема, ассерт обязан отказать (fail-closed)")
	}
	if !strings.Contains(s, `grep -v -e "^ *$$ "`) {
		t.Error("kill-пайплайн не вычитает собственный sh -c — при однолинейном ps-рендере (procps) скрипт убьёт сам себя")
	}
}

// TestPurge_StopVerifiedDead_PidofNoise — полевая улика #2 (27.12): ps
// содержит embedded-строки собственного sh -c argv стоп-скрипта (литералы
// sing-box/kgate в argv). verified-dead обязан быть ЗЕЛЁНЫМ: kill-фаза
// мусорные токены не убивает (шум остаётся в ps), смерть доказана пустым
// pidof (по имени; «sh» — не имя движка).
func TestPurge_StopVerifiedDead_PidofNoise(t *testing.T) {
	rr := newPurgeRouter(t)
	rr.psLines = append([]string{
		" 444 ? S 0:05 xray -c /opt/etc/kgate/xray.json", // наш движок
		" 555 ? S 0:05 xray -c /opt/home/owner/xray-own.json",
		" 777 ? S 0:05 sing-box -c /opt/home/owner/sb-own.json",
	}, stopScriptNoiseRows()...)
	out, err := rr.run(purgeStopStackScript())
	if err != nil {
		t.Fatalf("verified-dead покрасил на shell-шуме (self-match?): err=%v\n%s", err, out)
	}
	if !strings.Contains(out, "stack stopped (verified dead)") {
		t.Fatalf("нет маркера смерти: %s", out)
	}
	if alive := purgeEngineAlivePid(rr.psLines); alive != "" {
		t.Errorf("наш движок не убит стоп-фазой: pid=%s в %v", alive, rr.psLines)
	}
	for _, noise := range stopScriptNoiseRows() {
		found := false
		for _, l := range rr.psLines {
			if l == noise {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("shell-шум убит kill-фазой (мусорный kill-токен должен уходить мимо): %q", noise)
		}
	}
	// P3-20: чужие движки владельца (имя совпало, путь нет) живы
	if !rr.pidAlive("555") || !rr.pidAlive("777") {
		t.Errorf("чужой движок владельца убит (killall вслепую?): %v", rr.psLines)
	}
}

// TestPurge_StopVerifiedDead_LiveEngineFails — живой наш движок ПО ИМЕНИ
// (kill-фаза не смогла) = громкий отказ, не зелёный маркер.
func TestPurge_StopVerifiedDead_LiveEngineFails(t *testing.T) {
	rr := newPurgeRouter(t)
	rr.psLines = []string{
		" 444 ? S 0:05 xray -c /opt/etc/kgate/xray.json", // наш движок — kill безуспешен
	}
	rr.failStack = true
	out, err := rr.run(purgeStopStackScript())
	if err == nil {
		t.Fatalf("живой движок по имени обязан красить verified-dead: %s", out)
	}
	if !strings.Contains(out, "FAILED: пережили killall") {
		t.Fatalf("нет громкого отказа: %s", out)
	}
}

// TestPurge_StopVerifiedDead_NoPidofFailClosed — нет pidof = смерть
// недоказуема = громкий отказ (fail-closed, симметрично netstat-гварду).
func TestPurge_StopVerifiedDead_NoPidofFailClosed(t *testing.T) {
	rr := newPurgeRouter(t)
	rr.noPidof = true
	out, err := rr.run(purgeStopStackScript())
	if err == nil {
		t.Fatalf("без pidof verified-dead обязан отказать (fail-closed): %s", out)
	}
	if !strings.Contains(out, "pidof недоступен") {
		t.Fatalf("нет диагноза отсутствия pidof: %s", out)
	}
}

// TestPurge_StopScript_LiveShellNoSelfMatch — полевая улика #2 в ЖИВОМ shell:
// продовый текст стоп-скрипта исполняется sh -c на хосте, его argv несёт
// литералы kgate/sing-box — точная форма поля (27.12: ps-греп-ассерт красил
// на мёртвом стеке). pidof-механика обязана доказать смерть и дать маркер.
func TestPurge_StopScript_LiveShellNoSelfMatch(t *testing.T) {
	if _, err := exec.LookPath("pidof"); err != nil {
		t.Skip("pidof недоступен на хосте — живой shell-прогон невозможен")
	}
	if out, err := exec.Command("sh", "-c", "pidof kgate sing-box xray").CombinedOutput(); err == nil && strings.TrimSpace(string(out)) != "" {
		t.Skip("на хосте живые движки — прогон продового скрипта небезопасен/нечестен: " + strings.TrimSpace(string(out)))
	}
	out, err := exec.Command("sh", "-c", purgeStopStackScript()).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "stack stopped (verified dead)") {
		t.Fatalf("стоп-скрипт поражён собственным sh -c argv (поле 27.12): err=%v\n%s", err, out)
	}
	if strings.Contains(string(out), "FAILED") {
		t.Fatalf("ложный отказ на пустом pidof: %s", out)
	}
}

// TestPurge_ChanStopPidCheck — kill по pidfile проверяет cmdline (PID-reuse:
// чужой процесс под stale-pidfile не умирает, каскад P3-20).
func TestPurge_ChanStopPidCheck(t *testing.T) {
	s := purgeChanStopScript()
	if !strings.Contains(s, "sshd_config_kgate") || !strings.Contains(s, "kill -0") {
		t.Fatalf("chan-скрипт убивает по pidfile без cmdline-проверки:\n%s", s)
	}
}

// ---- parity реестр↔скрипты (каскад P2-14: рукописные списки дрейфуют) ----

// expandBraces — раскрытие {a,b}-формы реестрового пути.
func expandBraces(p string) []string {
	i := strings.Index(p, "{")
	if i < 0 {
		return []string{p}
	}
	j := strings.Index(p, "}")
	if j < 0 || j < i {
		return []string{p}
	}
	out := []string{}
	for _, alt := range strings.Split(p[i+1:j], ",") {
		out = append(out, expandBraces(p[:i]+alt+p[j+1:])...)
	}
	return out
}

// scriptPathRe — литеральные абсолютные пути из скрипта (без $-переменных:
// «$ts.tar.gz» — runtime-подстановка, не литерал).
var scriptPathRe = regexp.MustCompile(`/opt/[^\s;"'|&<>)]+|/tmp/[^\s;"'|&<>)]+`)

func scriptPathTokens(script string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, m := range scriptPathRe.FindAllString(script, -1) {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

// regFSPaths — раскрытые реестровые fs-пути («путь: описание» нормализуется
// до пути — форма acct-passwd-line и др.).
func regFSPaths() map[string]bool {
	m := map[string]bool{}
	for _, it := range purgeRegistry() {
		for _, p := range expandBraces(it.Path) {
			if i := strings.Index(p, ": "); i > 0 {
				p = p[:i]
			}
			if strings.HasPrefix(p, "/opt/") || strings.HasPrefix(p, "/tmp/") {
				m[p] = true
			}
		}
	}
	return m
}

// globMatch — sh-глоб одной звёздочкой: префикс/суффикс вокруг «*».
func globMatch(pattern, s string) bool {
	i := strings.Index(pattern, "*")
	if i < 0 {
		return pattern == s
	}
	return strings.HasPrefix(s, pattern[:i]) && strings.HasSuffix(s, pattern[i+1:])
}

// tokenCoveredByReg — токен скрипта покрыт реестром: литерал, glob-матч или
// каталог-обёртка (rm -rf dir покрывает вложенные реестровые пути).
func tokenCoveredByReg(token string, reg map[string]bool) bool {
	if reg[token] {
		return true
	}
	if strings.Contains(token, "*") {
		for p := range reg {
			if globMatch(token, p) {
				return true
			}
		}
	}
	// реестровый glob покрывает runtime-токен ($ts и т.п. — скриптовая
	// подстановка в литеральном пути)
	for p := range reg {
		if strings.Contains(p, "*") && globMatch(p, token) {
			return true
		}
	}
	// каталог-токен покрывает реестровые пути внутри (rm -rf /opt/etc/kgate)
	for p := range reg {
		if strings.HasPrefix(p, token+"/") {
			return true
		}
	}
	return false
}

// regItemCoveredByScript — реестровый fs-путь покрыт rm-скриптом: литерал,
// каталог-обёртка (rm -rf dir) или glob rm-токена (kgate.init.lock.*.broken).
func regItemCoveredByScript(path string, tokens []string) bool {
	base := strings.TrimSuffix(path, "/")
	for _, tok := range tokens {
		if tok == base {
			return true
		}
		if strings.HasPrefix(base, tok+"/") || (strings.HasSuffix(tok, "/") && strings.HasPrefix(base, tok)) {
			return true
		}
		if strings.Contains(tok, "*") && globMatch(tok, base) {
			return true
		}
	}
	return false
}

// TestPurge_RegistryScriptParity — реестр ↔ rm/бэкап/стоп-скрипты (каскад
// P2-14): каждый rm-путь ∈ реестру; каждый реестровый fs-элемент покрыт
// rm-фазой (с явными исключениями: учётка/транзит/лок/rc.unslung verify-only).
func TestPurge_RegistryScriptParity(t *testing.T) {
	reg := regFSPaths()
	rmScript := purgeFilesScript()
	rmTokens := scriptPathTokens(rmScript)
	for _, tok := range rmTokens {
		if !tokenCoveredByReg(tok, reg) {
			t.Errorf("rm-скрипт удаляет путь вне реестра: %q (добавь в purgeRegistry или свип)", tok)
		}
	}
	// явные исключения покрытия rm-фазой (покрываются другими скриптами)
	accountCovered := map[string]bool{
		"acct-passwd-line": true, "acct-group-line": true, // grep/mv фазы учётки
		"acct-passwd-transit": true, "acct-group-transit": true, // rm на всех выходах учётки
		"run-purge-lock":                  true, // lifecycle lease (acquire/release, takeover)
		"persistent-backup-tar":           true, // СОЗДАЁТСЯ purge (P4 персистентный), retention сносит только старые
		"persistent-backup-state":         true, // digest-стейт тара, живёт вместе с таром
		"persistent-backup-state-transit": true, // mv-транзит стейта (чистит сам бэкап-скрипт)
		"persistent-backup-subfile":       true, // H5 ГЭП-5: recovery-файл остаётся владельцу/H1 (как тар/стейт)
		"legacy-rc-unslung":               true, // verify-only: kgate-строки должны отсутствовать
	}
	for _, it := range purgeRegistry() {
		if accountCovered[it.ID] {
			continue
		}
		for _, p := range expandBraces(it.Path) {
			if !strings.HasPrefix(p, "/opt/") && !strings.HasPrefix(p, "/tmp/") {
				continue
			}
			if !regItemCoveredByScript(p, rmTokens) {
				t.Errorf("реестровый путь %q (%s) не покрыт rm-скриптом — дрейф рукописных списков (каскад P2-14)", p, it.ID)
			}
		}
	}
	// бэкап: каждый тар-путь ∈ реестру
	backupTokens := scriptPathTokens(sharedBackupScript())
	for _, tok := range backupTokens {
		if !tokenCoveredByReg(tok, reg) {
			t.Errorf("бэкап-тар уходит в путь вне реестра: %q", tok)
		}
	}
	// стоп-скрипт: rm pid-файлов ⊆ реестру
	stopTokens := scriptPathTokens(purgeStopStackScript())
	for _, tok := range stopTokens {
		if !tokenCoveredByReg(tok, reg) {
			t.Errorf("стоп-скрипт rm-ит путь вне реестра: %q", tok)
		}
	}
	// probe/sweep видят критичные классы (kgate.pid раньше был невидим свипу)
	pp := purgePaths()
	for _, want := range []string{"/opt/var/run/kgate.pid", "/opt/etc/passwd.purge", "/opt/etc/group.purge"} {
		ok := false
		for _, p := range pp {
			if p == want {
				ok = true
			}
		}
		if !ok {
			t.Errorf("purgePaths без %q — свип слеп (каскад P2-14/P2-12)", want)
		}
	}
}

// ---- фикс-волна 2 (волна C kgate, task:wave-c-v1195, план-ID C7-fix2) ----

// TestPurge_SaveSkippedOnDirtyCleanliness — ndm-остатки после ревербов
// (волна-2 P2-1): раньше diffClean=true ставился ДО cleanliness-чека и ветка
// !clean.clean() красила failures, но НЕ сбрасывала флаг — save закреплял
// недочищенное состояние, а success-строка лжёт. Фикс: дифф нечист ⇒ save
// НЕ исполняется (ребут восстановит NVRAM).
func TestPurge_SaveSkippedOnDirtyCleanliness(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.refuseDnsUnbind = true // ndm не отпустил :5354-мост — AFTER-снимок грязен
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Logf("purge вернул ошибку (остатки ndm фазы не абортя — допустимо): %v", err)
	}
	if r.Failures() == 0 {
		t.Fatal("ndm-остатки (:5354 мост жив) обязаны красить failures")
	}
	if rr.saw("ndm-save") {
		t.Fatal("save исполнен при недочищенном ndm — волна-2 P2-1 (save закрепил бы остаток)")
	}
}

// TestPurge_RedirectPortTokenBoundary — точная граница токена --to-ports/
// --dport (волна-2 P2-2): substring-сравнение матчило чужие --to-ports 53990
// под наш 5399 и --dport 5300 под наш 53 — чужое правило владельца удалялось
// тихо. Юнит (Go-фильтр + iptablesOptionValue) + интеграция (чужие boundary-
// правила выживают полный прогон и НЕ считаются остатком).
func TestPurge_RedirectPortTokenBoundary(t *testing.T) {
	raw := strings.Join([]string{
		"-A OUTPUT -p udp -d 127.0.0.1 --dport 53 ! --sport 5398 -j REDIRECT --to-ports 5399", // наш
		"-A OUTPUT -p tcp --dport 53 -j REDIRECT --to-ports 53990",                            // чужой: substring нашего --to-ports
		"-A OUTPUT -p tcp --dport 5300 -j REDIRECT --to-ports 5399",                           // чужой dport: substring нашего --dport 53
		"-A OUTPUT -p tcp --dport 53 -j REDIRECT --to-ports 9999",                             // чужой на другом порту (контроль)
	}, "\n")
	specs := filterRedirectSpecs(raw, []string{"5399"})
	if len(specs) != 1 || !strings.Contains(specs[0], "! --sport 5398") {
		t.Fatalf("точная граница токена сломана (отобрано %d specs): %v", len(specs), specs)
	}
	// dport-коллизия: чужое правило 5300→5399 НЕ отбирается даже при нашем
	// --to-ports (граница --dport)
	for _, s := range specs {
		if strings.Contains(s, "--dport 5300") || strings.Contains(s, "53990") {
			t.Fatalf("чужой boundary-spec попал в удаление: %q", s)
		}
	}
	if v, ok := iptablesOptionValue("-A OUTPUT --dport 5300 -j REDIRECT", "--dport"); !ok || v != "5300" {
		t.Fatalf("iptablesOptionValue: %q %v", v, ok)
	}
	if _, ok := iptablesOptionValue("-A OUTPUT -j REDIRECT", "--dport"); ok {
		t.Fatal("опция без значения поймана как имеющая значение")
	}

	// интеграция: полный прогон — чужие правила выживают, свип чист
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.ipt4nat = append(rr.ipt4nat,
		"-A OUTPUT -p tcp --dport 53 -j REDIRECT --to-ports 53990",
		"-A OUTPUT -p tcp --dport 5300 -j REDIRECT --to-ports 5399")
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v (failures=%d)", err, r.Failures())
	}
	if r.Failures() != 0 {
		t.Fatalf("чужие boundary-правила покрашены остатками (failures=%d)", r.Failures())
	}
	survived53990, survived5300 := false, false
	for _, s := range rr.ipt4nat {
		if strings.Contains(s, "53990") {
			survived53990 = true
		}
		if strings.Contains(s, "--dport 5300") {
			survived5300 = true
		}
	}
	if !survived53990 || !survived5300 {
		t.Fatalf("чужое правило владельца удалено тихо (волна-2 P2-2): survived53990=%v survived5300=%v nat=%v",
			survived53990, survived5300, rr.ipt4nat)
	}
}

// TestPurge_RedirectPortFromRouterConfig — порт OUTPUT REDIRECT из ОБЪЕДИНЕНИЯ
// (волна-2 P2-5): роутерный yaml (источник применённого) читался, но порт из
// него игнорировался — правило на кастомном роутерном порту оставалось
// невидимым probe/чистке/свипу. Фикс: множество purgeRedirectPorts
// (роутер ∪ локальный, как dns-множества collectPurgeState).
func TestPurge_RedirectPortFromRouterConfig(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	// наш редирект живёт на КАСТОМНОМ роутерном порту; локальный конфиг — дефолт
	rr.ipt4nat = []string{
		"-A OUTPUT -p udp -d 127.0.0.1 --dport 53 ! --sport 5398 -j REDIRECT --to-ports 5599",
		"-A OUTPUT -p tcp --dport 53 -j REDIRECT --to-ports 9999",
	}
	// роутерный yaml — применённый источник несёт кастомный порт
	rr.files["/opt/etc/kgate/kgate.yaml"] = "host: emulated-router\nserver_ip: 203.0.113.77\ndaemon:\n  dns_filter_listen: \":5599\"\n"
	rr.redirectPorts = []string{"5399", "5599"} // зеркало purgeRedirectPorts(роутер ∪ локальный)
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v (failures=%d)", err, r.Failures())
	}
	if r.Failures() != 0 {
		t.Fatalf("свип покрасил хвосты на кастомном порту (failures=%d) — порт из роутерного yaml не доехал в probe/чистку", r.Failures())
	}
	foreign := false
	for _, s := range rr.ipt4nat {
		if strings.Contains(s, "--to-ports 5599") {
			t.Errorf("правило на кастомном роутерном порту 5599 выжило: %q", s)
		}
		if strings.Contains(s, "--to-ports 9999") {
			foreign = true
		}
	}
	if !foreign {
		t.Error("чужой OUTPUT REDIRECT (--to-ports 9999) удалён при union-портах")
	}
}

// TestPurge_ShortcutSeesDnsDeclClasses — шорткат «уже чисто» видит классы
// checkPurgeCleanliness (волна-2 P2-3): ip host из декларации и
// name-server/tls-апстримы. Тест-клон из брифа: rc с kgate `ip host foo …`
// без прочих следов ⇒ HasWork=true; владельческий ip host НЕ считается.
func TestPurge_ShortcutSeesDnsDeclClasses(t *testing.T) {
	rr := newPurgeRouter(t)
	// файлы снесены вручную; в running-config живёт ТОЛЬКО декларированный
	// ip host kgate (класс, слепой раньше шорткату)
	rr.runningCfg = []string{"ip host foo.example 1.2.3.4", "ip name-server 8.8.8.8"}
	rr.psLines = []string{" 333 ? Ss 0:10 dropbear -p 222"}
	c := seedClientConfig()
	c.DNS.Hosts = map[string]string{"foo.example": "1.2.3.4"}
	r := newPurgeTestRunner(t, rr, c)
	probe, err := r.PurgeProbeLive()
	if err != nil {
		t.Fatalf("PurgeProbeLive: %v", err)
	}
	if !probe.HasWork() {
		t.Fatalf("декларированный ip host жив при снесённых файлах — HasWork обязан быть true (волна-2 P2-3): ndm=%d", probe.NdmLeft)
	}
	if probe.NdmLeft < 1 {
		t.Fatalf("ip host из декларации не посчитан (%d)", probe.NdmLeft)
	}
	// tls-апстрим из декларации тоже виден
	rr2 := newPurgeRouter(t)
	rr2.runningCfg = []string{"dns-proxy tls upstream 1.1.1.1 853", "ip name-server 8.8.8.8"}
	rr2.psLines = []string{" 333 ? Ss 0:10 dropbear -p 222"}
	c2 := seedClientConfig() // декларирует 1.1.1.1 dot
	r2 := newPurgeTestRunner(t, rr2, c2)
	probe2, err := r2.PurgeProbeLive()
	if err != nil {
		t.Fatalf("PurgeProbeLive: %v", err)
	}
	if probe2.NdmLeft < 1 || !probe2.HasWork() {
		t.Fatalf("tls-апстрим из декларации невидим шорткату (ndm=%d hasWork=%v)", probe2.NdmLeft, probe2.HasWork())
	}
	// владельческий ip host (вне декларации) работой НЕ считается (cry-wolf)
	rr3 := newPurgeRouter(t)
	rr3.runningCfg = []string{"ip host other.example 9.9.9.9", "ip name-server 8.8.8.8"}
	rr3.psLines = []string{" 333 ? Ss 0:10 dropbear -p 222"}
	r3 := newPurgeTestRunner(t, rr3, seedClientConfig()) // декларация nas.local — не other.example
	probe3, err := r3.PurgeProbeLive()
	if err != nil {
		t.Fatalf("PurgeProbeLive: %v", err)
	}
	if probe3.HasWork() || probe3.NdmLeft != 0 {
		t.Fatalf("владельческие dns-строки посчитаны работой (cry-wolf, ndm=%d)", probe3.NdmLeft)
	}
}

// TestPurge_KgatePackageRemoved — opkg remove kgate (волна-2 P2-4, паритет
// destroy deploy.go:1254): стек, поставленный ipk-пакетом, снимается пакетом
// (метаданные /opt/lib/opkg/info/kgate.* rm-фаза не видит); провал — fail-loud.
func TestPurge_KgatePackageRemoved(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled() // сид несёт ipk kgate + /opt/lib/opkg/info/kgate.list
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v (failures=%d)", err, r.Failures())
	}
	if !rr.saw("kgate-remove") {
		t.Fatal("opkg-installed kgate — пакет не снят (волна-2 P2-4)")
	}
	for _, p := range rr.installed {
		if p == "kgate" {
			t.Fatal("kgate остался в list-installed после purge")
		}
	}
	if _, ok := rr.files["/opt/lib/opkg/info/kgate.list"]; ok {
		t.Fatal("метаданные /opt/lib/opkg/info/kgate.list остались (свип бы покрасил)")
	}
}

// TestPurge_KgateRemoveFailLoud — провал opkg remove kgate красит failures,
// пакет и метаданные остаются (маркеры KGPKG-*, механика волны-2 P2-4).
func TestPurge_KgateRemoveFailLoud(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.failKgateRemove = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Logf("purge вернул ошибку (ожидаемо, failures>0): %v", err)
	}
	if r.Failures() == 0 {
		t.Fatal("провал opkg remove kgate обязан красить failures")
	}
	// РОВНО ДВА реальных дефекта = две краски (волна-3 P3: дубль-инкремент
	// ветки маркера убран — провал remove красит шаг, а ВЫЖИВШИЕ метаданные
	// пакета красит финальный свип; прежде третья краска была дублем)
	if r.Failures() != 2 {
		t.Fatalf("failures=%d — ожидались 2 (провал remove + остаток на свипе; дубль-инкремент вернулся или свип ослеп)", r.Failures())
	}
	if rr.saw("kgate-remove") {
		t.Fatal("эмулятор снял пакет при failKgateRemove")
	}
	found := false
	for _, p := range rr.installed {
		if p == "kgate" {
			found = true
		}
	}
	if !found {
		t.Fatal("пакет kgate исчез из list-installed при провальном remove")
	}
}

// TestPurge_NetstatMissingFailClosed — netstat-гвард (волна-2 P3-11):
// отсутствие netstat = слушание :2222 недоказуемо ⇒ HasWork=true (шорткат),
// фаза канала — громкий отказ (fail-closed, как ps в критерии openssh),
// удаления не начинаются.
func TestPurge_NetstatMissingFailClosed(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.noNetstat = true
	probe := parsePurgeProbe(rr.probeOutput())
	if !probe.ChanUnknown || !probe.HasWork() {
		t.Fatalf("CHAN:unknown обязан давать HasWork=true (fail-closed): chanUnknown=%v hasWork=%v", probe.ChanUnknown, probe.HasWork())
	}
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	var purgeErr error
	out := captureStdout(t, func() { purgeErr = r.Purge() })
	if purgeErr == nil {
		t.Fatal("нечитаемая верификация :2222 (нет netstat) обязана абортить purge")
	}
	// ветка ERR-no-netstat ПЕРЕД generic (волна-3 P3, волна-4 уточнение):
	// доказан только факт отправки stop — врёт «продолжает слушать» и не даёт
	// оператору точное действие; пакет Entware — net-tools-netstat
	if !strings.Contains(out, ":2222 stop отправлен, не-слушание недоказуемо (нет net-tools): opkg install net-tools-netstat") {
		t.Fatalf("нет dedicated netstat-строки в выводе фазы канала:\n%s", out)
	}
	if strings.Contains(out, "продолжает слушать") {
		t.Fatalf("generic-текст «продолжает слушать» при ERR-no-netstat (врёт про состояние):\n%s", out)
	}
	if r.Failures() == 0 {
		t.Fatal("failures=0 при отсутствующем netstat")
	}
	// бэкап на позиции P1 (до стопа) уже создан — канарейка abort-а — события
	// УДАЛЕНИЙ (учётка/пакет/файлы)
	for _, e := range []string{"acct:done", "files-rm", "kgate-remove"} {
		if rr.saw(e) {
			t.Fatalf("удаления начались при непроверенном :2222 (нет netstat): %s в %v", e, rr.events)
		}
	}
}

// TestPurge_KernelCountParity — ЕДИНЫЙ билдер kernel-счётчика (волна-2 P3-9):
// probe свипа содержит вывод purgeKernelCountScript байт-в-байт (раньше
// счётчик жил в двух рукописных копиях и дрейфовал), shell-версия — точная
// граница токена по всему множеству портов.
func TestPurge_KernelCountParity(t *testing.T) {
	ports := []string{"5399", "5599"}
	probe := purgeProbeScript(ports, false)
	count := purgeKernelCountScript(ports, false)
	if !strings.Contains(probe, count) {
		t.Fatal("probe-скрипт не содержит единый kernel-счётчик — две копии дрейфуют (волна-2 P3-9)")
	}
	for _, banned := range []string{`grep -cF -- "--to-ports`, `grep -F -- "--dport 53"`} {
		if strings.Contains(count, banned) {
			t.Fatalf("shell-счётчик вернулся к substring-grep (волна-2 P2-2): %q", banned)
		}
	}
	for _, p := range ports {
		if !strings.Contains(count, fmt.Sprintf(`"--to-ports %s( |$)"`, p)) {
			t.Fatalf("shell-счётчик не перебирает порт %s множества (волна-2 P2-5)", p)
		}
	}
	if !strings.Contains(count, `"--dport 53( |$)"`) {
		t.Fatal("shell-счётчик без границы токена --dport (волна-2 P2-2)")
	}
}

// TestPurge_SnapshotDelimiterSalted — разделитель heredoc снапшота
// уникален из Go (волна-2 P3-6): фиксированный KGATE_SNAP_EOF мог встретиться
// строкой в контенте running-config — heredoc оборвался бы раньше времени.
func TestPurge_SnapshotDelimiterSalted(t *testing.T) {
	st := &purgeState{
		rcBefore:    "ip route 203.0.113.77/32 192.168.1.254 ISP\nip host nas.local 192.168.1.55\n",
		routeBefore: "0.0.0.0/0 192.168.1.254 ISP\n203.0.113.77/32 192.168.1.254 ISP\n",
	}
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "KGATE_SNAP_EOF_") {
			return "snapshot saved", nil
		}
		return "", nil
	}}
	c := &model.Config{}
	c.Host = "192.0.2.1"
	r := New(c, false)
	r.ssh = tr
	r.persistPurgeSnapshot(st)
	if st.snapPath == "" {
		t.Fatal("snapPath не установлен (снапшот не записан)")
	}
	if len(tr.scripts) != 1 {
		t.Fatalf("один скрипт снапшота ожидался, got %d", len(tr.scripts))
	}
	s := tr.scripts[0]
	if strings.Contains(s, "<<'KGATE_SNAP_EOF'") {
		t.Fatal("фиксированный разделитель KGATE_SNAP_EOF вернулся (волна-2 P3-6: коллизия с контентом рвёт heredoc)")
	}
	i := strings.Index(s, "<<'")
	if i < 0 {
		t.Fatalf("нет heredoc в скрипте снапшота:\n%s", s)
	}
	rest := s[i+len("<<'"):]
	j := strings.Index(rest, "'")
	if j < 0 {
		t.Fatalf("разделитель не закрыт:\n%s", s)
	}
	delim := rest[:j]
	body := rest[j+1:]
	closeIdx := strings.Index(body, "\n"+delim+"\n")
	if closeIdx < 0 {
		t.Fatalf("разделитель %q не найден отдельной строкой (heredoc рваный):\n%s", delim, s)
	}
	content := body[:closeIdx]
	for _, want := range []string{"ip route 203.0.113.77/32", "ip host nas.local 192.168.1.55", "203.0.113.77/32 192.168.1.254 ISP"} {
		if !strings.Contains(content, want) {
			t.Fatalf("снапшот урезан (нет %q):\n%s", want, content)
		}
	}
}

// TestPurge_ShellSingleQuote — spec из iptables -S интерполируется в
// одинарных кавычках с экранированием (волна-2 P3-6).
func TestPurge_ShellSingleQuote(t *testing.T) {
	if got := shellSingleQuote("a'b;c $(x)"); got != `'a'\''b;c $(x)'` {
		t.Fatalf("shellSingleQuote: %q", got)
	}
	if got := shellSingleQuote("-p udp --dport 53 -j REDIRECT"); got != `'-p udp --dport 53 -j REDIRECT'` {
		t.Fatalf("shellSingleQuote простой spec: %q", got)
	}
}

// TestPurge_DnsScriptUnsafeFqdnTwinPin — twin-пин UNSAFE-SKIP ветки
// purgeDnsScript (волна-2 P3-12, механика TestTwinBarriers): грязный fqdn в
// kgateHosts громко скипается БЕЗ no-верба, чистый fqdn получает свой верб.
func TestPurge_DnsScriptUnsafeFqdnTwinPin(t *testing.T) {
	st := declState("203.0.113.77", map[string]string{
		"good.example":       "1.2.3.4",
		"$(touch /tmp/pwnx)": "5.6.7.8", // инъекция из битого источника
	}, nil)
	s := st.purgeDnsScript()
	if !strings.Contains(s, "UNSAFE-SKIP purge dns-hosts") {
		t.Fatalf("грязный fqdn не был громко пропущен (twin-барьер волна-2 P3-12):\n%s", s)
	}
	if strings.Contains(s, "touch /tmp/pwnx") {
		t.Fatalf("инъекционный fqdn попал в no-верб:\n%s", s)
	}
	if !strings.Contains(s, "no ip host good.example") {
		t.Fatalf("легитимный fqdn потерял verb (twin: чистая ветка жива):\n%s", s)
	}
}

// TestPurge_LeaseBusyIntercommand — межкомандная сторона lease (волна-2 P3-8):
// PurgeLeaseBusy распознаёт доказанный BUSY, FREE и fail-open на ошибке
// транспорта (destroy — recovery-инструмент); destroy выпускает lease-проверку
// до мутаторов.
func TestPurge_LeaseBusyIntercommand(t *testing.T) {
	c := &model.Config{}
	c.Host = "192.0.2.1"
	mk := func(resp func(string) (string, error)) *Runner {
		r := New(c, false)
		r.ssh = &fakeTransport{respond: resp}
		return r
	}
	busy := mk(func(s string) (string, error) {
		if strings.Contains(s, "PURGE_LEASE") {
			return "PURGE_LEASE:BUSY pid=4242", nil
		}
		if strings.Contains(s, "proc/net/fib_rules") {
			return "KSTALE=0\n", nil // H12: чистый роутер
		}
		return "", nil
	})
	if !busy.PurgeLeaseBusy() {
		t.Fatal("доказанный BUSY-маркер не распознан (волна-2 P3-8)")
	}
	free := mk(func(s string) (string, error) {
		if strings.Contains(s, "PURGE_LEASE") {
			return "PURGE_LEASE:FREE", nil
		}
		if strings.Contains(s, "proc/net/fib_rules") {
			return "KSTALE=0\n", nil // H12: чистый роутер
		}
		return "", nil
	})
	if free.PurgeLeaseBusy() {
		t.Fatal("FREE распознан как BUSY")
	}
	errT := mk(func(s string) (string, error) {
		if strings.Contains(s, "PURGE_LEASE") {
			return "", fmt.Errorf("transport down")
		}
		if strings.Contains(s, "proc/net/fib_rules") {
			return "KSTALE=0\n", nil // H12: чистый роутер
		}
		return "", nil
	})
	if errT.PurgeLeaseBusy() {
		t.Fatal("ошибка транспорта распознана как BUSY (fail-open осознан — recovery-инструмент не кирпичится)")
	}
	if New(c, true).PurgeLeaseBusy() {
		t.Fatal("dry-runner контактирует (PurgeLeaseBusy обязан быть false при dry)")
	}
	// wiring: destroy проверяет lease ДО мутатора (opkg remove kgate).
	// show-чтения отвечают ВАЛИДНЫМИ образцами (маркер NDMC_RC=0 + секция/
	// строка маршрута): пустой ответ = провал попытки readStateValidated →
	// бэкофф 2s/4s ×3 на команду — тест тянул 18s ретраев (волна-3 P3).
	var leaseIdx, opkgIdx = -1, -1
	tr := &fakeTransport{respond: func(s string) (string, error) {
		switch {
		case strings.Contains(s, "openwrt_release"):
			return "non-openwrt\n", nil
		case strings.Contains(s, "proc/net/fib_rules"):
			return "KSTALE=0\n", nil // H12: чистый роутер
		case strings.Contains(s, "PURGE_LEASE"):
			return "PURGE_LEASE:FREE", nil
		case strings.Contains(s, "show running-config"):
			// валидный конфиг-образец: ≥1 ndm-секция (ndmSectionSig), владельческий контент
			return "NDMC_RC=0\nip name-server 8.8.8.8\n", nil
		case strings.Contains(s, "show ip route"):
			// валидный табличный образец: ≥1 bare-IP строка (ndmRouteRowSig)
			return "NDMC_RC=0\n0.0.0.0/0 192.168.1.254 ISP\n", nil
		}
		return "", nil
	}}
	d := New(c, false)
	d.ssh = tr
	d.Destroy()
	for i, s := range tr.scripts {
		if strings.Contains(s, "PURGE_LEASE") && leaseIdx < 0 {
			leaseIdx = i
		}
		if strings.Contains(s, "opkg remove kgate") && opkgIdx < 0 {
			opkgIdx = i
		}
	}
	if leaseIdx < 0 {
		t.Fatal("destroy не проверил межкомандный lease purge (волна-2 P3-8)")
	}
	if opkgIdx >= 0 && leaseIdx > opkgIdx {
		t.Fatalf("lease-проверка после начала мутаций destroy (lease=%d opkg=%d)", leaseIdx, opkgIdx)
	}
}

// TestPurge_StepOkMarker — success только по доказанному маркеру (волна-2
// P3-10: success-строка печаталась безусловно после step).
func TestPurge_StepOkMarker(t *testing.T) {
	if !purgeStepOk("\x1b[32mopenssh-server removed\x1b[0m\n", "openssh-server removed") {
		t.Fatal("маркер успеха с ANSI-шумом не распознан")
	}
	if purgeStepOk("PKG-REMOVE-FAILED rc=1\n", "openssh-server removed") {
		t.Fatal("провальный вывод распознан как успех (волна-2 P3-10)")
	}
	if purgeStepOk("", "kgate removed") {
		t.Fatal("пустой вывод распознан как успех")
	}
}

// TestPurge_AccountCrashAtomicity — поведенческий dispatch-тест атомарности
// passwd (волна-2 P3-13): fault рвёт запись посреди фазы учётки (filter
// выполнен, mv порван) ⇒ purge абортит fail-loud, старый passwd цел,
// порванный транзит видим probe (восстановимый прогон его чистит).
func TestPurge_AccountCrashAtomicity(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	ownerPasswd := rr.ownerPasswdNoKgate()
	rr.crashAccountMv = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err == nil {
		t.Fatal("порванная запись passwd обязана абортить purge (fail-loud)")
	}
	if r.Failures() == 0 {
		t.Fatal("failures=0 при порванной записи учётки")
	}
	if !rr.saw("acct:crash-mv") {
		t.Fatalf("fault не сработал в фазе учётки: %v", rr.events)
	}
	if rr.saw("files-rm") {
		t.Fatalf("файлы удалены после аборта учётки: %v", rr.events)
	}
	// атомарный mv: замена порвана — СТАРЫЙ passwd цел (kgate-строка жива,
	// чужие строки не тронуты)
	if !strings.Contains(rr.files["/opt/etc/passwd"], "kgate:") {
		t.Fatal("passwd повреждён при torn mv (атомарность сломана)")
	}
	if got := rr.ownerPasswdNoKgate(); got != ownerPasswd {
		t.Fatal("чужие строки passwd изменились при torn mv")
	}
	// порванный транзит видим probe — восстановимый прогон не слеп
	probe := parsePurgeProbe(rr.probeOutput())
	if !probe.present["/opt/etc/passwd.purge"] || !probe.HasWork() {
		t.Fatal("транзит passwd.purge невидим probe (восстановление слепо)")
	}
	// восстановление: чистый повтор доводит учётку и чистит транзит
	rr.crashAccountMv = false
	r2 := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r2.Purge(); err != nil {
		t.Fatalf("повторный purge после обрыва: %v (failures=%d)", err, r2.Failures())
	}
	if r2.Failures() != 0 {
		t.Fatalf("повторный purge failures=%d", r2.Failures())
	}
	if strings.Contains(rr.files["/opt/etc/passwd"], "kgate:") {
		t.Fatal("kgate-строка пережила повторный purge")
	}
	if got := rr.ownerPasswdNoKgate(); got != ownerPasswd {
		t.Fatal("чужие строки passwd изменились при повторном purge")
	}
	if _, ok := rr.files["/opt/etc/passwd.purge"]; ok {
		t.Fatal("транзит passwd.purge не почищен повтором")
	}
}

// TestPurge_KernelSpecShellTokenization — P1-фикс волны 3: -D spec квотируется
// ПО-ПОЛЮ (shellQuoteFields). Волна-2 квотировала ВЕСЬ spec одной парой —
// shell передавал его xtables ОДНИМ argv («Bad rule»), -D падал всегда под
// || true, kernel-фаза была мёртвой (re-probe красил остатки, purge абортит).
// Контракт: полный 13-словный spec проходит shell-разбор РОВНО на свои токены.
func TestPurge_KernelSpecShellTokenization(t *testing.T) {
	spec := "-p udp -d 127.0.0.1 --dport 53 ! --sport 5398 -j REDIRECT --to-ports 5399"
	c := &model.Config{}
	c.Host = "192.0.2.1"
	r := New(c, false)
	r.ssh = &fakeTransport{respond: func(s string) (string, error) {
		if strings.Contains(s, "iptables -t nat -S OUTPUT") {
			return "-P OUTPUT ACCEPT\n-A OUTPUT " + spec + "\n", nil
		}
		return "", nil
	}}
	script := r.purgeKernelCleanScript([]string{"5399"})
	line := ""
	for _, l := range strings.Split(script, "\n") {
		if strings.Contains(l, "-t nat -D OUTPUT ") {
			line = l
			break
		}
	}
	if line == "" {
		t.Fatalf("kernel-скрипт без -D OUTPUT-строки:\n%s", script)
	}
	// токен-квотирование: слова spec видны КАК ОТДЕЛЬНЫЕ кавыченные argv
	if !strings.Contains(line, "'-p' 'udp'") || !strings.Contains(line, "'--dport' '53'") || !strings.Contains(line, "'--to-ports' '5399'") {
		t.Fatalf("-D spec не квотирован по-полю:\n%s", line)
	}
	// слитой формы (весь spec в одной паре кавычек) быть не должно
	if strings.Contains(line, "'"+spec+"'") {
		t.Fatalf("ВЕСЬ spec в одной паре кавычек — P1-регрессия волны 3 вернулась:\n%s", line)
	}
	// shell-разбор сегмента -D: ровно 13 argv, join == spec
	argvs := outputDelArgv(script)
	if len(argvs) != 1 {
		t.Fatalf("одна -D строка ожидалась, got %d:\n%s", len(argvs), script)
	}
	if len(argvs[0]) != 13 {
		t.Fatalf("13-словный spec разобран в %d argv (shell-семантика сломана): %v", len(argvs[0]), argvs[0])
	}
	if strings.Join(argvs[0], " ") != spec {
		t.Fatalf("shell-разбор исказил spec:\n got: %q\nwant: %q", strings.Join(argvs[0], " "), spec)
	}
	// форма дефекта (одна пара кавычек на весь spec) распознаётся токенизатором
	// как ОДИН argv — именно её эмулятор обязан трактовать как отказ xtables
	if merged := shellArgv(shellSingleQuote(spec)); len(merged) != 1 || merged[0] != spec {
		t.Fatalf("слитая форма не распознана одним argv: %v", merged)
	}
}

// TestPurge_KernelDelArgvRemovesCrashEraRedirect — интеграция P1-фикса волны 3
// через dispatch эмулятора: наш crash-era REDIRECT dport-53 удаляется -D по
// shell-разобранным argv, ЧУЖОЙ (--to-ports 9999) выживает, re-probe == 0.
// Форма дефекта (слитый argv) моделируется эмулятором как отказ xtables —
// правило выживает и re-probe его красит (волна-1 урок: прежний outputDelSpecs
// снимал кавычки и маскировал дефект — новый тест НЕ снимает, а разделяет).
func TestPurge_KernelDelArgvRemovesCrashEraRedirect(t *testing.T) {
	ourSpec := "-p udp -d 127.0.0.1 --dport 53 ! --sport 5398 -j REDIRECT --to-ports 5399"
	foreign := "-A OUTPUT -p tcp --dport 53 -j REDIRECT --to-ports 9999"
	solo := func(ipt []string) *purgeRouter {
		rr := newPurgeRouter(t)
		rr.ipt4nat = ipt
		rr.ipt4filter, rr.ipt6filter, rr.ipRules, rr.utkg = nil, nil, nil, false
		rr.ipTables = map[string][]string{}
		return rr
	}
	kernelScript := func() string {
		c := &model.Config{}
		c.Host = "192.0.2.1"
		r := New(c, false)
		r.ssh = &fakeTransport{respond: func(s string) (string, error) {
			if strings.Contains(s, "iptables -t nat -S OUTPUT") {
				return "-P OUTPUT ACCEPT\n-A OUTPUT " + ourSpec + "\n", nil
			}
			return "", nil
		}}
		return r.purgeKernelCleanScript([]string{"5399"})
	}

	// прод-форма: -D по shell-разобранным argv — наше правило снято, чужое цело
	rr := solo([]string{"-A OUTPUT " + ourSpec, foreign})
	if _, err := rr.dispatch(kernelScript()); err != nil {
		t.Fatalf("dispatch kernel-скрипта: %v", err)
	}
	for _, s := range rr.ipt4nat {
		if strings.Contains(s, "--to-ports 5399") {
			t.Fatalf("наш crash-era REDIRECT выжил при прод-квотировании: %q", s)
		}
	}
	if !strings.Contains(strings.Join(rr.ipt4nat, "\n"), "--to-ports 9999") {
		t.Fatal("чужой OUTPUT REDIRECT удалён (do-not-touch)")
	}
	if n := rr.kernelLeftCount("5399"); n != 0 {
		t.Fatalf("re-probe kernel != 0: %d", n)
	}

	// форма дефекта волны 3 (весь spec одной парой кавычек): xtables отвергает
	// слитый argv — правило ВЫЖИВАЕТ, re-probe красит (маскировка недопустима)
	rr2 := solo([]string{"-A OUTPUT " + ourSpec})
	mergedScript := strings.Replace(kernelScript(), shellQuoteFields(ourSpec), shellSingleQuote(ourSpec), 1)
	if _, err := rr2.dispatch(mergedScript); err != nil {
		t.Fatalf("dispatch слитой формы: %v", err)
	}
	survived := false
	for _, s := range rr2.ipt4nat {
		if strings.Contains(s, "--to-ports 5399") {
			survived = true
		}
	}
	if !survived {
		t.Fatal("слитый argv НЕ должен был сняться — эмулятор маскирует дефект квотирования")
	}
	if n := rr2.kernelLeftCount("5399"); n == 0 {
		t.Fatal("re-probe 0 при выжившем слитом -D — эмулятор врёт о чистоте")
	}
}

// TestPurge_ServerTokenBoundary — общий токен-критерий апстримов (волна-3 P3):
// декларирован 8.8.8.8 — владельческий 8.8.8.80 НЕ матчится (HasPrefix
// атрибутировал консервативно: ложный остаток в шорткате и ложная атрибуция
// kgate в диффе do-not-touch). Критерий ОДИН у обоих счётчиков и атрибуции.
func TestPurge_ServerTokenBoundary(t *testing.T) {
	st := declState("", nil, []model.DNSUpstream{{Server: "8.8.8.8"}})
	owner := "ip name-server 8.8.8.80"
	if n := ndmLeftoverCount(owner, st); n != 0 {
		t.Fatalf("владельческий 8.8.8.80 посчитан остатком шортката (%d)", n)
	}
	if c := checkPurgeCleanliness(owner, "", st); !c.clean() {
		t.Fatalf("владельческий 8.8.8.80 посчитан остатком cleanliness: %s", c.describe())
	}
	if isKgateRCLine(owner, st, "") {
		t.Fatal("владельческий 8.8.8.80 атрибутирован kgate (его исчезновение осталось бы незамеченным)")
	}
	// декларированный сервер по-прежнему остаток в ОБОИХ счётчиках (все формы)
	for _, line := range []string{
		"ip name-server 8.8.8.8",
		"name-server 8.8.8.8",
		"dns-proxy tls upstream 8.8.8.8 853",
	} {
		if n := ndmLeftoverCount(line, st); n != 1 {
			t.Fatalf("декларированный сервер невидим шорткату (%d): %q", n, line)
		}
		if c := checkPurgeCleanliness(line, "", st); c.clean() {
			t.Fatalf("декларированный сервер невидим cleanliness: %q", line)
		}
	}
	// doh-URL, содержащий IP как подстроку, — НЕ декларированный токен
	// (Contains раньше атрибутировал: «https://8.8.8.8/dns-query» ⊃ «8.8.8.8»)
	if n := ndmLeftoverCount("dns-proxy https upstream https://8.8.8.8/dns-query", st); n != 0 {
		t.Fatal("URL с вложенным IP атрибутирован декларацией (substring-класс вернулся)")
	}
}

// TestPurge_RedirectPortsUnit — прямой юнит purgeRedirectPorts (волна-3 P3-2
// QA): объединение роутер ∪ локальный, дедуп, сорт, дефолт 5399.
func TestPurge_RedirectPortsUnit(t *testing.T) {
	mkc := func(listen string) *model.Config {
		c := &model.Config{}
		c.Daemon.DNSFilterListen = listen
		return c
	}
	if got := purgeRedirectPorts(nil, nil); !slices.Equal(got, []string{"5399"}) {
		t.Fatalf("нет источников — дефолт 5399 (dnsfilter portOfListen): %v", got)
	}
	if got := purgeRedirectPorts(nil, mkc(":5599")); !slices.Equal(got, []string{"5599"}) {
		t.Fatalf("локальный источник потерян: %v", got)
	}
	if got := purgeRedirectPorts(nil, mkc("")); !slices.Equal(got, []string{"5399"}) {
		t.Fatalf("пустой локальный адрес — дефолт: %v", got)
	}
	if got := purgeRedirectPorts(nil, mkc("не-адрес")); !slices.Equal(got, []string{"5399"}) {
		t.Fatalf("нечитаемый адрес — дефолт (parseListenPort «»): %v", got)
	}
	// объединение без дублей, по сорту (адреса listen-формы «host:port» —
	// голое число адресом не является: parseListenPort даёт «»)
	if got := purgeRedirectPorts(mkc(":5399"), mkc("127.0.0.1:5599")); !slices.Equal(got, []string{"5399", "5599"}) {
		t.Fatalf("merge/dedup/сорт сломан: %v", got)
	}
	if got := purgeRedirectPorts(mkc(":5599"), mkc("0.0.0.0:5599")); !slices.Equal(got, []string{"5599"}) {
		t.Fatalf("дубль порта не склеен: %v", got)
	}
}

// ---- F4 (волна D7): блочная форма dns-proxy (5.01.C) в purge-сканерах ----

// fieldBlock51c — ТРОЙКА-БЛИЗНЕЦ (канон «близнецы в одном коммите», D7 F4)
// больше не держит рукописных копий: единственный вход — канон
// internal/dnsfixture.Mixed (wave-4A QA P2: прежний «VERBATIM-дубль»
// разъехался с daemon/inline-копиями — quad9-член vs doh dns.google vs
// третья inline-форма; expectations — dnsfixture.Want* таблицы).
var fieldBlock51c = dnsfixture.Mixed

// Красный до фикса D7 F4: сканеры (ndmLeftoverCount / checkPurgeCleanliness /
// attributeRemovedLines) матчали ТОЛЬКО плоский префикс `dns-proxy tls/https
// upstream ` → блочные члены 5.01.C невидимы: ложный green чистоты при
// оставшемся блоке, HasWork-шорткат пропускает работу, исчезнувшие
// kgate-члены красятся «владельческое».
func TestPurge_DnsProxyBlockFormScanners(t *testing.T) {
	st := declState(dnsfixture.ServerIP, nil, dnsfixture.Declared())

	// 1) шорткат HasWork: канон даёт ровно WantLeftovers остатков
	//    (4 блочных tls/https-члена + мост :5354 + 2 плоских + udp).
	if n := ndmLeftoverCount(fieldBlock51c, st); n != dnsfixture.WantLeftovers {
		t.Fatalf("ndmLeftoverCount на каноне: n=%d, хочу %d — сканер слеп к форме", n, dnsfixture.WantLeftovers)
	}
	var probe purgeProbe
	probe.NdmLeft = ndmLeftoverCount(fieldBlock51c, st)
	if !probe.HasWork() {
		t.Fatal("блочный dns-proxy остаток не дал HasWork (ложный «уже чисто»)")
	}

	// 2) cleanliness: nsLeft обязан нести ВСЕ декларации-записи канона.
	c := checkPurgeCleanliness(fieldBlock51c, "", st)
	if c.clean() {
		t.Fatal("checkPurgeCleanliness посчитала сохранившийся блок чистым (ложный green)")
	}
	if len(c.nsLeft) != dnsfixture.WantNsLeft {
		t.Fatalf("checkPurgeCleanliness: nsLeft=%d, хочу %d: %v", len(c.nsLeft), dnsfixture.WantNsLeft, c.nsLeft)
	}
	if c.bridge35 != dnsfixture.WantBridge35 || c.policyLeft != dnsfixture.WantPolicyLeft {
		t.Fatalf("канон: bridge35=%d (хочу %d) policyLeft=%d (хочу %d)", c.bridge35, dnsfixture.WantBridge35, c.policyLeft, dnsfixture.WantPolicyLeft)
	}

	// 3) атрибуция: легитимный purge снял декларированные члены, секция с
	// владельческим телом (rebind-protect/filter engine) осталась — bad пуст.
	if bad := attributeRemovedLines(fieldBlock51c, dnsfixture.AfterPurgeOwnerBody, st); len(bad) != 0 {
		t.Fatalf("блочные kgate-члены окрашены владельческими (cry-wolf → skip-save): %v", bad)
	}

	// 4) коллапс секции целиком (kgate-блок не нес владельческого тела):
	// заголовок + ! + члены ушли — атрибуция обязана остаться kgate-чистой.
	rcPure := "dns-proxy\n" +
		"    tls upstream 1.1.1.1 853 sni cloudflare-dns.com spki <pin-b64>\n!\n" +
		"ip name-server 198.51.100.1\n" // владелец-udp вне декларации — не считается
	afterPure := "ip name-server 198.51.100.1\n"
	if n := ndmLeftoverCount(rcPure, st); n != 1 {
		t.Fatalf("solo-блок: leftoverCount=%d, хочу 1 (только декларированный член)", n)
	}
	if bad := attributeRemovedLines(rcPure, afterPure, st); len(bad) != 0 {
		t.Fatalf("коллапс kgate-секции окрашен владельческим: %v", bad)
	}
}

// Дисциплина секции сохраняется: bare-члены в ЧУЖИХ секциях и недекларированные
// серверы не считаются и не атрибутуется (ложных остатков фикс не добавляет).
func TestPurge_DnsProxyBlockFormForeignScoped(t *testing.T) {
	st := declState("203.0.113.77", nil, []model.DNSUpstream{
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT},
	})
	rc := "interface eth3\n" +
		"    tls upstream 1.1.1.1 853\n" + // чужая секция — не dns-proxy
		"!\n" +
		"dns-proxy\n" +
		"    tls upstream 9.9.9.9 853\n" + // dns-proxy, но НЕ декларация
		"!\n" +
		"service dns-proxy\n"
	if n := ndmLeftoverCount(rc, st); n != 0 {
		t.Fatalf("чужие/недекларированные блочные строки посчитаны работой: %d", n)
	}
	c := checkPurgeCleanliness(rc, "", st)
	if !c.clean() || len(c.nsLeft) != 0 {
		t.Fatalf("чужие блочные строки покрасили остатки: %+v", c.nsLeft)
	}
	if bad := attributeRemovedLines(rc, "service dns-proxy\n", st); len(bad) == 0 {
		t.Fatalf("удаление ЧУЖОЙ dns-proxy-секции (без kgate-членов) атрибутовано как kgate — do-not-touch ослеп: %v", bad)
	}
}

// ==================== волна-Е (task:wave-e-purgeatt) — шум/ложная атрибуция ndm-ревербов ====================

// TestPurge_RCStructuralMetadataNotOwnerLoss — поле 28.12 (purge на живом
// Netcraze): на КАЖДОМ реальном прогоне do-not-touch красил ровно две строки
// — шапку вывода ndm `show running-config` («! $$$ Last change: …»,
// «! $$$ Md5 checksum: …»), которые законно меняются при ЛЮБОМ изменении
// конфига. Изменение = «старая строка исчезла + новая появилась», т.е.
// семейный false-positive D2 (атрибуция метаданных как владельческого
// исчезновения) → diffClean=false → skip-save навсегда → dangling-объекты на
// ребуте. Структурные строки рендера (префикс «! $»: версия схемы «! $$0 …»,
// секционные заголовки «! $$$ System», транзиентные Last change/Md5) НЕ
// могут нести владельческий объект — исчезновение атрибутуется объектными
// строками. Гвард от перерасширения: реальная владельческая строка под теми
// же изменёнными метаданными обязана оставаться КРАСНОЙ.
func TestPurge_RCStructuralMetadataNotOwnerLoss(t *testing.T) {
	st := &purgeState{
		kgateIPs:    map[string]bool{"203.0.113.77": true},
		kgateHosts:  map[string]string{},
		upstreams:   []model.DNSUpstream{},
		hotspotSegs: map[string]bool{},
		hotspotMACs: map[string]bool{},
	}
	metaBefore := []string{
		"! $$0 4.2.1 [config]",
		"! $$$ System",
		"! $$$ Last change: Mon, 28 Dec 2026 12:44:35 GMT",
		"! $$$ Md5 checksum: f3b15f6ddf21021262359b4066657edb",
	}
	metaAfter := []string{
		"! $$0 4.2.1 [config]",
		"! $$$ System",
		"! $$$ Last change: Mon, 28 Dec 2026 12:46:02 GMT",
		"! $$$ Md5 checksum: 00112233445566778899aabbccddeeff",
	}
	owner := []string{
		"ip host owner-static.example 10.10.0.9",
		"ip route 185.98.80.138 ISP",
		"interface Bridge0",
		"    description \"Домашняя сеть\"",
	}
	kgate := []string{
		"interface Proxy0",
		"    proxy protocol socks5",
		"ip policy VPN",
		"    description \"Туннель\"",
	}
	join := func(parts ...[]string) string {
		all := []string{}
		for _, p := range parts {
			all = append(all, p...)
		}
		return strings.Join(all, "\n")
	}
	cases := []struct {
		name   string
		before string
		after  string
		want   []string // обязательные НЕатрибутированные (владельческие) строки в bad
	}{
		{
			// красный до фикса: две метастроки считались «владельческое исчезло»
			name:   "метаданные изменились, объекты целы → чисто",
			before: join(metaBefore, owner, kgate),
			after:  join(metaAfter, owner, kgate),
			want:   nil,
		},
		{
			name:   "метаданные изменились + kgate-блок ушёл → чисто",
			before: join(metaBefore, owner, kgate),
			after:  join(metaAfter, owner),
			want:   nil,
		},
		{
			name:   "реальная владельческая строка исчезла → КРАСНО (гвард от перерасширения)",
			before: join(metaBefore, owner, kgate),
			after:  join(metaAfter, kgate),
			want:   []string{"ip host owner-static.example 10.10.0.9", "ip route 185.98.80.138 ISP", "interface Bridge0", "    description \"Домашняя сеть\""},
		},
	}
	for _, c := range cases {
		bad := attributeRemovedLines(c.before, c.after, st)
		if len(c.want) == 0 {
			if len(bad) != 0 {
				t.Errorf("%s: дифф помечен нарушением (cry-wolf поля 28.12): %v", c.name, bad)
			}
			continue
		}
		for _, w := range c.want {
			found := false
			for _, l := range bad {
				if l == w {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: владельческое исчезновение %q не поймано: %v", c.name, w, bad)
			}
		}
		for _, l := range bad {
			if strings.HasPrefix(strings.TrimSpace(l), "! $") {
				t.Errorf("%s: метастрока %q попала в неатрибутированные: %v", c.name, l, bad)
			}
		}
	}
}

// полевого рендера show ip route: шапка/разделитель + колонки F (флаг «U») и
// Metric («1000»). До фикса свободный приём alphanumeric-токенов строки
// (isRouteTargetToken) тащил их в `no ip route <ip> <tok>` → Command::Base
// error[7405600]: no such command: U. + «No such route: …» на метрике, а
// interface-токен ISP дублировал верб legacy on-link-чистки (тот же
// «No such route … via ISP.» ×2). Финальное состояние при этом верифицировано
// чистым — чистый ШУМ-дефект генерации вербов.
func TestPurge_PinsScriptFieldTableColumns(t *testing.T) {
	routeTable := strings.Join([]string{
		"================================================================================",
		"Destination         Gateway          Interface                        F  Metric",
		"================================================================================",
		"0.0.0.0/0           91.238.91.1      ISP                              U  700",
		"176.109.101.84/32   91.238.91.1      ISP                              U  1000",
		"198.51.100.7/32     0.0.0.0          ISP                              U  1000", // легаси on-link пин (GW-плейсхолдер)
		"185.98.80.138/32    0.0.0.0          ISP                              U  1000", // SNX-статик владельца
	}, "\n")
	st := &purgeState{
		serverIP:    "176.109.101.84",
		kgateIPs:    map[string]bool{"176.109.101.84": true, "198.51.100.7": true, "77.88.8.8": true},
		routeBefore: routeTable,
	}
	s := st.purgePinsScript()
	// разбор сгенерированных no ip route вербов
	targets := map[string][]string{}
	ispCount := map[string]int{}
	for _, l := range strings.Split(s, "\n") {
		i := strings.Index(l, "ndmc -c 'no ip route ")
		if i < 0 {
			continue
		}
		rest := l[i+len("ndmc -c '"):]
		j := strings.Index(rest, "'")
		if j < 0 {
			continue
		}
		verb := rest[:j]
		f := strings.Fields(verb) // [no, ip, route, dest, tok...]
		if len(f) < 4 {
			continue
		}
		dest := f[3]
		if dest == "0.0.0.0/0" {
			continue // standby-верб — вне множества пинов
		}
		for _, tok := range f[4:] {
			targets[dest] = append(targets[dest], tok)
			if tok == "ISP" {
				ispCount[dest]++
			}
		}
	}
	for _, want := range []struct{ ip, tok string }{
		{"176.109.101.84", "ISP"},         // legacy on-link форма (фиксированный верб)
		{"176.109.101.84", "91.238.91.1"}, // GW-форма из таблицы
		{"198.51.100.7", "ISP"},           // on-link-легаси снимается interface-токеном
	} {
		found := false
		for _, tok := range targets[want.ip] {
			if tok == want.tok {
				found = true
			}
		}
		if !found {
			t.Errorf("нет верба no ip route %s %s: %v", want.ip, want.tok, targets[want.ip])
		}
	}
	for ip, toks := range targets {
		if ispCount[ip] > 1 {
			t.Errorf("ISP-верб для %s продублирован (таблица + legacy форма): %v", ip, toks)
		}
		for _, tok := range toks {
			switch tok {
			case "U", "UG", "1000", "700", "0.0.0.0":
				t.Errorf("колоночный шум просочился в верб no ip route %s %s (поле 28.12 «no such command: U.»)", ip, tok)
			}
		}
	}
	if _, ok := targets["185.98.80.138"]; ok {
		t.Errorf("SNX-статик владельца попал в скрипт (do-not-touch!): %v", targets)
	}
	if !strings.Contains(s, "ndmc -c 'no ip route 0.0.0.0/0 Proxy0'") {
		t.Errorf("standby-верб потерян:\n%s", s)
	}
}

// TestPurge_NdmObjectsScriptDataDriven — поле 28.12: на чистом policy-v2
// роутере три legacy-имени (VPN-TV, VPN-Laptops-Phones, DIRECT-NOVPN), уже
// мигрированные, давали по «argument parse error» [7405602] — ndm резолвит
// имя после `no ip policy` в токен существующего объекта (тот же класс, что
// «no such command: U»): отсутствующее имя = отказ грамматики парсера, не
// «no such policy». Вербы — только по именам, фактически присутствующим в
// снятом running-config (data-driven, та же доктрина, что пины); при
// нечитаемом running-config (nil) — полный доктринальный набор: лучше шум,
// чем недоудаление. Одноимённая владельческая политика недопустима
// доктриной — свёртка до множеств безопасна.
func TestPurge_NdmObjectsScriptDataDriven(t *testing.T) {
	cases := []struct {
		name     string
		existing map[string]bool
		rcOK     bool // running-config прочитан/валиден (F-9: Proxy0-верб data-driven, как в destroy)
		rc       string
		wantHave []string
		wantNone []string
	}{
		{
			name:     "чистый v2 (легаси нет) — легаси-вербов нет",
			existing: map[string]bool{"VPN": true, "NO-VPN": true},
			rcOK:     true,
			rc:       rcWithProxy0(validRCSample("VPN", "NO-VPN")),
			wantHave: []string{`ndmc -c "no ip policy VPN"`, `ndmc -c "no ip policy NO-VPN"`, `ndmc -c "no interface Proxy0"`},
			wantNone: []string{"VPN-TV", "VPN-Laptops-Phones", "DIRECT-NOVPN"},
		},
		{
			name:     "легаси живёт — верб на месте",
			existing: map[string]bool{"VPN-TV": true},
			rcOK:     false, // выборки нет — Proxy0 недоказуем, верб остаётся
			wantHave: []string{`ndmc -c "no ip policy VPN-TV"`},
			wantNone: []string{"no ip policy NO-VPN", "DIRECT-NOVPN"},
		},
		{
			name:     "running-config нечитаем (nil) — полный доктринальный набор",
			existing: nil,
			rcOK:     false,
			wantHave: []string{
				`ndmc -c "no ip policy VPN"`, `ndmc -c "no ip policy NO-VPN"`,
				`ndmc -c "no ip policy VPN-TV"`, `ndmc -c "no ip policy VPN-Laptops-Phones"`,
				`ndmc -c "no ip policy DIRECT-NOVPN"`, `ndmc -c "no interface Proxy0"`,
			},
			wantNone: nil,
		},
		{
			name:     "пустое множество (прочитано — ни одной политики, ни Proxy0) — ни одного верба",
			existing: map[string]bool{},
			rcOK:     true,
			rc:       validRCSample(), // читаемый rc без Proxy0: недоудаливать нечего (паритет destroy, F-9)
			wantHave: nil,
			wantNone: []string{"no ip policy", "no interface Proxy0"},
		},
	}
	for _, c := range cases {
		s := purgeNdmObjectsScript(c.existing, c.rcOK, c.rc)
		for _, w := range c.wantHave {
			if !strings.Contains(s, w) {
				t.Errorf("%s: верб потерян %q:\n%s", c.name, w, s)
			}
		}
		for _, n := range c.wantNone {
			if strings.Contains(s, n) {
				t.Errorf("%s: шумный верб на месте %q (поле 28.12 argument parse error):\n%s", c.name, n, s)
			}
		}
		// F-9 (каскад-Е C4): эмитированный Proxy0-верб никогда не глушит
		// stderr (реальный отказ сноса не должен становиться тихим).
		if strings.Contains(s, "no interface Proxy0") && strings.Contains(s, `no interface Proxy0" 2>/dev/null`) {
			t.Errorf("%s: Proxy0-верб с заглушённым stderr (паритет с destroy сломан):\n%s", c.name, s)
		}
	}
}

// TestPurge_ExistingPolicyNamesFromRC — экстрактор имён из field-рендеров
// (односторочная форма `ip policy VPN description …`, блочная голова
// `ip policy VPN` + отступное тело, владельческие имена мимо доктрины —
// извлекаются, но вербы по ним не эмитятся; отступ-строки не имена).
func TestPurge_ExistingPolicyNamesFromRC(t *testing.T) {
	rc := strings.Join([]string{
		"! $$0 4.2.1 [config]",
		"ip policy VPN",
		"    description \"Туннель\"",
		"ip policy VPN-TV description \"ТВ\"",
		"ip policy OWN-POL",
		"    permit global ISP",
		"!",
		"    description \"не имя\"",
		"ip policy",
		"interface Proxy0",
	}, "\n")
	got := existingKgatePolicyNames(rc)
	for _, w := range []string{"VPN", "VPN-TV", "OWN-POL"} {
		if !got[w] {
			t.Errorf("имя %q не извлечено: %v", w, got)
		}
	}
	if len(got) != 3 {
		t.Errorf("лишние имена (отступ/битый хед не в счёт): %v", got)
	}
}
