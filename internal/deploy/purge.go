// purge.go — kgate purge (C7, wave C): ПОЛНОЕ удаление ВСЕХ следов kgate
// с роутера (destroy-класс, recovery/destroy-семантика) с интерактивным
// подтверждением, бэкапом ДО стопа стека и удалений (P1 ADR-0005) и
// финальным свипом.
//
// Отличия от Destroy (deploy.go): Destroy снимает СТЕК (файлы + ndm), но не
// знает о ревизии ADR-0004 (учётка kgate, канал :2222, openssh-server),
// kernel-артефактах демона (KILLSWITCH4/6, KGEXITNAT, SBREDIRECT, ip rules),
// osc-state/engine-guard/policy-baseline артефактах, логах демона и лего
// миграции (.disabled). Purge закрывает ПОЛНЫЙ инвентарь (см. purgeRegistry)
// и НЕИЗМЕННО держит do-not-touch список владельческих поверхностей.
//
// Порядок исполнения (мандат C7 §4 + каскад-фикс волна + переупорядочение
// P1 ADR-0005: бэкап-тар и NVRAM-снапшот — ДО стопа стека и ndm-ревербов,
// провал тара = честный ABORT до любых разрушений):
//  0. платформа (OpenWrt → честный отказ) → lease оператора (один прогон
//     на роутер) → сбор состояния (read-only) + NVRAM-снапшот в /tmp →
//  1. БЭКАП-тар в персистентный каталог /opt/etc/kgate-backup (P4 ADR-0005:
//     ПЕРВАЯ мутация, 0700-каталог/0600-файл + tar -tzf + digest-пин в
//     root-only стейт + retention старых таров по lifetime; abort-семантика
//     P1: провал — до стопа стека, туннель ещё жив; тар переживает ребут) →
//  2. стоп стека (verified dead, kill только по kgate-cmdline) →
//  3. kernel: iptables/ip rules чистятся стопом стека — верифицируем,
//     остатки снимаем явными вербами (OUTPUT REDIRECT — по полной
//     спецификации с --to-ports листенера) →
//  4. ndm-ревербы (каждый с verify; пины/записи снимаются ТОЛЬКО по
//     data-driven множеству kgate — NVRAM-статики владельца неприкосновенны,
//     blanket /32-свип destroy здесь ЗАПРЕЩЁН) → verify (cleanliness +
//     атрибуция диффа) → system configuration save ТОЛЬКО при чистом
//     диффе (иначе skip-save: ребут восстановит NVRAM) →
//  5. стоп инстанса :2222 → критерий openssh-server (fail-closed на
//     нечитаемом ps) →
//  6. удаление учётки (passwd/group атомарно mv, md5-инвариант, home,
//     spool) →
//  7. удаление файлов →
//  8. финальный свип: каждый элемент инвентаря = отсутствует; каждый
//     do-not-touch = цел (sha256/tcp/атрибуция диффа running-config); при
//     чистом вердикте — post-purge маркер (E3-A, purge.go ниже): следующий
//     deploy по нему отличает «пусто, потому что purge» от «пусто, потому
//     что руки» и применяет декларацию вместо keep-дефолта.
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
	"time"

	"kgate/internal/bindings"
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
		// транспортный материал router-пути (ssh.go transportKeyPath): создаётся
		// кейгеном при коннекте ON-router прогона; чистится rm -rf /opt/etc/kgate
		// (парити-тест покрывает каталогом). Probe-остатком СЛЕД СЕССИИ не
		// считается (carve-out purgeProbeScript), но из свипа не теряется.
		{ID: "run-purge-transport-key", Kind: purgeRun, Path: "/opt/etc/kgate/purge-transport-key{,.pub}", Source: "internal/deploy/ssh.go:transportKeyPath (router-пин кейгена/пробы)", Note: "транспортный материал router-пути; 0600/0644; собственный след сессии — в остатки не входит"},
		{ID: "run-purge-transport-knownhosts", Kind: purgeRun, Path: "/opt/etc/kgate/purge-transport-known_hosts", Source: "internal/deploy/ssh.go:transportKnownHosts (router-пин TOFU)", Note: "known_hosts транспорта router-пути (/root/.ssh на прошивке read-only)"},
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
		{ID: "run-kgate-lock", Kind: purgeRun, Path: "/opt/var/run/kgate.init.lock{,.broken,.new}", Source: "examples/S99kgate (LOCK) + acquire_lock"},
		{ID: "run-engine-pids", Kind: purgeRun, Path: "/opt/var/run/{kgate-singbox,kgate-xray,singbox}.pid", Source: "internal/deploy/deploy.go:873"},
		{ID: "tmp-kgate-migrate", Kind: purgeRun, Path: "/tmp/kgate-migrate.*", Source: "internal/deploy/deploy.go:519 (Migrate; rm-фаза чистит, свип обязан видеть)"},
		// транзит атомарной правки passwd/group (mv-замена): обрыв посреди фазы
		// учётки оставляет *.purge — свип обязан видеть, фаза учётки чистит на
		// ВСЕХ выходах
		{ID: "acct-passwd-transit", Kind: purgeRun, Path: "/opt/etc/passwd.purge", Source: "internal/deploy/purge.go:purgeAccountScript"},
		{ID: "acct-group-transit", Kind: purgeRun, Path: "/opt/etc/group.purge", Source: "internal/deploy/purge.go:purgeAccountScript"},
		// бэкап-тар + digest-стейт — СОЗДАЮТСЯ purge (артефакт восстановления
		// владельца, P4 ADR-0005: персистентный каталог /opt/etc/kgate-backup
		// 0700, файлы 0600, sha256-пин в backup.state), НЕ удаляются и в
		// свип-остатки не входят намеренно; снос старых таров — retention
		// бэкап-фазы (lifetime 30 дней, квота «новый + новейший предыдущий»)
		{ID: "persistent-backup-tar", Kind: purgeRun, Path: "/opt/etc/kgate-backup/kgate-backup-*.tar.gz", Source: "internal/deploy/backup.go:sharedBackupScript (P4)", Note: "создаётся purge/reinstall зелёной фазой, остаётся владельцу (переживает ребут); retention create-then-trim (волна-2): новый+digest-стейт сначала, снос старших только после — провал создания = abort без сноса; квота 2 + lifetime 30д"},
		{ID: "persistent-backup-state", Kind: purgeRun, Path: "/opt/etc/kgate-backup/backup.state", Source: "internal/deploy/backup.go:sharedBackupScript (P4 digest-пин)", Note: "root-only стейт sha256 тара; restore без digest-чека запрещён навсегда (вето ADR-0005)"},
		{ID: "persistent-backup-state-transit", Kind: purgeRun, Path: "/opt/etc/kgate-backup/backup.state.new", Source: "internal/deploy/backup.go:sharedBackupScript (P4 mv-транзит)", Note: "транзит mv-атомарной записи стейта; обрыв посреди записи оставляет .new (restore его не читает — стейт без .new), следующий прогон перезапишет/снесёт"},
		// внутренний lock purge (один оператор на роутер); снимается release-фазой,
		// stale-takeover при обрыве (pid мёртв) — в свип не входит намеренно
		{ID: "run-purge-lock", Kind: purgeRun, Path: "/opt/var/run/kgate-purge.lock", Source: "internal/deploy/purge.go:purgeLeaseAcquireScript", Note: "внутренний lock purge; stale-takeover при обрыве"},
		// --- ndm-объекты (ndm-commands.sh / configgen / daemon) ---
		{ID: "ndm-proxy0", Kind: purgeNdm, Path: "no interface Proxy0 (socks5 upstream 127.0.0.1:1090, ip global 1200)", Source: "examples/ndm-commands.sh:26-42,110"},
		{ID: "ndm-standby-route", Kind: purgeNdm, Path: "no ip route 0.0.0.0/0 Proxy0", Source: "examples/ndm-commands.sh:118"},
		{ID: "ndm-route-pins", Kind: purgeNdm, Path: "no ip route <kgate-IP> (ISP/GW/dev-формы; ТОЛЬКО из data-driven множества)", Source: "examples/ndm-commands.sh:50-87 + deploy.go:1365 (daemon-era /32)", Note: "мандат C7: blanket /32-свип запрещён — SNX-статики владельца не трогаются"},
		{ID: "ndm-policies", Kind: purgeNdm, Path: "no ip policy VPN, NO-VPN (+legacy VPN-TV, VPN-Laptops-Phones, DIRECT-NOVPN)", Source: "examples/ndm-commands.sh:125-136,174 + deploy.go:1353-1358", Note: "вербы — data-driven по именам из снятого running-config (no-форма на отсутствующем имени = parse error[7405602], поле 28.12); нечитаемый running-config → полный доктринальный набор"},
		{ID: "ndm-policy-bindings", Kind: purgeNdm, Path: "снятие ip hotspot привязок (декларация ∪ baseline)", Source: "internal/deploy/policies.go:626 (policiesUnbindScript)"},
		{ID: "ndm-dns-hosts", Kind: purgeNdm, Path: "no ip host <fqdn> (декларация dns.hosts + Resolved подписки)", Source: "internal/deploy/dnshosts.go:82-98 (dnsUnbindScript; ре-пин C17: прежняя 103-119 указывала на dnsUpstreamsUnbindScript)"},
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
		{ID: "pkg-kgate", Kind: purgePackage, Path: "opkg remove kgate (УСЛОВНО)", Source: "internal/deploy/deploy.go:1254 (паритет destroy)", Note: "стек мог ставиться ipk-пакетом; снимает и sing-box; метаданные /opt/lib/opkg/info/kgate.* видит свип"},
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
Порядок: персистентный бэкап-тар /opt/etc/kgate-backup (P4: переживает
ребут; lifetime 30д, квота 2; снос старых таров — retention бэкап-фазы)
+ NVRAM-снапшот (ДО любых разрушений; провал тара = abort до стопа
стека — ничего не снесено) → стоп стека (verified) →
kernel-остатки (iptables/ip rules) →
ndm-ревербы (каждый с verify; маршруты/записи — ТОЛЬКО из data-driven
множества kgate: server_ip %s + Resolved подписки + 77.88.8.8) →
стоп инстанса :2222 → критерий openssh-server → удаление учётки
(passwd/group/home/spool) → удаление файлов → финальный свип.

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
	b.WriteString("\nДОПУЩЕНИЕ (доктрина имён): политики фиксированных имён VPN, NO-VPN,\nVPN-TV, VPN-Laptops-Phones, DIRECT-NOVPN принадлежат kgate БЕЗУСЛОВНО по\nдоктрине деплоя (deploy.go:1353-1358) — одноимённая владельческая политика\nне поддерживается, переименуй ДО purge. Вербы снятия — по объектам,\nфактически присутствующим в снятом running-config: no-форма на отсутствующем\nимени = ndm «argument parse error»[7405602] (поле 28.12); при нечитаемом\nrunning-config — полный доктринальный набор.\n\nНИКОГДА НЕ ТРОГАЕТСЯ (владельческое):\n")
	for _, s := range purgeDoNotTouch() {
		fmt.Fprintf(&b, "    - %s\n", s)
	}
	// E4-F6 (KN-1810 28.12): канал учётки :2222 — управляющая дверь, которую
	// purge сносит вместе со стеком; раньше план об этом молчал (оператор
	// узнавал об отсутствии канала post-factum). Формулировка честна по
	// коду: хост-ключи /opt/etc/ssh/ssh_host_* НЕ удаляются (do-not-touch),
	// сносится поверхность КАНАЛА; оба пути возврата — печатно.
	b.WriteString(`
ПРЕДУПРЕЖДЕНИЕ · КАНАЛ :2222 (управление учёткой kgate): purge снимает всю
поверхность канала — /opt/etc/init.d/S45sshd-kgate, sshd_config_kgate,
kgate_authorized_keys и саму учётку (строки инвентаря выше). Хост-ключи
/opt/etc/ssh/ssh_host_* НЕ удаляются (do-not-touch: общий namespace
Entware), НО доступ по :2222 исчезает вместе с каналом — сохрани
конфиг/ключи канала заранее, если полагался на него. Восстановление:
kgate setup (bootstrap через :22/:222) либо restore из персистентного
бэкап-тара (digest-чек backup.state обязателен).
`)
	fmt.Fprintf(&b, `
После исполнения: отчёт «удалено / сохранено / НЕ тронуто (владельческое)» +
бэкап /opt/etc/kgate-backup/kgate-backup-<ts>.tar.gz (ПЕРСИСТЕНТНЫЙ —
переживает ребут; %s — снос старых таров при следующем
purge/reinstall; digest-пин в backup.state — restore только после
digest-чека) + NVRAM-снапшот в /tmp (tmpfs — перенеси при необходимости).
Останется: firmware sshd, Entware, владельческий канал :222; клиентские
файлы ноутбука (~/.kgate, ~/.local/bin/kgate) — руками, если клиент не нужен.
`, BackupRetentionPolicyText)
	return b.String()
}

// ---- confirm (typed; прецедент destroy/rollback) ----

// PurgeConfirm — гейт подтверждения purge. Без TTY и без --yes = отказ
// (скриптовая инвокация обязана передать --yes явно). Читает ответ из in.
func PurgeConfirm(stdinTTY bool, in io.Reader) (bool, error) {
	if !stdinTTY {
		return false, errors.New("stdin — не терминал: подтверждение purge невозможно; для скриптов добавь --yes")
	}
	fmt.Print("\nПОЛНОЕ УДАЛЕНИЕ kgate с роутера (обратимо из персистентного бэкапа /opt/etc/kgate-backup — переживает ребут). Введи y для продолжения: ")
	answer, _ := io.ReadAll(io.LimitReader(in, 128))
	s := strings.ToLower(strings.TrimSpace(string(answer)))
	if s != "y" && s != "yes" && s != "д" && s != "да" {
		fmt.Println("отменено — ничего не изменено")
		return false, nil
	}
	return true, nil
}

// PurgeProbeLive — живая проба состояния (read-only): используется входом
// purge (носитель — internal/deployer/deployer.go, волна F Phase 2; до F2 —
// main.go) для идемпотентного шортката «уже чисто» ДО запроса подтверждения. Кроме
// файлового probe-скрипта читает running-config (pty-валидированно): файловая
// проба слепа к ndm-хвостам — «файлы снесены вручную, ndm жив» обязан давать
// HasWork=true (каскад P2-9). Ndm-счётчик — ТЕ ЖЕ классы, что проверяет
// checkPurgeCleanliness полного прогона (ip host, name-server udp/tls/https —
// каскад волна-2 P2: шорткат слеп к этим классам = «уже чисто» при живых
// декларированных dns-объектах), и ТЕ ЖЕ data-driven множества
// (роутерный yaml ∪ локальный конфиг ∪ Resolved — mergePurgeDeclSources).
func (r *Runner) PurgeProbeLive() (*purgeProbe, error) {
	out, err := r.ssh.run(purgeProbeScript(r.purgePortSet()))
	if err != nil {
		return nil, err
	}
	probe := parsePurgeProbe(out) // StripANSI — единая точка внутри парсера
	rc, ok := r.readStateValidated(`ndmc -c "show running-config"`)
	if !ok {
		// недоказуемо ≠ чисто (fail-closed): шорткат работает только на
		// доказанной чистоте — иначе честный прогон с подтверждением
		probe.NdmUnknown = true
	} else {
		decl := &purgeState{
			serverIP:    r.serverIPOrFatal(),
			kgateIPs:    map[string]bool{purgeDNSPin: true},
			kgateHosts:  map[string]string{},
			hotspotSegs: map[string]bool{},
			hotspotMACs: map[string]bool{},
		}
		if decl.serverIP != "" {
			decl.kgateIPs[decl.serverIP] = true
		}
		r.mergePurgeDeclSources(decl)
		probe.NdmLeft = ndmLeftoverCount(policy.StripANSI(rc), decl)
	}
	return probe, nil
}

// purgePortSet — множество портов OUTPUT REDIRECT для probe/чистки: роутерный
// yaml читается best-effort (ошибка транспорта/парса = только локальный
// источник; полный прогон даст громкий advisory через collectPurgeState).
func (r *Runner) purgePortSet() []string {
	var cur *model.Config
	if c, err := r.routerConfig(); err == nil {
		cur = c
	}
	return purgeRedirectPorts(cur, r.c)
}

// purgeDNSPin — dns-пин kgate (константа множества; прецедент collectPurgeState).
const purgeDNSPin = "77.88.8.8"

// parseListenPort — порт из адреса формы "host:port"; пустой/нечитаемый/не-число
// = "" (portOfListen-семантика dnsfilter.go: дефолт ":5399").
func parseListenPort(addr string) string {
	if _, p, err := net.SplitHostPort(addr); err == nil && p != "" {
		if _, aerr := strconv.Atoi(p); aerr == nil {
			return p
		}
	}
	return ""
}

// purgeRedirectPorts — МНОЖЕСТВО портов OUTPUT REDIRECT демона: объединение
// локального конфига (источник оператора) и роутерного yaml (источник
// применённого) — как dns-множества collectPurgeState: секция, известная
// ЛЮБОМУ из источников, это объект kgate (каскад волна-2 P2: роутерный yaml
// читался, но порт из него игнорировался — правило на кастомном роутерном
// порту оставалось невидимым probe/чистке/свипу). Пустой локальный адрес =
// дефолт 5399 (dnsfilter.go portOfListen). Порты валидированы числом
// (parseListenPort) — безопасны для интерполяции в shell-grep.
func purgeRedirectPorts(router, local *model.Config) []string {
	set := map[string]bool{}
	if local != nil {
		if p := parseListenPort(local.Daemon.DNSFilterListen); p != "" {
			set[p] = true
		}
	}
	if len(set) == 0 {
		set["5399"] = true
	}
	if router != nil {
		if p := parseListenPort(router.Daemon.DNSFilterListen); p != "" {
			set[p] = true
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// ndmLeftoverCount — ndm-остатки kgate в running-config: ПОЛНЫЙ набор классов
// checkPurgeCleanliness — Proxy0, политики фиксированных имён, /32-пины из
// множества kgate (server_ip + dns-пин), мосты :5354, декларированные
// name-server (udp/tls/https) и ip host из множества (каскад волна-2 P2:
// шорткат слеп к host/ns-классам). Потребитель — идемпотентный шорткат
// (HasWork); счётчик консервативен (любая kgate-форма = работа есть),
// владельческие строки (вне множеств) НЕ считаются.
func ndmLeftoverCount(rc string, st *purgeState) int {
	n := 0
	scan := &dnsProxyUpstreamScan{} // D7 F4: обе формы dns-proxy (плоская и блочная 5.01.C)
	for _, raw := range strings.Split(rc, "\n") {
		dnsRest, dnsMember := scan.next(raw)
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		// политики kgate фиксированных имён (мандат C7): VPN, VPN-TV,
		// VPN-Laptops-Phones, NO-VPN, DIRECT-NOVPN. Формы рендера `ip policy
		// VPN*` — префикс «policy VPN» покрывает VPN/VPN-TV/VPN-Laptops-Phones
		// целиком (волна-3 P3: отдельные Contains("VPN-TV")/
		// Contains("VPN-Laptops-Phones") были subsumed/мёртвы); привязка
		// `ip hotspot policy <seg> <policy>` атрибутируется data-driven
		// веткой hotspot ниже.
		if strings.Contains(l, "Proxy0") ||
			strings.Contains(l, "policy VPN") || strings.Contains(l, "policy NO-VPN") ||
			strings.Contains(l, "DIRECT-NOVPN") {
			n++
			continue
		}
		if strings.Contains(l, "name-server") && strings.Contains(l, ":5354") {
			n++
			continue
		}
		// ip host из декларации/подписок (тот же критерий, что hostLeft)
		if strings.HasPrefix(l, "ip host ") {
			f := strings.Fields(l)
			if len(f) >= 3 && st.kgateHosts[f[2]] != "" {
				n++
				continue
			}
		}
		// name-server udp-формы из декларации (top-level и interface-блок)
		if nsLine, ok := strings.CutPrefix(l, "ip name-server "); ok {
			if upstreamAttr(nsLine, st) {
				n++
				continue
			}
		} else if strings.HasPrefix(l, "name-server ") {
			if upstreamAttr(strings.TrimPrefix(l, "name-server "), st) {
				n++
				continue
			}
		}
		// dns-proxy tls/https upstream из декларации — ОБЕ формы рендера:
		// плоская (старые прошивки) и блочная секция 5.01.C (D7 F4; payload
		// даёт сканер, тот же критерий атрибуции upstreamAttr, что и прежде;
		// близнецы на троих — см. dnsProxyUpstreamScan)
		if dnsMember && upstreamAttr(dnsRest, st) {
			n++
			continue
		}
		if strings.HasPrefix(l, "ip route ") {
			f := strings.Fields(l)
			if len(f) >= 3 && strings.HasSuffix(f[2], "/32") {
				ip := strings.TrimSuffix(f[2], "/32")
				if st.kgateIPs[ip] {
					n++
				}
			}
		}
	}
	return n
}

// ---- live-состояние (probe) ----

// purgePaths — плоский список путей инвентаря для probe/свипа (файлы/каталоги).
func purgePaths() []string {
	paths := []string{
		"/opt/sbin/kgate", "/opt/sbin/sing-box", "/opt/etc/ndm-commands.sh",
		"/opt/etc/init.d/S99kgate", "/opt/etc/init.d/S99kgate.disabled",
		"/opt/etc/init.d/S45sshd-kgate", "/opt/etc/init.d/S45sshd-kgate.bak",
		"/opt/etc/kgate", "/opt/etc/sing-box",
		// транспортный материал router-пути (ssh.go transportKeyPath):
		// кейген при коннекте создаёт его ВНУТРИ purged-каталога — в свипе
		// явно (removal покрывает rm -rf /opt/etc/kgate; probe-остатком
		// собственный след сессии НЕ считается — carve-out в purgeProbeScript)
		"/opt/etc/kgate/purge-transport-key", "/opt/etc/kgate/purge-transport-key.pub", "/opt/etc/kgate/purge-transport-known_hosts",
		"/opt/home/kgate", "/opt/var/spool/kgate", "/opt/var/log/kgate",
		"/opt/etc/init.d/S99routerctl.disabled", "/opt/etc/init.d/S99sing-box.disabled", "/opt/etc/init.d/S24xray.disabled",
		"/opt/var/run/sshd_kgate.pid",
		"/opt/var/run/kgate.pid",
		"/opt/etc/passwd.purge", "/opt/etc/group.purge", // транзит атомарной правки учётки
	}
	return append(paths, []string{"/opt/var/log/kgate.log", "/opt/var/log/kgate-boot.log", "/opt/var/log/singbox.log", "/opt/var/log/xray.log"}...)
}

// purgeProbeScript — ЕДИНЫЙ probe-скрипт живого состояния: маркеры на каждый
// путь + kernel-остатки (единый билдер purgeKernelCountScript — каскад
// волна-2 P3: две копии счётчика дрейфовали) + ps + слушание :2222
// (netstat-гвард, волна-2 P3: отсутствие netstat = недоказуемо, не «чисто»)
// + openssh-критерий + владельческие sha256 + kgate-строки rc.unslung
// (RCU_LEFT — каскад P1-5) + метаданные opkg-пакета kgate (волна-2 P2:
// паритет destroy). Одна ssh-инвокация обслуживает и живой план, и
// финальный свип.
func purgeProbeScript(redirectPorts []string) string {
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
	// carve-out транспортного материала router-пути (поле 2026-12-27):
	// коннект пробы сам создаёт /opt/etc/kgate/purge-transport-key* —
	// СЧИТАТЬ СОБСТВЕННЫЙ СЛЕД остатком = вечная работа (шорткат «уже
	// чисто» не сходится никогда). Перезапись маркеров: трио — никогда не
	// остаток; каталог — остаток только при не-транспортном содержимом
	// (парсер берёт ПОСЛЕДНЕЕ P:<n> на путь). Свип trio всё равно чистит
	// rm -rf /opt/etc/kgate — здесь только честность вердикта.
	fmt.Fprintln(&b, `for t in /opt/etc/kgate/purge-transport-key /opt/etc/kgate/purge-transport-key.pub /opt/etc/kgate/purge-transport-known_hosts; do echo "P:0:$t"; done
	if [ -e /opt/etc/kgate ] && [ -z "$(ls -a /opt/etc/kgate 2>/dev/null | grep -v '^\.' | grep -v '^purge-transport' | head -n 1)" ]; then echo "P:0:/opt/etc/kgate"; fi`)
	fmt.Fprintln(&b, `# логи kgate*.log (kgate.log, kgate-boot.log) — glob-ветка
for f in /opt/var/log/kgate*.log; do [ -e "$f" ] && echo "P:1:$f"; done; true
# run-state файлы
for f in /opt/var/run/kgate.init.lock /opt/var/run/kgate.init.lock.*.broken /opt/var/run/kgate.init.lock.*.new /opt/var/run/kgate-singbox.pid /opt/var/run/kgate-xray.pid /opt/var/run/singbox.pid /tmp/kgate-migrate.*; do
  [ -e "$f" ] && echo "P:1:$f"; done; true
# метаданные opkg-пакета kgate (каскад волна-2 P2: стек мог ставиться ipk —
# пакет/метаданные в /opt/lib/opkg/info rm-фаза не видит)
for f in /opt/lib/opkg/info/kgate.*; do [ -e "$f" ] && echo "P:1:$f"; done; true
# kernel-остатки (единый билдер — parity со счётчиком kernel-фазы)
`+purgeKernelCountScript(redirectPorts)+`
# kgate-строки rc.unslung (Migrate-наследие; свип обязан их видеть)
N=$(grep -c kgate /opt/etc/init.d/rc.unslung 2>/dev/null); [ -n "$N" ] || N=0
echo "RCU_LEFT=$N"
# учётка
O=$(grep -c "^kgate:" /opt/etc/passwd 2>/dev/null); [ -n "$O" ] || O=0
G=$(grep -c "^kgate:" /opt/etc/group 2>/dev/null); [ -n "$G" ] || G=0
echo "ACCT:opt=$O group=$G"
# слушание :2222 и ssh-процессы (критерий openssh-server). netstat-гвард
# (волна-2 P3): отсутствие netstat = недоказуемо ≠ «не слушает» (fail-closed)
if command -v netstat >/dev/null 2>&1; then
  netstat -tln 2>/dev/null | grep -q ':2222 ' && echo "CHAN:listening" || echo "CHAN:notlistening"
else
  echo "CHAN:unknown"
fi
ps w 2>/dev/null | grep -E "[s]shd|[d]ropbear" | awk '{print "PS:" $0}'
# владельческие sha256 (байт-инвариант do-not-touch)
for f in /opt/etc/ssh/authorized_keys /root/.ssh/authorized_keys; do
  S=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1); echo "OWNERKEY:$f:$S"
done
true`)
	return b.String()
}

// purgeKernelCountScript — ЕДИНЫЙ билдер kernel-счётчика остатков
// (каскад волна-2 P3: раньше блок жил в двух рукописных копиях — probe свипа
// и probe kernel-фазы — и дрейфовал). OUTPUT REDIRECT dport-53 — ТОЛЬКО
// правило демона kgate: точная граница токена grep -E (волна-2 P2:
// substring-grep матчил чужие --to-ports 53990 под наш 5399 и --dport 5300
// под 53); порты из purgeRedirectPorts — числа (parseListenPort).
func purgeKernelCountScript(redirectPorts []string) string {
	var b strings.Builder
	b.WriteString(`L=0
if [ -x /opt/sbin/iptables ]; then
  N=$(/opt/sbin/iptables -t nat -S 2>/dev/null | grep -cE "KILLSWITCH|KGEXITNAT|SBREDIRECT"); [ -n "$N" ] || N=0; L=$((L+N))
  N=$(/opt/sbin/iptables -t filter -S 2>/dev/null | grep -cE "KILLSWITCH|utkg"); [ -n "$N" ] || N=0; L=$((L+N))
  # OUTPUT REDIRECT dport-53 — ТОЛЬКО правило демона kgate (--to-ports —
  # НАШ порт, точная граница токена); чужой OUTPUT-редирект владельца
  # остатком НЕ считается
`)
	for _, p := range redirectPorts {
		fmt.Fprintf(&b, `  N=$(/opt/sbin/iptables -t nat -S OUTPUT 2>/dev/null | grep REDIRECT | grep -E -- "--dport 53( |$)" | grep -cE -- "--to-ports %s( |$)"); [ -n "$N" ] || N=0; L=$((L+N))
`, p)
	}
	b.WriteString(`fi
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
	return b.String()
}

// purgeProbe — результат probe-скрипта.
type purgeProbe struct {
	present     map[string]bool // путь → существует
	Kernel      int             // остатки kernel-артефактов
	rcUnslung   int             // kgate-строки в rc.unslung (verify-only)
	AcctOpt     int             // строк kgate в /opt/etc/passwd
	AcctGroup   int             // строк kgate в /opt/etc/group
	ChanList    bool            // :2222 слушает
	ChanUnknown bool            // netstat отсутствует — слушание недоказуемо (волна-2 P3, fail-closed)
	SshdLines   []string        // строки ssh/dropbear процессов (без PS:-префикса)
	NdmLeft     int             // ndm-остатки (полный набор классов cleanliness) — шорткат
	NdmUnknown  bool            // running-config не читался — чистота недоказуема
	ownerSha    map[string]string
}

// parsePurgeProbe разбирает вывод purgeProbeScript. StripANSI — ЗДЕСЬ
// (единая точка: все вызовы — живой шорткат, свип, OWNERKEY-чтение — гонят
// сырой вывод сюда; каскад P2-8: двойные точки с/без StripANSI дрейфуют).
func parsePurgeProbe(out string) *purgeProbe {
	out = policy.StripANSI(out)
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
		case l == "CHAN:unknown":
			p.ChanUnknown = true // netstat-гвард (волна-2 P3): недоказуемо ≠ чисто
		case strings.HasPrefix(l, "PS:"):
			p.SshdLines = append(p.SshdLines, strings.TrimSpace(strings.TrimPrefix(l, "PS:")))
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

// sshdProcessLines — строки процессов sshd/dropbear из СЫРОГО вывода ps w.
// Единая точка разбора живого ps: прод-скрипт префиксует строки маркером PS:
// (их снимает parsePurgeProbe), ps-вызов фазы критерия идёт сюда напрямую.
// Каскад P1-2: раньше фаза кормила парсеру сырые строки, а парсер ел только
// PS:-префикс — SshdLines всегда пуст и критерий всегда говорил «чужих нет».
func sshdProcessLines(raw string) []string {
	lines := []string{}
	for _, l := range strings.Split(policy.StripANSI(raw), "\n") {
		l = strings.TrimSpace(strings.TrimRight(l, "\r"))
		if strings.Contains(l, "sshd") || strings.Contains(l, "dropbear") {
			lines = append(lines, l)
		}
	}
	return lines
}

// opkgInstalledHas — grep-семантика «^<pkg> » по выводу opkg list-installed.
// Go-сторона вместо shell-пайпа (каскад P1-2): эмулятор не исполняет sh —
// shell-grep делал ветку remove недостижимой в тестах; прод и тесты парсят
// одинаково.
func opkgInstalledHas(list, pkg string) bool {
	for _, l := range strings.Split(policy.StripANSI(list), "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), pkg+" ") {
			return true
		}
	}
	return false
}

// HasWork — есть ли что удалять (идемпотентность: чистый роутер = false).
// NdmUnknown/NdmLeft>0 — файловая проба слепа к ndm (P2-9): «файлы снесены
// вручную, ndm жив» обязан давать работу; нечитаемый running-config =
// чистота недоказуема = работа есть (fail-closed); ChanUnknown — netstat
// отсутствует, слушание :2222 недоказуемо (волна-2 P3, fail-closed как ps).
func (p *purgeProbe) HasWork() bool {
	for _, present := range p.present {
		if present {
			return true
		}
	}
	return p.Kernel > 0 || p.AcctOpt > 0 || p.AcctGroup > 0 || p.ChanList || p.ChanUnknown || p.rcUnslung > 0 ||
		p.NdmLeft > 0 || p.NdmUnknown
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
	serverIP      string
	kgateIPs      map[string]bool     // маршруты, принадлежащие kgate (data-driven)
	kgateHosts    map[string]string   // fqdn → ip (декларация + Resolved)
	upstreams     []model.DNSUpstream // декларированные апстримы
	bridgeHost    string              // LAN-адрес моста dns-in
	rcBefore      string              // running-config до ndm-ревербов
	routeBefore   string              // show ip route до ndm-ревербов
	ownerSha      map[string]string   // sha256 владельческих authorized_keys до
	baseline      bindings.Baseline   // policy-baseline роутера (D∪B множества)
	hotspotSegs   map[string]bool     // сегменты привязок kgate (декларация ∪ baseline)
	hotspotMACs   map[string]bool     // mac-устройств привязок kgate (декларация ∪ baseline)
	redirectPorts []string            // порты OUTPUT REDIRECT (роутер ∪ локальный — волна-2 P2)
	advisories    []string            // проглоченные сужения источников (P2-10 — каждый с громкой строкой)
	snapPath      string              // /tmp-файл NVRAM-снапшота (P2-16 — recovery при обрыве)
}

// collectPurgeState — чтение ВСЕХ data-driven источников ДО удаления файлов:
// kgate.yaml (server_ip, dns.hosts, upstreams, bridge), subscribe-state.json
// (Resolved), running-config/show ip route (снапшоты), sha256 владельческих
// ключей. Мандат: инвентарь из кода + данные роутера определяют, ЧТО снимаем;
// всё вне множества — владельческое, не трогается.
func (r *Runner) collectPurgeState() (*purgeState, error) {
	st := &purgeState{kgateIPs: map[string]bool{purgeDNSPin: true}, kgateHosts: map[string]string{},
		hotspotSegs: map[string]bool{}, hotspotMACs: map[string]bool{}}
	// server_ip валидируется ДО интерполяции в root-shell скрипты (wave-1 B3)
	st.serverIP = r.serverIPOrFatal()
	if st.serverIP != "" {
		st.kgateIPs[st.serverIP] = true
	}
	// декларации dns + порт REDIRECT: ОБЪЕДИНЕНИЕ источников (mergePurgeDeclSources
	// — общий код с живым шорткатом; порт — purgeRedirectPorts)
	var routerCfg *model.Config
	if cur, err := r.routerConfig(); err == nil {
		routerCfg = cur
	}
	st.redirectPorts = purgeRedirectPorts(routerCfg, r.c)
	r.mergePurgeDeclSources(st)
	// снапшоты для атрибуции диффа (do-not-touch NVRAM) — readStateValidated
	if rc, ok := r.readStateValidated(`ndmc -c "show running-config"`); ok {
		st.rcBefore = policy.StripANSI(rc)
	} else {
		st.advisories = append(st.advisories, "running-config до ревербов не читался — атрибуция диффа невозможна, save будет пропущен (fail-closed)")
		fmt.Printf("  %s %s\n", r.warnMark(), st.advisories[len(st.advisories)-1])
	}
	if rq, ok := r.readStateValidated(`ndmc -c "show ip route"`); ok {
		st.routeBefore = policy.StripANSI(rq)
	} else {
		st.advisories = append(st.advisories, "show ip route до ревербов не читался — формы пинов снимаются только по legacy-ISP-форме")
		fmt.Printf("  %s %s\n", r.warnMark(), st.advisories[len(st.advisories)-1])
	}
	// владельческие ключи: sha256 до мутаций
	if out, err := r.ssh.run(`for f in /opt/etc/ssh/authorized_keys /root/.ssh/authorized_keys; do S=$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1); echo "OWNERKEY:$f:$S"; done; true`); err != nil {
		st.advisories = append(st.advisories, fmt.Sprintf("владельческие authorized_keys не читались до purge (%v) — свип их не верифицирует", err))
		fmt.Printf("  %s %s\n", r.warnMark(), st.advisories[len(st.advisories)-1])
	} else {
		st.ownerSha = parsePurgeProbe(out).ownerSha
	}
	// policy-baseline: D∪B множества для привязок и атрибуции (читается ДО
	// удаления /opt/etc/kgate; fetchBaselineForDestroy сам красит провал)
	st.baseline = r.fetchBaselineForDestroy()
	for seg := range r.c.Policies.Segments {
		st.hotspotSegs[seg] = true
	}
	for seg := range st.baseline.Segments {
		st.hotspotSegs[seg] = true
	}
	for _, d := range r.c.Policies.Devices {
		if m := strings.ToLower(strings.TrimSpace(d.MAC)); m != "" {
			st.hotspotMACs[m] = true
		}
	}
	for mac := range st.baseline.Devices {
		st.hotspotMACs[strings.ToLower(mac)] = true
	}
	return st, nil
}

// mergePurgeDeclSources — ОБЪЕДИНЕНИЕ dns-деклараций из трёх источников
// (роутерный yaml — источник применённого ∪ локальный конфиг — источник
// оператора ∪ Resolved подписки) в множества st: recovery-класс — секция,
// известная любому из источников, это объект kgate. Целиком-не-парсящийся
// роутерный yaml даёт lenient-секции (ru_exit/policies — dns-секций там
// нет), локальный источник закрывает дыру (прецедент «deploy теряет
// поля»: роутерный yaml мог быть от старой версии). КАЖДОЕ проглоченное
// сужение множества — с громкой [WARN]-строкой и записью в st.advisories
// (каскад P2-10: молча проглоченный источник = множество уже,
// «владельческое» шире = cry-wolf или неснятый kgate-объект; прецедент
// fetchBaselineForDestroy). Общий код полного сбора (collectPurgeState) и
// живого шортката (PurgeProbeLive) — волна-2 P2: у обоих ТЕ ЖЕ множества.
func (r *Runner) mergePurgeDeclSources(st *purgeState) {
	if cur, err := r.routerConfig(); err != nil {
		st.advisories = append(st.advisories, fmt.Sprintf("роутерный kgate.yaml не читается (%v) — dns-декларации только из локального конфига", err))
		fmt.Printf("  %s %s\n", r.warnMark(), st.advisories[len(st.advisories)-1])
	} else if cur != nil {
		for f, ip := range cur.DNS.Hosts {
			st.kgateHosts[f] = ip
		}
		st.upstreams = append(st.upstreams, cur.DNS.Upstreams...)
		if bh, berr := cur.DNSBridgeHost(); berr == nil {
			st.bridgeHost = bh
		}
	}
	for f, ip := range r.c.DNS.Hosts {
		if _, ok := st.kgateHosts[f]; !ok {
			st.kgateHosts[f] = ip
		}
	}
	st.upstreams = append(st.upstreams, r.c.DNS.Upstreams...)
	// subscribe-state.json: Resolved пины (hostname→IP) — тоже kgate-объекты
	// (absent/nil = легитимно «пинов не было», НЕ проглоченный источник)
	raw, subErr := r.FetchSubscriptionState()
	if subErr != nil {
		st.advisories = append(st.advisories, fmt.Sprintf("subscribe-state.json не читается (%v) — Resolved-пины не входят в множество (после ручных прав dns смотри остатки)", subErr))
		fmt.Printf("  %s %s\n", r.warnMark(), st.advisories[len(st.advisories)-1])
	} else if len(raw) > 0 {
		var rs struct {
			Resolved map[string]string `json:"resolved"`
		}
		if jerr := json.Unmarshal(raw, &rs); jerr != nil {
			st.advisories = append(st.advisories, fmt.Sprintf("subscribe-state.json битый (%v) — Resolved-пины не входят в множество", jerr))
			fmt.Printf("  %s %s\n", r.warnMark(), st.advisories[len(st.advisories)-1])
		} else {
			for h, ip := range rs.Resolved {
				if net.ParseIP(ip) != nil && model.DNSFqdnOK(h) {
					st.kgateHosts[h] = ip
					st.kgateIPs[ip] = true
				}
			}
		}
	}
}

// persistPurgeSnapshot — NVRAM-recovery снапшот (каскад P2-16): rcBefore/
// routeBefore персистятся в /tmp ДО фазы ndm-ревербов — обрыв середины фазы
// оставляет восстановимый след (RAM-only = невосстановимо: ndm-объекты
// сняты, а что стояло до — неизвестно). Файл 0600 tmpfs (исчезает при
// ребуте — окно recovery = до ребута).
func (r *Runner) persistPurgeSnapshot(st *purgeState) {
	if st.rcBefore == "" && st.routeBefore == "" {
		return
	}
	st.snapPath = fmt.Sprintf("/tmp/kgate-purge-rc-before-%d.txt", time.Now().Unix())
	// разделитель heredoc — УНИКАЛЬНАЯ соль из Go (каскад волна-2 P3:
	// фиксированный KGATE_SNAP_EOF мог встретиться строкой в контенте
	// running-config → heredoc оборвался бы раньше времени, снапшот урезан);
	// коллизия с контентом → удлиняем соль
	delim := fmt.Sprintf("KGATE_SNAP_EOF_%d", time.Now().UnixNano())
	body := st.rcBefore + "\n" + st.routeBefore + "\n"
	for strings.Contains(body, delim) {
		delim += "X"
	}
	script := "umask 077; cat > " + st.snapPath + " <<'" + delim + "'\n" + body + delim + "\necho \"snapshot saved\""
	if _, err := r.ssh.run(script); err != nil {
		st.snapPath = ""
		fmt.Printf("  %s NVRAM-снапшот не записан (%v) — при обрыве середины ndm-фазы состояние до ревербов невосстановимо\n", r.warnMark(), err)
	}
}

// ---- фазы исполнения ----

const purgePhaseMarker = "phase:kgate-purge-"

// purgeTCPAlive — сеам tcp-проб владельческих каналов (:22/:222) для тестов
// (прод — setup.tcpAlive; эмулятор не диалит сеть).
var purgeTCPAlive = tcpAlive

// StackStopVerifiedDeadScript — ЕДИНЫЙ билдер стоп-скрипта verified-dead
// (каскад A1 #10: рукописные копии в purge и reinstall разъезжались бы).
// Потребители в пакете: purgeStopStackScript (без refresh deploy-маркера) и
// reinstallStopScript (с refresh: окно рестарта = «внешнее выключение»
// супервизора, поле 2026-11-11). ТРЕТЬЯ копия — internal/daemon/
// reinstall_survivor.go (исполнитель отката; демон СОЗНАТЕЛЬНО не импортирует
// deploy — копия неустранима); её семантика сверена парити-пином
// TestReinstallSurvivor_StopScriptParityWithDeploy (механика kill/verified-dead
// построчно) — правя тело здесь, проверь пин демона.
//
// Стоп стека снимает kernel-артефакты gracefulRestore/downgrade-путями
// демона и S99kgate. Kill — ТОЛЬКО по процессам с kgate-путями в cmdline
// (каскад P3-20: `killall sing-box xray` убивал ЧУЖИЕ движки владельца —
// легаси sing-box/xray на других конфигах), скоуп смотрит xray тоже
// (каскад P3-22); в kill-пайплайне собственный sh -c вычтен (grep -v
// "^ *$$ ", "grep -E"): при однолинейном ps-рендере argv (procps/
// Entware-procps) единственная ps-строка скрипта начинается с ЕГО pid —
// без вычета скрипт убивал сам себя; embedded-строки busybox-рендера дают
// мусорные kill-токены (kill мимо, безвредно).
//
// verified-dead — НЕ ps-греп: брект-трюк защищает grep от самого себя, но не
// argv скрипта — ps-греп матчнул СОБСТВЕННУЮ cmdline стоп-скрипта (sh -c
// несёт литералы sing-box/kgate из killall-аргументов и KGPATHS), поле
// 27.12: killall убил стек, ассерт красил purge на МЁРТВОМ стеке (ложный
// fail-loud «стоп не подтвердил смерть процессов»). Смерть доказывается
// pidof-механикой: pidof матчит по ИМЕНИ процесса — sh -c не называется
// kgate/sing-box/xray, self-match невозможен; kgate_alive поверх pidof
// проверяет /proc/$p/cmdline — имя-класс KGSCOPE × путь-класс KGPATHS,
// точное зеркало kill-скоупа (чужой движок владельца: имя совпало, путь
// нет — НЕ красит, каскад P3-20). Нет pidof = смерть недоказуема →
// fail-closed (симметрично netstat-гварду канала). set -e для ОБЕИХ копий
// (раньше был только у reinstall): все ветки либо guard-нуты (|| true,
// явные exit 1), либо в условных контекстах — полумёртвый shell недопустим.
func StackStopVerifiedDeadScript(phaseMarker string, refreshDeployEpoch bool) string {
	head := `echo "` + phaseMarker + `"
set -e
`
	if refreshDeployEpoch {
		// атомарный tmp+mv refresh (колесо 8 design P3-1) — тот же
		// deployEpochRefreshScript, что у Services(); голая truncate-запись
		// при обрыве оставляла пустое тело = «не окно» (fail-open).
		head += deployEpochRefreshScript + "\n"
	}
	return head + `command -v pidof >/dev/null 2>&1 || { echo "FAILED: pidof недоступен — смерть стека недоказуема (fail-closed)"; exit 1; }
/opt/etc/init.d/S99kgate stop >/dev/null 2>&1 || true
sleep 1
KGSCOPE='[s]ing-box|[k]gate serve|[x]ray'
KGPATHS='/opt/etc/kgate|/opt/etc/sing-box|/opt/sbin/kgate|/opt/sbin/sing-box'
for p in $(ps w | grep -E "$KGSCOPE" | grep -E "$KGPATHS" | grep -v -e "^ *$$ " -e "grep -E" | awk '{print $1}'); do
  kill -9 "$p" 2>/dev/null || true
done
rm -f /opt/var/run/kgate-singbox.pid /opt/var/run/kgate-xray.pid /opt/var/run/singbox.pid /opt/var/run/kgate.pid
kgate_alive() {
  for p in $(pidof kgate sing-box xray 2>/dev/null); do
    CL=$(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null) || continue
    case "$CL" in *sing-box*|*"kgate serve"*|*xray*) ;; *) continue ;; esac
    case "$CL" in */opt/etc/kgate*|*/opt/etc/sing-box*|*/opt/sbin/kgate*|*/opt/sbin/sing-box*) return 0 ;; esac
  done
  return 1
}
i=0
while [ $i -lt 10 ]; do
  kgate_alive || break
  for p in $(ps w | grep -E "$KGSCOPE" | grep -E "$KGPATHS" | grep -v -e "^ *$$ " -e "grep -E" | awk '{print $1}'); do kill -9 "$p" 2>/dev/null || true; done
  sleep 1
  i=$((i+1))
done
if kgate_alive; then
  echo "FAILED: пережили killall (живой движок kgate-скоупа): $(pidof kgate sing-box xray 2>/dev/null)"
  exit 1
fi
echo "stack stopped (verified dead)"`
}

// purgeStopStackScript — стоп стека purge: ЕДИНЫЙ билдер без refresh
// deploy-маркера (полная семантика и полевые уроки — в доке билдера).
func purgeStopStackScript() string {
	return StackStopVerifiedDeadScript(purgePhaseMarker+"stack", false)
}

// purgeKernelCleanScript — снятие остатков kernel-артефактов (стек уже
// остановлен; остаток = crash/kill -9 эпоха). Идемпотентные -D/-F/-X/del.
// 16387 НЕ трогается (ndm-таблица ISP).
//
// OUTPUT REDIRECT dport-53 (каскад P1-4 + P3-19): spec читается из
// `iptables -t nat -S OUTPUT`, фильтруется в Go (filterRedirectSpecs: наш
// порт из --to-ports, точная граница токена — волна-2 P2) и удаляется ПО
// ПОЛНОЙ СПЕЦИФИКАЦИИ одной -D-строкой на spec — recipes-вариант
// `for spec in $(awk ...)` рвал 13-словный spec по словам (правило
// выживало, вердикт «чисто»), а чужой OUTPUT-редирект (другой --to-ports)
// не трогается вовсе. Spec интерполируется по-полю в одинарных кавычках
// (shellQuoteFields — волна-3 P1; волна-2 P3 квотировала весь spec одной
// парой — shell отдавал его xtables одним argv, -D падал всегда).
func (r *Runner) purgeKernelCleanScript(redirectPorts []string) string {
	out, err := r.ssh.run(`/opt/sbin/iptables -t nat -S OUTPUT 2>/dev/null`)
	specs := []string{}
	if err != nil {
		fmt.Printf("  %s iptables -S OUTPUT не читается (%v) — точечное снятие OUTPUT REDIRECT невозможно (чужие правила не тронуты; остаток нашего правила поймает re-probe)\n", r.warnMark(), err)
	} else {
		specs = filterRedirectSpecs(policy.StripANSI(out), redirectPorts)
	}
	var b strings.Builder
	b.WriteString("echo " + purgePhaseMarkerQuote("kernel") + "\n")
	b.WriteString(`if [ -x /opt/sbin/iptables ]; then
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
`)
	// OUTPUT REDIRECT — по одному -D на ПОЛНЫЙ spec (никакого word-split по
	// нашей вине), spec квотируется ПО-ПОЛЮ (каскад волна-3 P1: одиночная
	// пара кавычек на весь spec передавала его xtables ОДНИМ argv —
	// «Bad protocol/rule», -D всегда падал под || true, kernel-фаза была
	// мёртвой, re-probe красил остатки, purge абортит всегда). Токены в
	// одинарных кавычках (волна-2 P3: без кавычек спецсимволы spec
	// интерпретировались бы shell'ом), shell отдаёт xtables ровно слова spec.
	for _, spec := range specs {
		fmt.Fprintf(&b, "  /opt/sbin/iptables -t nat -D OUTPUT %s 2>/dev/null || true\n", shellQuoteFields(spec))
	}
	b.WriteString(`fi
if command -v /opt/sbin/ip6tables >/dev/null 2>&1; then
  /opt/sbin/ip6tables -t filter -D FORWARD -j KILLSWITCH6 2>/dev/null || true
  /opt/sbin/ip6tables -t filter -F KILLSWITCH6 2>/dev/null || true
  /opt/sbin/ip6tables -t filter -X KILLSWITCH6 2>/dev/null || true
  /opt/sbin/ip6tables -t filter -D INPUT -i utkg -j ACCEPT 2>/dev/null || true
fi
if [ -x /opt/sbin/ip ]; then
  # префы 96/97/7850/7900/8000 — эксклюзивная собственность kgate
  # (routes.go:83-88, диапазоны поверх ndm-марок и main); idempotent del по префу
  for pref in 96 97 7850 7900 8000; do /opt/sbin/ip rule del pref $pref 2>/dev/null || true; done
  for t in 5401 5402 5403 5404; do /opt/sbin/ip route flush table $t 2>/dev/null || true; done
  /opt/sbin/ip link del utkg 2>/dev/null || true
fi
echo "kernel cleanup issued"
`)
	return b.String()
}

// filterRedirectSpecs — OUTPUT REDIRECT dport-53 specs НАШЕГО порта из вывода
// `iptables -t nat -S OUTPUT` (каскад P1-4/P3-19). Spec вырезается ЦЕЛИКОМ
// (13+ слов не рвутся) и отбирается ТОЛЬКО при ТОЧНОМ совпадении токенов
// (каскад волна-2 P2: substring-сравнение `Contains("--to-ports 53990",
// "--to-ports 5399")` = true и `Contains("--dport 5300", "--dport 53")` =
// true — чужое правило владельца удалялось тихо): поле после --dport == "53"
// и поле после --to-ports ∈ множеству наших портов (purgeRedirectPorts).
func filterRedirectSpecs(raw string, ports []string) []string {
	portSet := map[string]bool{}
	for _, p := range ports {
		portSet[p] = true
	}
	specs := []string{}
	for _, l := range strings.Split(raw, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "-A OUTPUT ") {
			continue
		}
		if !strings.Contains(l, "REDIRECT") {
			continue
		}
		if dp, ok := iptablesOptionValue(l, "--dport"); !ok || dp != "53" {
			continue // чужой dport (в т.ч. 530/5300 — граница токена)
		}
		if tp, ok := iptablesOptionValue(l, "--to-ports"); !ok || !portSet[tp] {
			continue // чужой редирект (другой порт назначения)
		}
		specs = append(specs, strings.TrimSpace(strings.TrimPrefix(l, "-A OUTPUT ")))
	}
	return specs
}

// iptablesOptionValue — значение опции iptables-spec: поле СРАЗУ ПОСЛЕ
// опции (точный токен, не подстрока — каскад волна-2 P2).
func iptablesOptionValue(spec, opt string) (string, bool) {
	f := strings.Fields(spec)
	for i, w := range f {
		if w == opt && i+1 < len(f) {
			return f[i+1], true
		}
	}
	return "", false
}

// shellSingleQuote — sh-одинарные кавычки с экранированием (каскад волна-2
// P3: spec из `iptables -S` интерполировался в скрипт без кавычек —
// спецсимволы spec интерпретировались бы shell'ом). Для МНОГОСЛОВНОГО spec
// используй shellQuoteFields — одиночная пара кавычек на весь spec есть
// P1-регрессия волны 3 (один argv, xtables отвергает).
func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// shellQuoteFields — каждое слово строки отдельным одинарно-кавыченным
// argv-токеном (каскад волна-3 P1): `'-p' 'udp' '--dport' '53' …` — shell
// передаёт xtables ровно слова spec, слитого аргумента нет. Инвариант
// волна-2 P3 сохранён: спецсимволы каждого токена не интерпретируются.
func shellQuoteFields(s string) string {
	toks := strings.Fields(s)
	q := make([]string, len(toks))
	for i, t := range toks {
		q[i] = shellSingleQuote(t)
	}
	return strings.Join(q, " ")
}

// purgeStepOk — шаг с маркером успеха удалён ТОЛЬКО при доказанном маркере в
// выводе (каскад волна-2 P3: success-строка печаталась безусловно после
// step — провальный прогон с частичным выводом выглядел успехом).
func purgeStepOk(out, successMarker string) bool {
	return strings.Contains(policy.StripANSI(out), successMarker)
}

// purgeChanStopScript — стоп инстанса :2222 (ревизия): init stop + kill по
// СВОЕМУ pidfile с проверкой cmdline + assert не-слушания. Владельческие
// :22/:222 не трогаются. Проверка cmdline (каскад P3-20): stale pidfile +
// PID-reuse — под чужой pid мог попасть процесс владельца; kill только
// если ps показывает sshd с kgate-конфигом.
func purgeChanStopScript() string {
	return `echo "` + purgePhaseMarker + `chan"
[ -f /opt/etc/init.d/S45sshd-kgate ] && /opt/etc/init.d/S45sshd-kgate stop 2>/dev/null || true
if [ -f /opt/var/run/sshd_kgate.pid ]; then
  KP=$(cat /opt/var/run/sshd_kgate.pid 2>/dev/null)
  case "$KP" in *[!0-9]*) KP="";; esac
  if [ -n "$KP" ] && kill -0 "$KP" 2>/dev/null && ps w | grep -E "^ *$KP " | grep -q "sshd_config_kgate"; then
    kill "$KP" 2>/dev/null || true
  fi
  rm -f /opt/var/run/sshd_kgate.pid
fi
sleep 1
# netstat-гвард (каскад волна-2 P3): отсутствие netstat = «не слушает»
# недоказуемо — громкий отказ (fail-closed, как ps в критерии openssh)
if ! command -v netstat >/dev/null 2>&1; then echo "chan:ERR-no-netstat"; exit 1; fi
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

// purgeAccountScript — удаление учётки: строки kgate из passwd/group
// (с md5-инвариантом «ушла ровно kgate-строка», wc-дельта-чеком в ОБОИХ
// ветках), home и spool. Чужие строки неприкосновенны (байт-инвариант —
// скриптовый fail-loud). Замена АТОМАРНА — mv поверх файла (каскад P2-12:
// `cat > file` = truncate-окно, обрыв посреди записи = пустой/битый passwd
// = lockout). Транзитный *.purge чистится на ВСЕХ выходах (group-ветка
// раньше оставляла).
func purgeAccountScript() string {
	return `echo "` + purgePhaseMarker + `account"
p=/opt/etc/passwd
g=/opt/etc/group
removed=0
if grep -q "^kgate:" "$p" 2>/dev/null; then
  pre=$(grep -v "^kgate:" "$p" | md5sum | cut -d' ' -f1)
  n1=$(wc -l < "$p")
  grep -v "^kgate:" "$p" > "$p.purge" || { echo "acct:ERR-filter"; rm -f "$p.purge"; exit 1; }
  n2=$(wc -l < "$p.purge")
  d=$((n1 - n2))
  [ "$d" -le 1 ] || { echo "acct:ERR-multiline (d=$d)"; rm -f "$p.purge"; exit 1; }
  chmod 0644 "$p.purge" 2>/dev/null || true
  mv -f "$p.purge" "$p" || { echo "acct:ERR-mv"; rm -f "$p.purge"; exit 1; }
  post=$(md5sum < "$p" | cut -d' ' -f1)
  [ "$pre" = "$post" ] || { echo "acct:ERR-INVARIANT (чужие строки изменились!)"; exit 1; }
  echo "acct:passwd-removed ($d строк)"
  removed=1
else
  echo "acct:passwd-clean"
fi
if grep -q "^kgate:" "$g" 2>/dev/null; then
  pre=$(grep -v "^kgate:" "$g" | md5sum | cut -d' ' -f1)
  n1=$(wc -l < "$g")
  grep -v "^kgate:" "$g" > "$g.purge" || { echo "acct:ERR-filter-group"; rm -f "$g.purge"; exit 1; }
  n2=$(wc -l < "$g.purge")
  d=$((n1 - n2))
  [ "$d" -le 1 ] || { echo "acct:ERR-multiline-group (d=$d)"; rm -f "$g.purge"; exit 1; }
  chmod 0644 "$g.purge" 2>/dev/null || true
  mv -f "$g.purge" "$g" || { echo "acct:ERR-mv-group"; rm -f "$g.purge"; exit 1; }
  post=$(md5sum < "$g" | cut -d' ' -f1)
  [ "$pre" = "$post" ] || { echo "acct:ERR-INVARIANT-GROUP"; exit 1; }
  echo "acct:group-removed"
  removed=1
else
  echo "acct:group-clean"
fi
rm -rf /opt/home/kgate /opt/var/spool/kgate
rm -f "$p.purge" "$g.purge" 2>/dev/null || true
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
rm -f  /opt/var/run/kgate-singbox.pid /opt/var/run/kgate-xray.pid /opt/var/run/singbox.pid /opt/var/run/sshd_kgate.pid /opt/var/run/kgate.pid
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
			// ISP уже покрыт фиксированным legacy on-link вербом ниже —
			// второй тот же верб давал в поле «No such route … via ISP.» ×2
			if tok == "ISP" {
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

// routeIfaceFamilies — семейства имён интерфейсов в колонке Interface поля
// `show ip route`: ровно набор DEFIF-скана (examples/ndm-commands.sh:69-72)
// плюс dev-форма пина без next-hop (tun — ndm-commands.sh:79-82). Цифровой
// хвост опционален (кроме eth*, где DEFIF-скан требует цифры).
var routeIfaceFamilies = []string{"ppp", "pppoE", "PPPoE", "t2s", "tun", "wg", "eth", "Eth", "usb", "Usb", "wan", "Wan"}

// isRouteTargetToken — токен строки маршрута, годный в no-форму: IPv4-шлюз
// (To4-гейт, F8 каскад-Е — v6-литерал не цель v4-верба), имя интерфейса
// семейства DEFIF-скана (eth*/Eth* — с цифрой) либо exact ISP/Proxy0. Барьер
// прежний: в верб проходят только валидированные литералы/имена. Поле 28.12
// (purge на живом Netcraze): свободный приём любых [A-Za-z0-9] тащил в
// `no ip route <ip> <tok>` колонки F и Metric табличного рендера —
// Command::Base error[7405600] на метрике/плейсхолдере даже при чистом
// финале (класс тот же, что no-форма на несуществующей политике). 0.0.0.0 —
// плейсхолдер колонки Gateway у on-link строк, не next-hop.
func isRouteTargetToken(tok string) bool {
	if tok == "" {
		return false
	}
	if ip := net.ParseIP(tok); ip != nil {
		return ip.To4() != nil && tok != "0.0.0.0" // F8: IPv6 — не цель v4-верба
	}
	if tok == "ISP" || tok == "Proxy0" {
		return true
	}
	for _, fam := range routeIfaceFamilies {
		// F8: eth*/Eth* — DEFIF-скан требует цифру (examples/ndm-commands.sh:72).
		if rest, ok := strings.CutPrefix(tok, fam); ok && onlyDigits(rest) &&
			(rest != "" || fam != "eth" && fam != "Eth") {
			return true
		}
	}
	return false
}

func onlyDigits(s string) bool {
	for _, ch := range s {
		if ch < '0' || ch > '9' {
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

// existingKgatePolicyNames — имена политик, ФАКТИЧЕСКИ присутствующие в
// снятом running-config: top-level строки `ip policy <NAME> ...` (односторочная
// форма с продолжением и блочная голова — тот же detection по полям, что
// kgatePolicyBlockHead, но без ограничения доктриной: владельческие имена
// извлекаются для честного множества, вербы по ним не эмитятся). Пустой
// (не nil) результат = «прочитано, ни одной политики»; nil для пустого входа
// не отличается намеренно — вызывающий решает по st.rcBefore.
func existingKgatePolicyNames(rc string) map[string]bool {
	names := map[string]bool{}
	for _, raw := range strings.Split(rc, "\n") {
		// F-9 (каскад-Е C4): общий вход классификаторов присутствия —
		// rcTopLevelFields (deploy.go). Дельта к прежней локальной копии:
		// '!' комментарийные строки рендера пропускаются (`! ip policy X`
		// — не живой объект; извлечение имени из комментария эмитило бы
		// верб в никуда).
		f, ok := rcTopLevelFields(raw)
		if !ok {
			continue
		}
		if len(f) >= 3 && f[0] == "ip" && f[1] == "policy" {
			names[f[2]] = true
		}
	}
	return names
}

// purgeNdmObjectsScript — политики (после снятия привязок) + Proxy0.
// Вербы — общий помощник kgatePolicyRevertVerbs с destroy-стадией (E4-F2,
// канон «близнецов чиним ОБА»; bad1b0a оставлял destroy с unconditional-пятью).
// Привязки D∪B рендерит policiesUnbindScript (Вызывающий препровождает
// baseline ДО удаления /opt/etc/kgate).
// Поле 28.12: `no ip policy <NAME>` на отсутствующем объекте — не тихая
// идемпотентная проверка, а Command::Base error[7405602]: argument parse
// error (ndm резолвит имя в токен существующего объекта — тот же класс, что
// «no such command: U» у колоночного шума пинов): на чистом policy-v2
// роутере три уже мигрированных legacy-имени давали по красной строке на
// КАЖДЫЙ прогон. Вербы — data-driven по именам из снятого running-config
// (existing; доктрина имён не позволяет владельцу держать эти имена, а
// одноимённая владельческая политика по-прежнему не поддерживается); nil =
// running-config не читался — полный доктринальный набор: лучше шум, чем
// недоудаление. Идемпотность второго прогона: после save политик нет →
// existing пусто → policy-вербов нет вообще.
// F-9 (design, каскад-Е C4): Proxy0-верб — тот же общий помощник destroy
// (proxy0RevertVerb), а не локальная копия: эмитится только при присутствии
// или недоказуемости выборки И НЕ заглушает stderr (прежний unconditional
// `2>/dev/null` прятал реальный отказ сноса; паритет близнецов — канон
// «близнецов чиним ОБА»). rcOK/rc — валидность и текст снятого ДО ревербов
// running-config (тот же sample, что питает existing).
func purgeNdmObjectsScript(existing map[string]bool, rcOK bool, rc string) string {
	var b strings.Builder
	b.WriteString("echo " + purgePhaseMarkerQuote("ndm-objects") + "\n")
	b.WriteString(kgatePolicyRevertVerbs(existing))
	b.WriteString(proxy0RevertVerb(rcOK, rc))
	b.WriteString("echo \"ndm objects reverted\"\n")
	return b.String()
}

// kgatePolicyRevertVerbs — доктринальные policy-revert-вербы, ОБЩИЙ помощник
// purge (purgeNdmObjectsScript) и destroy (деплой-близнец, E4-F2 28.12):
// existing != nil → вербы только по фактическим объектам running-config
// (no-форма на отсутствующем имени = «argument parse error»[7405602] при
// лживом rc=0 ndmc — поле 28.12); existing == nil (running-config не
// прочитан/невалиден) → полный доктринальный набор: лучше шум, чем
// недоудаление (открытый архком-выбор E2). Порядок — kgatePolicyNameOrder.
func kgatePolicyRevertVerbs(existing map[string]bool) string {
	var b strings.Builder
	for _, n := range kgatePolicyNameOrder {
		if existing != nil && !existing[n] {
			continue
		}
		fmt.Fprintf(&b, "ndmc -c \"no ip policy %s\" 2>/dev/null\n", n)
	}
	return b.String()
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
	scan := &dnsProxyUpstreamScan{} // D7 F4: обе формы dns-proxy (см. ndmLeftoverCount)
	for _, raw := range strings.Split(rc, "\n") {
		dnsRest, dnsMember := scan.next(raw)
		l := strings.TrimSpace(raw)
		if l == "" {
			continue
		}
		// политики kgate — свернутый критерий ndmLeftoverCount (волна-3 P3:
		// «policy VPN» покрывает VPN/VPN-TV/VPN-Laptops-Phones, см. комментарий там)
		if strings.Contains(l, "Proxy0") ||
			strings.Contains(l, "policy VPN") || strings.Contains(l, "policy NO-VPN") ||
			strings.Contains(l, "DIRECT-NOVPN") {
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
			// running-config renders `ip name-server ...` top-level;
			// критерий — ОБЩИЙ matchedUpstream со шорткатом (волна-3 P3:
			// дрейф HasPrefix/Contains двух счётчиков убит)
			if srv, ok := matchedUpstream(nsLine, st); ok {
				c.nsLeft[srv] = l
			}
		} else if strings.HasPrefix(l, "name-server ") {
			if srv, ok := matchedUpstream(strings.TrimPrefix(l, "name-server "), st); ok {
				c.nsLeft[srv] = l
			}
		}
		// dns-proxy tls/https upstream (dot/doh-апстримы) — та же честность
		// остатков, что у udp-формы `ip name-server` (атрибуция P2-7
		// симметрична). D7 F4: ОБЕ формы рендера — плоская и блочная секция
		// 5.01.C (payload со сканера, тем же критерием matchedUpstream).
		if dnsMember {
			if srv, ok := matchedUpstream(dnsRest, st); ok {
				c.nsLeft[srv] = l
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

// kgatePolicyNameOrder — доктринальный список имён политик kgate в порядке
// снятия (v2 VPN/NO-VPN + legacy v1 VPN-TV/VPN-Laptops-Phones/DIRECT-NOVPN;
// deploy.go:206, ndm-commands.sh:125-136,173-174). Единый источник для
// множества ниже и для вербов purgeNdmObjectsScript (стабильный порядок
// скрипта — пин тестов/registry-паритета).
var kgatePolicyNameOrder = []string{"VPN", "NO-VPN", "VPN-TV", "VPN-Laptops-Phones", "DIRECT-NOVPN"}

// kgatePolicyNames — множество тех же имён. По ДОПУЩЕНИЮ плана purge эти
// имена принадлежат kgate безусловно (одноимённая владельческая политика не
// поддерживается — переименуй ДО purge) — поэтому тело блока такой политики
// атрибутируется kgate. ВЕРБЫ снятия — data-driven по объектам из снятого
// running-config (purgeNdmObjectsScript; поле 28.12: no-форма на несущест-
// вующем имени = argument parse error[7405602]). ТОЧНОЕ сравнение поля —
// без prefix-дрейфа (урок волны-3 P3: «policy VPN» в Contains-критериях
// остатков — отдельная свёртка, здесь она не нужна).
var kgatePolicyNames = buildKgatePolicyNames()

func buildKgatePolicyNames() map[string]bool {
	m := make(map[string]bool, len(kgatePolicyNameOrder))
	for _, n := range kgatePolicyNameOrder {
		m[n] = true
	}
	return m
}

// kgatePolicyBlockHead — top-level заголовок БЛОЧНОЙ формы политики kgate в
// полевом рендере running-config (`ip policy VPN` + отступное тело
// description/permit + `!`, golden internal/policy/testdata/
// running-config-large.golden:549-557). Однострочная форма
// `ip policy VPN description "..."` — тоже заголовок блока; её отступного
// тела рендер не несёт.
func kgatePolicyBlockHead(t string) bool {
	f := strings.Fields(t)
	return len(f) >= 3 && f[0] == "ip" && f[1] == "policy" && kgatePolicyNames[f[2]]
}

// dnsProxyFlatUpstream — ПЛОСКИЙ класс dns-proxy upstream-записи
// («dns-proxy <tls|https> upstream <payload…>», старые прошивки/фикстуры):
// единственный источник распознавания для обеих ветвей — сканера
// dnsProxyUpstreamScan и безсекционного фолбэка isKgateRCLine.
// Карточка-урок 48c03179 (близнецы flat-префиксов) закрыта СНАЧАЛА
// доводом D7 F4 (коммит 0f56dae: недо-счёт остатков на блочном рендере
// 5.01.C устранён сканером dnsProxyUpstreamScan; общий вход —
// dnsfixture.Mixed, паритет-пины в dnsupstreams_ndm51c_test.go), а нога
// E4-F3 (KN-1810, 28.12) сняла ПОСЛЕДНИЙ дрейф — третью копию inline
// HasPrefix в фолбэке (расходилась со сканером на табулированной форме;
// пин — purge_flat_prefix_test.go). Класс = Fields, не посимвольный
// префикс: та же нормализация пробелов/табуляции, что у сканера.
func dnsProxyFlatUpstream(f []string) (rest string, ok bool) {
	if len(f) >= 4 && f[0] == "dns-proxy" && (f[1] == "tls" || f[1] == "https") && f[2] == "upstream" {
		return strings.Join(f[3:], " "), true
	}
	return "", false
}

// dnsProxyUpstreamScan — D7 F4: строк-за-строком состояние секции dns-proxy
// для purge-сканеров. ndm 5.01.C (KN-1810) рендерит dns-proxy-апстримы
// БЛОЧНОЙ секцией (top-level заголовок `dns-proxy`, индентированные члены
// `tls/https upstream …`, закрытие `!` или следующей top-level строкой) —
// прежний плоский HasPrefix `dns-proxy tls upstream ` их не видел: ложный
// green чистоты, промах HasWork-шортката, ложная атрибуция диффа.
// Дисциплина close-строки — зеркало парсеров-близнецов parseDNSUpstreamIDs
// (daemon/dnshealth.go) и parseUpstreamIDs (dnsupstreams.go): bare-паттерны
// значатся ТОЛЬКО внутри открытой секции dns-proxy; плоская форма
// (`dns-proxy <proto> upstream …`, старые прошивки/фикстуры) матчится на
// любой строке, как прежде. Возврат payload — токены после `upstream` в обе
// стороны от члена; атрибуция целым токеном сервера — ответственность
// вызывающего (upstreamAttr/matchedUpstream, без дрейфа критериев).
//
// БЛИЗНЕЦЫ НА ТРОИХ (канон «близнецы в одном коммите», расширен D7 F4):
// purge-сканеры (этот хелпер) ↔ deploy.parseUpstreamIDs ↔
// daemon.parseDNSUpstreamIDs. Любая новая форма рендера dns-поверхности —
// правится в ТРОИХ в одном коммите. Канон поля (фикс-волна 4A, QA P2):
// ОДИН общий вход internal/dnsfixture.Mixed с задокументированными
// ожиданиями тройки (WantIDs/WantLeftovers/…; sha-пин входа в
// dnsupstreams_ndm51c_test.go) — прежние «верbatim-дубли» в трёх
// тестовых файлах УЖЕ разъехались текстом, что и закрыто переездом.
type dnsProxyUpstreamScan struct{ inDNSProxy bool }

func (s *dnsProxyUpstreamScan) next(raw string) (payload string, member bool) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", false
	}
	if t == "!" {
		s.inDNSProxy = false // явное закрытие ndm-секции
		return "", false
	}
	f := strings.Fields(t)
	indented := strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")
	if !indented {
		// top-level строка перекрывает контекст секции; одиночный заголовок
		// `dns-proxy` — вход в блочную секцию (5.01.C)
		s.inDNSProxy = t == "dns-proxy"
		if s.inDNSProxy {
			return "", false
		}
	}
	if rest, ok := dnsProxyFlatUpstream(f); ok {
		return rest, true
	}
	if indented && s.inDNSProxy && len(f) >= 3 && (f[0] == "tls" || f[0] == "https") && f[1] == "upstream" {
		return strings.Join(f[2:], " "), true
	}
	return "", false
}

// dnsProxyKgateHeads — индексы top-level заголовков `dns-proxy`, в чьей
// секции есть ≥1 kgate-атрибутируемый член (сервер из декларации): такая
// секция создана kgate (dns-proxy-секция появляется от первого tls/https-
// верба), поэтому при коллапсе блока целиком (все члены сняты — ndm
// закрывает опустевшую секцию) заголовок и тело уходят КАК kgate-блок.
// Без этого легитимный purge красил заголовок/владельческие служебные строки
// «ВЛАДЕЛЬЧЕСКОЕ ИСЧЕЗЛО» → skip-save по чистому диффу (урок D2 о телах
// политик). Секции без kgate-членов (чистый владелец) в множество НЕ
// попадают — их снос остаётся нарушением do-not-touch.
func dnsProxyKgateHeads(before string, st *purgeState) map[int]bool {
	heads := map[int]bool{}
	s := &dnsProxyUpstreamScan{}
	headIdx := -1
	for i, raw := range strings.Split(before, "\n") {
		t := strings.TrimSpace(raw)
		indented := strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t")
		if !indented && t == "dns-proxy" {
			headIdx = i // новая секция: хвосты прежней закрыты top-level-строкой, guard ниже
		}
		payload, member := s.next(raw)
		if member && headIdx >= 0 && s.inDNSProxy && upstreamAttr(payload, st) {
			heads[headIdx] = true
		}
	}
	return heads
}

// rcStructuralMeta — структурная строка рендера `show running-config`
// (префикс «! $»): штамп схемы «! $$0 <вер> [config]», секционные заголовки
// и транзиентные «! $$$ Last change: …» / «! $$$ Md5 checksum: …» — последние
// меняются при ЛЮБОМ изменении конфига (поле 28.12: именно они красили
// «ВЛАДЕЛЬЧЕСКОЕ ИСЧЕЗЛО» на каждом реальном прогоне, D2/D7-семейный
// false-positive). Владеть таким объектом владелец не может — ndm
// генерирует шапку сам.
func rcStructuralMeta(l string) bool {
	return strings.HasPrefix(strings.TrimSpace(l), "! $")
}

// attributeRemovedLines — ВСЕ строки running-config, исчезнувшие после purge,
// обязаны быть kgate-атрибутуемыми. Возвращает список НЕатрибутуемых
// (владельческих) удалённых строк — непустой = нарушение do-not-touch.
// Из диффа исключены структурные строки рендера: закрытка «!» и шапка
// «! $…» (rcStructuralMeta) — объектные строки атрибутируются как прежде.
// Атрибуция: kgate-паттерны (политики kgate, ip host множества, name-server
// декларации/моста, маршруты множества) + целостные kgate-блоки (top-level
// заголовок и отступ-тело исчезают вместе при `no interface Proxy0` /
// `no ip policy <kgate-имя>`; с D7 F4 — и kgate-секции dns-proxy блочного
// рендера 5.01.C). Поле 27.12 (D2): тело кгейт-политики
// (description/permit полевого рендера) без блок-трекинга красилось ложным
// «ВЛАДЕЛЬЧЕСКОЕ ИСЧЕЗЛО» (10 исчезновений = метаданные+описания снятых
// политик) → skip-save по чистому на деле диффу.
func attributeRemovedLines(before, after string, st *purgeState) []string {
	bad := []string{}
	afterSet := map[string]bool{}
	for _, l := range strings.Split(after, "\n") {
		afterSet[strings.TrimRight(l, "\r")] = true
	}
	scan := &dnsProxyUpstreamScan{}
	kgateDNSHeads := dnsProxyKgateHeads(before, st)
	inRemovedKgateBlock := false
	for i, raw := range strings.Split(before, "\n") {
		dnsRest, _ := scan.next(raw)
		l := strings.TrimRight(raw, "\r")
		if l == "" {
			continue
		}
		if strings.TrimSpace(l) == "!" {
			// структурная закрытка ndm-секции: текстуально неатрибуцируема
			// (одинакова у всех секций). Движение блоков ловится заголовком
			// и телом; одиночный «исчез !» — всегда следствие правки чужого
			// блока, а не отдельное нарушение (иначе коллапс последней
			// секции красил бы cry-wolf). Трекинг блока закрывает, как и
			// прежде (топ-level строка).
			inRemovedKgateBlock = false
			continue
		}
		if rcStructuralMeta(l) {
			// поле 28.12 (тот же класс, что D2 тела политик и D7 F4 шапки
			// dns-proxy): на КАЖДОМ реальном прогоне do-not-touch красил
			// шапку рендера `show running-config` — «! $$$ Last change: …» и
			// «! $$$ Md5 checksum: …» меняются при ЛЮБОМ изменении конфига,
			// т.е. «старое значение строки исчезло» ложно равно владельческой
			// потере → diffClean=false → skip-save навсегда → dangling-
			// объекты на ребуте. Структурные строки рендера (префикс «! $»:
			// штамп схемы «! $$0 …», секционные заголовки «! $$$ …») не
			// могут нести владельческий объект — исчезновение атрибутируют
			// объектные строки; трекер блока закрывают, как любая top-level
			// граница секции.
			if !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t") {
				inRemovedKgateBlock = false
			}
			continue
		}
		removed := !afterSet[l]
		indented := strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t")
		t := strings.TrimSpace(l)
		if !indented {
			// top-level строка: kgate-блок (Proxy0, доктринальная политика
			// или kgate-секция dns-proxy) начинается/заканчивается здесь.
			// F-9 (каскад-Е C4): КАНДИДАТ на общий rcHasNdmObject — здесь
			// нужен per-line block-tracking и trimmed-форма (head `interface
			// Proxy0Extra` матчится префиксом; на живых рендерах такого
			// имени нет, но кандидат помечен, чтобы следующий снос шёл в
			// примитив, а не в четвёртую копию критерия).
			if strings.HasPrefix(t, "interface Proxy0") || kgatePolicyBlockHead(t) || kgateDNSHeads[i] {
				inRemovedKgateBlock = removed // блок уходит целиком
			} else {
				inRemovedKgateBlock = false
			}
			if removed && !isKgateRCLine(t, st, dnsRest) && !kgateDNSHeads[i] {
				bad = append(bad, l)
			}
			continue
		}
		// отступ-строка: атрибууемая внутри УДАЛЁННОГО kgate-блока (Proxy0
		// или тела политики kgate), иначе — только по явным kgate-паттернам
		if removed && !inRemovedKgateBlock && !isKgateRCLine(t, st, dnsRest) {
			bad = append(bad, l)
		}
	}
	return bad
}

// isKgateRCLine — строка running-config атрибутуемая kgate (по инвентарю).
// hotspot-привязки и dns-proxy-апстримы — по data-driven множествам
// (каскад P2-7: корректное снятие привязки `no ip hotspot …` красилось
// ложным «владельческое исчезло», т.к. атрибуция знала только политики/пины).
// dnsRest — payload члена dns-proxy от dnsProxyUpstreamScan (D7 F4): непустой
// = строка уже классифицирована как upstream-запись (плоская ИЛИ блочная
// форма 5.01.C); пустой = классификации нет — для прямых вызовов без
// контекста секции остаётся плоский класс через ОБЩИЙ классификатор
// dnsProxyFlatUpstream (E4-F3: прежняя третья копия inline-префиксов
// HasPrefix удалена, форма нормализуется как в сканере).
func isKgateRCLine(t string, st *purgeState, dnsRest string) bool {
	if strings.Contains(t, "Proxy0") ||
		strings.Contains(t, "policy VPN") || strings.Contains(t, "policy NO-VPN") ||
		strings.Contains(t, "DIRECT-NOVPN") { // политики kgate: VPN/VPN-TV/VPN-Laptops-Phones под «policy VPN» (волна-3 P3)
		return true
	}
	// hotspot-привязки: `ip hotspot policy <seg>` / `ip hotspot host <mac> policy <seg>`
	// — сегмент/MAC из декларации ∪ baseline (ровно множество policiesUnbindScript)
	if strings.HasPrefix(t, "ip hotspot policy ") {
		f := strings.Fields(t)
		if len(f) >= 4 {
			return st.hotspotSegs[f[3]]
		}
		return false
	}
	if strings.HasPrefix(t, "ip hotspot host ") && strings.Contains(t, " policy ") {
		f := strings.Fields(t)
		if len(f) >= 5 {
			return st.hotspotMACs[strings.ToLower(f[3])]
		}
		return false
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
		return upstreamAttr(nsLine, st)
	}
	if strings.HasPrefix(t, "name-server ") {
		if strings.Contains(t, ":5354") {
			return true
		}
		// тот же общий токен-критерий, что у шортката/cleanliness (волна-3
		// P3: своя Contains-копия дрейфовала — 8.8.8.80 матчило под 8.8.8.8)
		return upstreamAttr(strings.TrimPrefix(t, "name-server "), st)
	}
	// dns-proxy tls/https upstream (dot/doh-апстримы) — по декларации.
	// D7 F4: payload от сканера (обе формы рендера, включая блочных членов
	// 5.01.C) — первичен; для прямых вызовов без контекста секции остаётся
	// старый плоский префикс.
	if dnsRest != "" {
		return upstreamAttr(dnsRest, st)
	}
	if rest, ok := dnsProxyFlatUpstream(strings.Fields(t)); ok {
		return upstreamAttr(rest, st)
	}
	if strings.HasPrefix(t, "ip route ") {
		f := strings.Fields(t)
		if len(f) >= 3 {
			// f[2] — префикс назначения; «Proxy0» стоит на позиции шлюза (f[3])
			// и атрибутируется Contains-проверкой выше (st-by-proxy маршрут
			// содержит Proxy0 целиком); ветка f[2]=="Proxy0" была недостижима
			ip := strings.TrimSuffix(f[2], "/32")
			if st.kgateIPs[ip] {
				return true
			}
		}
		return false
	}
	return false
}

// upstreamAttr — строка апстрима атрибутуемая декларацией: udp-форма
// `ip name-server 77.88.8.8 …`, интерфейс-форма `name-server <server>` и
// tls/https-форма `dns-proxy <proto> upstream …` атрибутируются ОДНИМ
// критерием — server присутствует в строке ЦЕЛЫМ токеном (matchedUpstream;
// каскад волна-3 P3: счётчик шортката матчил HasPrefix, cleanliness —
// Contains — дрейф-дубликаты одного критерия в двух счётчиках).
func upstreamAttr(line string, st *purgeState) bool {
	_, ok := matchedUpstream(line, st)
	return ok
}

// matchedUpstream — server декларации, чей ЦЕЛЫЙ whitespace-токен присутствует
// в строке апстрима: точное совпадение поля закрывает и класс P3-безопасности
// волны 3 (декларирован 8.8.8.8, владельческий 8.8.8.80 — HasPrefix
// атрибутировал его консервативно: ложный остаток в шорткате, опаснее —
// ложная атрибуция kgate в isKgateRCLine при диффе do-not-touch). Мост-форма
// `host:5354` атрибутируется веткой :5354, не здесь.
func matchedUpstream(line string, st *purgeState) (string, bool) {
	for _, up := range st.upstreams {
		if up.Server == "" {
			continue
		}
		for _, f := range strings.Fields(line) {
			if f == up.Server {
				return up.Server, true
			}
		}
	}
	return "", false
}

// ---- orchestration ----

// Purge — ПОЛНЫЙ прогон (после подтверждения). dry-run не вызывает Purge
// (конвенция deploy: dry не связывается с роутером); прямые вызовы с dry —
// громкий отказ. Шаги репортятся консольной механикой step/ndmStep.
//
// Порядок и аварийная политика (P1 ADR-0005: тар и снапшот — первыми,
// abort до разрушений): провал ndm-фазы НЕ прерывает фазы 5–8 (канал/
// учётка/файлы/свип доводятся до конца — итог красится failures, владелец
// видит полный список хвостов); прерывают прогон только фазы, после
// которых продолжение опаснее остановки (бэкап не создан — ДО стопа стека,
// стек полумёртв, kernel не снят, канал :2222 жив).
func (r *Runner) Purge() error {
	if r.dry {
		return errors.New("purge: dry-run не исполняется (конвенция deploy: dry не связывается с роутером); план — kgate purge --dry-run")
	}
	// волна 3B security P3-2: purge САМОГЕЙТИТСЯ по штампу окна reinstall
	// сразу после dry-guard — раньше гейт жил только на call-site (main.go),
	// и прямой вызов Purge() в обход CLI сносил файлы под живым окном
	// (паритет с Runner.Reinstall, reinstall.go). Дешёвые CLI-гейты
	// (идемпотентная проба, confirm) остаются снаружи, до транспорта.
	// волна 3B design P3-4: транспортная ошибка пробы = отказ (fail-closed,
	// см. purgeWindowRefusal).
	if err := r.purgeWindowRefusal(); err != nil {
		return err
	}
	// W9 security P3-5: второй самогейт — живой штамп деплоя (deploy.epoch)
	// отказывает purge ДО фаз (purge↔deploy, зеркало гейта reinstall;
	// fail-closed-политика и обоснование против «purge после успешного
	// deploy» — в purgeDeployEpochRefusal, reinstall.go).
	if err := r.purgeDeployEpochRefusal(); err != nil {
		return err
	}
	// --- фаза 0a: платформа (OpenWrt → честный отказ; прецедент destroy
	// deploy.go:1236-1247 — rm /opt/* на OpenWrt идёт мимо симлинков) ---
	out := r.step("детект платформы (OpenWrt → честный отказ)", `[ -f /etc/openwrt_release ] && echo openwrt || echo non-openwrt`)
	if !platformDetectKnown(out) {
		r.failures++
		return fmt.Errorf("purge: не удалось определить платформу роутера: %q — purge отменён (пустой/непарсируемый вывод = сбой транспорта; продолжение вслепую опасно)", strings.TrimSpace(out))
	}
	if platformIsOpenWrt(out) {
		r.failures++
		return fmt.Errorf("purge на OpenWrt НЕ поддержан (purge описан под Keenetic/Entware — инвентарь, ndm-ревербы и учётка Entware). Удали вручную — см. docs/admin/uninstall.md")
	}

	// --- фаза 0b: lease (каскад P2-18: два параллельных purge = две пары рук
	// на одном passwd). Stale-лок (pid мёртв) — takeover; известное ограничение:
	// PID-reuse = отказ (безопасное направление, прогон повторяется вручную).
	lockOut, lerr := r.ssh.run(purgeLeaseAcquireScript())
	if lerr != nil || !strings.Contains(lockOut, "LOCK:ACQUIRED") {
		r.failures++
		fmt.Printf("  %s purge не начат: %s (%v) — на роутере уже идёт purge или lock невалиден\n", r.mark(false), stripRouterControl(strings.TrimSpace(lockOut)), lerr)
		return fmt.Errorf("purge: параллельный прогон (lease не захвачен)")
	}
	defer func() {
		if _, err := r.ssh.run(purgeLeaseReleaseScript()); err != nil {
			r.failures++
			fmt.Printf("  %s release lease не удался (%v) — /opt/var/run/kgate-purge.lock остался; следующий прогон сделает takeover по мёртвому pid\n", r.warnMark(), err)
		}
	}()

	// --- фаза 0c: состояние + NVRAM-снапшот (ДО любых мутаций; снапшот —
	// каскад P2-16: обрыв середины ndm-фазы раньше оставлял ndm снятым, а
	// «что стояло до» — только в RAM) ---
	st, serr := r.collectPurgeState()
	if serr != nil {
		r.failures++
		fmt.Printf("  %s инвентарное чтение состояния не удалось (%v) — purge прерван (снимать ndm на неизвестных данных запрещено)\n", r.mark(false), serr)
		return fmt.Errorf("purge: состояние не собрано: %w", serr)
	}
	r.persistPurgeSnapshot(st)
	redirectPorts := st.redirectPorts

	// --- фаза 1: бэкап-тар (P1 ADR-0005: ПЕРВАЯ мутация — до стопа стека,
	// ndm-ревербов и любых удалений; провал = честный ABORT, туннель и стек
	// ещё живы, роутер не тронут) ---
	fmt.Println("→ purge: бэкап (до стопа и удалений)")
	bkOut, bkErr := r.ssh.run(sharedBackupScript())
	bkLine := ""
	for _, l := range strings.Split(bkOut, "\n") {
		if strings.HasPrefix(l, "PURGE_BACKUP=") {
			// P2-1 (колесо-5): санитайзер на присваивании — bkLine едет не
			// только в эх шага (ниже), но и в итоговый отчёт «БЭКАП:»
			// (purgeSweep→backupLine), где отдельного сайтового хука нет.
			bkLine = stripRouterControl(strings.TrimSpace(l))
		}
	}
	if bkErr != nil || strings.Contains(bkOut, "PURGE_BACKUP=FAILED") || strings.Contains(bkOut, "PURGE_BACKUP=EMPTY") || strings.Contains(bkOut, "PURGE_BACKUP=INTEGRITY") {
		r.failures++
		fmt.Printf("  %s бэкап не создан (%v): %s — purge ОТМЕНЕН до стопа стека и ndm-ревербов (fail-loud: без бэкапа разрушения не начинаются; P1: abort на этой позиции безопасен — ничего ещё не снесено)\n", r.mark(false), bkErr, stripRouterControl(strings.TrimSpace(bkOut)))
		return fmt.Errorf("purge: бэкап не создан")
	}
	if bkLine == "PURGE_BACKUP=NONE (нечего бэкапить)" {
		fmt.Printf("  %s бэкап: удалять нечего (роутер уже чист по файлам)\n", r.mark(true))
	} else {
		fmt.Printf("  %s %s\n", r.mark(true), bkLine)
		// P4 инвентарная строка: операция знает о существующих тарах —
		// retention (create-then-trim, волна-2: снос старших только ПОСЛЕ
		// успешного digest+state нового; квота 2 + lifetime 30д) честно
		// отчитается сносом
		if ret := parseBackupRetentionLine(bkOut); ret != "" {
			fmt.Printf("  %s инвентарь тара: %s — персистентный каталог %s (переживает ребут; lifetime 30 дней, квота «новый + новейший предыдущий»; снос старых — здесь)\n", r.mark(true), stripRouterControl(ret), backupPersistentDir)
		}
	}

	// --- фаза 2: стоп стека (verified dead) ---
	fmt.Println("→ purge: стоп стека")
	if out, err := r.ssh.run(purgeStopStackScript()); err != nil || !strings.Contains(out, "stack stopped (verified dead)") {
		r.failures++
		fmt.Printf("  %s стоп стека не подтвердил смерть процессов (%v) — purge прерван (fail-loud: полумёртвый стек под purge недопустим)\n", r.mark(false), err)
		return fmt.Errorf("purge: стоп стека не подтверждён")
	}
	fmt.Printf("  %s стек остановлен (verified dead)\n", r.mark(true))

	// --- фаза 3: kernel-остатки (probe → cleanup → re-probe) ---
	fmt.Println("→ purge: kernel-артефакты (iptables/ip rules/utkg)")
	if err := r.purgeKernelPhase(redirectPorts); err != nil {
		r.failures++
		fmt.Printf("  %s %v\n", r.mark(false), err)
		return fmt.Errorf("purge: kernel-остатки не сняты: %w", err)
	}

	// --- фаза 4: ndm-ревербы (data-driven; каждый с verify) ---
	fmt.Println("→ purge: ndm-ревербы")
	// привязки политик (D∪B) — ДО удаления политик (ndm-контракт: ndm
	// отказывается удалять политику с активными привязками); baseline прочитан
	// в collectPurgeState ДО удаления /opt/etc/kgate
	if policiesDeclared(r.c.Policies) || !st.baseline.Empty() {
		r.step("снятие policies-привязок kgate (декларация ∪ baseline)", policiesUnbindScript(r.c.Policies, st.baseline))
	}
	r.step("снятие маршрутов kgate (data-driven множество, verify по show ip route)", st.purgePinsScript())
	r.step("снятие декларированных dns-объектов (hosts/upstreams/мост)", st.purgeDnsScript())
	// структурный свип мостов :5354 (независимо от декларации — прецедент
	// destroy deploy.go:1327-1342); ДО удаления политик, порядок destroy
	r.purgeBridgeSweep()
	// вербы политик — data-driven по объектам из снятого ДО ревербов
	// running-config (nil = не читался → полный доктринальный набор,
	// поведение до волны-Е)
	var polExisting map[string]bool
	if st.rcBefore != "" {
		polExisting = existingKgatePolicyNames(st.rcBefore)
	}
	r.step("удаление политик и интерфейса Proxy0", purgeNdmObjectsScript(polExisting, st.rcBefore != "", st.rcBefore))
	// verify: остатки считаются ТОЛЬКО по kgate-множеству
	rcAfter, okRC := r.readStateValidated(`ndmc -c "show running-config"`)
	rqAfter, okRQ := r.readStateValidated(`ndmc -c "show ip route"`)
	diffClean := false
	if !okRC || !okRQ {
		r.failures++
		fmt.Printf("  %s running-config/ip route не читаются после ревербов — свип-вердикт невозможен (fail-closed)\n", r.mark(false))
	} else {
		diffClean = true
		clean := checkPurgeCleanliness(policy.StripANSI(rcAfter), policy.StripANSI(rqAfter), st)
		if !clean.clean() {
			r.failures++
			diffClean = false // каскад волна-2 P2: флаг ставился ДО cleanliness-чека и не сбрасывался — save закреплял бы недочищенное состояние
			fmt.Printf("  %s ndm-остатки kgate после purge: %s — проверь руками (fail-loud)\n", r.mark(false), clean.describe())
		} else {
			fmt.Printf("  %s ndm-ревербы верифицированы: %s\n", r.mark(true), clean.describe())
		}
		// do-not-touch: атрибуция исчезнувших строк running-config
		if st.rcBefore != "" {
			if bad := attributeRemovedLines(st.rcBefore, policy.StripANSI(rcAfter), st); len(bad) > 0 {
				r.failures++
				diffClean = false
				fmt.Printf("  %s do-not-touch: исчезли НЕатрибутуемые kgate строки running-config (%d) — владельческие объекты повреждены!\n", r.mark(false), len(bad))
				for i, l := range bad {
					if i >= 5 {
						break
					}
					// F-2 (security, C6): строки rc — атакерский вывод ndmc;
					// C1/BEL/DEL не снимает StripANSI (rcBefore собран через
					// неё) — эх в терминал только санитизированным
					fmt.Printf("      ВЛАДЕЛЬЧЕСКОЕ ИСЧЕЗЛО: %s\n", stripRouterControl(l))
				}
			} else {
				fmt.Printf("  %s do-not-touch: все исчезнувшие строки running-config атрибутуемы kgate (владельческое цело)\n", r.mark(true))
			}
		} else {
			diffClean = false
		}
	}
	// save — ПОСЛЕ верификации и ТОЛЬКО при чистом диффе (каскад P1-3: save
	// до проверки закреплял бы и чужие повреждения; skip-save безопасен —
	// ребут восстановит NVRAM-состояние до purge)
	if !diffClean {
		fmt.Printf("  %s save пропущен — ребут восстановит NVRAM (дифф нечист/нечитаем: неатрибутуемые исчезновения или show-провал); снапшот до ревербов: %s\n", r.warnMark(), st.snapPathOr("нет"))
		// последствия связности (каскад волна-2 P3): без save ndm воскресит
		// при ребуте политики/привязки/Proxy0, чьи файлы/бинари purge уже
		// снесёт ниже — висячие объекты без обработчиков
		fmt.Printf("  %s ПОСЛЕДСТВИЯ СВЯЗНОСТИ: ndm воскресит при ребуте политики/привязки/Proxy0, ссылающиеся на снесённые файлы kgate (висячие объекты без обработчиков) — после восстановления транспорта перепрогони purge или сними остатки ndmc'ом руками; save только по чистому диффу\n", r.warnMark())
	} else if so, err := r.ssh.run(`ndmc -c "system configuration save" && echo saved`); err != nil || ndmcSaveFailed(policy.StripANSI(so)) {
		r.failures++
		fmt.Printf("  %s system configuration save — удаление НЕ зафиксировано (воскреснет при ребуте)\n", r.mark(false))
	} else {
		fmt.Printf("  %s system configuration save (дифф верифицирован чистым — фиксируем)\n", r.mark(true))
	}

	// --- фаза 5: инстанс :2222 + критерий openssh-server ---
	fmt.Println("→ purge: инстанс :2222 (ревизия ADR-0004)")
	if out, err := r.ssh.run(purgeChanStopScript()); err != nil || !strings.Contains(out, "chan:stopped-verified") {
		r.failures++
		// netstat-гвард отдельной строкой (волна-3 P3, волна-4 уточнение):
		// stop отправлен, но скрипт вышел на гварде ДО проверки слушания —
		// доказан только факт отправки stop; у оператора есть точное действие
		// (поставить net-tools-netstat и перепрогнать), generic-текст тут врал
		// «продолжает слушать». Пакет в Entware — net-tools-netstat, не net-tools.
		if strings.Contains(policy.StripANSI(out), "chan:ERR-no-netstat") {
			fmt.Printf("  %s :2222 stop отправлен, не-слушание недоказуемо (нет net-tools): opkg install net-tools-netstat и перепрогони\n", r.mark(false))
		} else {
			// F-2 (security, C6): netstat-эх атакерского вывода идёт в терминал
			// через тот же sanitizer, что step-эх (N3/C4)
			fmt.Printf("  %s канал :2222 не остановлен/продолжает слушать (%v): %s\n", r.mark(false), err, stripRouterControl(strings.TrimSpace(out)))
		}
		return fmt.Errorf("purge: канал :2222 не остановлен")
	}
	fmt.Printf("  %s канал :2222 остановлен (verified: не слушает)\n", r.mark(true))
	psOut, psErr := r.ssh.run("ps w 2>/dev/null")
	if psErr != nil || strings.TrimSpace(policy.StripANSI(psOut)) == "" {
		// fail-closed (каскад P1-2): непоучительное чтение процессов ≠
		// «чужих нет» — молчаливый пустой ps раньше удалял пакет вслепую
		r.failures++
		fmt.Printf("  %s ps w не читается (%v) — критерий openssh-server недоказуем, пакет ОСТАВЛЕН (fail-closed); проверь руками: opkg remove openssh-server\n", r.warnMark(), psErr)
	} else {
		remove, reason := opensshCriterion(sshdProcessLines(psOut))
		opkgOut, opkgErr := r.ssh.run(`opkg list-installed 2>/dev/null`)
		opkgHas := opkgErr == nil && opkgInstalledHas(opkgOut, "openssh-server")
		switch {
		case remove && opkgHas:
			out := r.step("opkg remove openssh-server (критерий: тянул только kgate)", purgeOpensshRemoveScript())
			// success только по доказанному маркеру (каскад волна-2 P3:
			// строка печаталась безусловно после step — провал выглядел
			// успехом). failures ЗДЕСЬ НЕ растёт (волна-3 P3: шаг при провале
			// уже инкрементировал — дубль красил одну ошибку дважды);
			// ветка маркера только поясняет. Инвариант скриптов remove:
			// rc=0 ⟹ маркер (PKG-REMOVE-FAILED/STILL-INSTALLED — exit 1).
			if !purgeStepOk(out, "openssh-server removed") {
				fmt.Printf("  %s opkg remove openssh-server НЕ подтверждён маркером — пакет может остаться (проверь: opkg list-installed | grep openssh)\n", r.warnMark())
			} else {
				fmt.Printf("  %s openssh-server удалён (%s)\n", r.mark(true), reason)
			}
		case remove:
			fmt.Printf("  %s openssh-server не установлен — удалять нечего (%s)\n", r.mark(true), reason)
		default:
			fmt.Printf("  %s openssh-server ОСТАВЛЕН (%s)\n", r.warnMark(), reason)
		}
	}

	// --- фаза 6: учётка (passwd/group/home/spool, md5-инвариант) ---
	fmt.Println("→ purge: учётка kgate (passwd/group/home/spool)")
	if out, err := r.ssh.run(purgeAccountScript()); err != nil || strings.Contains(out, "acct:ERR") {
		r.failures++
		// F-2 (security, C6): acct-ERR эхоит атакерской passwd-строки (тот же
		// S6-класс, что restore-эх в backup.go) — только санитизированным
		fmt.Printf("  %s удаление учётки провалено (%v): %s — чужие строки passwd защищены md5-инвариантом, файл не повреждён\n", r.mark(false), err, stripRouterControl(strings.TrimSpace(out)))
		return fmt.Errorf("purge: учётка не удалена")
	}
	fmt.Printf("  %s учётка удалена (passwd/group/home/spool; md5-инвариант чужих строк — ок)\n", r.mark(true))

	// --- фаза 7: файлы ---
	fmt.Println("→ purge: файлы")
	// opkg remove kgate (каскад волна-2 P2, паритет destroy deploy.go:1254):
	// стек мог ставиться ipk-пакетом — rm-фаза не видит метаданные
	// /opt/lib/opkg/info/kgate.*; остаток поймает свип (probe-глоб)
	if lst, lerr := r.ssh.run(`opkg list-installed 2>/dev/null`); lerr != nil {
		fmt.Printf("  %s opkg list-installed не читается (%v) — opkg-пакет kgate не проверен (свип поймает /opt/lib/opkg/info/kgate.*)\n", r.warnMark(), lerr)
	} else if opkgInstalledHas(lst, "kgate") {
		out := r.step("opkg remove kgate (стек ставился ipk-пакетом)", purgeKgateRemoveScript())
		// без дубль-инкремента (волна-3 P3: провал уже покрашен шагом;
		// инвариант rc=0 ⟹ маркер — см. комментарий в фазе openssh)
		if !purgeStepOk(out, "kgate removed") {
			fmt.Printf("  %s opkg remove kgate НЕ подтверждён маркером — пакет/метаданные могут остаться (свип красит)\n", r.warnMark())
		}
	}
	r.step("удаление файлов инвентаря (бинари, init, конфиги, логи, run-state)", purgeFilesScript())

	// --- фаза 8: финальный свип ---
	fmt.Println("→ purge: финальный свип")
	return r.purgeSweep(st, bkLine)
}

// purgeOpensshRemoveScript — удаление пакета ЯВНЫМ if/else (каскад P2-13:
// `A && B || C` глотал провал — `opkg remove` провален → `|| echo removed`
// печатал успех). Маркеры PKG-REMOVE-FAILED / PKG-STILL-INSTALLED — fail-loud.
func purgeOpensshRemoveScript() string {
	return `opkg remove openssh-server
rc=$?
if [ $rc -ne 0 ]; then echo "PKG-REMOVE-FAILED rc=$rc"; exit 1; fi
if opkg list-installed 2>/dev/null | grep -q "^openssh-server "; then echo "PKG-STILL-INSTALLED"; exit 1; fi
echo "openssh-server removed"`
}

// purgeKgateRemoveScript — удаление ipk-пакета kgate (каскад волна-2 P2,
// паритет destroy deploy.go:1254): стек мог ставиться пакетом — rm-фаза не
// видит метаданные /opt/lib/opkg/info/kgate.*. Те же явные маркеры, что у
// openssh (PKG-REMOVE-FAILED / STILL-INSTALLED — fail-loud, глотающих
// `|| echo` нет).
func purgeKgateRemoveScript() string {
	return `opkg remove kgate
rc=$?
if [ $rc -ne 0 ]; then echo "KGPKG-REMOVE-FAILED rc=$rc"; exit 1; fi
if opkg list-installed 2>/dev/null | grep -q "^kgate "; then echo "KGPKG-STILL-INSTALLED"; exit 1; fi
echo "kgate removed"`
}

// purgeLeaseAcquireScript — lease оператора: O_EXCL-запись pid (noclobber),
// BUSY при живом pid владельца лока, takeover при stale (pid мёртв — лок,
// брошенный обрывом, не должен кирпичить purge). Известное ограничение
// (осознано, каскад P2-18): PID-reuse — чужой pid под локом = BUSY-отказ,
// безопасное направление.
func purgeLeaseAcquireScript() string {
	return `echo "phase:kgate-purge-lock"
LF=/opt/var/run/kgate-purge.lock
if [ -e "$LF" ]; then
  OP=$(cat "$LF" 2>/dev/null)
  case "$OP" in *[!0-9]*) OP="";; esac
  if [ -n "$OP" ] && kill -0 "$OP" 2>/dev/null; then
    echo "LOCK:BUSY pid=$OP — purge уже идёт"; exit 1
  fi
  rm -f "$LF"
fi
( set -o noclobber; echo $$ > "$LF" ) 2>/dev/null || { echo "LOCK:RACE"; exit 1; }
echo "LOCK:ACQUIRED pid=$$"`
}

// purgeLeaseReleaseScript — снятие lease в конце прогона (в т.ч. по error-
// выходам — defer).
func purgeLeaseReleaseScript() string {
	return `rm -f /opt/var/run/kgate-purge.lock
echo "LOCK:RELEASED"`
}

// purgeLeaseBusyScript — МЕЖКОМАНДНАЯ сторона lease (каскад волна-2 P3):
// deploy/destroy во время идущего purge = две пары рук на одни файлы/ndm/
// passwd. Дешёвая read-only проверка без мутаций.
func purgeLeaseBusyScript() string {
	return `LF=/opt/var/run/kgate-purge.lock
if [ -e "$LF" ]; then
  OP=$(cat "$LF" 2>/dev/null)
  case "$OP" in *[!0-9]*) OP="";; esac
  if [ -n "$OP" ] && kill -0 "$OP" 2>/dev/null; then echo "PURGE_LEASE:BUSY pid=$OP"; exit 0; fi
fi
echo "PURGE_LEASE:FREE"`
}

// PurgeLeaseBusy — true = на роутере идёт purge (доказанный BUSY-маркер с
// живым pid). Ошибка транспорта/непарсируемый вывод = false: проверка —
// координация команд, а не safety-гейт (fail-open осознан — destroy —
// recovery-инструмент и не должен кирпичиться от flaky-чтения; настоящий
// гейт параллельности — lease самого purge). dry-run не контактирует.
func (r *Runner) PurgeLeaseBusy() bool {
	if r.dry {
		return false
	}
	out, err := r.ssh.run(purgeLeaseBusyScript())
	return err == nil && strings.Contains(policy.StripANSI(out), "PURGE_LEASE:BUSY")
}

// ---- post-purge маркер (волна E, E3-A, поле 28.12 Netcraze) ----------------
//
// Корень дефекта: после свежего purge живое состояние хост-биндингов пусто
// НЕ по воле владельца — его снёс purge; policy-baseline.json при этом тоже
// отсутствует (B неизвестен). Дрейф-гейт стадии Policies интерпретировал
// эту пустоту как «ручное» и на keep-дефолте вне tty декларацию не
// применял: полный цикл purge→deploy оставлял сеть без политик. Маркер —
// честный сигнал «пустота создана purge», записываемый финальным свипом
// purge и однократно потребляемый deploy (TTL-страховка на случай обрыва).
//
// Путь выбран сознательно: /opt/etc/kgate-backup (персистентный каталог
// таров, переживает purge по контракту C7/ADR-0005), а НЕ /opt/etc/kgate —
// последний сносится инвентарём purge полностью, маркер внутри него был бы
// либо остатком (красный свип, ложь «ЧИСТО»), либо требовал бы carve-out в
// probe (второй прецедент carve-out уже есть — транспортные ключи; тащить
// сюда ещё один значит множить исключения вместо честного «вне инвентаря»).
// Файл лежит во flash — переживает ребут; штамп времени — ЧАСЫ КЛИЕНТА
// (писатель и читатель — один и тот же Go-процесс на ноутбуке/роутере-хосте,
// поэтому возраст маркера не зависит от кривого date роутера до NTP-синхронизации).
//
// Контент (одна значимая строка): `purged-at: <RFC3339 UTC>`.

// purgeMarkerPath — post-purge маркер (писатель — purge, читатель —
// стадия Policies деплоя; единая константа обоих берегов).
const purgeMarkerPath = backupPersistentDir + "/purge-marker"

// purgeMarkerTTL — окно жизни маркера: purge→deploy штатно идут одной
// операторской сессией; протухший маркер не имеет права превращать
// последующие деплои в enforce (ручное состояние к тому времени может
// жить месяцами). Вне окна = «маркера нет» + громкая строка + снятие.
const purgeMarkerTTL = time.Hour

// purgeMarkerWriteScript — запись маркера с read-back по маркеру (тот же
// rc-недоверчивый паттерн, что purgeOpensshRemoveScript: rc=0 сам по себе
// ничего не доказывает — вердикт только по строке PURGE-MARKER:OK после
// grep-подтверждения содержимого). F4 (security, каскад-Е): chmod 600 после
// записи — доктрина backup.go P2-6, файлы стейта kgate не world-readable.
func purgeMarkerWriteScript(stamp string) string {
	return fmt.Sprintf(`echo "phase:kgate-purge-marker"
mkdir -p '%s' && echo 'purged-at: %s' > '%s' && chmod 600 '%s' && grep -q '^purged-at: 2' '%s' && echo PURGE-MARKER:OK || echo PURGE-MARKER:FAILED`,
		backupPersistentDir, stamp, purgeMarkerPath, purgeMarkerPath, purgeMarkerPath)
}

// writePurgeMarker — вызывается из purgeSweep ПОСЛЕ чистого вердикта.
// Отказ записи НЕ красит purge (разрушение состоялось и верифицировано —
// это свершившийся факт, а маркер — аддендум к нему): вместо этого
// громкая строка с точным remedy — оператор получает честное знание, что
// первый deploy теперь сохранит keep-дефолт (прежнее поведение).
func (r *Runner) writePurgeMarker() {
	stamp := time.Now().UTC().Format(time.RFC3339)
	out, err := r.ssh.run(purgeMarkerWriteScript(stamp))
	if err != nil || !strings.Contains(policy.StripANSI(out), "PURGE-MARKER:OK") {
		fmt.Printf("  %s post-purge маркер НЕ записан (%v: %s) — первый deploy после purge сохранит keep-дефолт (прежнее поведение): декларации применяй явно kgate deploy --enforce-declaration\n",
			r.mark(false), err, stripRouterControl(strings.TrimSpace(out)))
		return
	}
	fmt.Printf("  %s post-purge маркер: %s (TTL %v, читается ОДИН раз стадией Policies следующего deploy) — пустое живое состояние после purge не будет принято за «ручное»\n",
		r.mark(true), purgeMarkerPath, purgeMarkerTTL)
}

// snapPathOr — путь снапшота для отчётов (fallback-текст, если не записан).
func (st *purgeState) snapPathOr(fallback string) string {
	if st.snapPath == "" {
		return fallback
	}
	return st.snapPath
}

// purgeKernelPhase — probe → cleanup при остатках → re-probe (verify).
// probe = ЕДИНЫЙ билдер purgeKernelCountScript (каскад волна-2 P3: вторая
// рукописная копия счётчика дрейфовала от probe свипа).
func (r *Runner) purgeKernelPhase(redirectPorts []string) error {
	probe := func() (int, error) {
		out, err := r.ssh.run(purgeKernelCountScript(redirectPorts))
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
	r.step("явное снятие kernel-остатков (KILLSWITCH/KGEXITNAT/SBREDIRECT/ip rules/tables/utkg)", r.purgeKernelCleanScript(redirectPorts))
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
		out, perr := r.ssh.run(purgeProbeScript(st.redirectPorts))
		if perr != nil {
			return nil, perr
		}
		return parsePurgeProbe(out), nil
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
	if probe.ChanUnknown {
		leftovers = append(leftovers, ":2222 прослушка недоказуема (netstat отсутствует — волна-2 P3 fail-closed)")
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
	// (каскад P2-8: УДАЛЕНИЕ ключа тоже нарушение — раньше «now == ""»
	// молча проходило, файл исчез = инвариант «цел» без файла)
	for f, before := range st.ownerSha {
		now := probe.ownerSha[f]
		if before != "" && now != "" && before != now {
			dtFail = true
			fmt.Printf("  %s do-not-touch: %s ИЗМЕНИЛСЯ после purge (sha256 %s… → %s…)!\n", r.mark(false), f, shortSha(before), shortSha(now))
		}
		if before != "" && now == "" {
			dtFail = true
			fmt.Printf("  %s do-not-touch: %s ИСЧЕЗ после purge (до: sha256 %s…)!\n", r.mark(false), f, shortSha(before))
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
	// E3-A (волна E, поле 28.12): post-purge маркер — ТОЛЬКО при доказанно
	// чистом свипе. С остатками свип уже покрасил прогон, а «пустое живое =
	// разрушенное» там не доказано (что-то kgate-совместимое выжило) —
	// enforce-дефолт следующего deploy был бы ложью; маркер не пишется,
	// дефолт остаётся прежним (keep).
	if len(leftovers) == 0 {
		r.writePurgeMarker()
	} else {
		fmt.Printf("  %s post-purge маркер НЕ записан (свип с остатками) — первый deploy после такого purge сохранит keep-дефолт\n", r.warnMark())
	}
	// итоговый отчёт
	fmt.Println("\n=== ОТЧЁТ PURGE ===")
	fmt.Println("УДАЛЕНО/РЕНЕРСИРОВАНО: полный инвентарь (см. план выше) — свип " + verdict)
	fmt.Println("СОХРАНЕНО (решение C7): пакет iptables (общий зависимость Entware), openssh-server — по критерию (см. шаг выше)")
	fmt.Println("НЕ ТРОНУТО (владельческое): NVRAM-статики (атрибуция диффа — см. шаг ndm), authorized_keys (sha256-инвариант), :22/:222 (tcp-пробы), чужие пакеты, всё вне инвентаря")
	if backupLine != "" && !strings.Contains(backupLine, "NONE") {
		fmt.Println("БЭКАП: " + backupLine + " (ПЕРСИСТЕНТНЫЙ " + backupPersistentDir + " — переживает ребут; lifetime 30 дней/квота 2, снос старых таров — при следующем purge/reinstall; digest-пин в backup.state: restore только после digest-чека)")
	}
	if st.snapPath != "" {
		fmt.Println("NVRAM-СНАПШОТ (recovery): " + st.snapPath + " — состояние running-config/route ДО ревербов (tmpfs — исчезнет при ребуте; восстановление руками, если save был пропущен)")
	}
	return nil
}

func shortSha(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}
