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
//
// v1.19.8 H5 (uninstall-safety, директивы архкома; инварианты И1/И2/И3):
// purge обязан вернуть роутер в состояние «как будто утилиты не было».
//   - G-ISP-D preflight (фаза 1b, ДО стопа стека и ndm-ревербов): kernel
//     main-default классифицируется по netlink-вербу роутера
//     (`kgate routes purge-kernel --check-only`, internal/daemon/
//     routes_purgekernel.go; fallback-чтение — /proc/net/route); флип на
//     utkg/t2s0/kgate-next-hop или отсутствие дефолта → явный ремонт
//     (литералы из снятого ДО ревербов routeBefore) и повторная проверка;
//     не доказуемо — ABORT до разрушений (И2: из сломанного состояния purge
//     усугубляет инцидент 31.12). Снятие Proxy0/standby исполняется ТОЛЬКО
//     при доказанном main-default=ISP;
//   - чистка/счёт routing-поверхностей (правила 96/97/7850/7900/8000,
//     таблицы 5401-5404, main-default, линки utkg/t2s0, hev-socks5-tunnel) —
//     NETLINK-верб роутера (фикс архкома: sh-путь busybox не имеет
//     table-семантики и давал ложный ноль под `|| true`; del-до-пустого при
//     нескольких правилах на pref покрывается структурой verbs-отчёта).
//     sh остаётся зоной iptables (цепи/REDIRECT) и файловых проверок
//     (/sys/class/net, /proc);
//   - финальный вердикт — ФАКТ-ЛИСТ поверхностей (ГЭП-6): каждая поверхность
//     подтверждена (чем именно) либо «НЕ ПОДТВЕРЖДЕНО» (не измерено = FAIL,
//     не «0»/не «clean»); post-purge маркер пишется только при полном
//     зелёном списке. Egress-проба не обязательна (клиента может не быть),
//     интернет-база роутера с ноутбука НЕ перепроверяется — только факт-лист;
//   - ГЭП-5: recovery-копия subscription URL из kgate.yaml уходит в
//     бэкап-тар и персистентный $dir/subscription.recovery (backup.state
//     sub=/subfile=); итоговый отчёт печатает re-supply инструкцию для ноги
//     H1, сам URL не печатается (токен фида, CR-035).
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
	"kgate/internal/opwindow"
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
		{ID: "log-kgate", Kind: purgeLog, Path: "/opt/var/log/kgate*.log", Source: "examples/S99kgate (LOG/BOOTLOG) + internal/update/update.go:1166", Note: "kgate.log, kgate-boot.log"},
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
		// v1.19.8 H5 ГЭП-5: recovery-копия subscription URL (интерфейс ноги
		// H1: backup.state sub=present + subfile=<путь>; staged-член тара
		// умирает вместе с /opt/etc/kgate в rm-фазе — персистентна копия в
		// $dir; сам URL в отчёты/стейт не печатается — токен фида, CR-035)
		{ID: "persistent-backup-subfile", Kind: purgeRun, Path: "/opt/etc/kgate-backup/subscription.recovery", Source: "internal/deploy/backup.go:sharedBackupScript (H5 ГЭП-5)", Note: "создаётся purge (0600, рядом с таром); потребляет нога H1 (deploy-сторона re-supply); retention тара recovery-файл НЕ сносит (стейт subfile= переживает тар до следующего создания)"},
		{ID: "kgate-yaml-file", Kind: purgeFile, Path: "/opt/etc/kgate/kgate.yaml", Source: "internal/deploy/deploy.go:507 (kgate.yaml пишется деплоем; backup.go читает subscription.url — H5 ГЭП-5)", Note: "в свип входит каталогом kgate-dir (rm -rf покрывает); в тар — член opt/etc/kgate/kgate.yaml (restore whitelist /opt/etc/kgate/)"},
		{ID: "sub-recovery-staged", Kind: purgeRun, Path: "/opt/etc/kgate/subscription.recovery", Source: "internal/deploy/backup.go:sharedBackupScript (staged-копия для тара)", Note: "попадает в бэкап-тар (каталог в составе p) и сносится rm -rf /opt/etc/kgate вместе с ним — в свип-остатки не входит намеренно"},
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
		// --- v1.19.8 H5 (ГЭП-1/2): инвентарь surfaces, задокументированных
		// живьём 31.12 (purge обязан вернуть «как будто утилиты не было») ---
		{ID: "kernel-t2s0", Kind: purgeKernel, Path: "интерфейс t2s0 (data-path ndm Proxy0, hev-socks5-tunnel)", Source: "internal/deploy/purge.go:purgeKernelTruthPhase (пост-ndm снос) + examples/ndm-commands.sh:26-42 (Proxy0 — ndm порождает t2s0)"},
		{ID: "proc-hev-tunnel", Kind: purgeKernel, Path: "процесс hev-socks5-tunnel (/proc/*/cmdline)", Source: "internal/daemon/routes_purgekernel.go:purgeHevKill (TERM→KILL по cmdline, только post-ndm)"},
		{ID: "isp-main-default", Kind: purgeVerify, Path: "main-default=ISP (kernel netlink/proc, не ndm-литералы; И1)", Source: "internal/deploy/purge.go:purgeISPDefaultGate (preflight-гейт до сноса Proxy0/standby) + purgeKernelTruthPhase (вердикт после); не доказано → FAIL, не «clean»"},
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
ребут; lifetime 30д, квота 2; снос старых таров — retention бэкап-фазы;
H5 ГЭП-5: recovery-копия subscription URL — в тар + subscription.recovery)
+ NVRAM-снапшот (ДО любых разрушений; провал тара = abort до стопа
стека — ничего не снесено) →
G-ISP-D preflight (H5 И1/И2: kernel main-default=ISP подтверждается
netlink-вербом роутера ДО стопа стека и ndm-ревербов; флип/отсутствие —
явный ремонт по снятому routeBefore и перечитывание; не доказано = abort
до разрушений — из сломанного состояния purge усугубляет) →
стоп стека (verified) →
kernel-остатки: iptables — sh; правила ourPrefs и таблицы 5401-5404 —
ТОЛЬКО netlink-верб kgate routes purge-kernel (busybox-safe del-до-пустого;
H5 ГЭП-3/4) →
ndm-ревербы (каждый с verify; маршруты/записи — ТОЛЬКО из data-driven
множества kgate: server_ip %s + Resolved подписки + 77.88.8.8) →
kernel-правда пост-ndm (снятие t2s0/hev-остатков Proxy0-данных,
подтверждение main-default=ISP; H5 ГЭП-1/2) →
стоп инстанса :2222 → критерий openssh-server → удаление учётки
(passwd/group/home/spool) → удаление файлов → финальный свип с
ФАКТ-ЛИСТОМ kernel-поверхностей (H5 ГЭП-6: «не измерено» = FAIL,
post-purge маркер только при полностью подтверждённой чистоте).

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
	out, err := r.ssh.run(purgeProbeScript(r.purgePortSet(), false))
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

// purgeSubURLOK — хос-барьер subscription-URL для recovery (ГЭП-5): пустое и
// шаблонно-примерные host'ы (examples/kgate.yaml.example: provider.example;
// IANA example.com/org/net) — «реального URL нет», recovery не пишется.
// Сравнение — по домену хоста (префикс схемы не доверен), не по подстроке
// всего URL (легитимный путь /api/example.com не отсекается).
func purgeSubURLOK(u string) string {
	u = strings.TrimSpace(u)
	if u == "" {
		return ""
	}
	host := u
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if j := strings.LastIndex(host, "@"); j >= 0 { // userinfo (редко, но форма URL допускает)
		host = host[j+1:]
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, dom := range []string{"example.com", "example.org", "example.net", "provider.example"} {
		if host == dom || strings.HasSuffix(host, "."+dom) {
			return ""
		}
	}
	return u
}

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
// финальный свип. ndmTorn=true (финальный свип) включает поверхности,
// легитимные до ndm-ревербов и остаток после них (t2s0/hev, ГЭП-2);
// routing-поверхности (rules/tables/def) здесь — только best-effort
// консервативный счёт (/proc), авторитет — netlink-верб (H5).
func purgeProbeScript(redirectPorts []string, ndmTorn bool) string {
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
`+purgeKernelCountScript(redirectPorts, ndmTorn)+`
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
//
// v1.19.8 H5 (ГЭП-2/3/6, директива архкома): ip-ВЕРБОВ для таблиц/правил
// здесь БОЛЬШЕ НЕТ — Entware busybox не имеет table-семантики, прежний
// `ip route show table 5401 … || true` ронял ошибку в подавленный stderr и
// печатал ложный ноль (ГЭП-3). Авторитет чистки/счёта routing-поверхностей —
// netlink-верб роутера (`kgate routes purge-kernel`, routes_purgekernel.go);
// этот скрипт оставляет: iptables-цепи/REDIRECT (sh легитимен — table-дефект
// их не касается), /sys/class/net линки utkg/t2s0 (файлы), hev-процессы
// (/proc, при ndmTorn), best-effort счёт kgate-правил по /proc/net/fib_rules
// (КОНСЕРВАТИВНО для HasWork-шортката: красит работу, когда верба нет —
// никогда не оправдывает чистоту) и main-default по /proc/net/route
// (FALLBACK-чтение классификации И1 для роутеров без верба).
func purgeKernelCountScript(redirectPorts []string, ndmTorn bool) string {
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
if [ -e /sys/class/net/utkg ]; then L=$((L+1)); echo KLINK=utkg=present; else echo KLINK=utkg=absent; fi
`)
	if ndmTorn {
		// H5 ГЭП-2: t2s0 (data-path Proxy0) и процесс hev-socks5-tunnel после
		// ndm-ревербов — остатки; до ревербов — легитимный штатный путь ndm
		// (в probe живого шортката не считаем, ndmTorn=false).
		b.WriteString(`if [ -e /sys/class/net/t2s0 ]; then L=$((L+1)); echo KLINK=t2s0=present; else echo KLINK=t2s0=absent; fi
HR=0
for d in /proc/[0-9]*; do
  if grep -q hev-socks5-tunnel "$d/cmdline" 2>/dev/null; then echo "KHEVPID=${d#/proc/}"; HR=$((HR+1)); fi
done
if [ "$HR" -gt 0 ]; then L=$((L+HR)); echo "KHEV=running=$HR"; else echo KHEV=absent; fi
`)
	} else {
		b.WriteString("echo KLINK=t2s0=legit\n")
	}
	b.WriteString(`# routing-поверхности: авторитет — netlink-верб; здесь консервативный
# best-effort по procfs (HasWork-шорткат; чистоту НИКОГДА не оправдывает)
if [ -r /proc/net/fib_rules ]; then
  RN=$(awk '$1 ~ /^(96|97|7850|7900|8000):/ {c++} END {print c+0}' /proc/net/fib_rules 2>/dev/null)
  [ -n "$RN" ] || RN=unreadable
  echo "KPROC_RULES=$RN"
  # консервативный учёт в L: если netlink-верб недоступен, пережившие
  # kgate-правила — реальный остаток (kernel-фаза красит abort с remedy,
  # а не «чисто»); при живом вербе свип снимает их до re-probe
  case "$RN" in *[!0-9]*) : ;; *) L=$((L+RN));; esac
else
  echo KPROC_RULES=unreadable
fi
# main-default fallback (классификация И1 без верба): строки "<iface> <gwhex>"
if [ -r /proc/net/route ]; then
  echo KROUTEPROC-BEGIN
  awk '$2=="00000000" && $8=="00000000" {print $1" "$3}' /proc/net/route
  echo KROUTEPROC-END
else
  echo KROUTEPROC=unreadable
fi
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
	// v1.19.8 H5 (ГЭП-2/6): файловые (sysfs/procfs) surfaces probe-скрипта —
	// НЕ заменять netlink-верб, а консервативный учёт для шортката/свипа
	Links       map[string]bool // utkg/t2s0 → present (легитимный pre-ndm = нет ключа)
	Hev         bool            // живые hev-socks5-tunnel (только при ndmTorn)
	HevPids     []string
	ProcRules   string   // KPROC_RULES: "N" | "unreadable" | "" (не запрошен)
	ProcDefs    []string // KROUTEPROC-строки "<iface> <gwhex>" (main-default fallback)
	ProcDefRead bool     // /proc/net/route прочитан (иначе классификация def невозможна)
	ownerSha    map[string]string
}

// parsePurgeProbe разбирает вывод purgeProbeScript. StripANSI — ЗДЕСЬ
// (единая точка: все вызовы — живой шорткат, свип, OWNERKEY-чтение — гонят
// сырой вывод сюда; каскад P2-8: двойные точки с/без StripANSI дрейфуют).
func parsePurgeProbe(out string) *purgeProbe {
	out = policy.StripANSI(out)
	p := &purgeProbe{present: map[string]bool{}, ownerSha: map[string]string{}, Links: map[string]bool{}}
	inRouteProc := false
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimRight(l, "\r")
		// procfs-блок main-default (между маркерами — чистые data-строки)
		if inRouteProc {
			if l == "KROUTEPROC-END" {
				inRouteProc = false
				continue
			}
			if f := strings.Fields(l); len(f) >= 2 {
				p.ProcDefs = append(p.ProcDefs, f[0]+" "+f[1])
			}
			continue
		}
		switch {
		case l == "KROUTEPROC-BEGIN":
			inRouteProc = true
			p.ProcDefRead = true
		case l == "KROUTEPROC=unreadable":
			p.ProcDefRead = false
		case strings.HasPrefix(l, "KLINK="):
			// KLINK=<name>=present|absent|legit — в map только present
			rest := strings.TrimPrefix(l, "KLINK=")
			if name, st, ok := strings.Cut(rest, "="); ok && st == "present" {
				p.Links[name] = true
			}
		case strings.HasPrefix(l, "KHEV=running"):
			p.Hev = true
		case strings.HasPrefix(l, "KHEVPID="):
			if pid := strings.TrimSpace(strings.TrimPrefix(l, "KHEVPID=")); isPidTokenLocal(pid) {
				p.HevPids = append(p.HevPids, pid)
				p.Hev = true
			}
		case strings.HasPrefix(l, "KPROC_RULES="):
			p.ProcRules = strings.TrimSpace(strings.TrimPrefix(l, "KPROC_RULES="))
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
		p.NdmLeft > 0 || p.NdmUnknown || p.ProcRules == "unreadable"
}

// ---- netlink-верб роутера (H5 ГЭП-1/2/3/4/6): контракт `kgate routes
// purge-kernel` ----
//
// Чистка/счёт routing-поверхностей (правила ourPrefs, таблицы 5401-5404,
// main-default, utkg/t2s0, hev) исполняет ТОЛЬКО он (директива архкома
// wave-H): Entware busybox ip не имеет table-семантики, sh-вербы давали
// ложный ноль под || true (ГЭП-3). Выход глагола — КАННЫЕ строки KGPK-*
// (писатель — internal/daemon/routes_purgekernel.go:emitFacts); парсер ниже
// читает их КАК ДАННЫЕ: StripANSI + барьеры формы, ничего из вывода роутера
// не интерполируется в shell без реконструкции по валидированным токенам.

// kgpkReport — разобранный отчёт глагола. Missing=true — верб/бинарь
// недоступны (старое поколение kgate на роутере): routing-поверхности
// НЕ ИЗМЕРЕНЫ → финальный вердикт FAIL (фикс 3), remedy — upgrade/reinstall
// kgate либо reboot (RAM-состояние) с ручным разбором.
type kgpkReport struct {
	Missing    bool
	RC         string // KGPK_RC (диагностика)
	Verdict    string // ok | left=N | unverified | ""
	Transport  string // netlink | sh-lab
	Def        string // POST-DEF: isp | kgate | none | unreadable
	DefLines   []string
	Rules      string            // POST-RULES: "0"|"N"|unreadable
	Tables     map[string]string // id → empty | left=N | unreadable
	Links      map[string]string // utkg/t2s0 → present | absent | unreadable
	Hev        string            // absent | running=N | unreadable
	Ops        []string
	Unverified []string
}

func parseKGPKReport(out string) kgpkReport {
	rep := kgpkReport{Tables: map[string]string{}, Links: map[string]string{}}
	clean := policy.StripANSI(out)
	if !strings.Contains(clean, "KGPK-REPORT") && !strings.Contains(clean, "KGPK=") {
		rep.Missing = true
		return rep
	}
	if strings.Contains(clean, "KGPK=missing") || strings.Contains(clean, "KGPK-WHY=no-kgate-binary") {
		rep.Missing = true
		return rep
	}
	if strings.Contains(clean, "unknown command") && strings.Contains(clean, "purge-kernel") {
		rep.Missing = true // старое поколение бинаря: глагола нет
		return rep
	}
	for _, l := range strings.Split(clean, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "KGPK_RC="):
			rep.RC = strings.TrimPrefix(l, "KGPK_RC=")
		case l == "KGPK=ok" || l == "KGPK=unverified" || strings.HasPrefix(l, "KGPK=left="):
			rep.Verdict = strings.TrimPrefix(l, "KGPK=")
		case strings.HasPrefix(l, "KGPK-TRANSPORT="):
			rep.Transport = strings.TrimPrefix(l, "KGPK-TRANSPORT=")
		case strings.HasPrefix(l, "KGPK-OP="):
			rep.Ops = append(rep.Ops, stripRouterControl(strings.TrimPrefix(l, "KGPK-OP=")))
		case strings.HasPrefix(l, "KGPK-UNVERIFIED="):
			rep.Unverified = append(rep.Unverified, stripRouterControl(strings.TrimPrefix(l, "KGPK-UNVERIFIED=")))
		case strings.HasPrefix(l, "KGPK-POST-DEF="):
			rep.Def = strings.TrimPrefix(l, "KGPK-POST-DEF=")
		case strings.HasPrefix(l, "KGPK-POST-KDEFLINE="):
			if line := purgeCanonicalDefault(strings.TrimPrefix(l, "KGPK-POST-KDEFLINE=")); line != "" {
				rep.DefLines = append(rep.DefLines, line)
			}
		case strings.HasPrefix(l, "KGPK-POST-RULES="):
			rep.Rules = strings.TrimPrefix(l, "KGPK-POST-RULES=")
		case strings.HasPrefix(l, "KGPK-POST-KTABT="):
			if rest := strings.TrimPrefix(l, "KGPK-POST-KTABT="); rest != "" {
				if id, st, ok := strings.Cut(rest, "="); ok && kgateTableID(id) {
					rep.Tables[id] = st
				}
			}
		case strings.HasPrefix(l, "KGPK-POST-KLINK="):
			if rest := strings.TrimPrefix(l, "KGPK-POST-KLINK="); rest != "" {
				if name, st, ok := strings.Cut(rest, "="); ok && (name == "utkg" || name == "t2s0") {
					rep.Links[name] = st
				}
			}
		case strings.HasPrefix(l, "KGPK-POST-HEV="):
			rep.Hev = strings.TrimPrefix(l, "KGPK-POST-HEV=")
		}
	}
	return rep
}

// kgateTableID — таблиц-множество kgate (инвентарь kernel-tables; 16387 —
// ndm-таблица ISP, в верб не входит никогда).
func kgateTableID(id string) bool {
	switch id {
	case "5401", "5402", "5403", "5404":
		return true
	}
	return false
}

// purgeCanonicalDefault — реконструкция main-default-строки ПО ВАЛИДИРОВАННЫМ
// токенам (никакого вербатим-проката вывода роутера в sh-аргументы): форма
// "default [via IPv4] [dev имя]". Мусор/чужие хвосты → "" (строка не цель).
func purgeCanonicalDefault(line string) string {
	f := strings.Fields(strings.TrimSpace(line))
	if len(f) == 0 || f[0] != "default" {
		return ""
	}
	via, dev := "", ""
	for i := 1; i+1 < len(f); i++ {
		switch f[i] {
		case "via":
			ip := net.ParseIP(f[i+1])
			if ip == nil || ip.To4() == nil {
				return ""
			}
			via = ip.String()
			i++
		case "dev":
			if !routeIfaceNameOK(f[i+1]) {
				return ""
			}
			dev = f[i+1]
			i++
		}
	}
	if via == "" && dev == "" {
		return "" // голая «default» — не идентификатор
	}
	out := "default"
	if via != "" {
		out += " via " + via
	}
	if dev != "" {
		out += " dev " + dev
	}
	return out
}

// routeIfaceNameOK — имя интерфейса-литерала (charset + семейства роутинга;
// барьер тот же класс, что isRouteTargetToken для ndm-токенов).
func routeIfaceNameOK(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, r := range []byte(s) {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	if s == "utkg" || s == "t2s0" || s == "lo" || s == "ISP" || s == "Proxy0" {
		return true
	}
	for _, fam := range routeIfaceFamilies {
		if rest, ok := strings.CutPrefix(s, fam); ok && onlyDigits(rest) {
			return true
		}
	}
	return false
}

// kgateDefaultDevs — dev-имена, дефолт через которые = kgate-флип (И1):
// паритет с purgeKernelDevs роутерной стороны (пин-тест).
func kgateDefaultDevs(dev string) bool {
	return dev == "utkg" || dev == "t2s0"
}

// classifyProcDefaults — fallback-классификация main-default по
// /proc/net/route (строки "<iface> <gwhex-little-endian>"): прочитан ли,
// kgate-флип (dev ∈ kgate-класс либо via ∈ множество kgateIPs) либо ISP.
// Возвращает тот же словарь, что верб: isp | kgate | none | unreadable.
func classifyProcDefaults(lines []string, read bool, kgateIPs map[string]bool) string {
	if !read {
		return "unreadable"
	}
	for _, l := range lines {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		if kgateDefaultDevs(f[0]) {
			return "kgate"
		}
		if ip := parseHexLEIPv4(f[1]); ip != "" && kgateIPs[ip] {
			return "kgate"
		}
	}
	if len(lines) == 0 {
		return "none"
	}
	return "isp"
}

// parseHexLEIPv4 — gateway из /proc/net/route: 8 hex-символов, little-endian
// (0101A8C0 → 192.168.1.1). Нечитаемый hex → "".
func parseHexLEIPv4(h string) string {
	if len(h) != 8 {
		return ""
	}
	n, err := strconv.ParseUint(h, 16, 32)
	if err != nil {
		return ""
	}
	return net.IPv4(byte(n), byte(n>>8), byte(n>>16), byte(n>>24)).String()
}

// purgeRestoreCandidate — литерал восстановления main-default из снятого ДО
// ревербов routeBefore (ndm `show ip route`, форма "0.0.0.0/0 <gw> <iface…"):
// берётся ПЕРВАЯ ISP-строка (без Proxy0/t2s/utkg — туннельное семейство не
// база, И1). via-форма приоритетна (ядро резолвит dev по connected); dev —
// только point-to-point семейства (ppp/pppoe/wg/usb/tun? — tun исключаем:
// utkg-класс). Нечего выводить → пустые строки (гейт красит).
func purgeRestoreCandidate(routeBefore string) (via, dev string) {
	for _, row := range strings.Split(routeBefore, "\n") {
		t := strings.TrimSpace(row)
		f := strings.Fields(t)
		if len(f) == 0 || f[0] != "0.0.0.0/0" {
			continue
		}
		if strings.Contains(t, "Proxy0") || strings.Contains(t, "utkg") || strings.Contains(t, "t2s") {
			continue
		}
		rowVia, rowDev := "", ""
		for _, tok := range f[1:] {
			if ip := net.ParseIP(tok); ip != nil && ip.To4() != nil && tok != "0.0.0.0" {
				if rowVia == "" {
					rowVia = ip.String()
				}
				continue
			}
			if rowDev == "" {
				for _, fam := range []string{"ppp", "pppoE", "PPPoE", "wg", "usb", "Usb", "wan", "Wan", "eth", "Eth"} {
					if rest, ok := strings.CutPrefix(tok, fam); ok && onlyDigits(rest) && rest != "" {
						rowDev = tok
						break
					}
				}
			}
		}
		if rowVia != "" {
			return rowVia, ""
		}
		if rowDev != "" {
			return "", rowDev
		}
	}
	return "", ""
}

// purgeVerbCheckScript — read-only факт-дамп netlink-верба (одна ssh-инвокация;
// rc и вывод печатаются маркерами, отсутствие бинаря/глагола — KGPK=missing,
// НЕ транспортная ошибка: честная классификация старого поколения).
func purgeVerbCheckScript(badVia []string) string {
	return purgeRoutesVerbScript("--check-only", badVia)
}

// purgeVerbSweepScript — мутирующий вызов (после стопа стека/ndm-ревербов).
// Все литералы — реконструированные Go-валидированные токены (purgeCanonicalDefault/
// purgeRestoreCandidate/isPidTokenLocal-классы); вывод роутера в аргументы
// никогда не прокидывается вербатим.
//
// H15 (INC-релиз 31.12): волна H рендерила здесь "--for-purge" — флага в
// роутерном вербе `routes purge-kernel` нет (0 упоминаний в verb-коммите
// 212b356; в релизном payload v1.19.8 строки нет — поле), верб отказывал
// (unknown flag, KGPK_RC=1, abort mid-purge). Авторизация мутаций у верба
// чисто lease-файловая (RoutesPurgeKernelCoordinationRefusal читает
// /opt/var/run/kgate-purge.lock), флаг не нёс ничего — убран из рендера,
// а не добавлен в верб: добавление лечило бы поле только новой сборкой
// РОУТЕРА (установленный ipk v1.19.8 продолжал бы отказ), снос из рендера
// чинит purge пересборкой ноутбучного CLI против установленного ipk.
// Паритет рендер↔verb держит verb_flags_h15_test.go (H15).
func purgeVerbSweepScript(postNDM bool, delDefaults []string, badVia []string, via, dev string, delLinks []string, killHev bool) string {
	args := []string{"--sweep"}
	if postNDM {
		args = append(args, "--post-ndm")
	}
	if killHev {
		args = append(args, "--kill-hev")
	}
	for _, ln := range delLinks {
		if ln == "utkg" || ln == "t2s0" {
			args = append(args, "--del-link", ln)
		}
	}
	for _, d := range delDefaults {
		if c := purgeCanonicalDefault(d); c != "" {
			args = append(args, "--del-default", shellSingleQuote(c))
		}
	}
	if via != "" || dev != "" {
		if ip := net.ParseIP(via); via != "" && (ip == nil || ip.To4() == nil) {
			via = ""
		}
		if dev != "" && !routeIfaceNameOK(dev) {
			dev = ""
		}
		if via != "" {
			args = append(args, "--default-via", via)
		}
		if dev != "" {
			args = append(args, "--default-dev", dev)
		}
	}
	return purgeRoutesVerbScript(strings.Join(args, " "), badVia)
}

// purgeVerbFixDefaultScript — preflight-ремонт базы (G-ISP-D, фикс 2): ONLY
// default-мутации при живом движке (rules не трогаем — engine переставит;
// таблицы не трогаем — routing-поверхности не тронуты). "--for-purge" не
// рендерится по той же причине, что и в purgeVerbSweepScript (H15, INC
// 31.12: флага в вербе нет, авторизация — lease).
func purgeVerbFixDefaultScript(delDefaults []string, badVia []string, via, dev string) string {
	args := []string{"--fix-default"}
	for _, d := range delDefaults {
		if c := purgeCanonicalDefault(d); c != "" {
			args = append(args, "--del-default", shellSingleQuote(c))
		}
	}
	if via != "" || dev != "" {
		if ip := net.ParseIP(via); via != "" && (ip == nil || ip.To4() == nil) {
			via = ""
		}
		if dev != "" && !routeIfaceNameOK(dev) {
			dev = ""
		}
		if via != "" {
			args = append(args, "--default-via", via)
		}
		if dev != "" {
			args = append(args, "--default-dev", dev)
		}
	}
	return purgeRoutesVerbScript(strings.Join(args, " "), badVia)
}

func purgeRoutesVerbScript(args string, badVia []string) string {
	if len(badVia) > 0 {
		ok := make([]string, 0, len(badVia))
		for _, ip := range badVia {
			if p := net.ParseIP(ip); p != nil && p.To4() != nil {
				ok = append(ok, p.String())
			}
		}
		if len(ok) > 0 {
			args += " --bad-via " + strings.Join(ok, ",")
		}
	}
	return `echo "` + purgePhaseMarker + `routes-verb"
if [ ! -x /opt/sbin/kgate ]; then echo "KGPK=missing"; echo "KGPK-WHY=no-kgate-binary"; exit 0; fi
OUT=$(/opt/sbin/kgate routes purge-kernel ` + args + ` 2>&1); RC=$?
printf '%s\n' "$OUT"
echo "KGPK_RC=$RC"`
}

func isPidTokenLocal(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range []byte(s) {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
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
	// v1.19.8 H5
	subURL        string   // subscription URL для recovery (ГЭП-5); в отчёты НЕ печатается
	subRecovery   bool     // backup-фаза подтвердила запись recovery-файла (BK_SUBRECOVERY=present)
	kernelUnver   []string // поверхности «не измерено» прогона (ГЭП-6 — финальный вердикт красит)
	kernelDefFail bool     // main-default=ISP не доказан пост-ndm (ГЭП-1 — вердикт FAIL)
	verbMissing   bool     // /opt/sbin/kgate routes purge-kernel недоступен (старое поколение)
	// h12RulesCleared — H12 (поле 31.12, CR-041 владельца): stale-правила в
	// таблицы 5401-5404 сняты sh-путём ДО стопа стека, re-scan = 0. Апгрейдит
	// формулировки kernelUnver: класс правил (блэкхол 31.12) закрыт sh-путём
	// даже на демоне без netlink-верба; таблицы/def остаются честно «не
	// подтверждены» (верб недоступен), но недостижимы без правил.
	h12RulesCleared bool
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
	// H5 ГЭП-5: subscription URL для recovery-копии. Роутерный kgate.yaml —
	// источник применённого (приоритет), локальный конфиг — фолбэк оператора.
	// Значение остаётся в памяти прогона (файл пишет backup.go); в stdout/
	// отчёты не попадает никогда (токен фида — CR-035, прецедент маскирования
	// internal/cli/config.go). Плейсхолдерные host'ы примеров — «нет URL».
	if routerCfg != nil {
		st.subURL = purgeSubURLOK(routerCfg.Subscription.URL)
	}
	if st.subURL == "" {
		st.subURL = purgeSubURLOK(r.c.Subscription.URL)
	}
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

// StackStopVerifiedDeadScript — единый дом internal/opwindow (F3), алиас:
// verified-dead билдер стопа — общий с исполнителем демона (парити-пин).
var StackStopVerifiedDeadScript = opwindow.StackStopVerifiedDeadScript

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
	  # v1.19.8 H5 (ГЭП-3/4, директива архкома): del-префов и flush-таблиц ЗДЕСЬ
	  # БОЛЬШЕ НЕТ — Entware busybox ip не имеет table-семантики, прежние
	  # «… 2>/dev/null || true» глушили отказ в ложный ноль, а однократный
	  # del pref переживал множественные правила на префе. Правила
	  # 96/97/7850/7900/8000 и таблицы 5401-5404 снимает netlink-верб роутера
	  # (purgeVerbSweepScript → internal/daemon/routes_purgekernel.go).
	  # Снос линка table-семантики не касается — sh остаётся idempotent-
	  # фоллбэком (верб снимает utkg/t2s0 параллельно, по беллисту имён).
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
	// H7 (v1.19.8): видимая граница первой фазы — до неё шли только
	// самогейты, и «платформа/lease/снимок» тонули в простыне шагов.
	r.phase("purge: старт (платформа, lease, снимок состояния)")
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

	// --- фаза 1: бэкап-тар (P1 ADR-0005: ПЕРВАЯ мутация — до стопа стека,
	// ndm-ревербов и любых удалений; провал = честный ABORT, туннель и стек
	// ещё живы, роутер не тронут) ---
	r.phase("purge: бэкап (до стопа и удалений)")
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
	// H5 ГЭП-5: подтверждение recovery-копии subscription URL из вывода тар-фазы
	if strings.Contains(bkOut, "BK_SUBRECOVERY=present") {
		st.subRecovery = true
	} else if strings.Contains(bkOut, "BK_SUBRECOVERY=FAILED") {
		fmt.Printf("  %s subscription URL найден, но recovery-файл НЕ записан (BK_SUBRECOVERY=FAILED) — re-supply только с руки оператора\n", r.warnMark())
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

	// --- фаза 1b: G-ISP-D preflight (H5, фикс 2): main-default=ISP обязан
	// быть доказан ДО стопа стека и ndm-ревербов. Снятие Proxy0/standby из
	// сломанного состояния — путь инцидента 31.12 к тотальному блэкауту;
	// не доказуемо/неремонтопригодно — ABORT (разрушений ещё нет, кроме
	// тар-фазы: P1 ADR-0005-паттерн «провал гейта — до разрушений») ---
	if gerr := r.purgeISPDefaultGate(st); gerr != nil {
		r.failures++
		fmt.Printf("  %s %v\n", r.mark(false), gerr)
		bkNote := bkLine
		if bkNote == "" {
			bkNote = "(не подтверждён)"
		}
		return fmt.Errorf("purge: G-ISP-D не пройден: %w — роутер НЕ тронут (стек/ndm/файлы целы), бэкап %s", gerr, bkNote)
	}

	// --- фаза 1c: H12 no-blackhole (поле 31.12, слово владельца «отвала от
	// сети НЕ ПРИ КАКОМ раскладе»): stale-правила в таблицы 5401-5404 обязаны
	// быть сняты ДО стопа стека и ndm-ревербов — правила старого поколения на
	// демоне без netlink-верба переживали снос и уводили ВСЮ локалку в пустые
	// таблицы. Не снято/не измерено — ABORT (туннель ещё жив, И2). ---
	if herr := r.clearStalePolicyRulesGate(st); herr != nil {
		r.failures++
		fmt.Printf("  %s %v\n", r.mark(false), herr)
		return fmt.Errorf("purge: H12 no-blackhole не пройден: %w — роутер НЕ тронут (стек/ndm/файлы целы, туннель жив), бэкап %s", herr, ternary(bkLine == "", "(не подтверждён)", bkLine))
	}

	// --- фаза 2: стоп стека (verified dead) ---
	r.phase("purge: стоп стека")
	if out, err := r.ssh.run(purgeStopStackScript()); err != nil || !strings.Contains(out, "stack stopped (verified dead)") {
		r.failures++
		fmt.Printf("  %s стоп стека не подтвердил смерть процессов (%v) — purge прерван (fail-loud: полумёртвый стек под purge недопустим)\n", r.mark(false), err)
		return fmt.Errorf("purge: стоп стека не подтверждён")
	}
	fmt.Printf("  %s стек остановлен (verified dead)\n", r.mark(true))

	// --- фаза 3: kernel-остатки (probe → cleanup sh+netlink → re-probe) ---
	r.phase("purge: kernel-артефакты (iptables — sh; правила/таблицы/default — netlink-верб)")
	if err := r.purgeKernelPhase(st); err != nil {
		r.failures++
		fmt.Printf("  %s %v\n", r.mark(false), err)
		return fmt.Errorf("purge: kernel-остатки не сняты: %w", err)
	}

	// --- фаза 4: ndm-ревербы (data-driven; каждый с verify) ---
	r.phase("purge: ndm-ревербы")
	// H14 (правило владельца 31.12): фаза сносит Proxy0/пины/политики/dns —
	// связь-рвущая мутация под страховкой на ВСЮ фазу (включая kernel-правду
	// и save). Откат v0 = восстановить базу: Proxy0 up + снятие туннельного
	// дефолта + ISP-литералы routeBefore (netlink-верб при живом бинаре —
	// lease purge жив на всей фазе, мутации авторизованы). Полный ndm-реверс
	// снесённого в v0 НЕ входит (ограничение safetynet.go). Набор проб —
	// teardown: рост правил в 5401-5404 относительно базы = регресс 31.12.
	// Ошибка арма = фаза НЕ выполняется (связь-рвущая мутация без страховки
	// запрещена); разрушений фазы ещё нет, стек уже остановлен (фаза 2) —
	// роутер в состоянии до фазы 4.
	purgeRevertVia, purgeRevertDev := purgeRestoreCandidate(st.routeBefore)
	purgeRevertVerb := ""
	if !st.verbMissing {
		purgeRevertVerb = purgeVerbFixDefaultScript(nil, st.verbBadVia(), purgeRevertVia, purgeRevertDev)
	}
	snH14, armErr := r.armSafetyNetH14(SafetyNetSpec{
		Title:        "purge: ndm-ревербы (снос политик/пинов/dns/Proxy0)",
		RevertScript: h14DefaultRevertScript(purgeRevertVia, purgeRevertDev, purgeRevertVerb),
		ProbeSet:     h14ProbeSetTeardown,
	})
	if armErr != nil {
		r.failures++
		return fmt.Errorf("purge: %w — ndm-ревербы НЕ выполняются (связь-рвущая фаза без страховки запрещена; правило владельца 31.12)", armErr)
	}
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
	// H5 ГЭП-1/2 (постстраница, фикс 2): ПОСЛЕ сноса Proxy0/standby —
	// netlink-снятие остатков Proxy0-данных (t2s0/hev) и подтверждение
	// main-default=ISP перечитыванием (не измерено = FAIL)
	r.purgeKernelTruthPhase(st)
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
	// H14: disarm страховки фазы — ПОСЛЕ успешного save (мутационное окно
	// закрыто). Не-confirmed вердикт (rolled_back/rollback_channel_dead) =
	// продолжать purge запрещено: rolled_back вернул до-фазовое состояние
	// (снесённое воскресло), rollback_channel_dead = ручное вмешательство.
	if v := snH14.Disarm(); v != VerdictConfirmed {
		r.failures++
		return fmt.Errorf("purge: страховка H14 фазы ndm-ревербов вернула %s — продолжать разрушения при неподтверждённой живости запрещено (И2); состояние см. строки страховки выше, снапшот до ревербов: %s", v, st.snapPathOr("нет"))
	}

	// --- фаза 5: инстанс :2222 + критерий openssh-server ---
	r.phase("purge: инстанс :2222 (ревизия ADR-0004)")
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
	r.phase("purge: учётка kgate (passwd/group/home/spool)")
	if out, err := r.ssh.run(purgeAccountScript()); err != nil || strings.Contains(out, "acct:ERR") {
		r.failures++
		// F-2 (security, C6): acct-ERR эхоит атакерской passwd-строки (тот же
		// S6-класс, что restore-эх в backup.go) — только санитизированным
		fmt.Printf("  %s удаление учётки провалено (%v): %s — чужие строки passwd защищены md5-инвариантом, файл не повреждён\n", r.mark(false), err, stripRouterControl(strings.TrimSpace(out)))
		return fmt.Errorf("purge: учётка не удалена")
	}
	fmt.Printf("  %s учётка удалена (passwd/group/home/spool; md5-инвариант чужих строк — ок)\n", r.mark(true))

	// --- фаза 7: файлы ---
	r.phase("purge: файлы")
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
	r.phase("purge: финальный свип")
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
//
// v1.19.8 H5: surface-сплит — sh-счётчик (iptables/линки/proc-fib) плюс
// netlink-верб (rules/tables/def): чистка исполняется ОБОИМИ путями,
// вердикт re-probe считается по ИЗМЕРЕННЫМ остаткам; нечитаемое (verb
// missing/unreadable) — НЕ ноль: помечается в st.kernelUnver (красит
// финальный вердикт, не абортит прогон — разрушение уже начато, ГЭП-6).
func (r *Runner) purgeKernelPhase(st *purgeState) error {
	probe := func() (int, *kgpkReport, error) {
		out, err := r.ssh.run(purgeKernelCountScript(st.redirectPorts, false))
		if err != nil {
			return 0, nil, err
		}
		sh := parsePurgeProbe(out)
		vout, verr := r.ssh.run(purgeVerbCheckScript(st.verbBadVia()))
		if verr != nil {
			return sh.Kernel, nil, nil // верб не читается вообще — unverified ниже
		}
		return sh.Kernel, kgpkPtr(parseKGPKReport(vout)), nil
	}
	left, verb, err := probe()
	if err != nil {
		return fmt.Errorf("kernel-probe не выполнился: %w", err)
	}
	if verb != nil && verb.Missing {
		verb = nil
	}
	verbLeft := verbRuleTabLeft(verb)
	if left == 0 && verbLeft == 0 {
		fmt.Printf("  %s kernel чист после стопа стека (sh-счётчик = 0, netlink-верб: %s)\n", r.mark(true), verbVerdictWord(verb, st))
		return nil
	}
	fmt.Printf("  %s kernel-остатки после стопа: sh=%d netlink=%d — явная чистка (kgate stop чистит штатно; остаток = crash/kill -9 эпоха)\n", r.warnMark(), left, verbLeft)
	r.step("явное снятие kernel-остатков (KILLSWITCH/KGEXITNAT/SBREDIRECT/utkg — sh; правила/таблицы — netlink-верб)", r.purgeKernelCleanScript(st.redirectPorts))
	delDefs := verbDelDefaults(verb)
	vout := r.step("netlink-снятие правил ourPrefs и таблиц 5401-5404 (H5 ГЭП-3/4)", purgeVerbSweepScript(false, delDefs, st.verbBadVia(), "", "", []string{"utkg"}, false))
	sweepRep := parseKGPKReport(vout)
	if sweepRep.Missing {
		st.verbMissing = true
		if st.h12RulesCleared {
			st.kernelUnver = appendUniqueStr(st.kernelUnver, "таблицы 5401-5404: netlink-верб недоступен — снятие НЕ подтверждено; правила сняты sh-путём (H12, re-scan=0) — blackhole-класс закрыт, остатки таблиц недостижимы")
		} else {
			st.kernelUnver = appendUniqueStr(st.kernelUnver, "правила/таблицы: netlink-верб недоступен (старое поколение kgate на роутере) — снятие НЕ подтверждено")
		}
		fmt.Printf("  %s netlink-верб недоступен — %s; remedy: opkg upgrade kgate (≥ v1.19.8) и перепрогнать purge, либо ip rule del/ip reboot вручную (RAM-состояние)\n", r.warnMark(), ternary(st.h12RulesCleared, "таблицы 5401-5404 НЕ подтверждены к снятию (правила уже сняты sh-путём H12 — блэкхол-класс исключён)", "правила ourPrefs/таблицы 5401-5404 НЕ подтверждены к снятию"))
	} else if sweepRep.Verdict != "ok" {
		// mixed/left/unverified — смешанная пара (фикс 3) НЕ считается чистой
		fmt.Printf("  %s netlink-свип: вердикт %s (post-факты глагола)\n", r.warnMark(), sweepRep.Verdict)
	}
	left, verb, err = probe()
	if err != nil {
		return fmt.Errorf("kernel re-probe не выполнился: %w", err)
	}
	verbLeft = verbRuleTabLeft(verb)
	if verb != nil {
		if verb.Missing {
			verb = nil
		}
	}
	if verb == nil {
		// re-probe верба мимо — поверхности не измерены (НЕ «остатков нет»)
		st.verbMissing = true
		if st.h12RulesCleared {
			st.kernelUnver = appendUniqueStr(st.kernelUnver, "routing-поверхности (tables/def): netlink-верб не отвечает — чистота не подтверждена; правила сняты sh-путём (H12) — blackhole-класс закрыт")
		} else {
			st.kernelUnver = appendUniqueStr(st.kernelUnver, "routing-поверхности (rules/tables/def): netlink-верб не отвечает — чистота не подтверждена")
		}
	} else {
		for _, u := range verb.Unverified {
			st.kernelUnver = appendUniqueStr(st.kernelUnver, "netlink-верб: "+u)
		}
		if verb.Verdict == "unverified" && len(verb.Unverified) == 0 {
			st.kernelUnver = appendUniqueStr(st.kernelUnver, "netlink-верб: KGPK=unverified без деталей")
		}
	}
	if left+verbLeft != 0 {
		return fmt.Errorf("kernel-остатки после явной чистки (sh=%d, netlink=%d) — ручной разбор: iptables -S | grep -E 'KILLSWITCH|KGEXITNAT|SBREDIRECT'; kgate routes purge-kernel --check-only", left, verbLeft)
	}
	fmt.Printf("  %s kernel верифицирован чистым (re-probe sh = 0, netlink: %s)\n", r.mark(true), verbVerdictWord(verb, st))
	return nil
}

// verbRuleTabLeft — измеренные глаголом остатки routing-поверхностей (pre-ndm:
// rules+tables; линк utkg — тоже наш; t2s0/hev до ревербов легитимны).
func verbRuleTabLeft(rep *kgpkReport) int {
	if rep == nil || rep.Missing {
		return 0 // не измерено — НЕ остаток (не читается в красное здесь; красит kernelUnver)
	}
	n := 0
	if rep.Rules != "unreadable" && rep.Rules != "" {
		if c, err := strconv.Atoi(rep.Rules); err == nil {
			n += c
		}
	}
	for _, st := range rep.Tables {
		if v, ok := strings.CutPrefix(st, "left="); ok {
			if c, err := strconv.Atoi(v); err == nil {
				n += c
			}
		}
	}
	if rep.Links["utkg"] == "present" {
		n++
	}
	return n
}

func verbVerdictWord(rep *kgpkReport, st *purgeState) string {
	if rep == nil {
		if st != nil && st.verbMissing {
			return "верб недоступен — НЕ ПОДТВЕРЖДЕНО"
		}
		return "верб не ответил — НЕ ПОДТВЕРЖДЕНО"
	}
	if rep.Verdict == "" {
		return "без вердикта — НЕ ПОДТВЕРЖДЕНО"
	}
	return rep.Verdict
}

// verbDelDefaults — kgate-класс default-строк глагольного отчёта для явного
// сноса (уже канонизированы парсером purgeCanonicalDefault).
func verbDelDefaults(rep *kgpkReport) []string {
	if rep == nil {
		return nil
	}
	out := []string{}
	for _, l := range rep.DefLines {
		f := strings.Fields(l)
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "dev" && kgateDefaultDevs(f[i+1]) {
				out = append(out, l)
				break
			}
		}
	}
	return out
}

// verbBadVia — множество kgate-IP для классификации via на роутере.
func (st *purgeState) verbBadVia() []string {
	out := []string{}
	for ip := range st.kgateIPs {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

func appendUniqueStr(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

// kgpkPtr — nil-safe обёртка (missing-отчёты не участвуют в left-арифметике).
func kgpkPtr(rep kgpkReport) *kgpkReport {
	if rep.Missing {
		return nil
	}
	return &rep
}

// purgeISPDefaultGate — G-ISP-D (фикс 2): ДО стопа стека и ndm-ревербов
// main-default обязан быть доказанно ISP (И1/И2: снятие Proxy0/standby из
// сломанного состояния усугубляет инцидент 31.12 до тотального блэкаута).
// Классификация: netlink-верб (--check-only), fallback — /proc/net/route.
// Флип/отсутствие → явный ремонт (--fix-default с литералами routeBefore) →
// перечитать; не доказано → error (purge абортит ДО разрушений, P1-паттерн).
func (r *Runner) purgeISPDefaultGate(st *purgeState) error {
	r.phase("purge: G-ISP-D preflight (main-default=ISP до сноса Proxy0/standby) — И1/И2")
	vout, verr := r.ssh.run(purgeVerbCheckScript(st.verbBadVia()))
	rep := parseKGPKReport(vout)
	def, prov := "", "netlink-верб"
	if verr == nil && !rep.Missing {
		def = rep.Def
		for _, u := range rep.Unverified {
			_ = u // preflight классификацию def не ломает, если DEF измерим
		}
	} else {
		st.verbMissing = true
		prov = "procfs fallback"
		pout, perr := r.ssh.run(purgeKernelCountScript(st.redirectPorts, true))
		if perr != nil {
			return fmt.Errorf("netlink-верб недоступен (%v) и fallback-чтение /proc не выполнилось (%v) — состояние main-default НЕ ИЗМЕРЕНО (G-ISP-D, не измерено = FAIL)", verr, perr)
		}
		pr := parsePurgeProbe(pout)
		def = classifyProcDefaults(pr.ProcDefs, pr.ProcDefRead, st.kgateIPs)
	}
	switch def {
	case "isp":
		fmt.Printf("  %s main-default=ISP подтверждён (%s): база цела — ndm-ревербы разрешены\n", r.mark(true), prov)
		return nil
	case "kgate", "none":
		// флип на туннельное семейство/kgate-next-hop либо отсутствие дефолта:
		// ЯВНЫЙ ремонт до любых разрушений
		via, dev := purgeRestoreCandidate(st.routeBefore)
		if via == "" && dev == "" {
			return fmt.Errorf("main-default=%s (не ISP), а литерал восстановления вывести нечем (routeBefore %s) — ремонт невозможен вслепую; G-ISP-D: purge ПРЕРВАН до разрушений; восстанови ISP-дефолт руками (ndmc/web «Приоритеты доступов», снапшот %s) и перепрогони", def, ternary(st.routeBefore == "", "не читался", "читан"), st.snapPathOr("нет"))
		}
		del := verbDelDefaults(&rep)
		if st.verbMissing {
			return fmt.Errorf("main-default=%s (не ISP): ремонт требует netlink-верба (directives архкома: routing-поверхности — только netlink), а он недоступен — upgrade kgate на роутере (opkg install/upgrade kgate ≥ v1.19.8) либо восстанови ISP-дефолт руками (web «Приоритеты доступов»; снапшот %s) и перепрогони purge", def, st.snapPathOr("нет"))
		}
		// H14 (правило владельца 31.12): ремонт дефолта — связь-рвущая
		// мутация, обязана идти под страховкой. Откат возвращает ТОЧНО
		// претест-строки дефолта (DefLines верба = состояние до ремонта,
		// h14RevertRepairScript); пробы — build-набор (egress/fwd/dns).
		// Ошибка арма (single-flight, мёртвый канал проб) = ремонт НЕ
		// выполняется: связь-рвущая мутация без страховки запрещена.
		snH14, aerr := r.armSafetyNetH14(SafetyNetSpec{
			Title:        "G-ISP-D: ремонт main-default (возврат дефолта)",
			RevertScript: h14RevertRepairScript(rep.DefLines, via, dev),
			ProbeSet:     h14ProbeSetBuild,
		})
		if aerr != nil {
			return fmt.Errorf("G-ISP-D: %w — purge ПРЕРВАН до разрушений", aerr)
		}
		out := r.step("возврат main-default на ISP (netlink, до ndm-ревербов)", purgeVerbFixDefaultScript(del, st.verbBadVia(), via, dev))
		_ = out
		vout2, verr2 := r.ssh.run(purgeVerbCheckScript(st.verbBadVia()))
		rep2 := parseKGPKReport(vout2)
		if verr2 != nil || rep2.Missing || rep2.Def != "isp" {
			got := "нечитаемо"
			if !rep2.Missing {
				got = rep2.Def
			}
			snH14.StandDown()
			return fmt.Errorf("main-default после ремонта = %s (ожидался ISP) — G-ISP-D: purge ПРЕРВАН до разрушений (И2); проверь «Приоритеты доступов» (Proxy0=1200 ниже ISP=700), статический 0/0 Proxy0 и состояние ISP-интерфейса; снапшот до ревербов: %s", got, st.snapPathOr("нет"))
		}
		if v := snH14.Disarm(); v != VerdictConfirmed {
			return fmt.Errorf("G-ISP-D: страховка H14 вернула %s — живость после ремонта не подтверждена, продолжать разрушения запрещено (И2); purge ПРЕРВАН до разрушений", v)
		}
		fmt.Printf("  %s main-default восстановлен на ISP (%q) — ремонт подтверждён перечитыванием (G-ISP-D)\n", r.mark(true), firstOf(rep2.DefLines))
		return nil
	default: // unreadable/""
		return fmt.Errorf("состояние main-default НЕ ИЗМЕРЕНО (%s: %s) — G-ISP-D: не измерено = FAIL, purge ПРЕРВАН до разрушений; проверь читаемость netlink на роутере/procfs и перепрогони", prov, def)
	}
}

func firstOf(list []string) string {
	if len(list) == 0 {
		return "default (без деталей)"
	}
	return list[0]
}

func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

// purgeKernelTruthPhase — пост-ndm kernel-правда (ГЭП-1/2/6): после сноса
// Proxy0/standby перечитываем routing-поверхности netlink-вербом, снимаем
// остатки Proxy0-данных (t2s0-линк, hev-процессы — штатный путь ndm уже
// отработал ревербом; residue = crash-эра), подтверждаем main-default=ISP
// (при флипе/отсутствии — ремонт литералами routeBefore). Не подтверждено —
// громкие FAIL-строки (вердикт-факт-лист свипа красит, маркер не пишется).
func (r *Runner) purgeKernelTruthPhase(st *purgeState) {
	r.phase("purge: kernel-правда после ndm (t2s0/hev снятие, main-default=ISP verify) — H5")
	vout, verr := r.ssh.run(purgeVerbCheckScript(st.verbBadVia()))
	pre := parseKGPKReport(vout)
	del := verbDelDefaults(&pre)
	if pre.Def == "none" || pre.Def == "kgate" {
		st.kernelDefFail = true // лечим ниже; не вылечим — останется FAIL
	}
	via, dev := "", ""
	if pre.Def == "none" || pre.Def == "kgate" {
		via, dev = purgeRestoreCandidate(st.routeBefore)
	}
	sweepOut := r.step("netlink-снятие остатков Proxy0-данных (t2s0/hev) + финальный свип правил/таблиц", purgeVerbSweepScript(true, del, st.verbBadVia(), via, dev, []string{"utkg", "t2s0"}, true))
	rep := parseKGPKReport(sweepOut)
	if verr != nil {
		pre.Missing = true
	}
	if pre.Missing && rep.Missing {
		st.verbMissing = true
		st.kernelUnver = appendUniqueStr(st.kernelUnver, ternary(st.h12RulesCleared, "kernel-правда пост-ndm: netlink-верб недоступен — t2s0/hev/tables/def НЕ подтверждены (правила сняты sh-путём H12)", "kernel-правда пост-ndm: netlink-верб недоступен — t2s0/hev/rules/tables/def НЕ подтверждены"))
		fmt.Println(wrapLongWarn(fmt.Sprintf("  %s ", r.warnMark()),
			"netlink-верб недоступен — post-ndm поверхности НЕ ПОДТВЕРЖДЕНЫ (remedy — upgrade kgate/перепрогон/reboot, см. итоговый факт-лист)"))
		// sysfs/proc fallback — остатки всё же видно: t2s0/hev из probe-скрипта
		pout, perr := r.ssh.run(purgeKernelCountScript(st.redirectPorts, true))
		if perr == nil {
			pr := parsePurgeProbe(pout)
			if pr.Links["t2s0"] {
				st.kernelUnver = appendUniqueStr(st.kernelUnver, "t2s0 живёт в /sys/class/net (residue ndm Proxy0) — снеси руками: ip link del t2s0")
			}
			if pr.Hev {
				st.kernelUnver = appendUniqueStr(st.kernelUnver, "hev-socks5-tunnel жив по /proc (pids: "+strings.Join(pr.HevPids, ",")+") — снеси руками после удаления Proxy0")
			}
			if d := classifyProcDefaults(pr.ProcDefs, pr.ProcDefRead, st.kgateIPs); d != "isp" {
				st.kernelDefFail = true
				st.kernelUnver = appendUniqueStr(st.kernelUnver, "main-default по procfs = "+d+" (ISP не подтверждён, И1)")
			}
		}
		return
	}
	for _, u := range rep.Unverified {
		st.kernelUnver = appendUniqueStr(st.kernelUnver, "netlink-верб пост-ndm: "+u)
	}
	switch rep.Def {
	case "isp":
		st.kernelDefFail = false
		fmt.Printf("  %s main-default=ISP подтверждён после ревербов: %s\n", r.mark(true), firstOf(rep.DefLines))
	case "kgate", "none":
		st.kernelDefFail = true
		fmt.Printf("  %s ГРОМКИЙ FAIL (ГЭП-1/И1): main-default=%s после сноса Proxy0/standby — ремонт литералами routeBefore не подтверждён перечитыванием; роутер без ISP-дефолта НЕ «чистый purge»: проверь «Приоритеты доступов» (ISP=700 активен, Proxy0 удалён), снапшот %s\n", r.mark(false), rep.Def, st.snapPathOr("нет"))
	default:
		st.kernelDefFail = true
		st.kernelUnver = appendUniqueStr(st.kernelUnver, "main-default: глагол вернул DEF="+rep.Def+" (не классифицируемо) — И1 не подтверждён")
		fmt.Printf("  %s main-default НЕ ПОДТВЕРЖДЕНО (DEF=%s) — «не измерено» = FAIL (фикс 3), не «чисто»\n", r.warnMark(), rep.Def)
	}
	if rep.Links["t2s0"] == "present" {
		fmt.Printf("  %s t2s0 жив после сноса Proxy0 (остаток ndm-владелца, ГЭП-2)\n", r.mark(false))
	}
	if strings.HasPrefix(rep.Hev, "running") {
		fmt.Printf("  %s hev-socks5-tunnel жив после сноса Proxy0 (%s, ГЭП-2)\n", r.mark(false), rep.Hev)
	}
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
		out, perr := r.ssh.run(purgeProbeScript(st.redirectPorts, true))
		if perr != nil {
			return nil, perr
		}
		return parsePurgeProbe(out), nil
	}()
	if err != nil {
		r.failures++
		return fmt.Errorf("purge: свип не выполнился: %w", err)
	}
	// H5 ГЭП-6: routing-поверхности финальным netlink-даемпом (свип-probe —
	// только iptables/sysfs/proc; авторитет правил/таблиц/def — верб)
	vout, verr := r.ssh.run(purgeVerbCheckScript(st.verbBadVia()))
	verb := parseKGPKReport(vout)
	if verr != nil || verb.Missing {
		verb.Missing = true
		st.verbMissing = true
		st.kernelUnver = appendUniqueStr(st.kernelUnver, ternary(st.h12RulesCleared, "routing-поверхности свипа: netlink-верб недоступен — tables/def/main-default/t2s0/hev НЕ ИЗМЕРЕНЫ (правила сняты sh-путём H12; не измерено = FAIL)", "routing-поверхности свипа: netlink-верб недоступен — правила/таблицы/main-default/t2s0/hev НЕ ИЗМЕРЕНЫ (не измерено = FAIL)"))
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
		leftovers = append(leftovers, fmt.Sprintf("kernel-остатки sh-зоны (%d: iptables/линки/proc-rules)", probe.Kernel))
	}
	// H5: измеренные netlink-остатки — отдельными строками факт-листа ниже;
	// здесь только подсчёт в вердикт
	vLeft := 0
	if !verb.Missing {
		for _, u := range verb.Unverified {
			st.kernelUnver = appendUniqueStr(st.kernelUnver, "свип netlink: "+u)
		}
		vLeft = verbRuleTabLeft(&verb)
		if c, aerr := strconv.Atoi(verb.Rules); aerr == nil && c > 0 {
			leftovers = append(leftovers, fmt.Sprintf("ip rules ourPrefs живы (%d, netlink)", c))
		}
		for _, id := range []string{"5401", "5402", "5403", "5404"} {
			if v, ok := strings.CutPrefix(verb.Tables[id], "left="); ok {
				leftovers = append(leftovers, fmt.Sprintf("таблица %s не пуста (%s, netlink)", id, v))
			}
		}
		if verb.Links["utkg"] == "present" {
			leftovers = append(leftovers, "utkg жив (netlink)")
		}
		if verb.Links["t2s0"] == "present" {
			leftovers = append(leftovers, "t2s0 жив после сноса Proxy0 (netlink, ГЭП-2)")
		}
		if strings.HasPrefix(verb.Hev, "running") {
			leftovers = append(leftovers, "hev-socks5-tunnel жив ("+verb.Hev+", ГЭП-2)")
		}
		switch verb.Def {
		case "kgate":
			leftovers = append(leftovers, "main-default вне ISP: "+firstOf(verb.DefLines)+" (И1)")
		case "none":
			leftovers = append(leftovers, "main-default отсутствует (И1/ГЭП-1 — FAIL, не «clean»)")
		}
		vLeft += verbDefBad(&verb)
		// M7 (оговорка подписи H5, волна-H close): расходится ОТЧЁТ глагола —
		// self-report KGPK=left=N при зелёных POST-строках (усечённый/
		// дрейфнувший дамп: правила/таблицы/линки пусты, а глагол видит
		// остаток). Здесь vLeft — ЕДИНСТВЕННЫЙ стражник: leftovers и
		// kernelUnver по POST-строкам не сработают (пин-тест
		// TestPurge_H5_VerbSelfReportDiverges, мутация «vLeft из clean»
		// красит его). Сам vLeft оставлен без изменений.
		if c, aerr := strconv.Atoi(strings.TrimPrefix(verb.Verdict, "left=")); aerr == nil && c > 0 {
			vLeft += c
		}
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
	// H5 ГЭП-1: main-default=ISP не доказан пост-ndm — вердикт красится
	// независимо от прочих остатков (И1/И2, «громкий FAIL, не clean»)
	if st.kernelDefFail && !containsFold(leftovers, "main-default") {
		leftovers = append(leftovers, "main-default=ISP НЕ подтверждён (ГЭП-1)")
	}
	// H5 ГЭП-6: НЕ ПОДТВЕРЖДЕНО = FAIL вердикта (фикс 3 «не измерено = FAIL»)
	unverified := dedupStrs(st.kernelUnver)
	verdict := "ЧИСТО: каждый элемент инвентаря отсутствует"
	if len(leftovers) > 0 {
		sort.Strings(leftovers)
		verdict = fmt.Sprintf("ОСТАТКИ (%d): %s", len(leftovers), strings.Join(leftovers, ", "))
	}
	if len(unverified) > 0 {
		verdict += fmt.Sprintf(" · НЕ ПОДТВЕРЖДЕНО (%d): %s", len(unverified), strings.Join(unverified, "; "))
	}
	// M7 (close): красный вердикт по одному только self-report глагола — иначе
	// «ЧИСТО» ушло бы под красной маркой без объяснения причины.
	if len(leftovers) == 0 && len(unverified) == 0 && vLeft > 0 {
		verdict = fmt.Sprintf("РАСХОЖДЕНИЕ ОТЧЁТА ГЛАГОЛА: self-report left=%d при зелёных POST-строках — НЕ ЧИСТО (vLeft-стражник)", vLeft)
	}
	clean := len(leftovers) == 0 && len(unverified) == 0 && vLeft == 0
	if !clean {
		r.failures++
	}
	fmt.Printf("  %s свип инвентаря: %s\n", r.mark(clean), verdict)

	// H5 ГЭП-6: факт-лист kernel-поверхностей (каждая строка — чем
	// подтверждена; egress-проба не обязательна, интернет-база роутера
	// с ноутбука НЕ перепроверяется — только факты здесь).
	r.phase("purge: факт-лист kernel-поверхностей (И1/И2/И3, H5)")
	pf := func(ok bool, s string) { fmt.Printf("  %s %s\n", r.mark(ok), s) }
	if verb.Missing {
		pf(false, "main-default/rules/tables/t2s0/hev: НЕ ПОДТВЕРЖДЕНО — netlink-верб недоступен (старое поколение kgate); remedy: opkg upgrade kgate → перепрогнать purge, либо reboot (RAM-состояние) + ручной разбор ip rule show")
	} else {
		defOK := verb.Def == "isp"
		pf(defOK, fmt.Sprintf("main-default: %s (%s) — %q", verb.Def, provenanceWord(verb.Transport), firstOf(verb.DefLines)))
		pf(verb.Rules == "0", "ip rules 96/97/7850/7900/8000: "+verb.Rules)
		tabsOK := true
		parts := []string{}
		for _, id := range []string{"5401", "5402", "5403", "5404"} {
			ts := verb.Tables[id]
			if ts != "empty" && ts != "" {
				tabsOK = false
			}
			parts = append(parts, id+"="+ts)
		}
		pf(tabsOK, "таблицы 5401-5404: "+strings.Join(parts, " "))
		pf(verb.Links["t2s0"] == "absent", "t2s0: "+verb.Links["t2s0"])
		pf(verb.Hev == "absent", "hev-socks5-tunnel: "+verb.Hev)
	}
	pf(probe.Kernel == 0 && !probe.Links["utkg"], fmt.Sprintf("iptables-цепи KILLSWITCH/KGEXITNAT/SBREDIRECT + utkg (/sys): sh-счётчик = %d", probe.Kernel))
	for _, u := range unverified {
		fmt.Printf("  %s НЕ ПОДТВЕРЖДЕНО: %s\n", r.warnMark(), u)
	}

	// do-not-touch верификация
	r.phase("purge: do-not-touch верификация")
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
	// дефолт остаётся прежним (keep). H5 ГЭП-6: «НЕ ПОДТВЕРЖДЕНО» — тот же
	// класс недоказанности (не измерено ≠ чисто), маркер не пишется и при
	// непроверенных поверхностях/недоказанном main-default.
	if clean {
		r.writePurgeMarker()
	} else {
		fmt.Printf("  %s post-purge маркер НЕ записан (остатки%s) — первый deploy после такого purge сохранит keep-дефолт\n", r.warnMark(),
			ternary(len(unverified) > 0 || st.kernelDefFail || vLeft > 0, " и/или НЕ ПОДТВЕРЖДЕНО", ""))
	}
	// итоговый отчёт
	r.summary("ОТЧЁТ PURGE")
	fmt.Println("УДАЛЕНО/РЕНЕРСИРОВАНО: полный инвентарь (см. план выше) — свип " + verdict)
	fmt.Println("СОХРАНЕНО (решение C7): пакет iptables (общий зависимость Entware), openssh-server — по критерию (см. шаг выше)")
	fmt.Println("НЕ ТРОНУТО (владельческое): NVRAM-статики (атрибуция диффа — см. шаг ndm), authorized_keys (sha256-инвариант), :22/:222 (tcp-пробы), чужие пакеты, всё вне инвентаря")
	if backupLine != "" && !strings.Contains(backupLine, "NONE") {
		fmt.Println("БЭКАП: " + backupLine + " (ПЕРСИСТЕНТНЫЙ " + backupPersistentDir + " — переживает ребут; lifetime 30 дней/квота 2, снос старых таров — при следующем purge/reinstall; digest-пин в backup.state: restore только после digest-чека)")
	}
	if st.snapPath != "" {
		fmt.Println("NVRAM-СНАПШОТ (recovery): " + st.snapPath + " — состояние running-config/route ДО ревербов (tmpfs — исчезнет при ребуте; восстановление руками, если save был пропущен)")
	}
	// H5 ГЭП-5: re-supply subscription URL ПЕРЕД первым deploy (инцидент
	// 30.12: purge снёс kgate.yaml → шаблон=плейсхолдер → мёртвый туннель).
	// Сам URL не печатается (токен фида, CR-035) — только путь и форма
	// команды. Интерфейс для ноги H1 (deploy-сторона, НЕ переделана здесь):
	// backup.state sub=present + subfile=<путь>; файл 0600 `url: <URL>`;
	// staged-член opt/etc/kgate/subscription.recovery — внутри бэкап-тара.
	switch {
	case st.subRecovery:
		fmt.Println("RE-SUPPLY (ГЭП-5): subscription URL сохранён: " + backupPersistentDir + "/subscription.recovery (0600; backup.state: sub=present, subfile=…; копия и в бэкап-таре)")
		fmt.Println("  → перед первым deploy: kgate subscribe set-url \"$(sed -n 's/^url: //p' " + backupPersistentDir + "/subscription.recovery)\" (URL не выводится на экран команды — подстановка из файла; H1 обязана уметь авто-подхват из subfile= — задел для ноги H1)")
	case st.subURL != "":
		fmt.Println("RE-SUPPLY (ГЭП-5): subscription URL был в kgate.yaml, но recovery-файл не подтверждён — берите из бэкап-тара (opt/etc/kgate/kgate.yaml) либо у оператора; deploy на плейсхолдере блокируется (нога H1)")
	default:
		fmt.Println("RE-SUPPLY (ГЭП-5): subscription URL в kgate.yaml не найден/плейсхолдер — после reinstalла подписку даст оператор (kgate subscribe set-url <URL>), deploy обязан громко блокироваться на шаблоне (нога H1)")
	}
	return nil
}

// verbDefBad — измеренный глаголом main-default как остаток (kgate-флип;
// «none» красится отдельной вердикт-строкой и флагом kernelDefFail).
func verbDefBad(rep *kgpkReport) int {
	if rep.Def == "kgate" {
		return 1
	}
	return 0
}

func containsFold(list []string, sub string) bool {
	sub = strings.ToLower(sub)
	for _, l := range list {
		if strings.Contains(strings.ToLower(l), sub) {
			return true
		}
	}
	return false
}

func dedupStrs(list []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range list {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func provenanceWord(t string) string {
	if t == "" {
		return "неизвестный транспорт"
	}
	if t == "sh-lab" {
		return t + " — ЛАБА mock-ip (прод обязан netlink)"
	}
	return t
}

func shortSha(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}
