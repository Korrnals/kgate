// purge_v1198_h5_test.go — v1.19.8 H5 (волна-H, uninstall-safety): шесть
// гэпов purge, задокументированных живьём 31.12 (docs/plan-v1198.md
// «Спецификация H5»), + директивы архкома (netlink-only чистка/счёт,
// G-ISP-D preflight до сноса Proxy0/standby, «не измерено» = FAIL,
// смешанные пары = FAIL).
//
// Формат приёмки — прецеденты purge_test.go: мок-раннер purgeRouter
// (dispatch по фазовым маркерам + модель netlink-верба kgpkVerbReport) и
// живые shell-фикстуры там, где нужна POSIX-семантика. Каждый гэп —
// red-before/green-after: фикстура на СТАРОЙ логике воспроизводит ложный
// «clean» (мутация: git revert purge.go → эти тесты краснеют —
// показывает секцию «shows-red-on-mutation» в отчёте ноги).
package deploy

import (
	"strings"
	"testing"

	"kgate/internal/model"
)

// aliveTCPStub — до-not-touch tcp-пробы в фикстурах всегда живы (прецедент
// TestPurge_FullRun: эмулятор не диалит сеть).
func aliveTCPStub(t *testing.T) func() {
	saved := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	return func() { purgeTCPAlive = saved }
}

// ---- ГЭП-1 (И1/И2): G-ISP-D preflight — возврат main-default=ISP ДО сноса
// Proxy0/standby; не доказуемо → ABORT до разрушений ----

// C: инцидентный флип `default dev t2s0` + чинимый routeBefore → purge
// ЯВНО восстанавливает ISP-дефолт (netlink-верб, литералы из routeBefore) и
// прогон продолжается; ремонт ДО стопа стека.
func TestPurge_H5_GISPD_FlipRepairedBeforeDestruction(t *testing.T) {
	defer aliveTCPStub(t)()
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	// инцидент 31.12 живьём: kernel main-default на Proxy0-устройство
	rr.kernelDefLines = []string{"default dev t2s0"} // каноническая форма глагола
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge() при ремонтопригодном флипе должен пройти: %v", err)
	}
	// восстановленный ISP-дефолт (гвейт из routeBefore "0.0.0.0/0 192.168.1.254 ISP")
	if len(rr.kernelDefLines) != 1 || !strings.Contains(rr.kernelDefLines[0], "192.168.1.254") || strings.Contains(rr.kernelDefLines[0], "t2s0") {
		t.Fatalf("main-default не восстановлен на ISP: %v", rr.kernelDefLines)
	}
	if rr.eventIndex("routes-verb") > rr.eventIndex("stack-stop") {
		t.Errorf("ремонт main-default обязан предшествовать стопу стека (фикс 2): %v", rr.events)
	}
}

// D: отсутствие ISP-дефолта без ремонтного литерала (routeBefore пуст/без
// 0/0) → ГРОМКИЙ ABORT до стопа стека и ndm-ревербов (И2: из сломанного
// состояния purge усугубляет). На СТАРОМ purge.go фикстура красная: гейта нет,
// `no ip route 0.0.0.0/0 Proxy0` уезжает при любом состоянии базы.
func TestPurge_H5_GISPD_UnrepairableAbortsBeforeDestruction(t *testing.T) {
	defer aliveTCPStub(t)()
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.kernelDefLines = nil                       // дефолта нет вообще
	rr.routeRows = []string{"10.0.0.0/8 dev br0"} // ремонтный литерал не выводится
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	var perr error
	out := captureStdout(t, func() { perr = r.Purge() })
	if perr == nil {
		t.Fatal("G-ISP-D: purge без доказанного main-default=ISP обязан прерваться")
	}
	if !strings.Contains(out, "G-ISP-D") || !strings.Contains(out, "ПРЕРВАН до разрушений") {
		t.Fatalf("нет громкого баннера G-ISP-D/abort-формулировки:\n%s", out)
	}
	if !strings.Contains(perr.Error(), "НЕ тронут") {
		t.Errorf("возвращённая ошибка не говорит, что роутер не тронут: %v", perr)
	}
	// abort ДО разрушений: ни стопа, ни ndm-вербов, ни удалений
	for _, e := range purgeDestructiveEvents {
		if rr.saw(e) {
			t.Fatalf("разрушающий верб %q исполнен при отказе G-ISP-D: %v", e, rr.events)
		}
	}
	if rr.files["/opt/etc/kgate/kgate.yaml"] == "" {
		t.Error("файлы снесены при abort G-ISP-D")
	}
	if !rr.saw("lock-released") {
		t.Error("lease не снят после abort")
	}
}

// E: main-default НЕ ИЗМЕРЯЕМ ни вербом, ни fallback (нет бинаря глагола +
// /proc/net/route не читается) → тот же abort-класс (фикс 3: «не измерено» =
// FAIL, не «clean» и не продолжение вслепую).
func TestPurge_H5_GISPD_UnmeasurableAborts(t *testing.T) {
	defer aliveTCPStub(t)()
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.verbMissing = true
	no := false
	rr.procRouteReadable = &no
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	var perr error
	out := captureStdout(t, func() { perr = r.Purge() })
	if perr == nil || !strings.Contains(out, "НЕ ИЗМЕРЕНО") {
		t.Fatalf("неизмеримый main-default обязан абортить G-ISP-D (не измерено = FAIL): err=%v\n%s", perr, out)
	}
	for _, e := range []string{"stack-stop", "pins-revert", "files-rm"} {
		if rr.saw(e) {
			t.Fatalf("разрушение %q при неизмеримой базе: %v", e, rr.events)
		}
	}
}

// ---- ГЭП-2: t2s0/hev в инвентаре и снятии; residue красит вердикт ----

func TestPurge_H5_T2S0Hev_InventoryAndResidue(t *testing.T) {
	defer aliveTCPStub(t)()
	// инвентарь: новые элементы в реестре и плане (единый источник: план
	// рендерит Path, реестр — id; проверяем оба слоя)
	plan := PurgePlan(seedClientConfig())
	for _, want := range []string{"t2s0", "hev-socks5-tunnel", "main-default=ISP"} {
		if !strings.Contains(plan, want) {
			t.Errorf("план purge не накрывает H5-поверхность %q", want)
		}
	}
	found := map[string]bool{}
	for _, it := range purgeRegistry() {
		found[it.ID] = true
	}
	for _, id := range []string{"kernel-t2s0", "proc-hev-tunnel", "isp-main-default", "persistent-backup-subfile", "sub-recovery-staged", "kgate-yaml-file"} {
		if !found[id] {
			t.Errorf("реестр purge потерял H5 id %q", id)
		}
	}
	// residue plant: линк t2s0 не снимается глаголом → свип красит ОСТАТКОМ,
	// маркер не пишется (на старой логике t2s0 вообще невидим → «ЧИСТО»)
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.t2s0Survives = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	var perr error
	out := captureStdout(t, func() { perr = r.Purge() })
	_ = perr // контракт свипа: красит failures/вердикт (return error — не обязан)
	if r.Failures() == 0 {
		t.Fatal("выживший t2s0 обязан красить свип (ГЭП-2)")
	}
	if !strings.Contains(out, "t2s0 жив") {
		t.Fatalf("в вердикте нет строки t2s0-остатка:\n%s", out)
	}
	if _, ok := rr.files["/opt/etc/kgate-backup/purge-marker"]; ok {
		t.Error("post-purge маркер записан при живом t2s0 (вердикт лжёт)")
	}
}

// ---- ГЭП-3: busybox-ловушка — счётчик/чистка таблиц только netlink-вербом;
// «не измерено» = FAIL (plant ложного нуля) ----

// Старое поколение kgate на роутере (глагола нет) + ИЗМЕРЕННЫЕ procfs
// остатки правил → kernel-фаза громко абортит (на СТАРОМ purge.go фикстура
// зелёная ложью: `ip route show table 5401 || true` глушил rc=1 в ложный
// ноль, переживавшие правила не виделись).
func TestPurge_H5_BusyboxTrap_MeasuredResidueAborts(t *testing.T) {
	defer aliveTCPStub(t)()
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.verbMissing = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	var perr error
	out := captureStdout(t, func() { perr = r.Purge() })
	if perr == nil || !strings.Contains(out, "kernel-остатки после явной чистки") {
		t.Fatalf("proc-измеренные правила без верба обязаны абортить kernel-фазу (не ложный ноль): err=%v\n%s", perr, out)
	}
	if rr.saw("files-rm") {
		t.Error("файлы снесены при неподтверждённой kernel-чистке")
	}
}

// Старое поколение kgate + нулевые proc-остатки: таблицы всё равно
// не измеримы → доходит до свипа и красит НЕ ПОДТВЕРЖДЕНО, маркер не пишется.
func TestPurge_H5_BusyboxTrap_VerbMissingIsNotClean(t *testing.T) {
	defer aliveTCPStub(t)()
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	// убираем измеренные sh/proc-остатки (iptables-чистый роутер со старым
	// бинарём): путь должен дойти до свипа и покрасить неизмеренность
	rr.ipt4nat = nil
	rr.ipt4filter = nil
	rr.ipt6filter = nil
	rr.ipRules = nil
	rr.ipTables = map[string][]string{}
	rr.utkg = false
	rr.t2s0 = false
	rr.hevPids = nil
	rr.verbMissing = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	var perr error
	out := captureStdout(t, func() { perr = r.Purge() })
	_ = perr
	if r.Failures() == 0 {
		t.Fatal("routing-поверхности без netlink-верба не измеримы → вердикт обязан быть красным")
	}
	if !strings.Contains(out, "НЕ ПОДТВЕРЖДЕНО") {
		t.Fatalf("нет строки НЕ ПОДТВЕРЖДЕНО в выводе:\n%s", out)
	}
	if !rr.saw("files-rm") {
		t.Error("остальные фазы обязаны довестись до конца с честным красным вердиктом")
	}
	if _, ok := rr.files["/opt/etc/kgate-backup/purge-marker"]; ok {
		t.Error("маркер записан при неизмеренных правилах/таблицах")
	}
}

// ReadLive-отказ таблиц на живом вербе (unverified-класс глагола) — тот же
// FAIL-вердикт, а не ноль.
func TestPurge_H5_BusyboxTrap_UnreadableTablesPaintFail(t *testing.T) {
	defer aliveTCPStub(t)()
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.verbTablesUnread = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	var perr error
	out := captureStdout(t, func() { perr = r.Purge() })
	// правила при этом читаются/сняты, но вердикт таблиц НЕЛЬЗЯ назвать чистым
	if !strings.Contains(out, "НЕ ПОДТВЕРЖДЕНО") {
		t.Fatalf("нет НЕ ПОДТВЕРЖДЕНО при нечитаемых таблицах (perr=%v):\n%s", perr, out)
	}
	if _, ok := rr.files["/opt/etc/kgate-backup/purge-marker"]; ok {
		t.Error("маркер при нечитаемых таблицах записывать нельзя (не измерено ≠ чисто)")
	}
}

// ---- ГЭП-4: несколько правил на префе — del-до-пустого (netlink-структура);
// 3×pref 97 + 7850/7900/8000/96 снимаются все ----

func TestPurge_H5_MultiRuleDelUntilEmpty(t *testing.T) {
	defer aliveTCPStub(t)()
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.ipRules = []string{
		"97:\tfrom 192.168.1.86 lookup 5401",
		"97:\tfrom 192.168.1.87 lookup 5401",
		"97:\tfrom 192.168.1.88 lookup 5401",
		"96:\tfrom 192.168.1.86 lookup main",
		"7900:\tfrom 192.168.1.0/24 lookup 5401",
	}
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge() при множественных правилах обязан завершиться green (del-до-пустого верба): %v", err)
	}
	if len(rr.ipRules) != 0 {
		t.Errorf("правила пережили purge: %v", rr.ipRules)
	}
	// факт-лист свипа: rules=0 строкой
	// (зелёный прогон печатает блок «факт-лист kernel-поверхностей»)
}

// ---- ГЭП-5: recovery-копия subscription URL + re-supply инструкция ----

func TestPurge_H5_SubscriptionRecoveryAndResupply(t *testing.T) {
	defer aliveTCPStub(t)()
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	var perr error
	out := captureStdout(t, func() { perr = r.Purge() })
	if perr != nil {
		t.Fatalf("базовый прогон с recovery должен быть зелёным: %v", perr)
	}
	recPath := backupPersistentDir + "/subscription.recovery"
	rec := rr.files[recPath]
	if !strings.HasPrefix(rec, "url: https://feed.acme-units.test/s/7d99f2?token=UNITTEST-ONLY") {
		t.Fatalf("recovery-файл не содержит URL: %q", rec)
	}
	st := rr.files[backupStatePath]
	if !strings.Contains(st, "sub=present") || !strings.Contains(st, "subfile="+recPath) {
		t.Fatalf("backup.state без H5-строк sub=/subfile=:\n%s", st)
	}
	// staged-копия попала В ТАР (состав) — переживает rm-фазу как член
	bk := rr.backups[lastBackupPath(rr)]
	if bk == nil {
		t.Fatal("тар не создан в фикстуре")
	}
	if _, ok := bk.Data["opt/etc/kgate/subscription.recovery"]; !ok {
		t.Error("subscription.recovery нет в составе бэкап-тара (ГЭП-5: «в backup-тар»)")
	}
	// rm-фаза снесла каталог — персистентная копия жива
	if _, ok := rr.files["/opt/etc/kgate/subscription.recovery"]; ok {
		t.Error("staged-копия пережила rm-фазу вне тара (фикстура: свип бы красил)")
	}
	if !strings.Contains(out, "RE-SUPPLY (ГЭП-5)") || !strings.Contains(out, recPath) {
		t.Fatalf("в отчёте нет re-supply инструкции с путём:\n%s", out)
	}
	// CR-035: сам URL/токен в отчёт не печатается
	if strings.Contains(out, "UNITTEST-ONLY") || strings.Contains(out, "7d99f2") {
		t.Fatal("токен subscription URL утёк в stdout отчёта (CR-035)")
	}
}

// Плейсхолдерный/пустой URL → recovery не пишется, отчёт честный.
func TestPurge_H5_SubscriptionPlaceholderNoRecovery(t *testing.T) {
	defer aliveTCPStub(t)()
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	y, err := yamlMarshal(func() *model.Config {
		c := seedClientConfig()
		c.Subscription.URL = "https://provider.example/sub/key"
		return c
	}())
	if err != nil {
		t.Fatal(err)
	}
	rr.putFile("/opt/etc/kgate/kgate.yaml", string(y))
	r := newPurgeTestRunner(t, rr, func() *model.Config {
		c := seedClientConfig()
		c.Subscription.URL = "https://provider.example/sub/key"
		return c
	}())
	var perr error
	out := captureStdout(t, func() { perr = r.Purge() })
	if perr != nil {
		t.Fatalf("плейсхолдер URL не должен красить прогон (re-supply текстом): %v", perr)
	}
	if _, ok := rr.files[backupPersistentDir+"/subscription.recovery"]; ok {
		t.Error("recovery-файл создан для плейсхолдерного URL")
	}
	if !strings.Contains(out, "не найден/плейсхолдер") {
		t.Fatalf("нет честной строки о плейсхолдере в отчёте:\n%s", out)
	}
	if !strings.Contains(rr.files[backupStatePath], "sub=absent") {
		t.Error("backup.state без sub=absent (интерфейс H1 должен отличать случай)")
	}
}

// parseBackupState: новые опциональные поля + charset-барьер subfile.
func TestPurge_H5_BackupStateSubFields(t *testing.T) {
	st, err := parseBackupState("format=1\nfloor=1.19.6\ncreator=1.19.8\ncreated=1\ntar=/opt/etc/kgate-backup/kgate-backup-x.tar.gz\ndigest=" + strings.Repeat("a", 64) + "\nsub=present\nsubfile=/opt/etc/kgate-backup/subscription.recovery\n")
	if err != nil || st.Sub != "present" || st.SubFile != "/opt/etc/kgate-backup/subscription.recovery" {
		t.Fatalf("sub/subfile не разобраны: %+v err=%v", st, err)
	}
	// легаси-тар без новых строк — вето и парсинг не затронуты
	st2, err := parseBackupState("format=1\ntar=/opt/etc/kgate-backup/kgate-backup-x.tar.gz\ndigest=" + strings.Repeat("b", 64) + "\n")
	if err != nil || st2.Sub != "" || st2.SubFile != "" {
		t.Fatalf("легаси-стейт сломан: %+v err=%v", st2, err)
	}
	// подставной subfile вне каталога/charset — Sub=invalid, путь обнулён
	st3, err := parseBackupState("format=1\ntar=/opt/etc/kgate-backup/kgate-backup-x.tar.gz\ndigest=" + strings.Repeat("c", 64) + "\nsub=present\nsubfile=/tmp/x;rm\n")
	if err != nil || st3.SubFile != "" || st3.Sub != "invalid" {
		t.Fatalf("charset/prefix-барьер subfile не сработал: %+v err=%v", st3, err)
	}
}

// ---- ГЭП-6: вердикт-факт-лист kernel-поверхностей; «не измерено» = FAIL;
// смешанная пара = FAIL ----

// Зелёный прогон печатает факт-лист ПО КАЖДОЙ поверхности с указанием, чем
// подтверждена (netlink-верб / sh-счётчик), и НЕ лезет в интернет-базу с
// ноутбука (egress-пробы в выводе нет — фикс 3).
func TestPurge_H5_FactListGreen(t *testing.T) {
	defer aliveTCPStub(t)()
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	out := captureStdout(t, func() {
		if err := r.Purge(); err != nil {
			t.Fatalf("Purge: %v", err)
		}
	})
	for _, want := range []string{
		"факт-лист kernel-поверхностей",
		"main-default: isp",
		"ip rules 96/97/7850/7900/8000: 0",
		"таблицы 5401-5404: 5401=empty 5402=empty 5403=empty 5404=empty",
		"t2s0: absent",
		"hev-socks5-tunnel: absent",
		"iptables-цепи KILLSWITCH/KGEXITNAT/SBREDIRECT",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("факт-лист не несёт %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "НЕ ПОДТВЕРЖДЕНО") {
		t.Errorf("зелёный прогон с измеренными поверхностями не должен красить НЕ ПОДТВЕРЖДЕНО:\n%s", out)
	}
}

// M7 non-redundancy (волна-H close, оговорка подписи H5): расходится ОТЧЁТ
// глагола — финальный --check-only свип несёт KGPK=left=2 при полностью зелёном
// POST-дампе (rules 0, таблицы empty, линки absent, def=isp, sh-счётчик 0).
// Единственный стражник случая — vLeft: leftovers/unverified по POST-строкам
// пусты by construction, поэтому мутация «vLeft == 0 из clean» (прежняя M7 —
// на живых тестах давала зелёный) красит ЭТОТ тест. vLeft как стражник —
// оставлен; избыточность закрыта фикстурой, не удалением.
func TestPurge_H5_VerbSelfReportDiverges(t *testing.T) {
	defer aliveTCPStub(t)()
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.verbCheckOnlyLeft = 2
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	out := captureStdout(t, func() { _ = r.Purge() })
	if r.Failures() == 0 {
		t.Fatal("расходящийся отчёт глагола не имеет права выходить чистым (вердикт обязан быть красным)")
	}
	if !strings.Contains(out, "РАСХОЖДЕНИЕ ОТЧЁТА ГЛАГОЛА") || !strings.Contains(out, "left=2") {
		t.Fatalf("вердикт не назвал расхождение отчёта глагола:\n%s", out)
	}
	if strings.Contains(out, "ЧИСТО: каждый элемент инвентаря отсутствует") {
		t.Fatalf("расходящийся self-report не имеет права печатать «ЧИСТО»:\n%s", out)
	}
	if _, ok := rr.files["/opt/etc/kgate-backup/purge-marker"]; ok {
		t.Error("post-purge маркер записан при красном вердикте свипа")
	}
}

// Смешанная пара (фикс 3): рефьюз netlink-свипа при измеренных остатках —
// kernel-фаза обязана сорваться громко, а не «проглотить» и поехать дальше.
func TestPurge_H5_MixedPair_SweepRefused(t *testing.T) {
	defer aliveTCPStub(t)()
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.verbSweepRefuses = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	var perr error
	out := captureStdout(t, func() { perr = r.Purge() })
	if perr == nil {
		t.Fatal("refused-свип с живыми правилами/таблицами обязан абортить kernel-фазу (смешанная пара ≠ чистота)")
	}
	if !strings.Contains(out, "kernel-остатки после явной чистки") {
		t.Fatalf("нет громкого текста остатков:\n%s", out)
	}
	if rr.saw("files-rm") {
		t.Error("файлы снесены при неподтверждённой kernel-чистке")
	}
}

// Гейт глагола на роутере (нет живого purge-lease — копия прод-формы):
// мутации отказаны, поверхности НЕ ПОДТВЕРЖДЕНЫ, вердикт красный.
func TestPurge_H5_VerbGateRefusalUnverified(t *testing.T) {
	defer aliveTCPStub(t)()
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.verbGateRefusal = true
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	var perr error
	out := captureStdout(t, func() { perr = r.Purge() })
	// check-only работает (гейт не трогает read-only), свипы отказаны →
	// пережившие правила красят re-probe → abort kernel-фазы
	if perr == nil && !strings.Contains(out, "НЕ ПОДТВЕРЖДЕНО") {
		t.Fatalf("отказ мутирующего режима обязан либо абортить, либо красить НЕ ПОДТВЕРЖДЕНО: err=%v\n%s", perr, out)
	}
}

// ---- инвариант sh-зоны: очистка таблиц/правил НЕ в purgeKernelCleanScript ----

// Регресс ГЭП-3: sh-скрипт явной чистки больше не содержит ip-вербов для
// таблиц/префов (busybox-ловушка возвращена быть не может), netlink-вызов —
// единственный путь; iptables/utkg (вне table-дефекта) остаются.
func TestPurge_H5_CleanScriptNoShTableVerbs(t *testing.T) {
	c := &model.Config{}
	c.Host = "192.0.2.1"
	r := New(c, false)
	r.ssh = &fakeTransport{respond: func(s string) (string, error) {
		if strings.Contains(s, "iptables -t nat -S OUTPUT") {
			return "", nil
		}
		return "", nil
	}}
	script := r.purgeKernelCleanScript([]string{"5399"})
	for _, banned := range []string{"route flush table", "rule del pref"} {
		if strings.Contains(script, banned) {
			t.Fatalf("sh-чистка вернулась к table/rule вербам (ГЭП-3 регресс): %q", banned)
		}
	}
	if !strings.Contains(script, "ip link del utkg") {
		t.Error("sh-ветка utkg потеряна (единственный sh-допустимый линк-верб)")
	}
	// счётчик — без ip route show table / ip rule show (netlink-only)
	cnt := purgeKernelCountScript([]string{"5399"}, true)
	for _, banned := range []string{"route show table", "ip rule show"} {
		if strings.Contains(cnt, banned) {
			t.Fatalf("sh-счётчик вернулся к %q (ложный ноль busybox — ГЭП-3)", banned)
		}
	}
	// H5 маркеры на месте
	for _, want := range []string{"KLINK=t2s0=present", "hev-socks5-tunnel", "KPROC_RULES", "KROUTEPROC-BEGIN"} {
		if !strings.Contains(cnt, want) {
			t.Errorf("счётчик без маркера %q", want)
		}
	}
	// глагол: whitelist имён + bad-via + del-default квотирование
	vs := purgeVerbSweepScript(true, []string{"default dev t2s0", "default; rm -rf /"}, []string{"203.0.113.77", "77.88.8.8"}, "192.168.1.254", "", []string{"utkg", "t2s0", "eth0"}, true)
	if !strings.Contains(vs, "--del-default 'default dev t2s0'") {
		t.Errorf("валидный del-default не интерполярован:\n%s", vs)
	}
	if strings.Contains(vs, "rm -rf") {
		t.Error("неликвидная default-строка прошла барьер purgeCanonicalDefault в sh")
	}
	if !strings.Contains(vs, "--bad-via 203.0.113.77,77.88.8.8") {
		t.Error("--bad-via не собран")
	}
	if strings.Contains(vs, "--del-link eth0") {
		t.Error("чужое имя линка прошло барваллист (do-not-touch)")
	}
	if !strings.Contains(vs, "--post-ndm") || !strings.Contains(vs, "--kill-hev") {
		t.Error("post-ndm флаги потеряны")
	}
}

// Классификация fallback/литералов — юнит-уровень (чистые функции).
func TestPurge_H5_Classifiers(t *testing.T) {
	// /proc/net/route little-endian hex
	if got := parseHexLEIPv4("0101A8C0"); got != "192.168.1.1" {
		t.Errorf("parseHexLEIPv4 = %q", got)
	}
	if got := parseHexLEIPv4("zz"); got != "" {
		t.Errorf("мусорный hex должен давать пустую строку, got %q", got)
	}
	ips := map[string]bool{"203.0.113.77": true}
	if c := classifyProcDefaults([]string{"ppp0 0101A8C0"}, true, ips); c != "isp" {
		t.Errorf("ppp0 default = %q, want isp", c)
	}
	if c := classifyProcDefaults([]string{"t2s0 00000000"}, true, ips); c != "kgate" {
		t.Errorf("dev t2s0 = %q, want kgate", c)
	}
	if c := classifyProcDefaults([]string{"eth3 54656DB0"}, true, map[string]bool{"176.109.101.84": true}); c != "kgate" {
		t.Errorf("via kgate-IP (bad-set) = %q, want kgate", c)
	}
	if c := classifyProcDefaults(nil, true, ips); c != "none" {
		t.Errorf("пусто = %q, want none", c)
	}
	if c := classifyProcDefaults(nil, false, ips); c != "unreadable" {
		t.Errorf("не читается = %q, want unreadable", c)
	}
	// restore-кандидат: first ISP default line, туннельные строки пропущены
	via, dev := purgeRestoreCandidate("0.0.0.0/0 Proxy0\n0.0.0.0/0 192.168.1.254 ISP\n")
	if via != "192.168.1.254" || dev != "" {
		t.Errorf("restore via/dev = %q/%q", via, dev)
	}
	via, dev = purgeRestoreCandidate("0.0.0.0/0 ppp0\n")
	if via != "" || dev != "ppp0" {
		t.Errorf("point-to-point restore = %q/%q, want ''/ppp0", via, dev)
	}
	via, dev = purgeRestoreCandidate("")
	if via != "" || dev != "" {
		t.Errorf("пустой routeBefore обязан давать пустую пару")
	}
	// canonical-default барьер: строка с shell-метой в dev-токене ОТБРАСЫВАЕТСЯ
	// целиком (fail-safe: не реконструируем из недоверенного вывода)
	if c := purgeCanonicalDefault(`default dev t2s0"; rm -rf /`); c != "" {
		t.Errorf("барьер пропустил мету: %q", c)
	}
	if c := purgeCanonicalDefault("default"); c != "" {
		t.Errorf("голый default не идентификатор, got %q", c)
	}
	if c := purgeCanonicalDefault("10.0.0.0/8 dev br0"); c != "" {
		t.Errorf("не-default строка принята: %q", c)
	}
	// subscription URL барьер (плейсхолдеры do-not-capture)
	for _, bad := range []string{"", "  ", "https://provider.example/sub", "https://hy2.example.com/x", "http://example.com/"} {
		if purgeSubURLOK(bad) != "" {
			t.Errorf("плейсхолдер %q не отсеян", bad)
		}
	}
	for _, good := range []string{"https://feed.acme-units.test/s?k=1", "https://sub.acme-providers.net/x"} {
		if purgeSubURLOK(good) == "" {
			t.Errorf("легитимный URL %q отсеян зря", good)
		}
	}
}

// lastBackupPath — newest fake-backup tar path in the emulator.
func lastBackupPath(rr *purgeRouter) string {
	last := ""
	for p := range rr.backups {
		if p > last {
			last = p
		}
	}
	return last
}
