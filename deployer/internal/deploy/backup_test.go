// backup_test.go — тесты персистентного бэкап-тара и хирургического restore
// (волна kgate 1.19.6, фаза P4 контракта ADR-0005 / архком KGATE/P3).
// Роутер — purgeRouter/reinstallRouter (Go-зеркала эффектов; прецедент
// purge_test.go). Пины:
//
//	путь/права   — персистентный каталог /opt/etc/kgate-backup (0700), тар и
//	               digest-стейт 0600; тар НЕ внутри /opt/etc/kgate (rm-фаза
//	               purge снесла бы его собственной инвентарной rm);
//	digest-пин   — sha256 тара → root-only стейт при создании; restore только
//	               после digest-чека; mismatch/отсутствие = veto-отказ (вето
//	               «restore без digest запрещён навсегда»);
//	whitelist    — absolute/«..»-член = отказ ДО любой распаковки; члены вне
//	               whitelist (логи/home/spool) — честный skip, не отказ;
//	digest-форма — digest стейта строго [0-9a-f]{64} (SEC P3-1): повреждённый
//	               digest-стейт = отказ до всякого sh (интерполяция в скрипты);
//	umask/форма  — обе restore-копии открывает umask 077 (SEC P3-2); recheck
//	               до первого извлечения у каждой копии; в file-скрипте нет
//	               top-level `continue` (P3-POSIX, busybox ash);
//	хирургия     — restore учётной строки kgate: чужие строки passwd/group
//	               байт-инвариантны (md5), mv-атомарность, ЦЕЛАЯ замена
//	               passwd/group = veto-отказ;
//	version-floor— движок ниже пола тара = отказ с честным сообщением;
//	reboot       — restore после «ребута»: новый роутер/Runner, стейт и тар
//	               читаются с флеша (RAM-состояния нет);
//	инвентарь    — BK_RETENTION-строка в выводе purge (операция знает о
//	               существующих тарах, снос по lifetime честно отчитывается).
//
// Слепые зоны эмулятора (честно, зеркало purge_test.go): shell lifetime/
// mtime-логика retention не исполняется (staleBackupPaths задаёт
// «просроченные»; shell-форма запинена shape-тестом); реальные tar-байты не
// строятся (fakeTarDigest — детерминированная сериализация членов; подмена
// контента = другой digest, как sha256sum на реальном файле).
package deploy

import (
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// ---- shape-пины (форма скриптов — байт-литералы инвариантов) ----

// TestBackup_RetentionPolicyTextSingleSource — волна 3B quality P3-4:
// retention-политика в help/plan/banner/отчёте — ОДНА константа,
// производная от ИСПОЛНЯЕМЫХ чисел (lifetime = backupTarLifetimeSeconds,
// квота = новый + backupQuorumKeepPrev предыдущих), а не пять литеральных
// копий. Пин: сверка производной + интерполяция PurgePlan (reinstall-сайты
// пинит TestReinstall_RetentionPolicyTextInterpolated, Long-сайты — тесты
// main).
func TestBackup_RetentionPolicyTextSingleSource(t *testing.T) {
	want := fmt.Sprintf("lifetime %dд/квота %d", backupTarLifetimeSeconds/(24*60*60), backupQuorumKeepPrev+1)
	if BackupRetentionPolicyText != want {
		t.Errorf("константа разошлась с числами retention: got %q, want %q", BackupRetentionPolicyText, want)
	}
	if !strings.Contains(PurgePlan(seedClientConfig()), BackupRetentionPolicyText) {
		t.Error("PurgePlan не интерполирует константу retention")
	}
}

// TestBackup_ScriptShapePersistent — персистентный путь, 0700-каталог,
// 0600-тар, digest-стейт через mv-атомарность, retention-отчёт, чистка
// частичного файла (наследие каскада P2-6 сохранено).
func TestBackup_ScriptShapePersistent(t *testing.T) {
	s := sharedBackupScript()
	for _, want := range []string{
		"dir=" + backupPersistentDir,              // путь задокументированной константы
		"mkdir -p \"$dir\" && chmod 700 \"$dir\"", // каталог 0700 (root-only)
		"umask 077",                            // тар/стейт 0600 через umask
		"( umask 077 && { printf 'format=",     // стейт 0600 через umask (волна-2 F3)
		"chmod 600 \"$bk\"",                    // явный chmod тара
		"tar -tzf",                             // integrity (каскад P2-6)
		`tar -czf "$bk" $p ) || { rm -f "$bk"`, // частичный файл чистится
		"sha256sum \"$bk\"",                    // digest-пин при создании
		"printf 'format=",                      // стейт = форматированные данные
		"floor=" + backupFormatFloor,           // version-floor вшит создателем
		backupStatePath + ".new && mv -f",      // mv-атомарная запись стейта
		`[ "$f" = "$bk" ] && continue`,         // create-then-trim: новый тар — не кандидат на снос
		"[ \"$qp\" -le " + fmt.Sprint(backupQuorumKeepPrev) + " ]",  // квота из константы (P3-6, волна-2)
		"BK_RETENTION=kept=$kept removed=$removed expired=$expired", // честный retention-отчёт
	} {
		if !strings.Contains(s, want) {
			t.Errorf("скрипт бэкапа без %q (P4):\n%s", want, s)
		}
	}
	// create-then-trim (волна-2 F2): сноса ДО создания нового быть не должно —
	// старый порядок «retention → rm state → tar» запрещён (провал создания
	// оставит ноль таров при честном abort)
	if strings.Contains(s, `kept" -eq 0 ]; then rm -f `+backupStatePath) {
		t.Error("retention сносит state ДО создания нового тара — create-then-trim нарушен")
	}
	// порядок: retention-цикл строго ПОСЛЕ mv-записи digest-стейта нового тара
	iState := strings.Index(s, backupStatePath+".new && mv -f")
	iLoop := strings.Index(s, "for f in $(ls -1t")
	if iState < 0 || iLoop < 0 || iLoop < iState {
		t.Error("retention-цикл не после записи digest-стейта — create-then-trim нарушен (F2)")
	}
	// путь НЕ внутри /opt/etc/kgate — rm -rf /opt/etc/kgate инвентарной фазы
	// снёс бы тар собственной рукой (обоснование выбора sibling в шапке)
	if strings.Contains(s, "dir=/opt/etc/kgate/") {
		t.Error("тар внутри /opt/etc/kgate — purge снесёт его rm-фазой инвентаря")
	}
	// провал записи digest-стейта = провал бэкапа (тар без пина мёртв по построению)
	if !strings.Contains(s, "PURGE_BACKUP=FAILED (digest-стейт не записан)") {
		t.Error("запись стейта не fail-loud — возможен тар без digest-пина")
	}
}

// TestBackup_RestoreScriptShapeVetoes — хирургический restore: mv-атомарность
// (никаких cat > live), md5-инвариант чужих строк, транзит чистится; ЦЕЛАЯ
// замена passwd/group из тара невозможна по построению; повторная TOCTOU-
// сверка digest стоит ДО любого извлечения (волна-2 F5).
func TestBackup_RestoreScriptShapeVetoes(t *testing.T) {
	digest := strings.Repeat("a", 64)
	s := backupAccountRestoreScript("/opt/etc/kgate-backup/x.tar.gz", digest)
	// зеркало purgeAccountScript: mv-атомарность + md5-инвариант
	for _, want := range []string{
		`mv -f "$p.restore" "$p"`, `mv -f "$g.restore" "$g"`,
		`grep -v "^kgate:" "$p" | md5sum`, `grep -v "^kgate:" "$g" | md5sum`,
		`[ "$pre" = "$post" ]`,
		"ERR-INVARIANT (чужие строки изменились!)", "ERR-INVARIANT-GROUP",
		`rm -f "$p.restore" "$g.restore"`,
		// TOCTOU-гвард (волна-2 F5): recheck digest до распаковки
		`sha256sum '/opt/etc/kgate-backup/x.tar.gz'`,
		`[ "$S" = '` + digest + `' ] || { echo "BK_DIGEST=RECHECK-MISMATCH"; exit 1; }`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("скрипт хирургического restore без %q:\n%s", want, s)
		}
	}
	// truncate-запись живых учётных файлов запрещена (каскад P2-12 lockout)
	for _, bad := range []string{`cat > "$p"`, `cat > "$g"`, `> "$p"`, `> "$g"`} {
		if strings.Contains(s, bad) {
			t.Errorf("truncate-запись живого passwd/group: %q (lockout при обрыве)", bad)
		}
	}
	// ЦЕЛАЯ замена из тара: единственные пути содержимого тара — grep "^kgate:"
	// (строка), ни одного «член → файл целиком»
	if strings.Contains(s, `tar -xzOf '/opt/etc/kgate-backup/x.tar.gz' opt/etc/passwd >`) {
		t.Error("скрипт пишет член passwd целиком в живой файл — вето ADR-0005 нарушено")
	}
	for _, want := range []string{`opt/etc/passwd 2>/dev/null | grep "^kgate:"`, `opt/etc/group 2>/dev/null | grep "^kgate:"`} {
		if !strings.Contains(s, want) {
			t.Errorf("из тара берётся только строка kgate (%q отсутствует)", want)
		}
	}
	// порядок (QA P2-1, зеркало file-пина): recheck стоит ДО первого
	// извлечения из тара, а не «где-то в скрипте»
	iRe := strings.Index(s, "BK_DIGEST=RECHECK-MISMATCH")
	iEx := strings.Index(s, "tar -xzOf")
	if iRe < 0 || iEx < 0 || iEx < iRe {
		t.Error("TOCTOU recheck не ПЕРЕД первым tar -xzOf — извлечение началось бы без сверки (F5)")
	}
	// SEC P3-2 (каскад волна-2): первой строкой umask 077 — транзиты .restore
	// несут passwd/group-хэши (под дефолтным 022 рождались world-readable до
	// chmod); итоговый chmod 0644 живых учётных файлов при этом НЕ меняется
	if !strings.HasPrefix(s, "umask 077\n") {
		t.Error("account-скрипт не начинается с umask 077 — секретный транзит под дефолтным umask")
	}
}

// TestBackup_FilesRestoreScriptShapeTOCTOU — зеркальный shape-пин file-
// скрипта (QA P2-1): свой RECHECK стоит строго до первого tar -xzOf (прежде
// пин был только у account-скрипта, и мутант «вырезать recheck из file-
// скрипта» проходил); umask 077 первой строкой (SEC P3-2); НИ одного
// top-level `continue` (P3-POSIX, design-pre: блоки членов развёрнуты вне
// цикла, busybox ash — синтаксическая ошибка, restore мёртв на поле, тот же
// класс F1); классы отчёта ERR-extract/ERR-empty/ERR-mv/restored и chmod по
// классу сохранены.
func TestBackup_FilesRestoreScriptShapeTOCTOU(t *testing.T) {
	digest := strings.Repeat("a", 64)
	tar := "/opt/etc/kgate-backup/x.tar.gz"
	s := backupFilesRestoreScript(tar, digest,
		[]string{"/opt/etc/kgate"},
		[]string{"opt/etc/kgate/ca.crt", "opt/etc/init.d/S99kgate"})
	recheck := `[ "$S" = '` + digest + `' ] || { echo "BK_DIGEST=RECHECK-MISMATCH"; exit 1; }`
	for _, want := range []string{
		`sha256sum '` + tar + `'`, recheck,
		"mkdir -p '/opt/etc/kgate'", "BK_DIR=created:/opt/etc/kgate",
		"tar -xzOf '" + tar + "' 'opt/etc/kgate/ca.crt'",
		"BK_FILE=ERR-extract:opt/etc/kgate/ca.crt",
		"BK_FILE=ERR-empty:opt/etc/kgate/ca.crt",
		"BK_FILE=ERR-mv:opt/etc/kgate/ca.crt",
		"BK_FILE=restored:opt/etc/kgate/ca.crt",
		"chmod 0600 '/opt/etc/kgate/ca.crt.new'", // конфиг-класс — секрет
		"chmod 0755 '/opt/etc/init.d/S99kgate.new'",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("file-restore скрипт без %q:\n%s", want, s)
		}
	}
	iRe := strings.Index(s, recheck)
	iEx := strings.Index(s, "tar -xzOf")
	if iRe < 0 || iEx < 0 || iEx < iRe {
		t.Error("TOCTOU recheck file-скрипта не перед первым tar -xzOf (F5)")
	}
	if !strings.HasPrefix(s, "umask 077\n") {
		t.Error("file-скрипт не начинается с umask 077 — транзитные .new и whitelist-каталоги под дефолтным umask (SEC P3-2)")
	}
	if strings.Contains(s, "continue") {
		t.Error("file-скрипт содержит `continue` вне цикла — busybox ash: syntax error, весь restore мёртв (P3-POSIX)")
	}
}

// ---- digest-пин: happy + mismatch ----

// TestBackup_DigestPinHappy — purge создаёт персистентный тар + digest-стейт;
// sha256 в стейте == digest тара; строка PURGE_BACKUP несёт digest.
func TestBackup_DigestPinHappy(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v (failures=%d)", err, r.Failures())
	}
	st, ok := rr.files[backupStatePath]
	if !ok {
		t.Fatal("digest-стейт не записан в персистентный каталог")
	}
	parsed, perr := parseBackupState(st)
	if perr != nil {
		t.Fatalf("стейт не парсится: %v\n%s", perr, st)
	}
	if len(rr.backups) != 1 {
		t.Fatalf("ожидался ровно один тар в персистентном каталоге: %v", keysOf(rr.backups))
	}
	for path, bk := range rr.backups {
		if path != parsed.Tar {
			t.Errorf("стейт указывает на %q, тар лежит в %q", parsed.Tar, path)
		}
		if got := fakeTarDigest(bk); got != parsed.Digest {
			t.Errorf("digest-пин разошёлся: стейт %s, тар %s", parsed.Digest, got)
		}
		if !rr.dirs[backupPersistentDir] {
			t.Error("персистентный каталог не отмечен на flash-модели")
		}
	}
	if parsed.Floor != backupFormatFloor {
		t.Errorf("floor в стейте %q, ожидался %q", parsed.Floor, backupFormatFloor)
	}
}

// TestRestore_DigestMismatchRefuses — ВЕТО-ТЕСТ: тар подменён ПОСЛЕ записи
// digest-стейта → restore отказывает ДО любой распаковки/мутации.
func TestRestore_DigestMismatchRefuses(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()
	savedVer := backupEngineVersionFn
	backupEngineVersionFn = func() string { return "1.19.6" }
	defer func() { backupEngineVersionFn = savedVer }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.corruptBackup = true // подмена тара после записи стейта
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v", err)
	}
	err := r.RestorePersistentBackup()
	var refused *BackupRestoreRefused
	if !errors.As(err, &refused) {
		t.Fatalf("ожидался veto-отказ BackupRestoreRefused, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "digest-МИСМАТЧ") {
		t.Fatalf("отказ обязан честно назвать digest-мисматч: %v", err)
	}
	// распаковки/мутаций не было (вето соблюдено до шага файлов/учётки)
	if rr.saw("restore-files") || rr.saw("restore-account") {
		t.Fatalf("restore при digest-мисматче начал распаковку: %v", rr.events)
	}
}

// TestRestore_NoDigestStateRefusedForever — ВЕТО-ТЕСТ: стейта нет → restore
// запрещён НАВСЕГДА (включая legacy-тары /tmp эпохи до P4 — у них стейта нет).
func TestRestore_NoDigestStateRefusedForever(t *testing.T) {
	savedVer := backupEngineVersionFn
	backupEngineVersionFn = func() string { return "1.19.6" }
	defer func() { backupEngineVersionFn = savedVer }()

	rr := newPurgeRouter(t)
	delete(rr.files, backupStatePath) // стейта нет — «legacy-тар» /tmp эпохи до P4
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	err := r.RestorePersistentBackup()
	if !errors.As(err, new(*BackupRestoreRefused)) {
		t.Fatalf("ожидался veto-отказ, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "запрещён навсегда") {
		t.Fatalf("отказ обязан называть вечное вето: %v", err)
	}
	if rr.saw("restore-files") || rr.saw("restore-account") {
		t.Fatal("restore без digest-стейта начал распаковку — вето нарушено")
	}
}

// TestRestore_RecheckDigestTOCTOU — волна-2 F5 + QA P2-1 (фикс-подсрез):
// тар, заменённый МЕЖДУ Go-сверкой digest и распаковкой (TOCTOU-окно),
// рвётся повторной сверкой В restore-скрипте (RECHECK-MISMATCH) — veto-отказ
// без мутаций. У окна ДВА независимых recheck'а (учётка и файлы) — значит
// подмены две, независимые, и отказ обязан назвать ШАГ («учётки» vs
// «файлов»): прежний общий ассерт «повторной сверке» оставлял зелёным
// мутант «вырезать recheck из file-скрипта» (убит также shape-пином
// TestBackup_FilesRestoreScriptShapeTOCTOU).
func TestRestore_RecheckDigestTOCTOU(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()
	savedVer := backupEngineVersionFn
	backupEngineVersionFn = func() string { return "1.19.6" }
	defer func() { backupEngineVersionFn = savedVer }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v", err)
	}
	pwAfterPurge := rr.files["/opt/etc/passwd"]
	st, perr := parseBackupState(rr.files[backupStatePath])
	if perr != nil {
		t.Fatalf("стейт не парсится: %v", perr)
	}

	// подмена №1 — окно УЧЁТКИ: recheck account-скрипта рвёт до извлечения,
	// file-шаг до отказного account не начинается вовсе
	rr.tamperAtRecheck = true
	err := r.RestorePersistentBackup()
	var refused *BackupRestoreRefused
	if !errors.As(err, &refused) {
		t.Fatalf("ожидался veto-отказ TOCTOU (учётка), got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "повторной сверке ПЕРЕД распаковкой учётки") {
		t.Fatalf("отказ обязан назвать шагом учётную ветку, а не сверку вообще: %v", err)
	}
	if got := rr.files["/opt/etc/passwd"]; got != pwAfterPurge {
		t.Error("учётка мутировала при TOCTOU-отказе — распаковка началась до recheck")
	}
	if rr.saw("restore-files") {
		t.Fatalf("file-шаг при отказной учётке начат быть не может: %v", rr.events)
	}
	rr.tamperAtRecheck = false

	// подмена №2 — независимая: учётка чиста, рвёт СВОЙ recheck file-шаг
	// (вторая линия обороны). Учётка при этом легитимно восстановлена —
	// отказ касается только распаковки файлов.
	rr.tamperFilesRecheck = true
	err = r.RestorePersistentBackup()
	if !errors.As(err, &refused) {
		t.Fatalf("ожидался veto-отказ TOCTOU (файлы), got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "повторной сверке ПЕРЕД распаковкой файлов") {
		t.Fatalf("отказ обязан назвать шагом файловую ветку (а не учётку): %v", err)
	}
	// ни один whitelisted-файл не материализован: recheck стоит ДО первого tar
	for _, p := range []string{"/opt/etc/kgate/ca.crt", "/opt/etc/kgate/kgate.yaml", "/opt/etc/sing-box/config.json"} {
		if _, ok := rr.files[p]; ok {
			t.Errorf("файл %s восстановлен вопреки RECHECK-MISMATCH file-шага — распаковка пошла до сверки", p)
		}
	}
	rr.tamperFilesRecheck = false

	// прямой вызов file-шага под окном (листинг мог измениться между шагами) —
	// то же вето без оркестратора, и контрольный зелёный прогон после снятия
	if err := r.restoreBackupFiles(st.Tar, st.Digest, []string{"opt/etc/kgate/ca.crt"}, nil); err != nil {
		t.Fatalf("без подмены прямой file-шаг обязан проходить (контроль корректности фейка): %v", err)
	}
	if got := rr.files["/opt/etc/kgate/ca.crt"]; got == "" {
		t.Fatal("контрольный file-restore не восстановил ca.crt — тест некорректен")
	}
	rr.tamperFilesRecheck = true
	if err := r.restoreBackupFiles(st.Tar, st.Digest, []string{"opt/etc/kgate/ca.crt"}, nil); err == nil || !strings.Contains(err.Error(), "ПЕРЕД распаковкой файлов") {
		t.Fatalf("file-шаг обязан рвать TOCTOU своим recheck: %v", err)
	}
}

// TestRestore_DigestStateCorruptedRefused — SEC P3-1 (каскад волна-2, фикс-
// подсрез): прежняя проверка digest «по длине !=64» пропускала 64-символьные
// строки с кавычкой/`;`/backtick — digest интерполируется в одинарно-квоченные
// sh-литералы обоих restore-скриптов (`[ "$S" = '…' ]`), выход из кавычения
// был возможен. Теперь форма строгая: [0-9a-f]{64}; стейт чужой формы —
// «digest-стейт повреждён», отказ на parseBackupState ДО всякого sh (в
// интеграции — не исполняется даже скрипт чтения digest/листинга).
func TestRestore_DigestStateCorruptedRefused(t *testing.T) {
	for _, evil := range []string{
		strings.Repeat("a", 63) + "'",    // ровно 64: закрывает одинарную кавычку
		strings.Repeat("a", 62) + "';#",  // кавычка + разделитель команд
		strings.Repeat("a", 60) + "`id`", // command substitution
		strings.Repeat("a", 60) + "||x:", // логический взлом проверки
		strings.Repeat("A", 64),          // верхний регистр — sha256sum так не печатает
		strings.Repeat("g", 60) + "1234", // вне hex-алфавита
		strings.Repeat("0", 63),          // короткая (старая проверка и её ловила)
	} {
		state := "format=" + backupStateFormat + "\ntar=" + backupPersistentDir + "/x.tar.gz\ndigest=" + evil + "\n"
		_, err := parseBackupState(state)
		if err == nil {
			t.Errorf("digest %q (%d) прошёл форму — дыра в [0-9a-f]{64}", evil, len(evil))
			continue
		}
		if !strings.Contains(err.Error(), "digest-стейт повреждён") {
			t.Errorf("отказ обязан честно назвать повреждённый digest-стейт: %v", err)
		}
	}
	// валидный sha256-hex проходит (страховка от перекоса проверки)
	good := strings.Repeat("ab", 32)
	st, err := parseBackupState("format=" + backupStateFormat + "\ntar=" + backupPersistentDir + "/x.tar.gz\ndigest=" + good + "\n")
	if err != nil || st == nil || st.Digest != good {
		t.Fatalf("валидный digest отвергнут: %v", err)
	}

	// интеграция: стейт на флеше с digest-кавычкой — restore отказывает на
	// чтении стейта; ни один sh restore-цепочки (включая скрипт сверки, куда
	// digest уходит литералом) не исполняется
	savedVer := backupEngineVersionFn
	backupEngineVersionFn = func() string { return "1.19.6" }
	defer func() { backupEngineVersionFn = savedVer }()
	rr := newPurgeRouter(t)
	rr.files[backupStatePath] = "format=" + backupStateFormat + "\ntar=" + backupPersistentDir + "/x.tar.gz\ndigest=" + strings.Repeat("a", 63) + "'" + "\n"
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	err = r.RestorePersistentBackup()
	if !errors.As(err, new(*BackupRestoreRefused)) {
		t.Fatalf("ожидался BackupRestoreRefused, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "digest-стейт повреждён") {
		t.Fatalf("отказ обязан назвать повреждённый digest-стейт: %v", err)
	}
	for _, ev := range []string{"restore-digest-read", "restore-members-read", "restore-account", "restore-files"} {
		if rr.saw(ev) {
			t.Errorf("при повреждённом digest-стейте исполнен sh-шаг %q (отказ обязан быть до скриптов): %v", ev, rr.events)
		}
	}
}

// ---- whitelist: traversal-попытки ----

// TestRestore_WhitelistGuards — юнит-гвардия: absolute/«..»/пустой = отказ;
// логи/home вне whitelist = skip (не отказ); passwd/group = surgical.
func TestRestore_WhitelistGuards(t *testing.T) {
	for _, evil := range []string{"/etc/shadow", "opt/../etc/shadow", "opt/etc/../../etc/shadow", "./opt/etc/kgate/ca.crt", "opt/etc//ca.crt", ""} {
		if _, err := validateBackupMember(evil); err == nil {
			t.Errorf("гвардия пропустила traversal-член %q", evil)
		}
	}
	norm, err := validateBackupMember("opt/etc/kgate/ca.crt")
	if err != nil || norm != "/opt/etc/kgate/ca.crt" {
		t.Errorf("легитимный член не прошёл: %q %v", norm, err)
	}
	if cls := backupMemberClass(norm); cls != "file" {
		t.Errorf("член whitelist классифицирован %q, ожидался file", cls)
	}
	if cls := backupMemberClass("/opt/etc/passwd"); cls != "surgical" {
		t.Errorf("passwd классифицирован %q — ЦЕЛАЯ замена должна быть невозможна (surgical-only)", cls)
	}
	if cls := backupMemberClass("/opt/var/log/kgate.log"); cls != "skip" {
		t.Errorf("лог классифицирован %q, ожидался skip (вне whitelist — не отказ)", cls)
	}
	// листинг с traversal-членом = отказ ВСЕЙ распаковки (fail-loud, не вырезание)
	err = validateBackupMembers([]string{"opt/etc/kgate/ca.crt", "opt/../etc/shadow"})
	if err == nil {
		t.Fatal("листинг с «..»-членом прошёл гвардию целиком")
	}
	// листинг с легитимными + вне-whitelist членами проходит (скипы дальше)
	if err := validateBackupMembers([]string{"opt/etc/kgate/ca.crt", "opt/etc/passwd", "opt/var/log/kgate.log"}); err != nil {
		t.Fatalf("листинг с легитимными членами отклонён: %v", err)
	}
	// dir-члены настоящего тара (волна-2 F1): tar печатает каталоги с
	// хвостовым «/» — это КЛАСС «каталог», не traversal; форма валидируется,
	// нормализованное имя без хвостового слэша
	for _, d := range []string{"opt/etc/kgate/", "opt/etc/sing-box/", "opt/home/kgate/", "opt/var/log/kgate/"} {
		norm, err := validateBackupMember(d)
		if err != nil {
			t.Errorf("dir-член настоящего тара отклонён гвардией (F1): %q: %v", d, err)
			continue
		}
		if strings.HasSuffix(norm, "/") {
			t.Errorf("dir-член нормализован с хвостовым слэшем: %q → %q", d, norm)
		}
	}
	// traversal через dir-член по-прежнему отказ (вето)
	for _, evil := range []string{"opt/../evil/", "/opt/evil/", "//opt/etc/kgate/", "opt/etc/kgate/../evil/"} {
		if _, err := validateBackupMember(evil); err == nil {
			t.Errorf("гвардия пропустила traversal-dir-член %q", evil)
		}
	}
	// charset-гвард (волна-2 F2): кавычка/пробел/$/`/; — недоказуемый литерал
	// для sh-интерполяции = отказ
	for _, evil := range []string{"opt/etc/ca'.crt", "opt/etc/ca crt", "opt/etc/$ca", "opt/etc/`ca`", "opt/etc/ca;crt"} {
		if _, err := validateBackupMember(evil); err == nil {
			t.Errorf("гвардия пропустила член с чужим charset %q", evil)
		}
	}
	// путь тара в стейте под тем же charset-гвардом (F2: интерполяция в sh)
	badState := "format=" + backupStateFormat + "\ntar=" + backupPersistentDir + "/x'.tar.gz\ndigest=" + strings.Repeat("a", 64) + "\n"
	if _, err := parseBackupState(badState); err == nil || !strings.Contains(err.Error(), "вне [A-Za-z0-9") {
		t.Errorf("путь тара с кавычкой обязан быть отвергнут charset-гвардией стейта: %v", err)
	}
}

// TestRestore_TraversalMemberRefusedBeforeExtraction — интеграционный вето:
// злоумышленный листинг (absolute + «..») → отказ до restore-скриптов.
func TestRestore_TraversalMemberRefusedBeforeExtraction(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()
	savedVer := backupEngineVersionFn
	backupEngineVersionFn = func() string { return "1.19.6" }
	defer func() { backupEngineVersionFn = savedVer }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.evilTarMembers = []string{"/etc/shadow", "opt/../opt/etc/cron.d/evil"}
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v", err)
	}
	err := r.RestorePersistentBackup()
	if !errors.As(err, new(*BackupRestoreRefused)) {
		t.Fatalf("ожидался veto-отказ по traversal, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "traversal") {
		t.Fatalf("отказ обязан назвать traversal-попытку: %v", err)
	}
	if rr.saw("restore-files") || rr.saw("restore-account") {
		t.Fatalf("распаковка началась при traversal-членах: %v", rr.events)
	}
	for p := range rr.files {
		if strings.HasSuffix(p, "/shadow") || strings.Contains(p, "cron.d") {
			t.Errorf("traversal-член материализовался: %q", p)
		}
	}
}

// TestRestore_DirTraversalStillRefused — волна-2 F1: traversal через dir-член
// (хвостовой «/» + «..») по-прежнему отказ ДО распаковки — смена класса
// dir-членов (skip+mkdir вместо отказа) не ослабила traversal-вето.
func TestRestore_DirTraversalStillRefused(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()
	savedVer := backupEngineVersionFn
	backupEngineVersionFn = func() string { return "1.19.6" }
	defer func() { backupEngineVersionFn = savedVer }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.evilTarMembers = []string{"opt/../evil/"}
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v", err)
	}
	err := r.RestorePersistentBackup()
	if !errors.As(err, new(*BackupRestoreRefused)) {
		t.Fatalf("ожидался veto-отказ по dir-traversal, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "traversal") {
		t.Fatalf("отказ обязан назвать traversal-попытку: %v", err)
	}
	if rr.saw("restore-files") || rr.saw("restore-account") {
		t.Fatalf("распаковка началась при dir-traversal-члене: %v", rr.events)
	}
}

// TestRestore_MemberCharsetRefusedBeforeExtraction — волна-2 F2: член с
// кавычкой/пробелом/$ = недоказуемый литерал для sh-интерполяции → отказ
// ВСЕЙ распаковки до restore-скриптов (интерполяция > форма).
func TestRestore_MemberCharsetRefusedBeforeExtraction(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()
	savedVer := backupEngineVersionFn
	backupEngineVersionFn = func() string { return "1.19.6" }
	defer func() { backupEngineVersionFn = savedVer }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	rr.evilTarMembers = []string{"opt/etc/kgate/ev'.crt", "opt/etc/kgate/ev il", "opt/etc/kgate/$ev"}
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v", err)
	}
	err := r.RestorePersistentBackup()
	if !errors.As(err, new(*BackupRestoreRefused)) {
		t.Fatalf("ожидался veto-отказ по charset, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "вне [A-Za-z0-9") {
		t.Fatalf("отказ обязан честно назвать charset-гвардию: %v", err)
	}
	if rr.saw("restore-files") || rr.saw("restore-account") {
		t.Fatalf("распаковка началась при charset-члене: %v", rr.events)
	}
}

// TestRestore_DirMembersRestoreGreen — волна-2 F1, главный тест слепого
// пятна: настоящий инвентарный тар несёт dir-члены с хвостовым «/» — restore
// ЗЕЛЁНЫЙ: whitelist-каталоги созданы mkdir'ом (без извлечения), файлы
// извлечены, учётная строка хирургически; вне-whitelist каталоги — честный
// skip (не созданы, не отказ).
func TestRestore_DirMembersRestoreGreen(t *testing.T) {
	savedVer := backupEngineVersionFn
	backupEngineVersionFn = func() string { return "1.19.6" }
	defer func() { backupEngineVersionFn = savedVer }()

	rr := newPurgeRouter(t)
	// тар прошлого прогона: dir-члены инвентаря (2 whitelist + 2 вне) + файлы
	// (реальный `tar -czf <каталог>` печатает каталоги со слэшем)
	bk := backupPersistentDir + "/kgate-backup-20261227-010000.tar.gz"
	rr.backups[bk] = &fakeBackupTar{
		Members: []string{
			"opt/etc/kgate/", "opt/etc/sing-box/", // dir, whitelist → mkdir
			"opt/home/kgate/", "opt/var/log/kgate/", // dir, вне whitelist → skip
			"opt/etc/passwd", "opt/etc/group",
			"opt/etc/kgate/ca.crt", "opt/etc/kgate/kgate.yaml", "opt/etc/sing-box/config.json",
		},
		Data: map[string]string{
			"opt/etc/passwd":               "root:x:0:0:root:/root:/bin/sh\nkgate:x:1000:1000:kgate:/opt/home/kgate:/bin/false\n",
			"opt/etc/group":                "root:x:0:\nkgate:x:1001:\n",
			"opt/etc/kgate/ca.crt":         "ca",
			"opt/etc/kgate/kgate.yaml":     "cfg",
			"opt/etc/sing-box/config.json": "{}",
		},
	}
	rr.dirs[backupPersistentDir] = true
	rr.files[backupStatePath] = fmt.Sprintf("format=%s\nfloor=%s\ncreator=1.19.6-test\ncreated=1767000000\ntar=%s\ndigest=%s\n", backupStateFormat, backupFormatFloor, bk, fakeTarDigest(rr.backups[bk]))
	// «после purge»: живого комплекта нет (restore в пустое дерево)
	rr.files["/opt/etc/passwd"] = "root:x:0:0:root:/root:/bin/sh\n"
	rr.files["/opt/etc/group"] = "root:x:0:\n"

	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.RestorePersistentBackup(); err != nil {
		t.Fatalf("restore с dir-членами обязан быть зелёным (F1): %v (failures=%d)", err, r.Failures())
	}
	if got := rr.files["/opt/etc/kgate/ca.crt"]; got != "ca" {
		t.Errorf("ca.crt из тара не восстановлен: %q", got)
	}
	if got := rr.files["/opt/etc/kgate/kgate.yaml"]; got != "cfg" {
		t.Errorf("kgate.yaml из тара не восстановлен: %q", got)
	}
	if got := rr.files["/opt/etc/sing-box/config.json"]; got != "{}" {
		t.Errorf("config.json из тара не восстановлен: %q", got)
	}
	if !rr.dirs["/opt/etc/kgate"] || !rr.dirs["/opt/etc/sing-box"] {
		t.Errorf("whitelist-каталоги не созданы mkdir'ом: kgate=%v sing-box=%v", rr.dirs["/opt/etc/kgate"], rr.dirs["/opt/etc/sing-box"])
	}
	if rr.dirs["/opt/home/kgate"] || rr.dirs["/opt/var/log/kgate"] {
		t.Error("вне-whitelist каталоги созданы mkdir'ом — whitelist нарушен")
	}
	if !strings.Contains(rr.files["/opt/etc/passwd"], "kgate:x:1000") {
		t.Error("учётная строка не восстановлена хирургическим шагом")
	}
	if foreign := restoreForeignMd5(rr.files["/opt/etc/passwd"]); foreign != restoreForeignMd5("root:x:0:0:root:/root:/bin/sh\n") {
		t.Error("чужие строки passwd изменены (md5-инвариант)")
	}
}

// ---- хирургический passwd/group restore ----

// restoreForeignMd5 — md5 «чужих» строк (зеркало grep -v ^kgate: | md5sum).
func restoreForeignMd5(s string) string {
	lines := []string{}
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(l, "kgate:") {
			lines = append(lines, l)
		}
	}
	sum := md5.Sum([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// TestRestore_AccountSurgicalInvariant — restore учётной строки после purge:
// kgate-строки вернулись ТОЧНО из тара; чужие строки passwd/group
// байт-инвариантны (md5 до == md5 после); passwd НЕ заменялся целым файлом
// (добавлена ровно одна строка kgate).
func TestRestore_AccountSurgicalInvariant(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()
	savedVer := backupEngineVersionFn
	backupEngineVersionFn = func() string { return "1.19.6" }
	defer func() { backupEngineVersionFn = savedVer }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	pwSeed := rr.files["/opt/etc/passwd"]
	lineStart := strings.Index(pwSeed, "kgate:")
	if lineStart < 0 {
		t.Fatal("seed без kgate-строки passwd")
	}
	kgatePasswdLine := strings.TrimRight(pwSeed[lineStart:], "\n")
	kgateGroupLine := "kgate:x:1001:"
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v", err)
	}
	// после purge учётки нет; чужие строки — то, что осталось
	pwBefore := rr.files["/opt/etc/passwd"]
	gwBefore := rr.files["/opt/etc/group"]
	if strings.Contains(pwBefore, "kgate:") {
		t.Fatal("purge не снял kgate-строку passwd — тест некорректен")
	}
	foreignPw := restoreForeignMd5(pwBefore)
	foreignGw := restoreForeignMd5(gwBefore)

	if err := r.RestorePersistentBackup(); err != nil {
		t.Fatalf("RestorePersistentBackup(): %v (failures=%d)", err, r.Failures())
	}
	pwAfter := rr.files["/opt/etc/passwd"]
	gwAfter := rr.files["/opt/etc/group"]
	if !strings.HasSuffix(pwAfter, kgatePasswdLine+"\n") {
		t.Errorf("kgate-строка passwd не восстановлена из тара (хвост файла):\n%s", pwAfter)
	}
	if !strings.HasSuffix(gwAfter, kgateGroupLine+"\n") {
		t.Errorf("kgate-строка group не восстановлена:\n%s", gwAfter)
	}
	if got := restoreForeignMd5(pwAfter); got != foreignPw {
		t.Errorf("ЧУЖИЕ строки passwd изменены restore'ом (md5 до %s, после %s) — md5-инвариант нарушен", foreignPw, got)
	}
	if got := restoreForeignMd5(gwAfter); got != foreignGw {
		t.Errorf("ЧУЖИЕ строки group изменены restore'ом (md5 до %s, после %s)", foreignGw, got)
	}
	// добавлена ровно одна строка (wc-дельта-семантика), не «файл из тара»
	if n := strings.Count(pwAfter, "\n") - strings.Count(pwBefore, "\n"); n != 1 {
		t.Errorf("дельта строк passwd %d (ожидалась 1 — хирургия, не целая замена)", n)
	}
	// транзит .restore почищен на выходе
	if _, ok := rr.files["/opt/etc/passwd.restore"]; ok {
		t.Error("транзит passwd.restore остался на диске")
	}
	if _, ok := rr.files["/opt/etc/group.restore"]; ok {
		t.Error("транзит group.restore остался на диске")
	}
	if !rr.saw("restore-account") {
		t.Fatal("account-restore не исполнялся")
	}
}

// TestRestore_AccountCrashMvAtomicity — обрыв посреди mv хирургического
// restore: живой passwd не испорчен (ERR-mv честно красит), транзит остаётся
// видимым, restore повторяем (следующий прогон доводит).
func TestRestore_AccountCrashMvAtomicity(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()
	savedVer := backupEngineVersionFn
	backupEngineVersionFn = func() string { return "1.19.6" }
	defer func() { backupEngineVersionFn = savedVer }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v", err)
	}
	pwPurged := rr.files["/opt/etc/passwd"]
	rr.crashRestoreMv = true // обрыв посреди атомарной записи
	if err := r.RestorePersistentBackup(); err == nil {
		t.Fatal("обрыв mv обязан дать fail-loud")
	}
	if got := rr.files["/opt/etc/passwd"]; got != pwPurged {
		t.Errorf("живой passwd изменён при оборванном mv (атомарность нарушена):\nбыло %q\nстало %q", pwPurged, got)
	}
	// повторный прогон (mv не порван) доводит restore до конца
	rr.crashRestoreMv = false
	if err := r.RestorePersistentBackup(); err != nil {
		t.Fatalf("повторный restore после обрыва обязан довести: %v", err)
	}
	if !strings.Contains(rr.files["/opt/etc/passwd"], "kgate:") {
		t.Error("kgate-строка не восстановлена повторным прогоном (идемпотентность)")
	}
}

// TestRestore_FullPasswdReplacementRefused — ВЕТО-ТЕСТ (защита в глубину):
// surgical-член, поданный на file-restore, = veto-отказ, не тихий пропуск.
func TestRestore_FullPasswdReplacementRefused(t *testing.T) {
	savedVer := backupEngineVersionFn
	backupEngineVersionFn = func() string { return "1.19.6" }
	defer func() { backupEngineVersionFn = savedVer }()

	rr := newPurgeRouter(t)
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	// эмулируем прямой вызов file-restore с surgical-членом (листинг мог быть
	// подменён между шагами — защита в глубину)
	err := r.restoreBackupFiles("/opt/etc/kgate-backup/x.tar.gz", "", []string{"opt/etc/passwd"}, nil)
	if !errors.As(err, new(*BackupRestoreRefused)) {
		t.Fatalf("ожидался veto-отказ на целую замену passwd, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "вето ADR-0005") {
		t.Fatalf("отказ обязан ссылаться на вето: %v", err)
	}
}

// ---- version-floor ----

// TestRestore_VersionFloor — движок ниже пола тара = отказ с честным
// сообщением; равный/выше — проходит; нечитаемая версия = fail-closed.
func TestRestore_VersionFloor(t *testing.T) {
	cases := []struct {
		engine, floor string
		wantRefuse    bool
		wantContain   string
	}{
		{"1.19.5", "1.19.6", true, "ниже пола"},
		{"1.19.6", "1.19.6", false, ""},
		{"1.20.0", "1.19.6", false, ""},
		{"2.0", "1.19.6", false, ""},
		{"dev", "1.19.6", true, "не парсится"},
		{"", "1.19.6", true, "не парсится"},
	}
	for _, tc := range cases {
		cmp, err := compareBackupVersions(tc.engine, tc.floor)
		refuse := err != nil || cmp < 0
		if refuse != tc.wantRefuse {
			t.Errorf("engine %q floor %q: refuse=%v (ожидалось %v; err=%v cmp=%d)", tc.engine, tc.floor, refuse, tc.wantRefuse, err, cmp)
		}
		if tc.wantContain != "" && err != nil && !strings.Contains(err.Error(), tc.wantContain) {
			t.Errorf("engine %q: ошибка без %q: %v", tc.engine, tc.wantContain, err)
		}
	}
}

// TestRestore_VersionFloorBelowRefuses — интеграционно: тар с floor=1.19.6
// не ресторится движком 1.19.5 (старый тар может не совпасть с новым кодом).
func TestRestore_VersionFloorBelowRefuses(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()
	savedVer := backupEngineVersionFn
	backupEngineVersionFn = func() string { return "1.19.5" }
	defer func() { backupEngineVersionFn = savedVer }()

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v", err)
	}
	err := r.RestorePersistentBackup()
	if !errors.As(err, new(*BackupRestoreRefused)) {
		t.Fatalf("ожидался veto-отказ по полу, got %T: %v", err, err)
	}
	if !strings.Contains(err.Error(), "1.19.5") || !strings.Contains(err.Error(), "1.19.6") {
		t.Fatalf("отказ обязан честно назвать обе версии: %v", err)
	}
	if rr.saw("restore-files") || rr.saw("restore-account") {
		t.Fatal("restore при версии ниже пола начал мутации")
	}
}

// ---- restore после ребута (гейт ADR «restore после ребута») ----

// cloneBackupFlash — «флеш после ребута»: тар+стейт пережили (персистентный
// /opt), RAM-состояние процесса нет (новый purgeRouter и новый Runner).
func cloneBackupFlash(dst, src *purgeRouter) {
	for p, tar := range src.backups {
		cp := &fakeBackupTar{Members: append([]string(nil), tar.Members...), Data: map[string]string{}}
		for k, v := range tar.Data {
			cp.Data[k] = v
		}
		dst.backups[p] = cp
	}
	dst.files[backupStatePath] = src.files[backupStatePath]
	dst.dirs[backupPersistentDir] = true
	dst.files["/opt/etc/passwd"] = src.files["/opt/etc/passwd"]
	dst.files["/opt/etc/group"] = src.files["/opt/etc/group"]
}

// TestRestore_AfterReboot — purge → «ребут» (новый роутер/Runner, только
// флеш) → restore зелёный: стейт и тар читаются с диска, учётная строка и
// whitelisted файлы возвращены.
func TestRestore_AfterReboot(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()
	savedVer := backupEngineVersionFn
	backupEngineVersionFn = func() string { return "1.19.6" }
	defer func() { backupEngineVersionFn = savedVer }()

	rr1 := newPurgeRouter(t)
	rr1.seedInstalled()
	r1 := newPurgeTestRunner(t, rr1, seedClientConfig())
	if err := r1.Purge(); err != nil {
		t.Fatalf("Purge(): %v", err)
	}
	// РЕБУТ: новый процесс (Runner), RAM потеряна, flash = персистентный каталог
	rr2 := newPurgeRouter(t)
	cloneBackupFlash(rr2, rr1)
	if strings.Contains(rr2.files["/opt/etc/passwd"], "kgate:") {
		t.Fatal("после purge+ребута kgate-строки быть не должно (тест некорректен)")
	}
	r2 := newPurgeTestRunner(t, rr2, seedClientConfig())
	if err := r2.RestorePersistentBackup(); err != nil {
		t.Fatalf("restore после ребута: %v (failures=%d)", err, r2.Failures())
	}
	if !strings.Contains(rr2.files["/opt/etc/passwd"], "kgate:") {
		t.Error("учётная строка не восстановлена после ребута")
	}
	if got := rr2.files["/opt/etc/kgate/ca.crt"]; got != "ca" {
		t.Errorf("ca.crt из тара не восстановлен: %q", got)
	}
	if got := rr2.files["/opt/etc/kgate/kgate.yaml"]; got == "" {
		t.Error("kgate.yaml из тара не восстановлен")
	}
	if got := rr2.files["/opt/etc/sing-box/config.json"]; got != "{}" {
		t.Errorf("config.json из тара не восстановлен: %q", got)
	}
	if _, ok := rr2.files["/opt/var/log/kgate.log"]; ok {
		t.Error("лог восстановлен file-restore'ом — вне whitelist (скип обязателен)")
	}
	if !rr2.saw("restore-state-read") || !rr2.saw("restore-digest-read") {
		t.Fatalf("стейт/digest не читались с флеша: %v", rr2.events)
	}
}

// ---- инвентарная строка retention в purge ----

// TestBackup_InventoryRetentionLine — операция знает о существующих тарах:
// просроченный lifetime-тар снесён, скрипт честно отчитывается строкой
// BK_RETENTION (её же печатает purge как инвентарную строку через
// parseBackupRetentionLine).
func TestBackup_InventoryRetentionLine(t *testing.T) {
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	stale := backupPersistentDir + "/kgate-backup-20251101-000000.tar.gz"
	rr.backups[stale] = &fakeBackupTar{Members: []string{"opt/etc/kgate/ca.crt"}, Data: map[string]string{"opt/etc/kgate/ca.crt": "old-ca"}}
	rr.files[backupStatePath] = "format=" + backupStateFormat + "\ntar=" + stale + "\ndigest=" + strings.Repeat("a", 64) + "\n"
	rr.staleBackupPaths = []string{stale} // «старше 30 дней» по mtime (модель)

	out, err := rr.dispatch(sharedBackupScript())
	if err != nil {
		t.Fatalf("backup dispatch: %v", err)
	}
	if !strings.Contains(out, "BK_RETENTION=kept=1 removed=0 expired=1") {
		t.Errorf("retention-строка не честная (снос просроченного):\n%s", out)
	}
	if _, ok := rr.backups[stale]; ok {
		t.Error("просроченный тар не снесён retention'ом")
	}
	if len(rr.backups) != 1 {
		t.Fatalf("после retention должен остоваться только новый тар: %v", keysOf(rr.backups))
	}
	if ret := parseBackupRetentionLine(out); ret == "" || !strings.HasPrefix(ret, "BK_RETENTION=") {
		t.Errorf("инвентарная строка purge не парсится из вывода: %q", ret)
	}
}

// TestBackup_QuotaKeepsNewestPrevious — квота: прежний новейший остаётся
// вместе с новым, старшие сносятся с честным removed-счётчиком.
func TestBackup_QuotaKeepsNewestPrevious(t *testing.T) {
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	old := backupPersistentDir + "/kgate-backup-20251201-000000.tar.gz"
	prev := backupPersistentDir + "/kgate-backup-20251220-000000.tar.gz"
	for _, p := range []string{old, prev} {
		rr.backups[p] = &fakeBackupTar{Members: []string{"opt/etc/kgate/ca.crt"}, Data: map[string]string{"opt/etc/kgate/ca.crt": "x"}}
	}
	out, err := rr.dispatch(sharedBackupScript())
	if err != nil {
		t.Fatalf("backup dispatch: %v", err)
	}
	if !strings.Contains(out, "removed=1") {
		t.Errorf("квота обязана снести один старший тар с честным отчётом:\n%s", out)
	}
	if _, ok := rr.backups[prev]; !ok {
		t.Error("новейший предыдущий тар снесён (квота хранит его)")
	}
	if _, ok := rr.backups[old]; ok {
		t.Error("старший тар не снесён квотой")
	}
}

// TestBackup_CreateThenTrimAbortKeepsPrev — волна-2 F2: retention исполняется
// ПОСЛЕ создания нового; провал создания (flash full) НЕ сносит предыдущий
// тар и digest-стейт — abort честный, «снёс и не создал» невозможно.
func TestBackup_CreateThenTrimAbortKeepsPrev(t *testing.T) {
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	stale := backupPersistentDir + "/kgate-backup-20251101-000000.tar.gz"
	rr.backups[stale] = &fakeBackupTar{Members: []string{"opt/etc/kgate/ca.crt"}, Data: map[string]string{"opt/etc/kgate/ca.crt": "old"}}
	rr.files[backupStatePath] = "format=" + backupStateFormat + "\ntar=" + stale + "\ndigest=" + strings.Repeat("c", 64) + "\n"
	rr.staleBackupPaths = []string{stale} // «просроченный» предыдущий (lifetime истёк)
	rr.failBackup = true                  // flash full: создание нового тара провалилось

	out, err := rr.dispatch(sharedBackupScript())
	if err == nil || !strings.Contains(out, "PURGE_BACKUP=FAILED") {
		t.Fatalf("провал создания обязан быть громким: out=%q err=%v", out, err)
	}
	if _, ok := rr.backups[stale]; !ok {
		t.Fatal("retention снёс предыдущий тар ДО провала создания — create-then-trim нарушен (ноль таров при честном abort)")
	}
	if _, ok := rr.files[backupStatePath]; !ok {
		t.Fatal("digest-стейт снесён ДО провала создания — create-then-trim нарушен")
	}
	if strings.Contains(out, "BK_RETENTION=") {
		t.Error("BK_RETENTION при abort создания не печатается (retention не исполнялся)")
	}
}

// keysOf — ключи map для сообщений об ошибках.
func keysOf(m map[string]*fakeBackupTar) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	return out
}

// ---- dry-run и идемпотентность restore ----

// TestRestore_DryRunRefusesAndIdempotent — dry-run не исполняется; повторный
// restore идемпотентен (учётная строка уже есть — «present», без дубля).
func TestRestore_DryRunRefusesAndIdempotent(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()
	savedVer := backupEngineVersionFn
	backupEngineVersionFn = func() string { return "1.19.6" }
	defer func() { backupEngineVersionFn = savedVer }()

	dry := &Runner{dry: true}
	if err := dry.RestorePersistentBackup(); err == nil {
		t.Fatal("dry-run restore обязан отказывать (конвенция deploy)")
	}

	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	if err := r.Purge(); err != nil {
		t.Fatalf("Purge(): %v", err)
	}
	if err := r.RestorePersistentBackup(); err != nil {
		t.Fatalf("первый restore: %v", err)
	}
	pwFirst := rr.files["/opt/etc/passwd"]
	if err := r.RestorePersistentBackup(); err != nil {
		t.Fatalf("повторный restore обязан быть зелёным (идемпотентность): %v", err)
	}
	if got := rr.files["/opt/etc/passwd"]; got != pwFirst {
		t.Errorf("повторный restore мутировал passwd (дубль строки?):\nбыло %q\nстало %q", pwFirst, got)
	}
}

// ---- reinstall: CA-пин с персистентного тара ----

// TestReinstall_CAPinFromPersistentTar — P4 пере-пин: при существующем
// валидном таре MustReuse сверяет отпечатки тройным-матчем тар==живой==
// локальный (каскад A1 #4), прогон зелёный.
func TestReinstall_CAPinFromPersistentTar(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)

	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	// тар прошлого прогона: digest валиден, CA-член совпадает с живым корнем
	rr.hasBackupTar = true
	rr.backupDigestOK = true
	rr.backupTarCA = routerCAContent
	rr.files[backupStatePath] = "format=" + backupStateFormat + "\nfloor=" + backupFormatFloor + "\ntar=" + backupPersistentDir + "/kgate-backup-1.tar.gz\ndigest=" + strings.Repeat("a", 64) + "\n"
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	if err := r.Reinstall(reinstallOptionsFor()); err != nil {
		t.Fatalf("reinstall с валидным таром: %v (failures=%d)", err, r.Failures())
	}
	if !rr.saw("ca-read") || !rr.saw("backup") {
		t.Fatalf("прогон неполный: %v", rr.events)
	}
}

// TestReinstall_CATarDigestMismatchFallsBackToLive — каскад A1 #5: прежний
// named отказ по digest-мисматчу тара давал ЦИКЛИЧЕСКИЙ рецепт («зелёная
// фаза обновит стейт» — но CA-preflight стоит ДО бэкапа, самообновление
// невозможно). Теперь: fallback на ЖИВОЙ ca.crt (тот же механизм, что
// absent-ветка) с громким WARN, тар пересоздаётся зелёной фазой (провал
// пересоздания = abort до окна); digest-вето RESTORE (backup.go) не тронуто.
func TestReinstall_CATarDigestMismatchFallsBackToLive(t *testing.T) {
	restore := stubReinstallTimers(t)
	defer restore()
	stubReinstallPull(t)

	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.hasBackupTar = true
	rr.backupDigestOK = false // state ≠ файл (тар подменён/повреждён)
	rr.backupTarCA = routerCAContent
	rr.files[backupStatePath] = "format=" + backupStateFormat + "\nfloor=" + backupFormatFloor + "\ntar=" + backupPersistentDir + "/kgate-backup-1.tar.gz\ndigest=" + strings.Repeat("b", 64) + "\n"
	r := newReinstallTestRunner(t, rr, reinstallTestConfig(t, routerCAContent))
	if err := r.Reinstall(reinstallOptionsFor()); err != nil {
		t.Fatalf("digest-мисматч тара = fallback на живой ca.crt, а не отказ: %v", err)
	}
	if r.Failures() != 0 {
		t.Fatalf("failures=%d — fallback обязан быть некрашащим", r.Failures())
	}
	if !rr.saw("backup") {
		t.Fatal("зелёная фаза с fallback обязана дойти до пересоздания тара (g7)")
	}
}
