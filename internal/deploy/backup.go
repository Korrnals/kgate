// backup.go — персистентный бэкап-тар + хирургический restore (волна kgate
// 1.19.6, фаза P4 контракта ADR-0005 / архком KGATE/P3).
//
// ПУТЬ (выбор и lifetime — мандат P4, residual-риск «ключи mTLS на флеше»):
//
//	/opt/etc/kgate-backup/kgate-backup-<ts>.tar.gz  — сам тар (0600);
//	/opt/etc/kgate-backup/backup.state              — digest-пин (0600).
//
// Почему СОСЕД /opt/etc/kgate-backup, а не внутрь /opt/etc/kgate/: фаза
// удаления файлов purge исполняет `rm -rf /opt/etc/kgate` (реестр kgate-dir)
// — тар, положенный ВНУТРЬ, purge снёс бы собственной rm-фазой через фазу
// после его создания; сосед вне инвентаря (ни одного glob на /opt/etc/kgate*)
// переживает purge и ребут по построению. /opt — flash (не tmpfs): тар
// живёт после ребута — гейт ADR «restore после ребута». Каталог 0700,
// файлы 0600 (root-only: в таре СЕКРЕТЫ — ключи mTLS, passwd-хэши; смена
// класса риска принята архкомом с условиями 0700/0600 + digest + lifetime).
//
// LIFETIME (задокументированное правило сноса, исполняет retention-блок
// purgeBackupScript — CREATE-THEN-TRIM, волна-2 каскада):
//
//	сначала новый тар + digest-стейт; провал создания = честный abort ДО
//	любого сноса (старые тары и стейт целы — «снёс и не создал» невозможно);
//	потом снос старших: квота = backupQuorumKeepPrev предыдущих + новый;
//	предыдущий старше 30 дней (backupTarLifetimeSeconds) — сносится тоже.
//	Направление консервативно: mtime предыдущего нечитаем = ОСТАВИТЬ
//	(снос — разрушающее действие, отказ часа = не основание удалять);
//	честный отчёт строки BK_RETENTION=kept=.. removed=.. expired=.. —
//	инвентарная строка purge (реестр persistent-backup-tar/state; kept —
//	всего таров на диске после retention, включая только что созданный).
//
// DIGEST-ПИН (класс OWNERKEY sha256, прецедент purge.go collectPurgeState):
// sha256 тара пишется в root-only стейт (0600 в каталоге 0700) ПРИ СОЗДАНИИ;
// restore исполняется ТОЛЬКО после digest-чека state↔файл; mismatch/отсутствие
// стейта = отказ fail-loud. ВЕТО ADR-0005: restore без digest запрещён НАВСЕГДА
// — включая legacy-тары из /tmp эпохи до P4 (у них стейта нет — не ресторятся).
//
// RESTORE (поверхность механизма; CLI-вход — по слову владельца / нога P3
// survivor): digest-чек → version-floor → whitelist-гвард членов (ДО любой
// распаковки: абсолютные пути/«..»/вне whitelist = отказ) → хирургический
// restore учётной строки kgate в passwd/group (зеркало-инверсия
// purgeAccountScript: md5 ЧУЖИХ строк + mv-атомарность) → restore whitelisted
// файлов через .new+mv. RESTORE passwd/group ЦЕЛИКОМ ЗАПРЕЩЁН (вето): эти два
// члена идут только через хирургический путь; логи/home/spool/pid — не в
// whitelist восстановления (вручную из тара при желании).
//
// VERSION-FLOOR: стейт несёт floor (минимальная версия движка, понимающая
// формат; пишет создатель) — restore с движком ниже пола = отказ с честным
// сообщением (старый/новый тар может не совпасть с чужим кодом формата).
package deploy

import (
	"errors"
	"fmt"
	"strings"

	"kgate/internal/build"
)

// ---- константы поверхности (см. шапку — путь/lifetime/ветодокументация) ----

const (
	// backupPersistentDir — персистентный каталог бэкапа (0700). НЕ внутри
	// /opt/etc/kgate: purge сносит этот каталог инвентарной rm-фазой (см. шапку).
	backupPersistentDir = "/opt/etc/kgate-backup"
	// backupStatePath — root-only digest-стейт последнего тара (0600, mv-атомарная
	// замена через .new). Читается КАК ДАННЫЕ (прецедент deploy.epoch/reinstall.window).
	backupStatePath = backupPersistentDir + "/backup.state"
	// backupTarLifetime — lifetime тара (см. правило в шапке): 30 дней.
	backupTarLifetimeSeconds = 30 * 24 * 60 * 60
	// backupQuorumKeepPrev — число ПРЕДЫДУЩИХ таров, сохраняемых retention'ом
	// при создании нового (квота флеша: этот + только что созданный = 2 на
	// диске); исполняется retention-циклом purgeBackupScript ПОСЛЕ успешного
	// digest+state нового тара (create-then-trim, волна-2).
	backupQuorumKeepPrev = 1
	// backupFormatFloor — минимальная версия движка для формата стейта
	// (формат введён P4 1.19.6; пишется создателем в стейт, restore сверяется).
	backupFormatFloor = "1.19.6"
	// backupStateFormat — версия формата стейта (стейт = данные; поле format
	// даёт честный отказ при будущем несовместимом формате).
	backupStateFormat = "1"
)

// backupEngineVersionFn — сеам версии движка для floor-чека restore (прод —
// internal/build.Version, вшита ldflags; тесты подставляют). Неизвестная
// версия = отказ (fail-closed: пол недоказуем — см. compareBackupVersions).
var backupEngineVersionFn = func() string { return build.Version }

// backupCreatorVersion — версия создателя для вшивания в стейт (кавычки
// вычищены: значение интерполируется в одинарные кавычки printf-формата).
func backupCreatorVersion() string {
	return strings.ReplaceAll(build.Version, "'", "")
}

// ---- скрипт создания (точка P1 purge + зелёная фаза reinstall, реюз) ----

// purgeBackupScript — бэкап-тар (мандат §4 + переупорядочение P1 ADR-0005:
// фаза 1, ПЕРВАЯ мутация — до стопа стека, ndm-ревербов и ЛЮБЫХ удалений;
// passwd/group уезжают в бэкап до правки учётки; логи — в бэкап, потом
// удалить) — с P4: персистентный каталог (см. шапку backup.go), digest-пин
// в root-only стейт, retention CREATE-THEN-TRIM (волна-2: retention ПОСЛЕ
// успешного digest+state нового тара — провал создания = abort ДО сноса
// старых, «снёс и не создал» невозможно; ветка NONE старых таров не трогает
// вовсе, чистит только мёртвый stale-стейт при нуле таров на диске).
// Бинари /opt/sbin НЕ включаются (воспроизводимы из payload; в тар идут
// конфиги/стейты/логи/учётный мир — в них СЕКРЕТЫ: ключи, церки, passwd —
// каскад P2-6: umask 077 + chmod 600, не 0644; стейт — тоже под umask 077,
// волна-2 F3). Целостность проверяется `tar -tzf` (размер>100 не доказывает
// читаемость архива); частичный файл чистится на ВСЕХ провальных выходах.
// Провал тара ИЛИ стейта = fail-loud (удаления не начинаются; тар без
// digest-пина по построению невосстановим — создавать такой = гарантированный
// мёртвый артефакт).
func purgeBackupScript() string {
	return `echo "` + purgePhaseMarker + `backup"
dir=` + backupPersistentDir + `
ts=$(date +%Y%m%d-%H%M%S)
bk=$dir/kgate-backup-$ts.tar.gz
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
( umask 077 && mkdir -p "$dir" && chmod 700 "$dir" ) || { echo "PURGE_BACKUP=FAILED"; exit 1; }
if [ -n "$p" ]; then
  ( umask 077 && tar -czf "$bk" $p ) || { rm -f "$bk" 2>/dev/null; echo "PURGE_BACKUP=FAILED"; exit 1; }
  chmod 600 "$bk" 2>/dev/null || true
  tar -tzf "$bk" >/dev/null 2>&1 || { rm -f "$bk" 2>/dev/null; echo "PURGE_BACKUP=INTEGRITY (tar -tzf провален)"; exit 1; }
  sz=$(wc -c < "$bk" 2>/dev/null) || sz=0
  [ "$sz" -gt 100 ] 2>/dev/null || { rm -f "$bk" 2>/dev/null; echo "PURGE_BACKUP=EMPTY"; exit 1; }
  d=$(sha256sum "$bk" 2>/dev/null | cut -d' ' -f1)
  [ -n "$d" ] || { rm -f "$bk" 2>/dev/null; echo "PURGE_BACKUP=FAILED (digest не читается)"; exit 1; }
  ( umask 077 && { printf 'format=` + backupStateFormat + `\nfloor=` + backupFormatFloor + `\ncreator=%s\ncreated=%s\ntar=%s\ndigest=%s\n' '` + backupCreatorVersion() + `' "$(date +%s)" "$bk" "$d" > ` + backupStatePath + `.new && mv -f ` + backupStatePath + `.new ` + backupStatePath + `; } ) || { rm -f "$bk" ` + backupStatePath + `.new 2>/dev/null; echo "PURGE_BACKUP=FAILED (digest-стейт не записан)"; exit 1; }
  kept=1; removed=0; expired=0
  qp=0
  for f in $(ls -1t "$dir"/kgate-backup-*.tar.gz 2>/dev/null); do
    [ "$f" = "$bk" ] && continue
    qp=$((qp+1))
    if [ "$qp" -le ` + fmt.Sprint(backupQuorumKeepPrev) + ` ]; then
      mt=$(date -r "$f" +%s 2>/dev/null); now=$(date +%s)
      if [ -n "$mt" ] && [ -n "$now" ] && [ $((now - mt)) -gt ` + fmt.Sprint(backupTarLifetimeSeconds) + ` ]; then
        rm -f "$f" 2>/dev/null && expired=$((expired+1))
      else
        kept=$((kept+1))
      fi
    else
      rm -f "$f" 2>/dev/null && removed=$((removed+1))
    fi
  done
  echo "BK_RETENTION=kept=$kept removed=$removed expired=$expired"
  echo "PURGE_BACKUP=$bk size=$sz digest=$d"
else
  ls "$dir"/kgate-backup-*.tar.gz >/dev/null 2>&1 || rm -f ` + backupStatePath + ` 2>/dev/null || true
  echo "PURGE_BACKUP=NONE (нечего бэкапить)"
fi`
}

// parseBackupRetentionLine — честный разбор BK_RETENTION для инвентарной
// строки purge (операция знает о существующих тарах: что оставлено/снесено).
func parseBackupRetentionLine(out string) string {
	for _, l := range strings.Split(policyStrip(out), "\n") {
		if s := strings.TrimSpace(l); strings.HasPrefix(s, "BK_RETENTION=") {
			return s
		}
	}
	return ""
}

// ---- restore: стейт / digest / whitelist / хирургия ----

// backupState — разобранный root-only digest-стейт (state = данные).
type backupState struct {
	Format  string
	Floor   string
	Creator string
	Created string
	Tar     string
	Digest  string
}

// BackupRestoreRefused — отказ restore (veto-класс ADR-0005 P4): digest
// отсутствует/не совпал, член вне whitelist, версия ниже пола. errors.As-
// различим; сообщение честно называет причину (CLI рендерит громкий блок).
type BackupRestoreRefused struct{ Reason string }

func (e *BackupRestoreRefused) Error() string { return e.Reason }

func backupRefuse(format string, args ...any) error {
	return &BackupRestoreRefused{Reason: fmt.Sprintf(format, args...)}
}

// parseBackupState — разбор стейта (прецедент parsePurgeProbe: StripANSI на
// входе). Отсутствие/неполнота digest = veto-отказ, не «тихий пропуск».
func parseBackupState(content string) (*backupState, error) {
	st := &backupState{}
	have := map[string]bool{}
	for _, l := range strings.Split(policyStrip(content), "\n") {
		l = strings.TrimSpace(l)
		for _, k := range []string{"format", "floor", "creator", "created", "tar", "digest"} {
			if v, ok := strings.CutPrefix(l, k+"="); ok {
				switch k {
				case "format":
					st.Format = v
				case "floor":
					st.Floor = v
				case "creator":
					st.Creator = v
				case "created":
					st.Created = v
				case "tar":
					st.Tar = strings.TrimSpace(v)
				case "digest":
					st.Digest = strings.TrimSpace(v)
				}
				have[k] = true
			}
		}
	}
	if !have["digest"] || !have["tar"] {
		return nil, backupRefuse("restore запрещён (вето ADR-0005 P4): digest-стейт %s отсутствует или неполон — restore без digest запрещён навсегда", backupStatePath)
	}
	if st.Format != "" && st.Format != backupStateFormat {
		return nil, backupRefuse("restore запрещён: формат digest-стейта %q не поддерживается этим движком (ожидается %s) — тар от чужого поколения кода", st.Format, backupStateFormat)
	}
	if !strings.HasPrefix(st.Tar, backupPersistentDir+"/") || !strings.HasSuffix(st.Tar, ".tar.gz") || strings.Contains(st.Tar, "..") {
		return nil, backupRefuse("restore запрещён: стейт указывает на подозрительный путь %q — вне %s (подмена стейта?)", st.Tar, backupPersistentDir)
	}
	if len(st.Digest) != 64 {
		return nil, backupRefuse("restore запрещён (вето): digest в стейте не sha256-hex (64): %q", st.Digest)
	}
	if st.Floor == "" {
		st.Floor = backupFormatFloor
	}
	return st, nil
}

// compareBackupVersions — семвер-сравнение «a относительно b»: -1/0/+1.
// Непарсируемая версия (dev/пусто/мусор) = ошибка: пол недоказуем → restore
// обязан отказать (fail-closed), а не угадывать.
func compareBackupVersions(a, b string) (int, error) {
	pa, pb := strings.Split(strings.TrimPrefix(a, "v"), "."), strings.Split(strings.TrimPrefix(b, "v"), ".")
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		na, nb := 0, 0
		if i < len(pa) {
			if _, err := fmt.Sscanf(pa[i], "%d", &na); err != nil || fmt.Sprintf("%d", na) != pa[i] {
				return 0, fmt.Errorf("версия %q не парсится как семвер", a)
			}
		}
		if i < len(pb) {
			if _, err := fmt.Sscanf(pb[i], "%d", &nb); err != nil || fmt.Sprintf("%d", nb) != pb[i] {
				return 0, fmt.Errorf("версия %q не парсится как семвер", b)
			}
		}
		if na != nb {
			if na < nb {
				return -1, nil
			}
			return 1, nil
		}
	}
	return 0, nil
}

// backupSurgicalMembers — члены, идущие ТОЛЬКО через хирургический путь
// (строка kgate), никогда через file-restore (вето ADR-0005: passwd/group
// целиком не восстанавливаются).
var backupSurgicalMembers = map[string]bool{
	"opt/etc/passwd": true,
	"opt/etc/group":  true,
}

// backupRestoreFilePrefixes — whitelist file-restore (тугой: identity/trust
// материал поколения). Логи/home/spool/pid — сознательно не ресторятся
// (доступны вручную из тара; в живое дерево не нужны).
var backupRestoreFilePrefixes = []string{
	"/opt/etc/kgate/",
	"/opt/etc/sing-box/",
	"/opt/etc/ndm-commands.sh",
	"/opt/etc/init.d/S99kgate",
	"/opt/etc/init.d/S45sshd-kgate",
	"/opt/etc/init.d/S99routerctl.disabled",
	"/opt/etc/init.d/S99sing-box.disabled",
	"/opt/etc/init.d/S24xray.disabled",
}

// backupFileMode — chmod для восстановленного члена (tar -xzO режим теряет).
// init-скрипты и ndm-скрипт — 0755 (исполняемые); остальной whitelist — 0600
// (конфиги/серты: секреты — прецедент каскада P2-6).
func backupFileMode(member string) string {
	for _, exe := range []string{"/opt/etc/ndm-commands.sh", "/opt/etc/init.d/"} {
		if strings.HasPrefix(member, exe) {
			return "0755"
		}
	}
	return "0600"
}

// validateBackupMember — SAFETY-гвард ОДНОГО члена листинга (вызывается на
// ВЕСЬ список ДО любой распаковки): без абсолютных путей, без «..»/«.», без
// пустых сегментов — только относительная форма tar (opt/...). Возвращает
// нормализованный путь с ведущим «/». Член ВНЕ whitelist восстановления —
// НЕ отказ (легитимный член, например лог — просто не ресторится), отказ —
// только traversal-морфология (вето: попытка обхода = распаковка запрещена
// ВСЯ целиком, не «вырезаем плохой член»).
func validateBackupMember(m string) (string, error) {
	m = strings.TrimSpace(m)
	if m == "" {
		return "", backupRefuse("whitelist restore: пустой член листинга")
	}
	if strings.HasPrefix(m, "/") {
		return "", backupRefuse("whitelist restore: член с АБСОЛЮТНЫМ путём %q — traversal-попытка, распаковка запрещена (вето)", m)
	}
	for _, seg := range strings.Split(m, "/") {
		if seg == ".." {
			return "", backupRefuse("whitelist restore: член с «..» %q — traversal-попытка, распаковка запрещена (вето)", m)
		}
		if seg == "." || seg == "" {
			return "", backupRefuse("whitelist restore: член с пустым/«.» сегментом %q — отказ", m)
		}
	}
	return "/" + m, nil
}

// validateBackupMembers — гвард ВСЕГО листинга ДО распаковки (traversal в
// любом члене = полный отказ, fail-loud).
func validateBackupMembers(members []string) error {
	for _, m := range members {
		if _, err := validateBackupMember(m); err != nil {
			return err
		}
	}
	return nil
}

// backupMemberClass — класс восстановления нормализованного члена:
// "surgical" (passwd/group — только строка kgate, вето на целую замену),
// "file" (whitelist-префиксы), иначе "skip" (логи/home/spool/pid — в живое
// дерево не ресторятся, доступны вручную из тара).
func backupMemberClass(norm string) string {
	if backupSurgicalMembers[strings.TrimPrefix(norm, "/")] {
		return "surgical"
	}
	for _, pref := range backupRestoreFilePrefixes {
		if norm == strings.TrimSuffix(pref, "/") || strings.HasPrefix(norm, pref) {
			return "file"
		}
	}
	return "skip"
}

// ---- restore-скрипты (исполняются только после digest-чека в Go) ----

// backupStateReadScript — чтение digest-стейта (root-only, 0600/0700 каталог).
func backupStateReadScript() string {
	return `echo "phase:kgate-backup-restore-state"
if [ -f ` + backupStatePath + ` ]; then
  cat ` + backupStatePath + `
else
  echo "BK_STATE=absent"
fi`
}

// backupDigestReadScript — sha256 тара на диске (путь — литерал из стейта,
// Go-валидированный parseBackupState: префикс каталога + суффикс .tar.gz).
func backupDigestReadScript(tar string) string {
	return `echo "phase:kgate-backup-restore-digest"
S=$(sha256sum '` + tar + `' 2>/dev/null | cut -d' ' -f1)
if [ -n "$S" ]; then echo "BK_DIGEST=$S"; else echo "BK_DIGEST=unreadable"; fi`
}

// backupMembersScript — листинг членов (проверка whitelist в Go ДО распаковки).
func backupMembersScript(tar string) string {
	return `echo "phase:kgate-backup-restore-members"
tar -tzf '` + tar + `' 2>/dev/null || { echo "BK_MEMBERS=unreadable"; exit 1; }
true`
}

// backupAccountRestoreScript — ХИРУРГИЧЕСКИЙ restore учётной строки kgate в
// passwd/group (зеркало-инверсия purgeAccountScript): из тара берётся ТОЧНО
// одна строка ^kgate:, чужие строки байт-инвариантны (md5 до/после БЕЗ kgate-
// строки), добавление ≤1 строки (wc-дельта), замена АТОМАРНА через .restore +
// mv (никаких cat > live-файла — cascade P2-12 lockout-окно), транзит чистится
// на всех выходах. Целая замена passwd/group из тара здесь НЕВОЗМОЖНА ПО
// ПОСТРОЕНИЮ (в скрипте нет ни одного пути «член → файл целиком»).
func backupAccountRestoreScript(tar string) string {
	return `echo "phase:kgate-backup-restore-account"
p=/opt/etc/passwd
g=/opt/etc/group
restored=0
kline=$(tar -xzOf '` + tar + `' opt/etc/passwd 2>/dev/null | grep "^kgate:" || true)
if [ -z "$kline" ]; then
  echo "acct:ERR-NOLINE-passwd (в таре нет строки kgate — restore учётки невозможен, разбирай тар руками)"
  exit 1
fi
if grep -q "^kgate:" "$p" 2>/dev/null; then
  echo "acct:passwd-present (строка уже есть — идемпотентно, не тронуто)"
else
  pre=$(grep -v "^kgate:" "$p" | md5sum | cut -d' ' -f1)
  n1=$(wc -l < "$p")
  { cat "$p"; [ -n "$(tail -c1 "$p" 2>/dev/null)" ] && printf '\n'; echo "$kline"; } > "$p.restore" || { echo "acct:ERR-build"; rm -f "$p.restore"; exit 1; }
  n2=$(wc -l < "$p.restore")
  d=$((n2 - n1))
  [ "$d" -le 1 ] || { echo "acct:ERR-multiline (d=$d)"; rm -f "$p.restore"; exit 1; }
  chmod 0644 "$p.restore" 2>/dev/null || true
  mv -f "$p.restore" "$p" || { echo "acct:ERR-mv"; rm -f "$p.restore"; exit 1; }
  post=$(grep -v "^kgate:" "$p" | md5sum | cut -d' ' -f1)
  [ "$pre" = "$post" ] || { echo "acct:ERR-INVARIANT (чужие строки изменились!)"; exit 1; }
  echo "acct:passwd-restored"
  restored=1
fi
gline=$(tar -xzOf '` + tar + `' opt/etc/group 2>/dev/null | grep "^kgate:" || true)
if [ -z "$gline" ]; then
  echo "acct:group-absent-in-tar (группа в таре отсутствует — пропущено)"
elif grep -q "^kgate:" "$g" 2>/dev/null; then
  echo "acct:group-present (идемпотентно)"
else
  pre=$(grep -v "^kgate:" "$g" | md5sum | cut -d' ' -f1)
  n1=$(wc -l < "$g")
  { cat "$g"; [ -n "$(tail -c1 "$g" 2>/dev/null)" ] && printf '\n'; echo "$gline"; } > "$g.restore" || { echo "acct:ERR-build-group"; rm -f "$g.restore"; exit 1; }
  n2=$(wc -l < "$g.restore")
  d=$((n2 - n1))
  [ "$d" -le 1 ] || { echo "acct:ERR-multiline-group (d=$d)"; rm -f "$g.restore"; exit 1; }
  chmod 0644 "$g.restore" 2>/dev/null || true
  mv -f "$g.restore" "$g" || { echo "acct:ERR-mv-group"; rm -f "$g.restore"; exit 1; }
  post=$(grep -v "^kgate:" "$g" | md5sum | cut -d' ' -f1)
  [ "$pre" = "$post" ] || { echo "acct:ERR-INVARIANT-GROUP"; exit 1; }
  echo "acct:group-restored"
  restored=1
fi
rm -f "$p.restore" "$g.restore" 2>/dev/null || true
echo "acct-restore:done restored=$restored"`
}

// backupFilesRestoreScript — restore whitelisted членов в .new + mv
// (атомарность в каталоге-получателе, прецедент swap/passwd). Члены уже
// Go-валидированы validateBackupMembers (литералы без кавычек/пробелов —
// whitelist-префиксы, см. validateBackupMember); passwd/group сюда НЕ
// попадают никогда (вето, см. backupSurgicalMembers).
func backupFilesRestoreScript(tar string, members []string) string {
	var b strings.Builder
	b.WriteString(`echo "phase:kgate-backup-restore-files"
set -e
`)
	for _, m := range members {
		norm, _ := validateBackupMember(m) // гвард уже прошла — литерал для скрипта
		target := norm
		mode := backupFileMode(norm)
		fmt.Fprintf(&b, `mkdir -p "%s"
tar -xzOf '%s' '%s' > '%s.new' || { echo "BK_FILE=ERR-extract:%s"; rm -f '%s.new'; continue; }
[ -s '%s.new' ] || { echo "BK_FILE=ERR-empty:%s"; rm -f '%s.new'; continue; }
chmod %s '%s.new' 2>/dev/null || true
mv -f '%s.new' '%s' || { echo "BK_FILE=ERR-mv:%s"; rm -f '%s.new'; continue; }
echo "BK_FILE=restored:%s"
`, target, tar, m, target, m, target, target, m, target, mode, target, target, target, m, target, m)
	}
	b.WriteString(`echo "BK_FILES=done"
true`)
	return b.String()
}

// parseBackupFileRestore — честный разбор отчёта file-restore (restored/ERR).
func parseBackupFileRestore(out string) (restored int, errs []string) {
	for _, l := range strings.Split(policyStrip(out), "\n") {
		l = strings.TrimSpace(l)
		if _, ok := strings.CutPrefix(l, "BK_FILE=restored:"); ok {
			restored++
			continue
		}
		if strings.HasPrefix(l, "BK_FILE=ERR-") {
			errs = append(errs, l)
		}
	}
	return restored, errs
}

// ---- оркестрация restore (veto-цепочка: ни один шаг не пропускает предыдущий) ----

// RestorePersistentBackup — restore последнего бэкап-тара из персистентного
// каталога (механизм P4; CLI-вход — по слову владельца / нога P3 survivor).
// ПОРЯДОК ВЕТО (каждый шаг — отказ fail-loud класса BackupRestoreRefused):
//  1. digest-стейт: отсутствует/неполон → отказ (restore без digest запрещён
//     НАВСЕГДА — включая legacy-тары /tmp до P4);
//  2. version-floor: версия движка ниже floor стейта → отказ (тар чужого
//     поколения кода);
//  3. digest-чек state↔файл → mismatch = отказ (тар повреждён/подменён);
//  4. whitelist-гвард ВСЕГО листинга ДО любой распаковки (absolute/«..»/
//     вне-whitelist = отказ);
//  5. хирургический restore учётной строки (passwd/group целыми — никогда);
//  6. restore whitelisted файлов (.new+mv).
func (r *Runner) RestorePersistentBackup() error {
	if r.dry {
		return errors.New("restore: dry-run не исполняется (конвенция deploy)")
	}
	// 1. digest-стейт (вето: без digest restore запрещён навсегда)
	out, err := r.ssh.run(backupStateReadScript())
	if err != nil {
		return backupRefuse("restore запрещён: digest-стейт %s не прочитан (%v) — restore без digest запрещён навсегда (вето ADR-0005 P4)", backupStatePath, err)
	}
	if strings.Contains(policyStrip(out), "BK_STATE=absent") {
		return backupRefuse("restore запрещён (вето ADR-0005 P4): digest-стейта нет — restore без digest запрещён навсегда; legacy-тары в /tmp (до P4) не ресторятся по построению")
	}
	st, perr := parseBackupState(out)
	if perr != nil {
		return perr
	}
	// 2. version-floor
	eng := backupEngineVersionFn()
	cmp, cerr := compareBackupVersions(eng, st.Floor)
	if cerr != nil {
		return backupRefuse("restore запрещён: версия движка не читаема (%v) — version-floor недоказуем (fail-closed)", cerr)
	}
	if cmp < 0 {
		return backupRefuse("restore запрещён: версия движка %s ниже пола тара %s (старый движок может не совпасть с новым кодом формата) — обнови kgate или разбери тар руками (tar -tzf %s)", eng, st.Floor, st.Tar)
	}
	// 3. digest-чек state↔файл
	dout, derr := r.ssh.run(backupDigestReadScript(st.Tar))
	if derr != nil {
		return backupRefuse("restore запрещён: sha256 тара не прочитан (%v) — digest-чек не доказуем (fail-closed)", derr)
	}
	got := ""
	for _, l := range strings.Split(policyStrip(dout), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "BK_DIGEST="); ok {
			got = strings.TrimSpace(v)
		}
	}
	if got == "" || got == "unreadable" {
		return backupRefuse("restore запрещён (вето): тар %s не читается — стейт описывает отсутствующий файл; restore без сверяемого digest запрещён навсегда", st.Tar)
	}
	if got != st.Digest {
		return backupRefuse("restore запрещён (вето ADR-0005 P4): digest-МИСМАТЧ (стейт %s…, файл %s…) — тар повреждён или подменён после создания; создание нового бэкапа (purge/reinstall зелёная фаза) обновит стейт", shortFP(st.Digest), shortFP(got))
	}
	// 4. whitelist-гвард всего листинга ДО распаковки
	mout, merr := r.ssh.run(backupMembersScript(st.Tar))
	if merr != nil || strings.Contains(policyStrip(mout), "BK_MEMBERS=unreadable") {
		return backupRefuse("restore запрещён: листинг членов не прочитан (%v) — whitelist-гвард недоказуема, распаковка не начинается (fail-closed)", merr)
	}
	members := []string{}
	for _, l := range strings.Split(policyStrip(mout), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "phase:kgate-backup-restore-members") {
			members = append(members, l)
		}
	}
	if err := validateBackupMembers(members); err != nil {
		return err
	}
	// классификация листинга: file-члены — в file-restore; surgical (passwd/
	// group) — ТОЛЬКО хирургическому шагу (в file-restore не попадают —
	// вето на целую замену); skip — вне whitelist, честно не ресторятся
	filesList := []string{}
	skipped := 0
	for _, m := range members {
		norm, _ := validateBackupMember(m)
		switch backupMemberClass(norm) {
		case "file":
			filesList = append(filesList, m)
		case "skip":
			skipped++
		}
	}
	fmt.Printf("  %s digest-чек пройден (%s…), floor %s ≤ %s — распаковка разрешена: %d членов whitelist, %d вне whitelist (не ресторятся), traversal не обнаружен\n", r.mark(true), shortFP(st.Digest), st.Floor, eng, len(filesList), skipped)
	// 5. хирургический restore учётной строки (passwd/group целыми — никогда)
	if err := r.restoreBackupAccount(st.Tar, members); err != nil {
		return err
	}
	// 6. restore whitelisted файлов (только file-класс; surgical-члены ушли
	// в шаг 5 — подача их сюда = veto в restoreBackupFiles, защита в глубину)
	if err := r.restoreBackupFiles(st.Tar, filesList); err != nil {
		return err
	}
	fmt.Printf("  %s restore завершён: учётная строка kgate хирургически (чужие строки байт-инвариантны), файлы — whitelist-члены через .new+mv; источник %s (digest %s…)\n", r.mark(true), st.Tar, shortFP(st.Digest))
	return nil
}

// restoreBackupAccount — шаг 5: запуск хирургического скрипта (только если
// в таре есть passwd; group-член необязателен — скрипт честно пропускает;
// целая замена passwd/group запрещена вето — см. backupAccountRestoreScript).
func (r *Runner) restoreBackupAccount(tar string, members []string) error {
	hasPasswd := false
	for _, m := range members {
		if m == "opt/etc/passwd" {
			hasPasswd = true
			break
		}
	}
	if !hasPasswd {
		fmt.Printf("  %s restore учётки пропущен: в таре нет opt/etc/passwd (тар неполон — разбирай руками)\n", r.warnMark())
		return nil
	}
	out, err := r.ssh.run(backupAccountRestoreScript(tar))
	stripped := policyStrip(out)
	switch {
	case err != nil && strings.Contains(stripped, "acct:ERR-NOLINE-passwd"):
		return backupRefuse("restore учётки: в таре нет строки kgate (%v) — восстанавливать нечего, разбирай тар руками (tar -xzOf %s opt/etc/passwd)", err, tar)
	case err != nil || strings.Contains(stripped, "ERR-INVARIANT") || strings.Contains(stripped, "acct:ERR-"):
		r.failures++
		return fmt.Errorf("restore учётки не завершился чисто (md5-инвариант чужих строк / mv-атомарность — fail-loud): %s (%v)", strings.TrimSpace(firstLine(stripped)), err)
	}
	for _, l := range strings.Split(stripped, "\n") {
		if strings.HasPrefix(l, "acct:") || strings.HasPrefix(l, "acct-restore:") {
			fmt.Printf("  %s\n", strings.TrimSpace(l))
		}
	}
	return nil
}

// restoreBackupFiles — шаг 6: whitelisted члены (спарсенный листинг уже
// провалидирован; скрипт получает только литералы-проходы гварда).
// passwd/group сюда НЕ попадают никогда (вето на целую замену — класс
// "surgical" отсекается с защитой в глубину: прямой вызов с таким членом =
// veto-отказ, не тихий пропуск).
func (r *Runner) restoreBackupFiles(tar string, members []string) error {
	files := make([]string, 0, len(members))
	for _, m := range members {
		norm, err := validateBackupMember(m)
		if err != nil {
			return err // защита в глубину: листинг мог измениться между шагами
		}
		switch backupMemberClass(norm) {
		case "file":
			files = append(files, m)
		case "surgical":
			return backupRefuse("file-restore: член %s принадлежит хирургическому пути — ЦЕЛАЯ замена учётных файлов запрещена (вето ADR-0005, защита в глубину)", m)
		}
	}
	if len(files) == 0 {
		fmt.Printf("  %s file-restore: whitelisted членов нет\n", r.warnMark())
		return nil
	}
	out, err := r.ssh.run(backupFilesRestoreScript(tar, files))
	restored, errs := parseBackupFileRestore(out)
	if err != nil {
		r.failures++
		return fmt.Errorf("file-restore не исполнился (%v)", err)
	}
	if len(errs) > 0 {
		r.failures++
		for _, e := range errs {
			fmt.Printf("  %s %s\n", r.mark(false), e)
		}
		return fmt.Errorf("file-restore: %d из %d членов не восстановлены (fail-loud; транзит .new почищен)", len(errs), len(files))
	}
	fmt.Printf("  %s file-restore: %d/%d членов восстановлены (.new+mv, chmod по классу)\n", r.mark(true), restored, len(files))
	return nil
}
