// backup.go — персистентный бэкап-тар + хирургический restore (волна kgate
// 1.19.6, фаза P4 контракта ADR-0005 / архком KGATE/P3).
//
// ПУТЬ (выбор и lifetime — мандат P4, residual-риск «ключи mTLS на флеше»):
//
//	/opt/etc/kgate-backup/kgate-backup-<ts>.tar.gz  — сам тар (0600);
//	/opt/etc/kgate-backup/backup.state              — digest-пин (0600);
//	/opt/etc/kgate-backup/purge-marker              — E3-A post-purge маркер
//	  (пишет финальный свип purge, читает один раз стадия Policies deploy;
//	  обоснование пути — там же, где у тара: сосед вне инвентаря).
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
// sharedBackupScript — CREATE-THEN-TRIM, волна-2 каскада):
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
// survivor): digest-чек → version-floor → whitelist-гвард ВСЕГО листинга ДО
// любой распаковки (абсолютные пути/«..»/чужой charset = отказ ВСЕЙ
// распаковки; dir-члены настоящего тара — хвостовой «/» — валидируются по
// форме и идут mkdir'ом БЕЗ извлечения: whitelist-каталог создаётся, вне
// whitelist — честный skip со счётчиком; файлы вне whitelist — skip, не
// отказ) → ПОВТОРНЫЙ sha256 тара в restore-скрипте ПЕРЕД извлечением
// (TOCTOU-гвард волны-2: тар, заменённый между сверкой и распаковкой, рвёт
// RECHECK-MISMATCH) → хирургический restore учётной строки kgate в passwd/
// group (зеркало-инверсия purgeAccountScript: md5 ЧУЖИХ строк + mv-
// атомарность) → restore whitelisted файлов через .new+mv (mkdir -p
// РОДИТЕЛЬСКОГО каталога файла, не самого файла — путь файла mkdir'ом =
// каталог-фантом на месте файла). RESTORE passwd/group ЦЕЛИКОМ ЗАПРЕЩЁН
// (вето): эти два члена идут только через хирургический путь;
// логи/home/spool/pid — не в whitelist восстановления (вручную из тара при
// желании).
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
	// диске); исполняется retention-циклом sharedBackupScript ПОСЛЕ успешного
	// digest+state нового тара (create-then-trim, волна-2).
	backupQuorumKeepPrev = 1
	// backupFormatFloor — минимальная версия движка для формата стейта
	// (формат введён P4 1.19.6; пишется создателем в стейт, restore сверяется).
	backupFormatFloor = "1.19.6"
	// backupStateFormat — версия формата стейта (стейт = данные; поле format
	// даёт честный отказ при будущем несовместимом формате).
	backupStateFormat = "1"
)

// BackupRetentionPolicyText — ЕДИНАЯ текстовая строка retention-политики
// таров (волна 3B quality P3-4: копия «lifetime 30д/квота 2» жила в 5 сайтах
// help/plan/banner/отчёта и расходилась с исполняемыми числами). Производная
// от констант, которыми retention ИСПОЛНЯЕТСЯ в sharedBackupScript
// (lifetime = backupTarLifetimeSeconds, квота = новый + backupQuorumKeepPrev
// предыдущих): сайты только интерполируют — при изменении числа текст
// меняется сам, расхождение исключено по построению.
var BackupRetentionPolicyText = fmt.Sprintf("lifetime %dд/квота %d",
	backupTarLifetimeSeconds/(24*60*60), backupQuorumKeepPrev+1)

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

// sharedBackupScript — бэкап-тар (мандат §4 + переупорядочение P1 ADR-0005:
// ПЕРВАЯ мутация каждой операции — до стопа стека, ndm-ревербов и ЛЮБЫХ
// удалений). Общий builder ДВУХ операций: фаза 1 purge и зелёная фаза
// reinstall — прежнее имя purgeBackupScript лгало о владельце: функция
// вызывалась и из reinstall.go (волна 3B quality P3-4).
// passwd/group уезжают в бэкап до правки учётки; логи — в бэкап, потом
// удалить. С P4: персистентный каталог (см. шапку backup.go), digest-пин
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
func sharedBackupScript() string {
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
# v1.19.8 H5 ГЭП-5: recovery-копия subscription URL из kgate.yaml. Значение
# несёт токен фида: в stdout/отчёты НЕ печатается (CR-035, прецедент
# маскирования internal/cli/config.go); интерфейс ноги H1 — файл
# $dir/subscription.recovery (0600) + строки backup.state sub=/subfile=.
# Staged-копия в /opt/etc/kgate попадает В ТАР тем же прогоном (каталог уже
# в составе p) и переживает rm-фазу purge как член тара.
sub=""
if [ -f /opt/etc/kgate/kgate.yaml ]; then
  sub=$(awk '/^subscription:/{s=1; next} s && /^[^[:space:]#]/{s=0} s && /^[[:space:]]+url:/ {sub(/^[[:space:]]+url:[[:space:]]*/, ""); gsub(/"/, ""); print; exit}' /opt/etc/kgate/kgate.yaml 2>/dev/null)
fi
case "$sub" in
  ""|*example.com|*example.com:*|*example.com/*|https://example.com*|http://example.com*|*provider.example*) sub="" ;;
esac
submark=absent; subfile=""
if [ -n "$sub" ]; then
  if ( umask 077 && printf 'url: %s\nsource: /opt/etc/kgate/kgate.yaml (purge backup)\n' "$sub" > "$dir/subscription.recovery" ) && chmod 600 "$dir/subscription.recovery" 2>/dev/null; then
    [ -d /opt/etc/kgate ] && cp "$dir/subscription.recovery" /opt/etc/kgate/subscription.recovery 2>/dev/null
    submark=present; subfile=$dir/subscription.recovery
    echo "BK_SUBRECOVERY=present"
  else
    echo "BK_SUBRECOVERY=FAILED (файл recovery не записан — re-supply только руками)"
  fi
fi
if [ -n "$p" ]; then
  ( umask 077 && tar -czf "$bk" $p ) || { rm -f "$bk" 2>/dev/null; echo "PURGE_BACKUP=FAILED"; exit 1; }
  chmod 600 "$bk" 2>/dev/null || true
  tar -tzf "$bk" >/dev/null 2>&1 || { rm -f "$bk" 2>/dev/null; echo "PURGE_BACKUP=INTEGRITY (tar -tzf провален)"; exit 1; }
  sz=$(wc -c < "$bk" 2>/dev/null) || sz=0
  [ "$sz" -gt 100 ] 2>/dev/null || { rm -f "$bk" 2>/dev/null; echo "PURGE_BACKUP=EMPTY"; exit 1; }
  d=$(sha256sum "$bk" 2>/dev/null | cut -d' ' -f1)
  [ -n "$d" ] || { rm -f "$bk" 2>/dev/null; echo "PURGE_BACKUP=FAILED (digest не читается)"; exit 1; }
  ( umask 077 && { printf 'format=` + backupStateFormat + `\nfloor=` + backupFormatFloor + `\ncreator=%s\ncreated=%s\ntar=%s\ndigest=%s\nsub=%s\nsubfile=%s\n' '` + backupCreatorVersion() + `' "$(date +%s)" "$bk" "$d" "$submark" "$subfile" > ` + backupStatePath + `.new && mv -f ` + backupStatePath + `.new ` + backupStatePath + `; } ) || { rm -f "$bk" ` + backupStatePath + `.new 2>/dev/null; echo "PURGE_BACKUP=FAILED (digest-стейт не записан)"; exit 1; }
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
// Sub/SubFile (v1.19.8 H5 ГЭП-5) — ОПЦИОНАЛЬНЫЕ поля: тары прежних поколений
// их не несут (пусто ≠ повреждённость); значение subfile — ПУТЬ (0600 файл с
// токеном фида), сам URL в стейте никогда (CR-035). Потребитель — нога H1
// (deploy-сторона re-supply); вейто-поля format/floor/tar/digest не затронуты.
type backupState struct {
	Format  string
	Floor   string
	Creator string
	Created string
	Tar     string
	Digest  string
	Sub     string // present|absent|"" (легаси-тар)
	SubFile string // путь subscription.recovery из стейта (данные, не доверие)
}

// BackupRestoreRefused — отказ restore (veto-класс ADR-0005 P4): digest
// отсутствует/не совпал, член вне whitelist, версия ниже пола. errors.As-
// различим; сообщение честно называет причину (CLI рендерит громкий блок).
type BackupRestoreRefused struct{ Reason string }

func (e *BackupRestoreRefused) Error() string { return e.Reason }

func backupRefuse(format string, args ...any) error {
	return &BackupRestoreRefused{Reason: fmt.Sprintf(format, args...)}
}

// backupDigestHexOK — точная форма sha256: РОВНО 64 строчных hex [0-9a-f]
// (алфавит вывода sha256sum). Digest уходит в одинарно-квоченные sh-литералы
// обоих restore-скриптов (`[ "$S" = '<digest>' ]`) — длины мало (SEC P3-1,
// каскад волна-2): 64-символьная строка с кавычкой/`;` ломала кавычение и
// интерполировалась в sh. Стейт с чужой digest-строкой — повреждённый
// digest-стейт: отказ на разборе, ДО всякого sh.
func backupDigestHexOK(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

// parseBackupState — разбор стейта (прецедент parsePurgeProbe: StripANSI на
// входе). Отсутствие/неполнота digest = veto-отказ, не «тихий пропуск».
func parseBackupState(content string) (*backupState, error) {
	st := &backupState{}
	have := map[string]bool{}
	for _, l := range strings.Split(policyStrip(content), "\n") {
		l = strings.TrimSpace(l)
		for _, k := range []string{"format", "floor", "creator", "created", "tar", "digest", "sub", "subfile"} {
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
				case "sub":
					st.Sub = strings.TrimSpace(v)
				case "subfile":
					st.SubFile = strings.TrimSpace(v)
				}
				have[k] = true
			}
		}
	}
	// H5 ГЭП-5 (опциональные поля, вето НЕ трогаем): subfile обязан остаться
	// путём внутри персистентного каталога с charset-литералом — иначе поле
	// превращается в вектор интерполяции для потребителя (H1). Неликвид —
	// Sub="invalid", путь обнулён (стейт читаем, recovery не доказан).
	if st.SubFile != "" && (!strings.HasPrefix(st.SubFile, backupPersistentDir+"/") ||
		strings.Contains(st.SubFile, "..") || !backupCharsetOK(st.SubFile)) {
		st.SubFile = ""
		st.Sub = "invalid"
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
	if !backupCharsetOK(st.Tar) {
		// волна-2 F2: путь тара идёт в sh-строки (одинарные кавычки) — только
		// доказуемый литерал charset'а [A-Za-z0-9._/-]
		return nil, backupRefuse("restore запрещён: путь тара в стейте %q содержит символ вне [A-Za-z0-9._/-] — интерполяция в sh недоказуема (подмена стейта?)", st.Tar)
	}
	if !backupDigestHexOK(st.Digest) {
		return nil, backupRefuse("restore запрещён (вето ADR-0005 P4): digest-стейт повреждён — digest не sha256-hex-литерал (64 символа [0-9a-f]): %q — интерполяция в sh недоказуема (подмена стейта?)", st.Digest)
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

// backupCharsetOK — форма строки, безопасная для одинарно-квоченной
// интерполяции в sh (волна-2 F2, образец safeReinstallWindowPath): только
// [A-Za-z0-9._/-]. Кавычка/пробел/$/`/; в члене листинга или пути тара =
// отказ ВСЕЙ распаковки: то, что нельзя доказать литералом, не идёт в скрипт.
func backupCharsetOK(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '-', r == '_', r == '/':
		default:
			return false
		}
	}
	return true
}

// backupIsDirMember — член листинга — КАТАЛОГ: tar печатает каталоги с
// хвостовым «/» (волна-2 F1: настоящий инвентарный тар несёт каталоги
// opt/etc/kgate/, opt/etc/sing-box/ и т.д. — гвард различает класс, а не
// отказывает на пустом сегменте).
func backupIsDirMember(m string) bool {
	return strings.HasSuffix(m, "/")
}

// validateBackupMember — SAFETY-гвард ОДНОГО члена листинга (вызывается на
// ВЕСЬ список ДО любой распаковки): без абсолютных путей, без «..»/«.»/пустых
// сегментов (и «//»-форм), charset [A-Za-z0-9._/-] (F2: литерал для sh) —
// только относительная форма tar (opt/...). dir-член (хвостовой «/») —
// легитимный класс настоящего тара (F1): маркер снимается, форма пути
// валидируется БЕЗ него — dir-член НЕ отказ (идёт отдельным классом mkdir,
// см. RestorePersistentBackup). Возвращает нормализованный путь с ведущим
// «/» (у dir-члена — без хвостового слэша). Член ВНЕ whitelist восстановления —
// НЕ отказ (легитимный член, например лог — просто не ресторится), отказ —
// traversal-морфология или чужой charset (вето: недоказуемый член = запрещена
// ВСЯ распаковка, не «вырезаем плохой член»).
func validateBackupMember(m string) (string, error) {
	orig := strings.TrimSpace(m)
	if orig == "" {
		return "", backupRefuse("whitelist restore: пустой член листинга")
	}
	name := orig
	if backupIsDirMember(name) {
		name = strings.TrimRight(name, "/")
	}
	if name == "" {
		return "", backupRefuse("whitelist restore: член %q — форма нечитаема (одни слэши), распаковка запрещена", orig)
	}
	if strings.HasPrefix(name, "/") {
		return "", backupRefuse("whitelist restore: член с АБСОЛЮТНЫМ путём %q — traversal-попытка, распаковка запрещена (вето)", orig)
	}
	if !backupCharsetOK(name) {
		return "", backupRefuse("whitelist restore: член %q содержит символ вне [A-Za-z0-9._/-] (кавычка/пробел/$) — интерполяция в sh недоказуема, распаковка запрещена (F2)", orig)
	}
	if strings.Contains(name, "//") {
		return "", backupRefuse("whitelist restore: член с пустым сегментом %q — отказ", orig)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == ".." {
			return "", backupRefuse("whitelist restore: член с «..» %q — traversal-попытка, распаковка запрещена (вето)", orig)
		}
		if seg == "." {
			return "", backupRefuse("whitelist restore: член с «.» сегментом %q — отказ", orig)
		}
	}
	return "/" + name, nil
}

// validateBackupMembers — гвард ВСЕГО листинга ДО распаковки (traversal/
// чужой charset в любом члене = полный отказ, fail-loud; dir-члены
// валидируются по форме и идут отдельным классом mkdir — F1).
func validateBackupMembers(members []string) error {
	for _, m := range members {
		if _, err := validateBackupMember(m); err != nil {
			return err
		}
	}
	return nil
}

// backupMemberClass — класс восстановления нормализованного члена (у
// dir-члена имя нормализовано БЕЗ хвостового слэша — F1):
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
// на всех выходах. digest перепроверяется ПЕРЕД любым извлечением (волна-2
// F5 TOCTOU: тар, заменённый между Go-сверкой и распаковкой, рвёт
// RECHECK-MISMATCH → отказ). Целая замена passwd/group из тара здесь
// НЕВОЗМОЖНА ПО ПОСТРОЕНИЮ (в скрипте нет ни одного пути «член → файл
// целиком»). Первой строкой — umask 077 (SEC P3-2, каскад волна-2):
// транзитные .restore несут passwd/group-хэши — под дефолтным umask 022
// файл создаётся world-readable до chmod (окно); итоговые chmod 0644
// passwd/group не меняются (поведение то же).
func backupAccountRestoreScript(tar, digest string) string {
	return `umask 077
echo "phase:kgate-backup-restore-account"
S=$(sha256sum '` + tar + `' 2>/dev/null | cut -d' ' -f1)
[ "$S" = '` + digest + `' ] || { echo "BK_DIGEST=RECHECK-MISMATCH"; exit 1; }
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
// (атомарность в каталоге-получателе, прецедент swap/passwd). Все
// интерполяции — одинарно-квоченные ЛИТЕРАЛЫ: validateBackupMember гвардит
// charset [A-Za-z0-9._/-] (волна-2 F2 — кавычка/пробел/$ не доходят до
// скрипта: отказ ДО распаковки), путь тара — charset-гвард parseBackupState;
// digest перепроверяется ПЕРЕД извлечением (волна-2 F5 TOCTOU: RECHECK-
// MISMATCH → отказ). dir-члены (волна-2 F1, dirs) идут mkdir'ом БЕЗ
// извлечения (честный BK_DIR-отчёт). mkdir -p целивает РОДИТЕЛЬСКИЙ каталог
// файла, не сам файл (путь файла mkdir'ом = каталог-фантом на месте файла,
// mv уехал бы ВНУТРЬ него). passwd/group сюда НЕ попадают никогда (вето,
// см. backupSurgicalMembers). Первой строкой — umask 077 (SEC P3-2, каскад
// волна-2): и mkdir whitelist-каталогов, и транзитные .new (секреты поколения:
// ключи/церты) не должны рождаться под world-writable-umask; режим каждого
// файла по классу задаёт явный chmod ниже (поведение не меняется). Блоки
// членов — развёрнутые top-level if/else без `continue` (P3-POSIX, design-pre:
// на busybox ash top-level continue = syntax error, см. комментарий цикла).
func backupFilesRestoreScript(tar, digest string, dirs, members []string) string {
	var b strings.Builder
	b.WriteString(`umask 077
echo "phase:kgate-backup-restore-files"
S=$(sha256sum '` + tar + `' 2>/dev/null | cut -d' ' -f1)
[ "$S" = '` + digest + `' ] || { echo "BK_DIGEST=RECHECK-MISMATCH"; exit 1; }
set -e
`)
	for _, d := range dirs {
		fmt.Fprintf(&b, `mkdir -p '%s'
echo "BK_DIR=created:%s"
`, d, d)
	}
	for _, m := range members {
		norm, _ := validateBackupMember(m) // гвард уже прошла — литерал для скрипта
		parent := norm[:strings.LastIndex(norm, "/")]
		mode := backupFileMode(norm)
		// Блок члена — самодостаточный if/elif/else БЕЗ `continue` (ad hoc P3-POSIX,
		// design-pre волна-2): блоки развёрнуты на top-level скрипта, а top-level
		// continue на busybox ash (таргет-роутер) = syntax error → весь restore
		// мёртв на поле (тот же класс F1, что busybox-tar); bash/dash спасало лишь
		// то, что ошибка рождалась внутри `||`-ветки. Тот же отчёт (ERR-extract /
		// ERR-empty / ERR-mv / restored), та же чистка .new на каждой красной
		// ветке; set -e не срабатывает в условиях if.
		fmt.Fprintf(&b, `mkdir -p '%s'
if ! tar -xzOf '%s' '%s' > '%s.new'; then
  echo "BK_FILE=ERR-extract:%s"
  rm -f '%s.new' 2>/dev/null || true
elif [ ! -s '%s.new' ]; then
  echo "BK_FILE=ERR-empty:%s"
  rm -f '%s.new' 2>/dev/null || true
else
  chmod %s '%s.new' 2>/dev/null || true
  if mv -f '%s.new' '%s'; then
    echo "BK_FILE=restored:%s"
  else
    echo "BK_FILE=ERR-mv:%s"
    rm -f '%s.new' 2>/dev/null || true
  fi
fi
`, parent, tar, m, norm, m, norm, norm, m, norm, mode, norm, norm, norm, m, m, norm)
	}
	b.WriteString(`echo "BK_FILES=done"
true`)
	return b.String()
}

// parseBackupFileRestore — честный разбор отчёта file-restore (restored-
// члены, созданные каталоги, ERR-строки).
func parseBackupFileRestore(out string) (restored int, dirs int, errs []string) {
	for _, l := range strings.Split(policyStrip(out), "\n") {
		l = strings.TrimSpace(l)
		if _, ok := strings.CutPrefix(l, "BK_DIR=created:"); ok {
			dirs++
			continue
		}
		if _, ok := strings.CutPrefix(l, "BK_FILE=restored:"); ok {
			restored++
			continue
		}
		if strings.HasPrefix(l, "BK_FILE=ERR-") {
			// S6 (C5): ERR-строка печатается в консоль оператора — имя члена
			// тара от атакера, control bytes (BEL/DEL/C1) через stripRouterControl.
			errs = append(errs, stripRouterControl(l))
		}
	}
	return restored, dirs, errs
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
//     чужой charset = отказ; dir-члены настоящего тара — форма + класс mkdir;
//     вне-whitelist = skip со счётчиком, не отказ);
//  5. хирургический restore учётной строки (passwd/group целыми — никогда);
//     ПОВТОРНЫЙ sha256 перед извлечением — TOCTOU-гвард (F5);
//  6. restore whitelisted файлов (.new+mv) + mkdir whitelist-каталогов
//     (dir-члены); повторный sha256 — тот же TOCTOU-гвард.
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
	// классификация листинга: file-члены — в file-restore; dir-члены (F1,
	// хвостовой «/») — whitelist-каталоги в mkdir file-restore-шага, вне
	// whitelist — честный skip; surgical (passwd/group) — ТОЛЬКО
	// хирургическому шагу (в file-restore не попадают — вето на целую
	// замену); файлы вне whitelist — skip, честно не ресторятся
	filesList := []string{}
	dirList := []string{}
	skipped := 0
	for _, m := range members {
		norm, _ := validateBackupMember(m)
		if backupIsDirMember(m) {
			if backupMemberClass(norm) == "file" {
				dirList = append(dirList, norm)
			} else {
				skipped++
			}
			continue
		}
		switch backupMemberClass(norm) {
		case "file":
			filesList = append(filesList, m)
		case "skip":
			skipped++
		}
	}
	fmt.Printf("  %s digest-чек пройден (%s…), floor %s ≤ %s — распаковка разрешена: %d членов whitelist, %d каталогов (mkdir, без извлечения), %d вне whitelist (не ресторятся), traversal/charset не обнаружены\n", r.mark(true), shortFP(st.Digest), st.Floor, eng, len(filesList), len(dirList), skipped)
	// 5. хирургический restore учётной строки (passwd/group целыми — никогда;
	// digest уходит в скрипт на повторную TOCTOU-сверку перед распаковкой)
	if err := r.restoreBackupAccount(st.Tar, st.Digest, members); err != nil {
		return err
	}
	// 6. restore whitelisted файлов (только file-класс; surgical-члены ушли
	// в шаг 5 — подача их сюда = veto в restoreBackupFiles, защита в глубину)
	if err := r.restoreBackupFiles(st.Tar, st.Digest, filesList, dirList); err != nil {
		return err
	}
	fmt.Printf("  %s restore завершён: учётная строка kgate хирургически (чужие строки байт-инвариантны), файлы — whitelist-члены через .new+mv; источник %s (digest %s…)\n", r.mark(true), st.Tar, shortFP(st.Digest))
	return nil
}

// restoreBackupAccount — шаг 5: запуск хирургического скрипта (только если
// в таре есть passwd; group-член необязателен — скрипт честно пропускает;
// целая замена passwd/group запрещена вето — см. backupAccountRestoreScript;
// digest — на повторную TOCTOU-сверку внутри скрипта).
func (r *Runner) restoreBackupAccount(tar, digest string, members []string) error {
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
	out, err := r.ssh.run(backupAccountRestoreScript(tar, digest))
	stripped := policyStrip(out)
	switch {
	case strings.Contains(stripped, "BK_DIGEST=RECHECK-MISMATCH"):
		return backupRefuse("restore запрещён (вето): sha256 тара изменился при повторной сверке ПЕРЕД распаковкой учётки (TOCTOU-гвард F5) — тар заменён/повреждён между digest-чеком и извлечением")
	case err != nil && strings.Contains(stripped, "acct:ERR-NOLINE-passwd"):
		return backupRefuse("restore учётки: в таре нет строки kgate (%v) — восстанавливать нечего, разбирай тар руками (tar -xzOf %s opt/etc/passwd)", err, tar)
	case err != nil || strings.Contains(stripped, "ERR-INVARIANT") || strings.Contains(stripped, "acct:ERR-"):
		r.failures++
		// S6 (security, каскад-Е C5): router-derived строка в error-text идёт
		// через stripRouterControl (policy.StripANSI не снимает одиночные
		// BEL/BS/VT/FF/DEL и C1 0x80–0x9F).
		return fmt.Errorf("restore учётки не завершился чисто (md5-инвариант чужих строк / mv-атомарность — fail-loud): %s (%v)", strings.TrimSpace(stripRouterControl(firstLine(stripped))), err)
	}
	for _, l := range strings.Split(stripped, "\n") {
		if strings.HasPrefix(l, "acct:") || strings.HasPrefix(l, "acct-restore:") {
			// S6: acct-строки — вывод роутера (тар от атакера), эх через общий
			// санитайзер терминала, а не только через StripANSI.
			fmt.Printf("  %s\n", strings.TrimSpace(stripRouterControl(l)))
		}
	}
	return nil
}

// restoreBackupFiles — шаг 6: whitelisted члены (спарсенный листинг уже
// провалидирован; скрипт получает только литералы-проходы гварда) + dir-
// члены whitelist-класса mkdir'ом (F1). passwd/group сюда НЕ попадают
// никогда (вето на целую замену — класс "surgical" отсекается с защитой в
// глубину: прямой вызов с таким членом = veto-отказ, не тихий пропуск);
// каталоги тоже только whitelist-класса. digest — на повторную TOCTOU-
// сверку внутри скрипта (F5).
func (r *Runner) restoreBackupFiles(tar, digest string, members, dirs []string) error {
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
	for _, d := range dirs {
		if backupMemberClass(d) != "file" {
			return backupRefuse("file-restore: каталог %s вне whitelist-класса — mkdir запрещён (защита в глубину)", d)
		}
	}
	if len(files) == 0 && len(dirs) == 0 {
		fmt.Printf("  %s file-restore: whitelisted членов нет\n", r.warnMark())
		return nil
	}
	out, err := r.ssh.run(backupFilesRestoreScript(tar, digest, dirs, files))
	stripped := policyStrip(out)
	if strings.Contains(stripped, "BK_DIGEST=RECHECK-MISMATCH") {
		return backupRefuse("restore запрещён (вето): sha256 тара изменился при повторной сверке ПЕРЕД распаковкой файлов (TOCTOU-гвард F5) — тар заменён/повреждён между digest-чеком и извлечением")
	}
	restored, dirsMade, errs := parseBackupFileRestore(out)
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
	fmt.Printf("  %s file-restore: %d/%d членов восстановлены, каталогов создано %d (.new+mv, chmod по классу; dir-члены — mkdir без извлечения)\n", r.mark(true), restored, len(files), dirsMade)
	return nil
}
