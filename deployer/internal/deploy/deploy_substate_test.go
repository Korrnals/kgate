package deploy

// deploy_substate_test — PushSubscriptionState (v1.17.0, слайс
// subscribe-autorefresh): CLI apply после подтверждённого PushConfig заливает
// состояние подписки НА РОУТЕР (/opt/etc/kgate/subscribe-state.json, 0600,
// атомарная замена) — владение прошлой подписки для daemon-side refresh.
// Паттерн — мок-ssh fakeTransport (deploy_ndm_test.go): консольная механика
// Runner продовая, мок shell не исполняет — пины структурные.
// Плюс гард ca-bundle в filesUntarScript (доставка бандла TLS демону на
// роутерах без firmware /etc/ssl/certs; сам Files() в тестах не гоняется —
// payload-стаб роняет стадию через r.fatal/os.Exit, см. шапку
// deploy_pushconfig_test.go).

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"kgate/internal/policy"
)

// errFakeUpload — обрыв транспорта передачи (паттерн deploy_pushconfig_test).
var errFakeUpload = errors.New("ssh broken pipe")

func TestPushSubscriptionState_HappyPathAtomicSwapAnd0600(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	st := []byte(`{"url":"https://sub.srwx.app/sub/<SUBID>","nodes":["sub-a"]}`)
	if err := r.PushSubscriptionState(st); err != nil {
		t.Fatalf("валидное состояние не должно падать: %v", err)
	}
	if r.Failures() != 0 {
		t.Fatalf("happy path растит failures: %d", r.Failures())
	}
	if !ranScriptContaining(tr, `mkdir -p /opt/etc/kgate && cat > /opt/etc/kgate/subscribe-state.json.new`) {
		t.Fatalf("upload .new не исполнялся: %v", tr.scripts)
	}
	swap := ""
	for _, s := range tr.scripts {
		if strings.Contains(s, `mv -f /opt/etc/kgate/subscribe-state.json.new`) {
			swap = s
		}
	}
	if swap == "" {
		t.Fatalf("атомарная замена состояния не исполнялась: %v", tr.scripts)
	}
	// состояние несёт URL с токеном (<SUBID>) — мир-readability недопустим
	if !strings.Contains(swap, `chmod 600 /opt/etc/kgate/subscribe-state.json`) {
		t.Fatalf("swap без chmod 600 — состояние с токеном может стать world-readable: %q", swap)
	}
	// порядок: chmod ДО mv (P3-3 фикс-волны 19.12) — chmod ПОСЛЕ mv оставлял
	// окно world-readable state между mv и chmod; подстрока совпадает при
	// обоих порядках, поэтому регрессию ловит только индексный пин
	if chmodIdx, mvIdx := strings.Index(swap, `chmod 600 /opt/etc/kgate/subscribe-state.json`), strings.Index(swap, `mv -f`); chmodIdx < 0 || mvIdx < 0 || chmodIdx > mvIdx {
		t.Fatalf("chmod 600 обязан идти ДО mv (иначе окно world-readable state с токеном): %q", swap)
	}
	// запись только в .new, голой записи конечного файла нет
	for _, s := range tr.scripts {
		if strings.Contains(s, `cat > /opt/etc/kgate/subscribe-state.json `) ||
			strings.HasSuffix(strings.TrimSpace(s), `cat > /opt/etc/kgate/subscribe-state.json`) {
			t.Fatalf("голая запись состояния в обход .new: %q", s)
		}
	}
}

func TestPushSubscriptionState_UploadFailRollsBackNew(t *testing.T) {
	tr := &fakeTransport{uploadErr: errFakeUpload}
	r := ndmTestRunner(t, tr)
	err := r.PushSubscriptionState([]byte(`{"url":"https://sub.srwx.app/sub/<SUBID>"}`))
	if err == nil {
		t.Fatal("обрыв передачи обязан вернуть ошибку (состояние НЕ записано)")
	}
	if !strings.Contains(err.Error(), "состояние НЕ записано") {
		t.Fatalf("текст ошибки обязан называть факт (состояние не записано): %v", err)
	}
	if !ranScriptContaining(tr, `rm -f /opt/etc/kgate/subscribe-state.json.new`) {
		t.Fatalf("полуписанный .new не подчищен: %v", tr.scripts)
	}
	// swap при сломанной передаче не исполняется
	for _, s := range tr.scripts {
		if strings.Contains(s, `mv -f /opt/etc/kgate/subscribe-state.json.new`) {
			t.Fatalf("swap исполнялся при проваленной передаче: %q", s)
		}
	}
}

func TestPushSubscriptionState_InvalidJSONRefused(t *testing.T) {
	tr := &fakeTransport{}
	r := ndmTestRunner(t, tr)
	if err := r.PushSubscriptionState([]byte("не json")); err == nil {
		t.Fatal("невалидный JSON обязан быть отклонён до любого ssh")
	}
	if len(tr.scripts) != 0 {
		t.Fatalf("невалидный JSON уехал на роутер: %v", tr.scripts)
	}
}

// ca-bundle (ратификация TL 19.12): демон фетчит подписку сам — на Entware
// без firmware /etc/ssl/certs ему нужен бандл; доставка деплоем — на чистый
// роутер, гард не перетирает более свежий ipk-бандл.
func TestFilesUntarScript_CABundleGuardedCopy(t *testing.T) {
	script := filesUntarScript()
	guard := `[ -s /opt/etc/kgate/ca-bundle.crt ] || cp -f root/opt/etc/kgate/ca-bundle.crt /opt/etc/kgate/ca-bundle.crt`
	if !strings.Contains(script, guard) {
		t.Fatalf("гард ca-bundle отсутствует/безусловный cp — перетёр бы свежий ipk-бандл:\n%s", script)
	}
	// каталог назначения создан ДО копии (set -e: cp в несуществующий каталог убил бы стадию)
	mkdirIdx := strings.Index(script, `mkdir -p /opt/etc/kgate /opt/etc/ssh /opt/var/log /opt/var/run`)
	cpIdx := strings.Index(script, `root/opt/etc/kgate/ca-bundle.crt`)
	if mkdirIdx == -1 || cpIdx == -1 || mkdirIdx > cpIdx {
		t.Fatalf("cp ca-bundle должен идти после mkdir -p /opt/etc/kgate")
	}
}

// rulesets fail-loud (ночной инцидент 20.12, тикет eb5fe082): деплой обязан
// ГРОМКО падать на любой потере .srs — молчаливая копия оставляла sing-box
// живым с правилами, матчащими ничего (трафик молча не туда). Пиннится
// структурой скрипта (паттерн ca-bundle-гарда): исполняется скрипт только
// в проде, но форма — контракт.
func TestFilesUntarScript_RuleSetsFailLoud(t *testing.T) {
	script := filesUntarScript()
	// 1) старая молчаливая копия запрещена байт-в-байт
	swallowed := "cp -f root/opt/etc/sing-box/rulesets/*.srs /opt/etc/sing-box/rulesets/ 2>/dev/null"
	if strings.Contains(script, swallowed) {
		t.Fatalf("молчаливая копия rule_sets вернулась (2>/dev/null глотает ошибки):\n%s", script)
	}
	// 2) пустой payload = явный FAIL до любой копии
	if !strings.Contains(script, "в payload нет .srs rule_sets") || !strings.Contains(script, `exit 1`) {
		t.Fatalf("нет гейта пустого payload (FATAL + exit 1):\n%s", script)
	}
	// 3) каждая копия — с явной ошибкой и именем файла (переменная цикла)
	if !strings.Contains(script, `cp -f "$f" /opt/etc/sing-box/rulesets/ || { echo "FATAL: копия rule_set не удалась: $f"; exit 1; }`) {
		t.Fatalf("копия rule_set без явного FATAL с именем файла:\n%s", script)
	}
	// 4) верификация НА ДИСКЕ: существует и не пуст
	if !strings.Contains(script, `[ -s "$d" ] || { echo "FATAL: rule_set отсутствует/пуст на диске: $d"; exit 1; }`) {
		t.Fatalf("нет дисковой верификации (существует, >0 байт):\n%s", script)
	}
	// 5) байт-в-байт сверка с источником, пока /tmp/px жив (cmp; отсутствие
	// cmp на busybox — гейт через command -v, проверка не ломает деплой)
	if !strings.Contains(script, `cmp -s "$f" "$d" || { echo "FATAL: rule_set не совпадает с источником (битая копия): $d"; exit 1; }`) {
		t.Fatalf("нет байт-в-байт сверки rule_set с источником:\n%s", script)
	}
	// 6) порядок: каталог создан ДО копий, копии ДО верификации
	mkdirIdx := strings.Index(script, `mkdir -p /opt/etc/sing-box/rulesets`)
	copyIdx := strings.Index(script, `cp -f "$f" /opt/etc/sing-box/rulesets/`)
	verifyIdx := strings.Index(script, `[ -s "$d" ]`)
	if mkdirIdx == -1 || copyIdx == -1 || verifyIdx == -1 || mkdirIdx > copyIdx || copyIdx > verifyIdx {
		t.Fatalf("порядок mkdir → копия → верификация нарушен:\n%s", script)
	}
}

// WAIVER-пин bootstrap-копии config.json (волна-13): копия скелета на чистом
// роутере — ПЯТАЯ поверхность появления конфига на диске МИМО инварианта
// 4 поверхностей SanitizeDNSPoison; санитизации в bash нет (осознанный выбор
// TL) — вместо неё пин чистоты скелета payload. Источник стабилен и
// repo-owned: release-payload собирается ТОЛЬКО из examples/etc (Makefile
// payload-release ETC_DIR=examples/etc), там же берёт скелет CLI apply
// (go:embed subscribeSkeleton в main.go). Пин: (1) dns-секция скелета без
// DoT/feed-производных апстримов; (2) SanitizeDNSPoison над скелетом —
// байт-в-байт no-op; (3) copy-строка в filesUntarScript остаётся условной
// ([ -s … ] — живой/подписочный конфиг не перетирать); (4) waiver-комментарий
// на месте. Волна-14: (5) условная нога — при наличии gitignored
// local/etc/sing-box/config.json (локальный make payload несёт его, Makefile
// выбирает ETC_DIR wildcard'ом) тот же dns-инвариант проверяется над ним.
// Мутация «скелет обзавёлся DoT-апстримом» красит (1)/(2)/(5) — и это
// сигнал вернуть гвард в filesUntarScript (см. waiver в deploy.go).
func TestBootstrapSkeleton_NoFeedDNS(t *testing.T) {
	skel, err := os.ReadFile("../../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("скелет payload (examples/etc/sing-box/config.json) не читается: %v", err)
	}
	checkSkeletonNoFeedDNS(t, "examples/etc", skel)
	if localSkel, lerr := os.ReadFile("../../../local/etc/sing-box/config.json"); lerr == nil {
		checkSkeletonNoFeedDNS(t, "local/etc", localSkel)
	} else if !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("local/etc/sing-box/config.json есть, но не читается: %v", lerr)
	} else {
		t.Logf("local/etc/sing-box/config.json нет — условная нога пропущена")
	}
	script := filesUntarScript()
	copyLine := `if [ -s /opt/etc/sing-box/config.json ]; then echo "config.json: сохранён (существующий/подписочный)"; else cp -f root/opt/etc/sing-box/config.json /opt/etc/sing-box/config.json; fi`
	if !strings.Contains(script, copyLine) {
		t.Fatalf("bootstrap-копия config.json перестала быть условной ([ -s … ] — живой/подписочный конфиг не перетирать):\n%s", script)
	}
	if !strings.Contains(script, "WAIVER (волна-13)") || !strings.Contains(script, "верни сюда гвард") {
		t.Fatalf("waiver-комментарий у bootstrap-копии исчез — пятая поверхность конфига снова без honest-маркировки:\n%s", script)
	}
}

// checkSkeletonNoFeedDNS — общая часть TestBootstrapSkeleton_NoFeedDNS для
// обоих источников payload-скелета (repo-owned examples/etc и gitignored
// local/etc при наличии): dns-серверы есть, ни один не DoT (tls/dot) и не
// ядовитый yandex-эндпоинт 77.88.8.8; SanitizeDNSPoison — байт-в-байт no-op.
func checkSkeletonNoFeedDNS(t *testing.T, origin string, skel []byte) {
	t.Helper()
	var cfg struct {
		DNS struct {
			Servers []struct {
				Type   string `json:"type"`
				Server string `json:"server"`
				Tag    string `json:"tag"`
			} `json:"servers"`
			Final string `json:"final"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(skel, &cfg); err != nil {
		t.Fatalf("скелет %s не парсится: %v", origin, err)
	}
	if len(cfg.DNS.Servers) == 0 {
		t.Fatalf("скелет %s без dns-серверов — форма скелета изменилась, переосмысли waiver и пин", origin)
	}
	for _, sv := range cfg.DNS.Servers {
		if sv.Type == "tls" || sv.Type == "dot" {
			t.Fatalf("скелет %s обзавёлся DoT-апстримом %q — bootstrap-копия стала feed-поверхностью, верни гвард SanitizeDNSPoison в filesUntarScript: %+v", origin, sv.Tag, sv)
		}
		if sv.Server == "77.88.8.8" {
			t.Fatalf("в скелете %s ядовитый yandex-эндпоинт 77.88.8.8 — верни гвард SanitizeDNSPoison в filesUntarScript: %+v", origin, sv)
		}
	}
	clean, rep, err := policy.SanitizeDNSPoison(skel)
	if err != nil {
		t.Fatalf("скелет %s отклонён dns-инвариантом: %v", origin, err)
	}
	if rep.Poisoned() {
		t.Fatalf("скелет %s распознан как poison — верни гвард в filesUntarScript: %+v", origin, rep)
	}
	if string(clean) != string(skel) {
		t.Fatalf("SanitizeDNSPoison перекодировал скелет %s — ждём байт-в-байт no-op", origin)
	}
}

// TestBootstrapSkeleton_PayloadReleaseExamplesEtc — source-scan пин (стиль
// micro_w13): релизный payload-release жёстко несёт ETC_DIR=examples/etc
// (якорь в рецепте). Waiver bootstrap-копии (пятая поверхность МИМО
// SanitizeDNSPoison) верен только для repo-owned скелета без feed-DNS:
// релиз, собранный из developer-конфига local/etc (реальные креды, возможный
// DoT), молча нарушил бы и секрет-гигиену, и dns-инвариант.
func TestBootstrapSkeleton_PayloadReleaseExamplesEtc(t *testing.T) {
	mk, err := os.ReadFile("../../../Makefile")
	if err != nil {
		t.Fatalf("Makefile не читается: %v", err)
	}
	s := string(mk)
	iRecipe := strings.Index(s, "payload-release:")
	if iRecipe < 0 {
		t.Fatalf("рецепт payload-release не найден в Makefile — пин устарел, переосмысли якорь")
	}
	block := s[iRecipe:]
	if iNext := strings.Index(s[iRecipe:], "payload-common:"); iNext >= 0 {
		block = s[iRecipe : iRecipe+iNext]
	}
	if !strings.Contains(block, "ETC_DIR=examples/etc") {
		t.Fatalf("в payload-release-рецепте нет якоря ETC_DIR=examples/etc — релизный payload ушёл с жёсткого repo-owned скелета: waiver bootstrap-копии (deploy.go filesUntarScript) больше не верен, верни якорь или переосмысли waiver и пин")
	}
}

// TestPoisonGuardSurfaces_AggregatePin — агрегатный source-scan пин карты
// поверхностей dns-гвара (волна-15, design F2; стиль micro_w13 — якоря в
// исходнике, без исполнения прод-кода). КАРТА ПОВЕРХНОСТЕЙ живёт в шапке
// internal/policy/dnspoison.go; пин сверяет дерево с картой:
//  1. ровно 4 call-site'а SanitizeDNSPoison( вне _test.go — configgen.go,
//     subscribe_refresh.go, deploy.go ×2 (состав поверхностей 1-4) плюс
//     декларация в dnspoison.go; счёт НЕЙТРАЛЕН к квалификации — алиасный/
//     dot-import/переименованный call-site красит тем же расхождением
//     (одноимённых чужих символов в дереве нет — появление такого тоже
//     красит);
//     1b. импорт-гигиена затронутых файлов: пакет policy не алиасится и не
//     импортируется точкой (каноническая форма policy.SanitizeDNSPoison —
//     читаемость карты поверхностей);
//  2. ровно один вызов poisonFreeUpstreams( — из newDNSHealthMonitor
//     (поверхность 5, state-load гвард hotfix4);
//  3. якорь «КАРТА ПОВЕРХНОСТЕЙ» в dnspoison.go на месте.
//
// НОВЫЙ прямой call-site гварда (или потеря/перенос существующего) меняет
// состав и красит пин — карта обязана быть обновлена осознанно; путь,
// обходящий гвард целиком, пином структурно не ловится (его закрывают
// diff-only ревью/каскад по якорю карты). Пин робаст к запуску из main-tree:
// wt/.git исключаются из обхода.
func TestPoisonGuardSurfaces_AggregatePin(t *testing.T) {
	root := "../../.."
	sanitize := map[string]int{}
	poisonFree := map[string]int{}
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "wt", "vendor", "node_modules":
				if p != root {
					return filepath.SkipDir
				}
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		s := string(b)
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		// нейтральный счёт имени: квалификация (каноническая/алиас/dot-import)
		// не важна — обход через алиас пин не проходит
		if n := strings.Count(s, "SanitizeDNSPoison("); n > 0 {
			sanitize[rel] = n
		}
		if n := strings.Count(s, "poisonFreeUpstreams("); n > 0 {
			poisonFree[rel] = n
		}
		return nil
	})
	if walkErr != nil {
		t.Fatalf("обход дерева не удался: %v", walkErr)
	}
	// (1) состав поверхностей санитизации 1-4: configgen, subscribe_refresh,
	// deploy ×2 — любой новый/перенесённый call-site красит. Декларация в
	// dnspoison.go считается наравне с call-site'ами (нейтральный счёт
	// имени её же и находит).
	wantSanitize := map[string]int{
		"internal/policy/dnspoison.go":         1,
		"internal/daemon/configgen.go":         1,
		"internal/daemon/subscribe_refresh.go": 1,
		"deployer/internal/deploy/deploy.go":   2,
	}
	if !reflect.DeepEqual(sanitize, wantSanitize) {
		t.Fatalf("состав вхождений SanitizeDNSPoison( (декларация + call-sites поверхностей 1-4) разошёлся с картой поверхностей (dnspoison.go, КАРТА ПОВЕРХНОСТЕЙ): got %v, want %v — новый путь записи движкового конфига обязан идти через гвард, карту обнови осознанно", sanitize, wantSanitize)
	}
	// (1b) импорт-гигиена: алиас/dot-import пакета policy в затронутых
	// файлах запрещён — нейтральный счёт от квалификации не зависит, но
	// каноническая форма policy.SanitizeDNSPoison — часть читаемости карты;
	// появление алиаса красит осознанно.
	// Контракт ноги: канонический импорт проходит в обеих формах — одиночный
	// `import "kgate/internal/policy"` и безымянный член группы
	// `"kgate/internal/policy"`; алиас/dot/blank красит осознанно в любой
	// позиции — и в группе, и в одиночной форме `import pol "kgate/internal/policy"`;
	// хвост строки после кавычки — замкнутый класс: пусто / `//…` / `/*…`
	// (в т.ч. `/* x */ // y`; gofmt сохраняет трейлинг-комменты импортов);
	// хвост любой коммент-формы (`//` или `/* */`) обходом не служит.
	aliasRe := regexp.MustCompile(`^(?:import\s+)?([A-Za-z_.][A-Za-z0-9_.]*)\s+"kgate/internal/policy"(\s*(?://.*|/\*.*))?$`)
	for rel := range wantSanitize {
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("файл поверхности %s не читается: %v", rel, err)
		}
		for _, ln := range strings.Split(string(b), "\n") {
			tl := strings.TrimSpace(ln)
			// "import" в слоте алиаса = каноническая одиночная форма — легальна
			if m := aliasRe.FindStringSubmatch(tl); m != nil && m[1] != "import" {
				t.Fatalf("алиас/dot-import пакета policy в %s (%q) — импорт обязан быть каноническим \"kgate/internal/policy\": квалифицированная форма policy.SanitizeDNSPoison — часть контракта карты; обнови пин осознанно", rel, tl)
			}
		}
	}
	// негативные пробы ноги: алиас с блочным коммент-хвостом обязан
	// окрашиваться так же, как со строчным — форма коммента не обход гварда
	for _, probe := range []string{
		`pol "kgate/internal/policy" /* why */`,
		`import pol "kgate/internal/policy" /* why */`,
	} {
		if m := aliasRe.FindStringSubmatch(probe); m == nil || m[1] == "import" {
			t.Fatalf("алиас пакета policy с блочным коммент-хвостом не окрашен (%q) — хвост любой коммент-формы (`//` или `/* */`) обязан красить осознанно", probe)
		}
	}
	// (2) поверхность 5: state-load гвард — ровно decl+1 вызов, вызов из
	// newDNSHealthMonitor (не из стороннего места).
	wantPoisonFree := map[string]int{"internal/daemon/dnshealth.go": 2}
	if !reflect.DeepEqual(poisonFree, wantPoisonFree) {
		t.Fatalf("состав вхождений poisonFreeUpstreams( разошёлся с картой поверхностей: got %v, want %v (decl + единственный вызов в newDNSHealthMonitor — поверхность 5, state-load)", poisonFree, wantPoisonFree)
	}
	dh, err := os.ReadFile("../../../internal/daemon/dnshealth.go")
	if err != nil {
		t.Fatalf("dnshealth.go не читается: %v", err)
	}
	src := string(dh)
	iMonitor := strings.Index(src, "func newDNSHealthMonitor(")
	// P1 266d48e7 (v1.18.9): аргумент гварда сменил форму — гвард ходит по
	// ЭФФЕКТИВНОМУ множеству (декларация + ноги dns.fallback), структурный
	// инвариант пина прежний: единственный вызов внутри конструктора монитора
	iCall := strings.Index(src, "poisonFreeUpstreams(cfg.DNS.EffectiveUpstreams")
	// окно конструктора: от декларации до следующей top-level "\nfunc " —
	// прежняя позиционная нога (iCall ниже декларации) пропускала вызов,
	// переехавший в ЛЮБУЮ функцию ниже по файлу; пин теперь scoped телом
	iBodyEnd := len(src)
	if iMonitor >= 0 {
		if iNext := strings.Index(src[iMonitor:], "\nfunc "); iNext >= 0 {
			iBodyEnd = iMonitor + iNext
		}
	}
	if iMonitor < 0 || iCall < 0 || iCall < iMonitor || iCall >= iBodyEnd {
		t.Fatalf("вызов poisonFreeUpstreams( ушёл из newDNSHealthMonitor (или декларация переехала): monitor=%d call=%d — поверхность 5 карты обязана оставаться в конструкторе монитора", iMonitor, iCall)
	}
	// (3) якорь карты поверхностей в шапке dnspoison.go.
	dp, err := os.ReadFile("../../../internal/policy/dnspoison.go")
	if err != nil {
		t.Fatalf("dnspoison.go не читается: %v", err)
	}
	if !strings.Contains(string(dp), "КАРТА ПОВЕРХНОСТЕЙ") {
		t.Fatalf("якорь «КАРТА ПОВЕРХНОСТЕЙ» исчез из шапки dnspoison.go — карта поверхностей гвара потеряна, этот пин потерял спецификацию")
	}
}
