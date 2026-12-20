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
	"os"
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
// на месте. Мутация «скелет обзавёлся DoT-апстримом» красит (1)/(2) — и это
// сигнал вернуть гвард в filesUntarScript (см. waiver в deploy.go).
func TestBootstrapSkeleton_NoFeedDNS(t *testing.T) {
	skel, err := os.ReadFile("../../examples/etc/sing-box/config.json")
	if err != nil {
		t.Fatalf("скелет payload (examples/etc/sing-box/config.json) не читается: %v", err)
	}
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
		t.Fatalf("скелет payload не парсится: %v", err)
	}
	if len(cfg.DNS.Servers) == 0 {
		t.Fatalf("скелет payload без dns-серверов — форма скелета изменилась, переосмысли waiver и пин")
	}
	for _, sv := range cfg.DNS.Servers {
		if sv.Type == "tls" || sv.Type == "dot" {
			t.Fatalf("скелет payload обзавёлся DoT-апстримом %q — bootstrap-копия стала feed-поверхностью, верни гвард SanitizeDNSPoison в filesUntarScript: %+v", sv.Tag, sv)
		}
		if sv.Server == "77.88.8.8" {
			t.Fatalf("в скелете payload ядовитый yandex-эндпоинт 77.88.8.8 — верни гвард SanitizeDNSPoison в filesUntarScript: %+v", sv)
		}
	}
	clean, rep, err := policy.SanitizeDNSPoison(skel)
	if err != nil {
		t.Fatalf("скелет payload отклонён dns-инвариантом: %v", err)
	}
	if rep.Poisoned() {
		t.Fatalf("скелет payload распознан как poison — верни гвард в filesUntarScript: %+v", rep)
	}
	if string(clean) != string(skel) {
		t.Fatalf("SanitizeDNSPoison перекодировал скелет payload — ждём байт-в-байт no-op")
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
