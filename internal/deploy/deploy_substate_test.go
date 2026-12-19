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
	"errors"
	"strings"
	"testing"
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
