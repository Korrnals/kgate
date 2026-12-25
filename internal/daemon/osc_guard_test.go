package daemon

// GUARD (каскад-ревью QA P1-1 + quality F3; спека §4 «вторая мутация при
// открытом окне = отказ»): toggle-круг и policy-мутации сериализованы
// кругом демона (beginMutationCircle/endMutationCircle, штамп deploy.epoch
// на своё время). Тесты: второй toggle при открытом круге = 409 ДО мутаций
// (ноль вербов, intent не записан); policy set при deploy-окне (чужой штамп
// deploy.epoch) = 409 с нулём вербов и нулём записей baseline/декларации;
// штатный круг снимает свой штамп по завершении, чужой (deploy-CLI)
// переживает конец круга.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// oscGuardDaemon — демон с toggle-фикстурами oscToggleDaemon + путь штампа.
func oscGuardDaemon(t *testing.T) (*Daemon, *oscFakeNDM, string, string) {
	t.Helper()
	f := &oscFakeNDM{inner: &fakeNDM{}, proxy0: "state: up"}
	d, dir := oscToggleDaemon(t, f)
	return d, f, dir, d.deployEpochPath()
}

// Второй toggle при открытом круге = 409 до мутаций: ни одного верба,
// intent не тронут, артефакта нет.
func TestToggleGuard_SecondCircleRefused(t *testing.T) {
	d, f, dir, _ := oscGuardDaemon(t)
	if !d.beginMutationCircle() {
		t.Fatal("первый круг обязан начаться")
	}
	defer d.endMutationCircle()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v1/toggle", strings.NewReader(`{"state":"off"}`))
	d.toggleHandler()(rec, req)
	if rec.Code != 409 {
		t.Fatalf("вторая мутация при открытом круге = 409, получила %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "другой круг мутации") {
		t.Fatalf("отказ обязан называть причину: %s", rec.Body.String())
	}
	if len(f.verbs) != 0 || len(f.inner.cmds) != 0 {
		t.Fatalf("отказ обязан случиться ДО мутаций: verbs=%v cmds=%v", f.verbs, f.inner.cmds)
	}
	if _, err := os.Stat(filepath.Join(dir, "intent")); !os.IsNotExist(err) {
		t.Fatalf("intent не должен записываться отказанным кругом: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "osc-state-toggle.json")); !os.IsNotExist(err) {
		t.Fatalf("артефакт не должен записываться отказанным кругом: %v", err)
	}
}

// Policy set при deploy-окне (чужой штамп deploy.epoch свеж) = 409:
// ноль вербов, baseline/декларация не тронуты (GUARD quality F3).
func TestPolicyMutateGuard_RefusedDuringDeployWindow(t *testing.T) {
	d, fake := policyTestDaemon(t)
	// intentPath фикстуры указывает в прод-каталог — уводим в temp (тот же
	// приём oscToggleDaemon): рядом с intent живёт штамп deploy.epoch
	d.intentPath = filepath.Join(t.TempDir(), "intent")
	epoch := d.deployEpochPath() // тот же путь, что читает deployInFlight
	if err := os.WriteFile(epoch, []byte(fmt.Sprint(time.Now().Unix())), 0644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(epoch) })

	before := readFixtureFile(t, d.cfg.SourcePath)
	mux := http.NewServeMux()
	d.registerPolicyHandlers(mux, func(string) {})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/v1/policy/set-device",
		strings.NewReader(`{"target":"pixel-phone","policy":"NO-VPN"}`))
	mux.ServeHTTP(rec, req)
	if rec.Code != 409 {
		t.Fatalf("мутация при deploy-окне = 409, получила %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "другой круг мутации") {
		t.Fatalf("отказ обязан называть причину: %s", rec.Body.String())
	}
	if len(fake.cmds) != 0 {
		t.Fatalf("ноль вербов при deploy-окне: %v", fake.cmds)
	}
	if after := readFixtureFile(t, d.cfg.SourcePath); after != before {
		t.Fatalf("декларация не должна правиться отказанным кругом")
	}
	if _, err := os.Stat(fixtureBaselinePath(t, d)); !os.IsNotExist(err) {
		t.Fatalf("baseline не должен создаваться отказанным кругом: %v", err)
	}
}

// Штатный круг снимает СВОЙ штамп deploy.epoch по завершении (мутации не
// блокируются дольше круга), а ЧУЖОЙ штамп переживает конец круга.
func TestMutationCircle_EpochStampLifecycle(t *testing.T) {
	d, _, _, epoch := oscGuardDaemon(t)
	if !d.beginMutationCircle() {
		t.Fatal("круг обязан начаться")
	}
	if b, err := os.ReadFile(epoch); err != nil || strings.TrimSpace(string(b)) == "" {
		t.Fatalf("штамп deploy.epoch обязан быть записан на время круга: %q %v", b, err)
	}
	d.endMutationCircle()
	if _, err := os.Stat(epoch); !os.IsNotExist(err) {
		t.Fatalf("свой штамп обязан сниматься по завершении круга: %v", err)
	}

	// чужой СВЕЖИЙ штамп (deploy-CLI) = deploy-окно: вход отказан
	if err := os.WriteFile(epoch, []byte(fmt.Sprint(time.Now().Unix())), 0644); err != nil {
		t.Fatal(err)
	}
	if d.beginMutationCircle() {
		d.endMutationCircle()
		t.Fatal("вход при свежем чужом штампе обязан быть отказан")
	}
	os.Remove(epoch)

	// просроченный чужой штамп = окна нет (свежесть решает), круг проходит и
	// заменяет его СВОИМ штампом — который в конце снимается (просроченный
	// штамп игнорирован deployInFlight и так, потери нет)
	if err := os.WriteFile(epoch, []byte("1000000000"), 0644); err != nil {
		t.Fatal(err)
	}
	if !d.beginMutationCircle() {
		t.Fatal("круг при просроченном штампе обязан начаться")
	}
	d.endMutationCircle()
	if _, err := os.Stat(epoch); !os.IsNotExist(err) {
		t.Fatalf("свой штамп поверх просроченного обязан сниматься: %v", err)
	}
}
