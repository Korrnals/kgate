package deploy

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/bindings"
	"kgate/internal/model"
	"kgate/internal/policy"
)

// ---- утилиты ----
// (captureStdout — общий хелпер из deploy_ndm_test.go)

// policyMock — мок транспорта под сценарии стадии Policies: «роутер» несёт
// running-config (мутируется вербами), ip policy, baseline и deploy.result;
// upload кладёт файлы на «роутер» (baseline/deploy.result живут в моке).
type policyMock struct {
	runCfg      string
	ipPolicy    string
	baseline    string
	result      string
	routerYaml  string // v1.19.2 D1b: ответ на cat kgate.yaml (policies-merge); "" = файла нет
	routerReads int    // v1.19.2: число cat роутерного yaml (пин «нет повода — нет чтения»)
	purgeMarker string // E3-A: содержимое /opt/etc/kgate-backup/purge-marker ("" = нет файла)
	markerReads int    // E3-A: число чтений маркера (пин «не читаем при известном baseline»)
	markerCuts  int    // E3-A: число rm -f маркера (read-once пин)
	uploaded    map[string]string
	verbCalls   []string
	verbalFail  map[string]bool // верб → вербальный отказ ndm (rc=0 + error[…])
	saves       int
}

func newPolicyMock() *policyMock {
	return &policyMock{
		runCfg:     "ip hotspot\n    policy Home VPN\n    host " + fixtureMAC + " policy NO-VPN\n",
		ipPolicy:   fixturePolicies,
		uploaded:   map[string]string{},
		verbalFail: map[string]bool{},
	}
}

func (m *policyMock) stateOutput() string {
	return m.runCfg + "\n" + showSeparator + "\n" + m.ipPolicy + "\n" +
		baselineSeparator + "\n" + m.baseline + "\n" + resultSeparator + "\n" + m.result + "\n"
}

func (m *policyMock) run(script string) (string, error) {
	switch {
	case strings.Contains(script, "cat /opt/etc/kgate/kgate.yaml"):
		m.routerReads++
		if m.routerYaml == "" {
			return "", fmt.Errorf("роутерный yaml не прочитан")
		}
		return m.routerYaml, nil
	case strings.Contains(script, "ip hotspot"):
		m.verbCalls = append(m.verbCalls, script)
		if m.verbalFail[script] {
			return "error[7405602]: argument parse error", nil
		}
		m.applyVerb(script)
		return "OK\n", nil
	case strings.Contains(script, "system configuration save"):
		m.saves++
		return "OK\n", nil
	case strings.Contains(script, "rm -f "+purgeMarkerPath): // E3-A read-once снятие
		m.markerCuts++
		m.purgeMarker = ""
		return "PURGE-MARKER:CLEARED\n", nil
	case strings.Contains(script, purgeMarkerPath): // E3-A чтение
		m.markerReads++
		return m.purgeMarker, nil
	case strings.Contains(script, baselinePath):
		return m.baseline, nil
	}
	return "", fmt.Errorf("неожиданный скрипт: %s", script)
}

func (m *policyMock) ptyRun(script string) (string, error) {
	if strings.Contains(script, "show running-config") && strings.Contains(script, resultPath) {
		return m.stateOutput(), nil // комбинированное чтение состояния
	}
	if strings.Contains(script, "show running-config") {
		return m.runCfg + "\n", nil // пост-чтение после apply
	}
	return "", fmt.Errorf("неожиданный pty-скрипт: %s", script)
}

func (m *policyMock) upload(data []byte, remoteCmd string) error {
	m.uploaded[remoteCmd] = string(data)
	if strings.Contains(remoteCmd, baselinePath) {
		m.baseline = string(data)
	}
	if strings.Contains(remoteCmd, resultPath) {
		m.result = string(data)
	}
	return nil
}

// applyVerb исполняет эффект верба над мок-running-config (тот же синтаксис,
// что генерируют BindDeviceCmd/BindSegmentCmd).
func (m *policyMock) applyVerb(script string) {
	cmd := strings.TrimSpace(strings.TrimPrefix(script, "ndmc -c '"))
	cmd = strings.TrimSuffix(cmd, "'")
	switch {
	case strings.HasPrefix(cmd, "no ip hotspot host "):
		mac := strings.TrimSuffix(strings.TrimPrefix(cmd, "no ip hotspot host "), " policy")
		m.runCfg = dropLine(m.runCfg, "    host "+mac+" policy ")
	case strings.HasPrefix(cmd, "ip hotspot host "):
		rest := strings.TrimPrefix(cmd, "ip hotspot host ")
		f := strings.Fields(rest) // mac policy NAME
		if len(f) == 3 {
			m.setHost(f[0], f[2])
		}
	case strings.HasPrefix(cmd, "no ip hotspot policy "):
		seg := strings.TrimPrefix(cmd, "no ip hotspot policy ")
		m.runCfg = dropLine(m.runCfg, "    policy "+seg+" ")
	case strings.HasPrefix(cmd, "ip hotspot policy "):
		rest := strings.TrimPrefix(cmd, "ip hotspot policy ")
		f := strings.Fields(rest) // seg NAME
		if len(f) == 2 {
			m.setSeg(f[0], f[1])
		}
	}
}

func (m *policyMock) setHost(mac, pol string) {
	m.runCfg = dropLine(m.runCfg, "    host "+mac+" policy ")
	m.runCfg += "    host " + mac + " policy " + pol + "\n"
}

func (m *policyMock) setSeg(seg, pol string) {
	m.runCfg = dropLine(m.runCfg, "    policy "+seg+" ")
	m.runCfg = strings.Replace(m.runCfg, "ip hotspot\n", "ip hotspot\n    policy "+seg+" "+pol+"\n", 1)
}

func dropLine(s, prefix string) string {
	var kept []string
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, prefix) {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// driftConfig — минимальный валидный конфиг для стадии: одна device-привязка.
func driftConfig() *model.Config {
	c := &model.Config{}
	c.Policies = model.Policies{
		Devices: []model.DevicePolicy{{MAC: "54:AE:BC:9C:DE:BF", Policy: "VPN"}},
	}
	return c
}

// driftYaml — kgate.yaml на ноутбуке (adopt правит именно файл).
func driftYaml(t *testing.T, policyValue string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	src := fmt.Sprintf("host: 192.168.1.1\n# комментарий владельца сохраняется\npolicies:\n  devices:\n    - mac: 54:AE:BC:9C:DE:BF\n      policy: %s\n", policyValue)
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// ---- ParsePolicyResolution: взаимоисключающие bulk-флаги ----

func TestParsePolicyResolution(t *testing.T) {
	cases := []struct {
		name         string
		keep, en, ad bool
		want         PolicyResolution
		wantErr      bool
	}{
		{"нет флагов", false, false, false, ResolveInteractive, false},
		{"keep", true, false, false, ResolveKeepUser, false},
		{"enforce", false, true, false, ResolveEnforceDeclaration, false},
		{"adopt", false, false, true, ResolveAdoptUser, false},
		{"keep+enforce", true, true, false, ResolveInteractive, true},
		{"keep+adopt", true, false, true, ResolveInteractive, true},
		{"enforce+adopt", false, true, true, ResolveInteractive, true},
		{"все три", true, true, true, ResolveInteractive, true},
	}
	for _, c := range cases {
		got, err := ParsePolicyResolution(c.keep, c.en, c.ad)
		if (err != nil) != c.wantErr {
			t.Fatalf("[%s] err = %v, wantErr = %v", c.name, err, c.wantErr)
		}
		if !c.wantErr && got != c.want {
			t.Fatalf("[%s] resolution = %v, want %v", c.name, got, c.want)
		}
	}
}

// ---- дифф-таблица ----

func TestPrintDriftTable(t *testing.T) {
	rows := []bindings.Row{
		{Key: bindings.DeviceKey(fixtureMAC), D: "VPN", B: "VPN", L: "NO-VPN", Class: bindings.ClassU1},
		{Key: bindings.DeviceKey("34:f3:9a:b5:13:19"), D: "", B: "", L: "VPN", Class: bindings.ClassU3},
		{Key: bindings.SegmentKey("Home"), D: "VPN", B: "VPN", L: "", Class: bindings.ClassK1, Note: "error[7405602]"},
	}
	out := captureStdout(t, func() { printDriftTable(rows) })
	for _, want := range []string{
		"MAC/СЕГМЕНТ", "ТИП", "ДЕКЛАРАЦИЯ", "BASELINE", "ЖИВОЕ", "КЛАСС",
		fixtureMAC, "устройство", "сегмент", "VPN", "NO-VPN",
		"U1", "ручное изменение", "U3", "ручное добавление",
		"K1", "отклонён ndm", "error[7405602]",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("в таблице нет %q:\n%s", want, out)
		}
	}
}

// ---- resolveDrift: bulk и auto-keep ----

func driftRows() []bindings.Row {
	return []bindings.Row{
		{Key: bindings.DeviceKey(fixtureMAC), D: "VPN", B: "VPN", L: "NO-VPN", Class: bindings.ClassU1},
	}
}

func TestResolveDriftAutoKeepNonTTY(t *testing.T) {
	r := New(driftConfig(), false)
	r.SetPolicyStdin(strings.NewReader(""), false) // не терминал
	var got map[bindings.Key]policyDecision
	out := captureStdout(t, func() { got = r.resolveDrift(driftRows()) })
	if got[bindings.DeviceKey(fixtureMAC)] != decisionKeep {
		t.Fatalf("non-tty должен давать keep, получили %v", got)
	}
	if !strings.Contains(out, "keep-user") {
		t.Fatalf("нет предупреждения auto-keep:\n%s", out)
	}
}

func TestResolveDriftBulkFlags(t *testing.T) {
	cases := []struct {
		name string
		res  PolicyResolution
		want policyDecision
	}{
		{"--keep-user", ResolveKeepUser, decisionKeep},
		{"--enforce-declaration", ResolveEnforceDeclaration, decisionRevert},
		{"--adopt-user", ResolveAdoptUser, decisionAdopt},
	}
	for _, c := range cases {
		r := New(driftConfig(), false)
		r.SetPolicyStdin(strings.NewReader(""), true)
		r.SetPolicyResolution(c.res)
		r.SetConfigPath("/tmp/kgate.yaml")
		var got map[bindings.Key]policyDecision
		captureStdout(t, func() { got = r.resolveDrift(driftRows()) })
		if got[bindings.DeviceKey(fixtureMAC)] != c.want {
			t.Fatalf("[%s] решение = %v, want %v", c.name, got[bindings.DeviceKey(fixtureMAC)], c.want)
		}
	}
}

// ---- promptDecision: построчные ответы ----

// lineCountingReader отдаёт ПО ОДНОМУ байту и считает отданные '\n':
// bufio.Scanner при поштучном Read физически не может прочитать дальше
// текущего токена, поэтому счётчик честно измеряет, сколько строк съел
// promptDecision (ревью P3-3: поле wantN было мёртвым).
type lineCountingReader struct {
	rest string
	nl   int
}

func (r *lineCountingReader) Read(p []byte) (int, error) {
	if len(r.rest) == 0 {
		return 0, io.EOF
	}
	p[0] = r.rest[0]
	if r.rest[0] == '\n' {
		r.nl++
	}
	r.rest = r.rest[1:]
	return 1, nil
}

func TestPromptDecisionAnswers(t *testing.T) {
	cases := []struct {
		name  string
		stdin string
		want  policyDecision
		wantN int // сколько строк реально съедено (валидные ответы кончаются \n)
	}{
		{"enter = keep", "\n", decisionKeep, 1},
		{"k = keep", "k\n", decisionKeep, 1},
		{"r = revert", "r\n", decisionRevert, 1},
		{"a = adopt", "a\n", decisionAdopt, 1},
		{"мусор + повтор", "x\ny\nk\n", decisionKeep, 3},
		{"EOF = keep", "", decisionKeep, 0},
	}
	for _, c := range cases {
		r := New(driftConfig(), false)
		in := &lineCountingReader{rest: c.stdin}
		r.SetPolicyStdin(in, true)
		var got policyDecision
		captureStdout(t, func() { got = r.promptDecision(driftRows()[0]) })
		if got != c.want {
			t.Fatalf("[%s] решение = %v, want %v", c.name, got, c.want)
		}
		if in.nl != c.wantN {
			t.Fatalf("[%s] съедено строк %d, want %d — опрос не остановлен на первом валидном ответе", c.name, in.nl, c.wantN)
		}
	}
}

// Три невалидных ответа подряд = keep (fail-safe: опечатка не роняет деплой
// и не ревертирует молча).
func TestPromptDecisionGarbageFallsToKeep(t *testing.T) {
	r := New(driftConfig(), false)
	r.SetPolicyStdin(strings.NewReader("x\ny\nz\n"), true)
	var got policyDecision
	out := captureStdout(t, func() { got = r.promptDecision(driftRows()[0]) })
	if got != decisionKeep {
		t.Fatalf("после трёх мусорных ответов ждали keep, получили %v", got)
	}
	if !strings.Contains(out, "три невалидных ответа") {
		t.Fatalf("нет предупреждения:\n%s", out)
	}
}

// ---- adopt: yaml.Node-правка ----

// Комментарии и структура файла сохраняются: меняется только поле policy.
func TestAdoptIntoYamlCommentPreservation(t *testing.T) {
	path := driftYaml(t, "VPN")
	err := adoptIntoYaml(path, []adoptEdit{{Key: bindings.DeviceKey(fixtureMAC), DeclValue: "NO-VPN"}})
	if err != nil {
		t.Fatalf("adoptIntoYaml: %v", err)
	}
	data, _ := os.ReadFile(path)
	s := string(data)
	if !strings.Contains(s, "policy: NO-VPN") {
		t.Fatalf("policy не изменён:\n%s", s)
	}
	if !strings.Contains(s, "# комментарий владельца сохраняется") {
		t.Fatalf("комментарий потерян:\n%s", s)
	}
	if strings.Contains(s, "policy: VPN") {
		t.Fatalf("старое значение осталось:\n%s", s)
	}
}

// U4-adopt: живого нет — в декларацию уходит сентинел "none".
func TestAdoptIntoYamlNone(t *testing.T) {
	path := driftYaml(t, "VPN")
	err := adoptIntoYaml(path, []adoptEdit{{Key: bindings.DeviceKey(fixtureMAC), DeclValue: policy.PolicyNone}})
	if err != nil {
		t.Fatalf("adoptIntoYaml: %v", err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "policy: none") {
		t.Fatalf("жду policy: none (unbind-интент):\n%s", string(data))
	}
}

// U3: записи нет — добавляется {mac, policy} (оси не заданы = дефолты матрицы).
func TestAdoptIntoYamlU3DeviceAndSegment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	src := "host: 192.168.1.1\npolicies:\n  segments:\n    Home: VPN\n  devices:\n    - mac: 54:AE:BC:9C:DE:BF\n      policy: VPN\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	err := adoptIntoYaml(path, []adoptEdit{
		{Key: bindings.DeviceKey("34:f3:9a:b5:13:19"), DeclValue: "VPN"},
		{Key: bindings.SegmentKey("Guest"), DeclValue: "NO-VPN"},
	})
	if err != nil {
		t.Fatalf("adoptIntoYaml: %v", err)
	}
	data, _ := os.ReadFile(path)
	s := string(data)
	if !strings.Contains(s, "mac: 34:f3:9a:b5:13:19") || !strings.Contains(s, "Guest: NO-VPN") {
		t.Fatalf("U3-записи не добавлены:\n%s", s)
	}
	// файл обязан грузиться моделью после adopt (U3-добавление валидно)
	c, err := model.Load(path)
	if err != nil {
		t.Fatalf("adopt-нутый yaml не грузится: %v\n%s", err, s)
	}
	if len(c.Policies.Devices) != 2 || c.Policies.Segments["Guest"] != "NO-VPN" {
		t.Fatalf("модель видит не то: %+v %+v", c.Policies.Devices, c.Policies.Segments)
	}
}

// Усыновление исключающей политики на запись с осями чистит оси: «NO-VPN +
// оси» сломало бы следующую загрузку kgate.yaml.
func TestAdoptIntoYamlAxesCleared(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	src := "host: 192.168.1.1\npolicies:\n  segments:\n    Home:\n      policy: VPN\n      protocols: tcp\n      ru: tunnel\n  devices:\n    - mac: 54:AE:BC:9C:DE:BF\n      policy: VPN\n      split: off\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	err := adoptIntoYaml(path, []adoptEdit{
		{Key: bindings.SegmentKey("Home"), DeclValue: policy.PolicyNoVPN},
		{Key: bindings.DeviceKey(fixtureMAC), DeclValue: policy.PolicyNoVPN},
	})
	if err != nil {
		t.Fatalf("adoptIntoYaml: %v", err)
	}
	c, err := model.Load(path)
	if err != nil {
		t.Fatalf("adopt-нутый yaml не грузится (оси не вычищены): %v", err)
	}
	if c.Policies.Segments["Home"] != policy.PolicyNoVPN || c.Policies.SegmentBindings["Home"].Protocols != "" {
		t.Fatalf("оси сегмента не вычищены: %+v", c.Policies.SegmentBindings["Home"])
	}
	if c.Policies.Devices[0].Policy != policy.PolicyNoVPN || c.Policies.Devices[0].Split != "" {
		t.Fatalf("оси устройства не вычищены: %+v", c.Policies.Devices[0])
	}
}

// Ин-мемори зеркало adoptIntoYaml: существующая запись + U3-добавление.
func TestApplyAdoptToPolicies(t *testing.T) {
	p := driftConfig().Policies
	applyAdoptToPolicies(&p, adoptEdit{Key: bindings.DeviceKey(fixtureMAC), DeclValue: "NO-VPN"})
	if p.Devices[0].Policy != "NO-VPN" {
		t.Fatalf("существующая запись не изменена: %+v", p.Devices)
	}
	applyAdoptToPolicies(&p, adoptEdit{Key: bindings.DeviceKey("34:f3:9a:b5:13:19"), DeclValue: "VPN"})
	if len(p.Devices) != 2 || p.Devices[1].Protocols != "" {
		t.Fatalf("U3-добавление сломано: %+v", p.Devices)
	}
	p.Segments = map[string]string{"Home": "VPN"}
	p.SegmentBindings = map[string]model.SegmentPolicy{"Home": {Policy: "VPN", Protocols: "tcp"}}
	applyAdoptToPolicies(&p, adoptEdit{Key: bindings.SegmentKey("Home"), DeclValue: policy.PolicyNone})
	if p.Segments["Home"] != policy.PolicyNone {
		t.Fatalf("сегмент не усыновлён: %+v", p.Segments)
	}
	if p.SegmentBindings["Home"].Protocols != "" {
		t.Fatalf("оси сегмента не вычищены: %+v", p.SegmentBindings["Home"])
	}
}

// adopt при пустом cfgPath — громкий отказ (точечная правка невозможна).
func TestApplyAdoptionsRequiresConfigPath(t *testing.T) {
	r := New(driftConfig(), false)
	r.SetPolicyStdin(strings.NewReader(""), true)
	rows := driftRows()
	decisions := map[bindings.Key]policyDecision{rows[0].Key: decisionAdopt}
	_, err := r.applyAdoptions(rows, decisions, bindings.Snapshot{rows[0].Key: "NO-VPN"})
	if err == nil || !strings.Contains(err.Error(), "SetConfigPath") {
		t.Fatalf("ожидался отказ без cfgPath, получили: %v", err)
	}
}

// ---- ПОВЕДЕНЧЕСКИЙ ТЕСТ СПЕКИ: adopt переживает повторный деплой без
// вопросов (adopt → baseline обновился → второй деплой = C0, ноль вопросов) ----

func TestAdoptSurvivesRedeploy(t *testing.T) {
	cfg := driftConfig()
	path := driftYaml(t, "VPN") // декларация VPN
	cfgPath := path
	m := newPolicyMock()
	// сфокусированное состояние: ТОЛЬКО device-привязка (без посторонних
	// ручных сегментов — у них свой класс U3 и свои вопросы)
	m.runCfg = "ip hotspot\n    host " + fixtureMAC + " policy NO-VPN\n"
	// U1: kgate записал VPN (baseline), руки перекинули на NO-VPN
	m.baseline = `{"devices":{"54:ae:bc:9c:de:bf":"VPN"},"segments":{}}`

	r := New(cfg, false)
	r.ssh = m
	r.SetConfigPath(cfgPath)
	r.SetPolicyStdin(strings.NewReader("a\n"), true) // tty, ответ = adopt

	out1 := captureStdout(t, func() { r.Policies() })
	if r.failures != 0 {
		t.Fatalf("первый прогон с отказами: %d\n%s", r.failures, out1)
	}
	for _, want := range []string{"обнаружен дрейф", "U1", "усыновлено"} {
		if !strings.Contains(out1, want) {
			t.Fatalf("в выводе первого прогона нет %q:\n%s", want, out1)
		}
	}
	if len(m.verbCalls) != 0 {
		t.Fatalf("adopt не должен порождать вербы: %v", m.verbCalls)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "policy: NO-VPN") {
		t.Fatalf("yaml не усыновлён:\n%s", string(data))
	}
	if !strings.Contains(m.baseline, `"54:ae:bc:9c:de:bf":"NO-VPN"`) {
		t.Fatalf("baseline не обновлён усыновлением: %s", m.baseline)
	}
	verbsAfterRun1 := len(m.verbCalls)

	// ВТОРОЙ деплой на том же состоянии: живое = baseline = (усыновлённая)
	// декларация → C0, ноль вопросов, ноль вербов, flash не тронут
	r2 := New(cfg, false)
	r2.ssh = m
	r2.SetConfigPath(cfgPath)
	r2.SetPolicyStdin(strings.NewReader(""), true) // tty, но отвечать нечем:
	// любой вопрос проявился бы как «stdin закрыт» в выводе — ассертим ниже

	baselineBefore := m.baseline
	out2 := captureStdout(t, func() { r2.Policies() })
	if r2.failures != 0 {
		t.Fatalf("второй прогон с отказами: %d\n%s", r2.failures, out2)
	}
	if strings.Contains(out2, "обнаружен дрейф") || strings.Contains(out2, "[k]ивое") {
		t.Fatalf("второй прогон задавал вопросы:\n%s", out2)
	}
	if len(m.verbCalls) != verbsAfterRun1 {
		t.Fatalf("второй прогон исполнял вербы: %v", m.verbCalls)
	}
	if m.baseline != baselineBefore {
		t.Fatalf("второй прогон перезаписал baseline без изменения: %q", m.baseline)
	}
	if !strings.Contains(out2, "состояние сходится") {
		t.Fatalf("второй прогон не сообщил о схождении:\n%s", out2)
	}
}

// ---- K1: отказ верба пишется в deploy.result и читается следующим прогоном ----

func TestVerbFailureRecordsDeployResult(t *testing.T) {
	cfg := driftConfig()
	m := newPolicyMock()
	m.baseline = `{"devices":{"54:ae:bc:9c:de:bf":"VPN"},"segments":{}}`
	m.verbalFail["ndmc -c 'ip hotspot host "+fixtureMAC+" policy VPN'"] = true

	r := New(cfg, false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader(""), false)   // non-tty: keep-user
	r.SetPolicyResolution(ResolveEnforceDeclaration) // bulk: revert (и упереться в отказ)

	out := captureStdout(t, func() { r.Policies() })
	if r.failures == 0 {
		t.Fatalf("вербальный отказ не посчитан провалом:\n%s", out)
	}
	written := m.uploaded["mkdir -p /opt/etc/kgate && cat > "+resultPath]
	if !strings.Contains(written, `"dev:`+fixtureMAC+`"`) {
		t.Fatalf("отказ не записан в deploy.result: %s", written)
	}
	if _, was := m.uploaded["mkdir -p /opt/etc/kgate && cat > "+baselinePath]; was {
		t.Fatal("baseline не должен писаться после отказов")
	}
}

// K1 следующего прогона: ключ из deploy.result показывается как K1, а не как
// «ручное удаление» (не вводить оператора в заблуждение).
func TestDeployResultFeedsK1NextRun(t *testing.T) {
	cfg := driftConfig()
	m := newPolicyMock()
	m.runCfg = "ip hotspot\n    policy Home VPN\n" // привязки нет (верб был отклонён)
	m.baseline = `{"devices":{"54:ae:bc:9c:de:bf":"VPN"},"segments":{}}`
	m.result = `{"rejected":{"dev:54:ae:bc:9c:de:bf":"error[7405602]: argument parse error"}}`

	r := New(cfg, false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader(""), false)
	out := captureStdout(t, func() { r.Policies() })
	if !strings.Contains(out, "K1") || !strings.Contains(out, "отклонён ndm") {
		t.Fatalf("K1-строка не показана:\n%s", out)
	}
	if !strings.Contains(out, "error[7405602]") {
		t.Fatalf("причина отказа не показана:\n%s", out)
	}
}

// Ревью P3-3: deploy.result протухает после keep-прогона — writeDeployResult
// перезаписывает файл пустым вердиктом ЭТОГО прогона («последнего деплоя»),
// и следующий прогон не преследует устаревший K1 (строка возвращается в свой
// U-класс). Заодно: повторный keep-прогон файл не трогает (flash-износ).
func TestStaleDeployResultClearedAfterKeepRun(t *testing.T) {
	cfg := driftConfig()
	m := newPolicyMock()
	// U1: kgate записал VPN (baseline), руки перекинули на NO-VPN
	m.runCfg = "ip hotspot\n    host " + fixtureMAC + " policy NO-VPN\n"
	m.baseline = `{"devices":{"54:ae:bc:9c:de:bf":"VPN"},"segments":{}}`
	// и протухший deploy.result от старого прогона
	m.result = `{"rejected":{"dev:54:ae:bc:9c:de:bf":"error[7405602]: argument parse error"}}`

	r := New(cfg, false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader(""), false) // non-tty: дрейф = keep
	out1 := captureStdout(t, func() { r.Policies() })
	if r.failures != 0 {
		t.Fatalf("первый прогон с отказами:\n%s", out1)
	}
	if !strings.Contains(out1, "K1") {
		t.Fatalf("ключ из deploy.result не показан K1:\n%s", out1)
	}
	if m.result != `{"rejected":{}}` {
		t.Fatalf("keep-прогон не перезаписал deploy.result пустым вердиктом: %q", m.result)
	}

	// второй прогон: отказов в «последнем деплое» нет — K1 исчез, строка
	// честно показывается как U1; пустой вердикт не переписывается повторно
	r2 := New(cfg, false)
	r2.ssh = m
	r2.SetPolicyStdin(strings.NewReader(""), false)
	out2 := captureStdout(t, func() { r2.Policies() })
	if r2.failures != 0 {
		t.Fatalf("второй прогон с отказами:\n%s", out2)
	}
	if strings.Contains(out2, "K1") || strings.Contains(out2, "отклонён ndm") {
		t.Fatalf("протухший K1 преследует оператора:\n%s", out2)
	}
	if !strings.Contains(out2, "U1 ручное изменение") {
		t.Fatalf("строка не показана своим U1-классом:\n%s", out2)
	}
	if m.result != `{"rejected":{}}` {
		t.Fatalf("второй прогон перезаписал неизменный deploy.result: %q", m.result)
	}
}

// ---- UB: baseline отсутствует → keep по умолчанию, WARN, без перезаписи ----

func TestUnknownBaselineKeepsAndWarns(t *testing.T) {
	cfg := driftConfig()
	m := newPolicyMock()
	m.baseline = "" // файла нет

	r := New(cfg, false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader(""), false)

	out := captureStdout(t, func() { r.Policies() })
	if !strings.Contains(out, "baseline") || !strings.Contains(out, "WARN") {
		t.Fatalf("нет WARN о неизвестном baseline:\n%s", out)
	}
	if strings.Contains(out, "не читается") || strings.Contains(out, "JSON") {
		t.Fatalf("отсутствующий файл не должен выглядеть битым JSON:\n%s", out)
	}
	if !strings.Contains(out, "UB") || !strings.Contains(out, fixtureMAC) {
		t.Fatalf("дрейф без baseline должен показаться таблицей (UB-строки):\n%s", out)
	}
	if len(m.verbCalls) != 0 {
		t.Fatalf("non-tty keep не должен исполнять вербы: %v", m.verbCalls)
	}
}

// Битый baseline — тоже «B неизвестен» (не выдумывать B из мусора).
func TestCorruptBaselineKeepsAndWarns(t *testing.T) {
	cfg := driftConfig()
	m := newPolicyMock()
	m.baseline = "{not json"

	r := New(cfg, false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader(""), false)
	out := captureStdout(t, func() { r.Policies() })
	if !strings.Contains(out, "baseline бит") && !strings.Contains(out, "неизвестен") {
		t.Fatalf("нет WARN о битом baseline:\n%s", out)
	}
	if len(m.verbCalls) != 0 {
		t.Fatalf("вербы при бите baseline запрещены: %v", m.verbCalls)
	}
}

// ---- nextBaseline: управляемые ключи = декларация ∪ baseline, значения из
// пост-чтения (фактическое состояние) ----

func TestNextBaseline(t *testing.T) {
	b := bindings.NewBaseline()
	b.Devices[fixtureMAC] = "VPN" // останется в управлении: живое сохранило
	b.Segments["Old"] = "NO-VPN"  // из декларации выпал — должен исчезнуть
	decl := bindings.Snapshot{
		bindings.DeviceKey(fixtureMAC):          "VPN",
		bindings.DeviceKey("34:f3:9a:b5:13:19"): "NO-VPN", // новая декларация
	}
	postLive := bindings.Snapshot{
		bindings.DeviceKey(fixtureMAC):          "VPN",
		bindings.DeviceKey("34:f3:9a:b5:13:19"): "NO-VPN",
		// Segments["Old"] живого нет: unbind прошёл
	}
	out := nextBaseline(b, decl, postLive, nil)
	if out.Devices[fixtureMAC] != "VPN" || out.Devices["34:f3:9a:b5:13:19"] != "NO-VPN" {
		t.Fatalf("управляемые ключи не записаны: %+v", out.Devices)
	}
	if _, still := out.Segments["Old"]; still {
		t.Fatalf("выпавший из декларации ключ должен уйти из baseline: %+v", out.Segments)
	}
}

// Ревью P3-R3 (stage-level): рукописный mixed-case MAC в baseline-JSON
// канонизируется при чтении — классификация работает с lower-ключом, а свип
// после успешного apply записывает файл БЕЗ верхнерегистрового призрака
// (которого иначе свип не обновлял бы, и он жил бы в baseline вечно).
func TestMixedCaseBaselineMACNormalized(t *testing.T) {
	cfg := &model.Config{}
	cfg.Policies = model.Policies{
		Devices: []model.DevicePolicy{{MAC: "54:AE:BC:9C:DE:BF", Policy: "NO-VPN"}}, // декларация изменилась
	}
	m := newPolicyMock()
	m.runCfg = "ip hotspot\n    host " + fixtureMAC + " policy VPN\n" // живое = что kgate записало
	m.baseline = `{"devices":{"54:AE:BC:9C:DE:BF":"VPN"},"segments":{}}`

	r := New(cfg, false)
	r.ssh = m
	out := captureStdout(t, func() { r.Policies() })
	if r.failures != 0 {
		t.Fatalf("прогон с отказами:\n%s", out)
	}
	// классификация увидела lower-двойника: C1 (живое = baseline), тихий apply
	if !containsCmd(m.verbCalls, "ndmc -c 'ip hotspot host "+fixtureMAC+" policy NO-VPN'") {
		t.Fatalf("mixed-case baseline не классифицирован C1: %v\n%s", m.verbCalls, out)
	}
	// в перезаписанном baseline один lower-ключ, верхний призрак исчез
	if !strings.Contains(m.baseline, `"54:ae:bc:9c:de:bf":"NO-VPN"`) {
		t.Fatalf("свип не записал lower-ключ: %s", m.baseline)
	}
	if strings.Contains(m.baseline, "54:AE") {
		t.Fatalf("верхнерегистровый призрак остался в baseline: %s", m.baseline)
	}
}

// ---- revert-решение строит верб и обновляет baseline после успеха ----

func TestRevertAppliesAndRecordsBaseline(t *testing.T) {
	cfg := driftConfig()
	m := newPolicyMock()
	m.baseline = `{"devices":{"54:ae:bc:9c:de:bf":"VPN"},"segments":{}}`

	r := New(cfg, false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader("r\n"), true) // tty: revert

	out := captureStdout(t, func() { r.Policies() })
	if r.failures != 0 {
		t.Fatalf("revert-прогон с отказами:\n%s", out)
	}
	if !containsCmd(m.verbCalls, "ndmc -c 'ip hotspot host "+fixtureMAC+" policy VPN'") {
		t.Fatalf("revert не породил верб: %v", m.verbCalls)
	}
	if !strings.Contains(m.runCfg, "host "+fixtureMAC+" policy VPN") {
		t.Fatalf("верб не применился к живому состоянию:\n%s", m.runCfg)
	}
	if !strings.Contains(m.baseline, `"54:ae:bc:9c:de:bf":"VPN"`) {
		t.Fatalf("baseline после успешного revert не записан: %s", m.baseline)
	}
	if m.saves == 0 {
		t.Fatal("save после apply не вызван")
	}
}

// ---- РЕГРЕССИЯ P1-1: keep-решение не должно испаряться в baseline-свипе ----

// «keep по U1 + C1-вербы по другому ключу в одном прогоне → второй прогон =
// та же U-строка, ноль вербов по ней, таблица показана». Без фикса свип
// nextBaseline записывал бы ручное состояние устройства как «kgate-запись»,
// и второй деплой молча ревертировал бы его как C1 — ни таблицы, ни вопроса.
func TestKeepDecisionSurvivesBaselineSweep(t *testing.T) {
	cfg := &model.Config{}
	cfg.Policies = model.Policies{
		Segments: map[string]string{"Home": "VPN"},                                // C1: декларация изменилась
		Devices:  []model.DevicePolicy{{MAC: "54:AE:BC:9C:DE:BF", Policy: "VPN"}}, // U1: руки
	}
	m := newPolicyMock()
	// U1 на устройстве (kgate писал VPN, руки перекинули на NO-VPN),
	// C1 на сегменте (kgate писал NO-VPN, декларация теперь VPN)
	m.runCfg = "ip hotspot\n    policy Home NO-VPN\n    host " + fixtureMAC + " policy NO-VPN\n"
	m.baseline = `{"devices":{"54:ae:bc:9c:de:bf":"VPN"},"segments":{"Home":"NO-VPN"}}`

	r := New(cfg, false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader(""), false) // non-tty: дрейф = keep
	out1 := captureStdout(t, func() { r.Policies() })
	if r.failures != 0 {
		t.Fatalf("первый прогон с отказами:\n%s", out1)
	}
	if !containsCmd(m.verbCalls, "ndmc -c 'ip hotspot policy Home VPN'") {
		t.Fatalf("C1-верб сегмента не применён: %v", m.verbCalls)
	}
	// фикс P1-1: keep-ключ сохранил прежнее baseline-значение (kgate-запись VPN),
	// свип не вписал туда ручное NO-VPN
	if !strings.Contains(m.baseline, `"54:ae:bc:9c:de:bf":"VPN"`) {
		t.Fatalf("keep-ключ вытеснен из baseline свипом (регрессия P1-1): %s", m.baseline)
	}

	// второй прогон: U1 остаётся U1 — таблица показана, ноль вербов
	r2 := New(cfg, false)
	r2.ssh = m
	r2.SetPolicyStdin(strings.NewReader(""), false)
	verbsBefore := len(m.verbCalls)
	out2 := captureStdout(t, func() { r2.Policies() })
	if r2.failures != 0 {
		t.Fatalf("второй прогон с отказами:\n%s", out2)
	}
	if !strings.Contains(out2, "обнаружен дрейф") {
		t.Fatalf("таблица дрейфа не показана во втором прогоне:\n%s", out2)
	}
	if !strings.Contains(out2, "U1 ручное изменение") || !strings.Contains(out2, fixtureMAC) {
		t.Fatalf("та же U-строка не показана:\n%s", out2)
	}
	if len(m.verbCalls) != verbsBefore {
		t.Fatalf("второй прогон исполнял вербы (тихий реверт keep-ключа?): %v", m.verbCalls)
	}
}

// U4-keep тоже переживает свип: прежнее baseline-значение сохраняется, ключ
// остаётся U4 (а не становится C1-тихим apply). С v1.19.2 U4 при явном
// --keep-user: авторазрешение (без флагов) уже реставрирует U4 — keep для
// него только как явная воля оператора; инвариант теста не изменился.
func TestKeepU4SurvivesBaselineSweep(t *testing.T) {
	cfg := &model.Config{}
	cfg.Policies = model.Policies{
		Segments: map[string]string{"Home": "VPN"},                                // C1-верб
		Devices:  []model.DevicePolicy{{MAC: "54:AE:BC:9C:DE:BF", Policy: "VPN"}}, // U4: живого нет
	}
	m := newPolicyMock()
	m.runCfg = "ip hotspot\n    policy Home NO-VPN\n" // привязки устройства нет
	m.baseline = `{"devices":{"54:ae:bc:9c:de:bf":"VPN"},"segments":{"Home":"NO-VPN"}}`

	r := New(cfg, false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader(""), false)
	r.SetPolicyResolution(ResolveKeepUser)
	out1 := captureStdout(t, func() { r.Policies() })
	if r.failures != 0 || !containsCmd(m.verbCalls, "ndmc -c 'ip hotspot policy Home VPN'") {
		t.Fatalf("первый прогон сломан:\n%s", out1)
	}
	if containsCmd(m.verbCalls, "ndmc -c 'ip hotspot host 54:ae:bc:9c:de:bf policy VPN'") {
		t.Fatalf("--keep-user протестирован revert'ом U4: %v", m.verbCalls)
	}
	if !strings.Contains(m.baseline, `"54:ae:bc:9c:de:bf":"VPN"`) {
		t.Fatalf("U4-keep вытеснен из baseline свипом: %s", m.baseline)
	}

	r2 := New(cfg, false)
	r2.ssh = m
	r2.SetPolicyStdin(strings.NewReader(""), false)
	r2.SetPolicyResolution(ResolveKeepUser)
	verbsBefore := len(m.verbCalls)
	out2 := captureStdout(t, func() { r2.Policies() })
	if !strings.Contains(out2, "U4") {
		t.Fatalf("U4 не остался U4:\n%s", out2)
	}
	if len(m.verbCalls) != verbsBefore {
		t.Fatalf("тихий apply по U4-keep: %v", m.verbCalls)
	}
}

// ---- P2-1: отказ построения revert-верба не исчезает молча ----

func TestRevertPlanFailureIsLoud(t *testing.T) {
	bad := bindings.Key("dev:not-a-mac")
	rows := []bindings.Row{{Key: bad, D: "VPN", B: "VPN", Class: bindings.ClassU4}}
	decisions := map[bindings.Key]policyDecision{bad: decisionRevert}
	plan, failed := revertPlan(rows, decisions)
	if len(plan) != 0 {
		t.Fatalf("невалидный токен не должен давать верб: %v", plan)
	}
	if len(failed) != 1 || failed[0].Key != bad || !strings.Contains(failed[0].Reason, "не построен") {
		t.Fatalf("отказ не зафиксирован: %v", failed)
	}
}

// P2-1 (C1-ветка): buildPolicyPlan с warn-колбэком ругается на пропущенную
// декларационную строку.
func TestBuildPolicyPlanWarnsOnUnbuildableVerb(t *testing.T) {
	bad := bindings.Key("dev:not-a-mac")
	rows := []bindings.Row{{Key: bad, D: "VPN", B: "", L: "", Class: bindings.ClassC1}}
	var warns []string
	plan := buildPolicyPlan(rows, fixturePolicies, func(msg string) { warns = append(warns, msg) })
	if len(plan) != 0 {
		t.Fatalf("невалидный токен не должен давать верб: %v", verbsCmds(plan))
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "пропущена") {
		t.Fatalf("WARN не прозвучал: %v", warns)
	}
}
