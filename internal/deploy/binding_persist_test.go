package deploy

// binding_persist_test — нога v1.19.2 (аудит 7711424d, fix-нога
// binding-persistence): D2 — гейт «components install proxy» по факту
// отсутствия Proxy0 (стиратель host-биндингов, поле 23.12); D3 — дефолт
// авторазрешения U4 = реставрация («восстановлено: снесено не владельцем»),
// U1/UB остаются keep, явный --keep-user перекрывает; D1b — policies-merge
// роутерного источника истины (ConfigAndCerts-рендер и стадия Policies).
// Фиксация daemon set-* (D1a) — internal/daemon/policy_persist_test.go.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kgate/internal/bindings"
	"kgate/internal/model"
)

// ---- D2: гейт шага компонента ----

// Proxy0 ЖИВ → шаг «components install proxy» не исполняется вовсе: на
// живом Proxy0 он бессмыслен и реактивирует компонент (снос host-биндингов,
// поле 23.12). Прочие шаги NDM не тронуты.
func TestNDM_Proxy0Present_SkipsComponentInstall(t *testing.T) {
	tr := &fakeTransport{respond: func(script string) (string, error) {
		switch {
		case strings.Contains(script, `show interface Proxy0`):
			return "Interface: Proxy0\n State: up\n", nil
		case strings.Contains(script, `grep -c "0.0.0.0/0.*Proxy0"`):
			return "standby default via Proxy0 present", nil
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	out := captureStdout(t, func() { r.NDM() })
	if r.Failures() != 0 {
		t.Fatalf("skip-строка не должна растить failures (%d):\n%s", r.Failures(), out)
	}
	if ranScriptContaining(tr, "components install proxy") {
		t.Fatalf("install proxy исполнен при живом Proxy0 (стиратель поля 23.12): %v", tr.scripts)
	}
	if !strings.Contains(out, "не перевыставляется") {
		t.Fatalf("нет громкой skip-строки:\n%s", out)
	}
	if !ranScriptContaining(tr, "system configuration save") {
		t.Fatalf("save пропущен: %v", tr.scripts)
	}
}

// Proxy0 ОТСУТСТВУЕТ — доставка обязана доехать (presence-гейт каскада-2):
// шаг исполняется, как до гейта (пин обратной ветки).
func TestNDM_Proxy0Missing_InstallsComponentAnyway(t *testing.T) {
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, `show interface Proxy0`) {
			return "unable to find Proxy0\n", nil
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	captureStdout(t, func() { r.NDM() })
	if !ranScriptContaining(tr, "components install proxy") {
		t.Fatalf("best-effort доставка пропущена при отсутствующем Proxy0: %v", tr.scripts)
	}
	if r.Failures() != 0 {
		t.Fatalf("отсутствие Proxy0 легитимно (fallback), failures=%d", r.Failures())
	}
}

// ---- D3: дефолты авторазрешения ----

func mixedDriftRows() []bindings.Row {
	return []bindings.Row{
		{Key: bindings.DeviceKey(fixtureMAC), D: "VPN", B: "VPN", L: "", Class: bindings.ClassU4},
		{Key: bindings.DeviceKey("34:f3:9a:b5:13:19"), D: "VPN", B: "VPN", L: "NO-VPN", Class: bindings.ClassU1},
		{Key: bindings.SegmentKey("Home"), D: "VPN", B: "", L: "NO-VPN", Class: bindings.ClassUB},
	}
}

// non-tty без bulk-флагов: U4 → revert (с громкой строкой), U1/UB → keep.
// U4 при известном baseline — снос НЕ через утилиту (компонент/ndm), keep
// здесь значит «потеря переживёт деплой» (прежний дефект поля 23.12).
func TestResolveDriftAutoRestoreU4KeepsU1UB(t *testing.T) {
	rows := mixedDriftRows()
	r := New(driftConfig(), false)
	r.SetPolicyStdin(strings.NewReader(""), false)
	var got map[bindings.Key]policyDecision
	out := captureStdout(t, func() { got = r.resolveDrift(rows) })
	if got[bindings.DeviceKey(fixtureMAC)] != decisionRevert {
		t.Fatalf("U4 без флагов должен реставрироваться: %v", got)
	}
	if got[bindings.DeviceKey("34:f3:9a:b5:13:19")] != decisionKeep {
		t.Fatalf("U1 (ручная правка) обязан остаться keep: %v", got)
	}
	if got[bindings.SegmentKey("Home")] != decisionKeep {
		t.Fatalf("UB (baseline неизвестен) обязан остаться keep: %v", got)
	}
	if !strings.Contains(out, "восстановлено: снесено не владельцем") {
		t.Fatalf("нет громкой строки реставрации:\n%s", out)
	}
	if !strings.Contains(out, "keep-user") {
		t.Fatalf("нет строки auto-keep по прочим строкам:\n%s", out)
	}
}

// Явный --keep-user — воля оператора старше дефолта: U4 остаётся keep.
func TestResolveDriftKeepUserOverridesU4(t *testing.T) {
	rows := mixedDriftRows()
	r := New(driftConfig(), false)
	r.SetPolicyStdin(strings.NewReader(""), false)
	r.SetPolicyResolution(ResolveKeepUser)
	var got map[bindings.Key]policyDecision
	out := captureStdout(t, func() { got = r.resolveDrift(rows) })
	if got[bindings.DeviceKey(fixtureMAC)] != decisionKeep {
		t.Fatalf("--keep-user обязан сохранять живое и для U4: %v", got)
	}
	if strings.Contains(out, "реставрируются") {
		t.Fatalf("--keep-user не должен анонсировать реставрацию:\n%s", out)
	}
}

// В tty дефолт построчного вопроса не меняется (Enter = keep): решение
// принимает человек, автоматике здесь делать нечего.
func TestResolveDriftTTYPromptDefaultStillKeep(t *testing.T) {
	rows := []bindings.Row{{Key: bindings.DeviceKey(fixtureMAC), D: "VPN", B: "VPN", L: "", Class: bindings.ClassU4}}
	r := New(driftConfig(), false)
	r.SetPolicyStdin(strings.NewReader("\n"), true)
	var got map[bindings.Key]policyDecision
	captureStdout(t, func() { got = r.resolveDrift(rows) })
	if got[bindings.DeviceKey(fixtureMAC)] != decisionKeep {
		t.Fatalf("tty Enter должен оставаться keep: %v", got)
	}
}

// Громкая подпись применения — в лейбле верба реставрируемого U4 (и только
// у U4: явный revert U1 — воля оператора по декларации, не «снос»).
func TestRevertPlanU4LoudLabel(t *testing.T) {
	u4 := bindings.DeviceKey(fixtureMAC)
	u1 := bindings.DeviceKey("34:f3:9a:b5:13:19")
	rows := []bindings.Row{
		{Key: u4, D: "VPN", B: "VPN", L: "", Class: bindings.ClassU4},
		{Key: u1, D: "NO-VPN", B: "VPN", L: "VPN", Class: bindings.ClassU1},
	}
	decisions := map[bindings.Key]policyDecision{u4: decisionRevert, u1: decisionRevert}
	plan, failed := revertPlan(rows, decisions)
	if len(failed) != 0 || len(plan) != 2 {
		t.Fatalf("план: %v, отказы: %v", verbsCmds(plan), failed)
	}
	var u4Label, u1Label string
	for _, v := range plan {
		switch v.key {
		case u4:
			u4Label = v.label
		case u1:
			u1Label = v.label
		}
	}
	if !strings.Contains(u4Label, "восстановлено: снесено не владельцем") {
		t.Fatalf("U4-верб без подписи реставрации: %q", u4Label)
	}
	if strings.Contains(u1Label, "снесено не владельцем") {
		t.Fatalf("U1-верб не должен подписываться реставрацией: %q", u1Label)
	}
}

// ---- D1b: policies-merge ----

// роутерный yaml с секцией policies (источник истины демонского adopt'а)
const routerYamlWithPolicies = `host: 192.0.2.1
server_ip: 192.0.2.10
policies:
  segments:
    Home: VPN
  devices:
    - mac: 54:ae:bc:9c:de:bf
      policy: NO-VPN
`

// Ноутбучный конфиг БЕЗ секции policies (ru_exit при этом полон — чтение
// нужно только merge'у policies): выгружаемый на роутер yaml обязан нести
// роутерную секцию — прежний ноутбучый пустой блок стирал её (класс
// «deploy теряет поля», прецедент ru_exit 23.12). Проверка — roundtrip
// отрендеренного тела через model.Load.
func TestConfigAndCerts_PoliciesMergePreservesRouterSection(t *testing.T) {
	laptop := `host: 192.0.2.1
server_ip: 192.0.2.10
api:
  ca: ` + trTempCA(t) + `
subscription:
  ru_exit:
    enabled: true
    uri: hysteria2://local:not-a-secret@laptop.example:443/
`
	r, tr := deployRunner(t, laptop)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "cat /opt/etc/kgate/kgate.yaml") {
			return routerYamlWithPolicies, nil
		}
		// OSC CA-preflight (фаза-1 К2): фейковый роутер — чистая установка
		// (роутерного ca.crt нет) — preflight проходит без конфликта
		if strings.Contains(script, "sha256sum") {
			return "KGATE_CA=absent", nil
		}
		return "", nil
	}
	out := captureStdout(t, func() { r.ConfigAndCerts(r.c) })
	if !strings.Contains(out, "policies сохранены из роутерного yaml") {
		t.Fatalf("нет громкой merge-строки:\n%s", out)
	}
	if len(tr.uploads) == 0 {
		t.Fatal("yaml не загружен на роутер")
	}
	dir := t.TempDir()
	rendered := filepath.Join(dir, "rendered.yaml")
	if err := os.WriteFile(rendered, tr.uploads[0], 0o600); err != nil {
		t.Fatal(err)
	}
	merged, err := model.Load(rendered)
	if err != nil {
		t.Fatalf("model.Load отрендеренного yaml: %v", err)
	}
	if merged.Policies.Segments["Home"] != "VPN" {
		t.Fatalf("роутерный сегмент затёрт: %v", merged.Policies.Segments)
	}
	found := false
	for _, dv := range merged.Policies.Devices {
		if dv.MAC == "54:ae:bc:9c:de:bf" && dv.Policy == "NO-VPN" {
			found = true
		}
	}
	if !found {
		t.Fatalf("роутерное устройство затёрто: %v", merged.Policies.Devices)
	}
	// shallow-копия не алиасит ноутбучный конфиг: локальная секция пуста и
	// обязана остаться пустой (merge — в рендер, не в ноутбучную память)
	if len(r.c.Policies.Segments) != 0 || len(r.c.Policies.Devices) != 0 {
		t.Fatalf("merge протёк в локальную память: %v / %v", r.c.Policies.Segments, r.c.Policies.Devices)
	}
}

// Локальная секция есть — локальная побеждает ЦЕЛИКОМ (осознанный
// удаление-интент), роутерный yaml не читается вовсе.
func TestConfigAndCerts_LocalPoliciesWinsNoRead(t *testing.T) {
	laptop := `host: 192.0.2.1
server_ip: 192.0.2.10
api:
  ca: ` + trTempCA(t) + `
policies:
  segments:
    Home: NO-VPN
subscription:
  ru_exit:
    enabled: true
    uri: hysteria2://local:not-a-secret@laptop.example:443/
`
	r, tr := deployRunner(t, laptop)
	captureStdout(t, func() { r.ConfigAndCerts(r.c) })
	for _, s := range tr.scripts {
		if strings.Contains(s, "cat /opt/etc/kgate/kgate.yaml") {
			t.Fatalf("роутерный yaml прочитан при локальной секции — merge не нужен: %v", tr.scripts)
		}
	}
	if len(tr.uploads) == 0 || !strings.Contains(string(tr.uploads[0]), "NO-VPN") {
		t.Fatalf("локальная секция не доехала до рендера: %s", tr.uploads[0])
	}
}

// Стадия Policies без локальной секции принимает роутерную декларацию:
// снесённые компонентом привязки видны как U4 и реставрируются дефолтом
// (D1b+D3 вместе — полевой кейс core-51/ТВ).
func TestPoliciesStage_MergedRouterSectionRestoresU4(t *testing.T) {
	cfg := &model.Config{} // без секции policies
	m := newPolicyMock()
	m.routerYaml = routerYamlWithPolicies
	m.baseline = `{"devices":{"54:ae:bc:9c:de:bf":"NO-VPN"},"segments":{"Home":"VPN"}}`
	m.runCfg = "ip hotspot\n" // component снёс ВСЁ живое
	r := New(cfg, false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader(""), false)
	out := captureStdout(t, func() { r.Policies() })
	if r.failures != 0 {
		t.Fatalf("стадия с отказами:\n%s", out)
	}
	if !strings.Contains(out, "policies сохранены из роутерного yaml") {
		t.Fatalf("merge не сработал в стадии:\n%s", out)
	}
	if !strings.Contains(out, "U4") || !strings.Contains(out, "восстановлено: снесено не владельцем") {
		t.Fatalf("нет дрейф-таблицы U4 / громкой реставрации:\n%s", out)
	}
	if !containsCmd(m.verbCalls, "ndmc -c 'ip hotspot host 54:ae:bc:9c:de:bf policy NO-VPN'") {
		t.Fatalf("device-привязка не реставрирована: %v", m.verbCalls)
	}
	if !containsCmd(m.verbCalls, "ndmc -c 'ip hotspot policy Home VPN'") {
		t.Fatalf("сегментная привязка не реставрирована: %v", m.verbCalls)
	}
	// baseline после успешного apply: реставрированные ключи — kgate-записи
	if !strings.Contains(m.baseline, `"54:ae:bc:9c:de:bf":"NO-VPN"`) || !strings.Contains(m.baseline, `"Home":"VPN"`) {
		t.Fatalf("baseline не зафиксировал реставрацию: %s", m.baseline)
	}
}

// Стадия с локальной секцией не трогает транспорт merge'а (ноль чтений
// роутерного yaml) — прежние тесты стадии инертны к D1b.
func TestPoliciesStage_LocalSectionNoRouterRead(t *testing.T) {
	cfg := driftConfig()
	m := newPolicyMock()
	r := New(cfg, false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader(""), false)
	captureStdout(t, func() { r.Policies() })
	if m.routerReads != 0 {
		t.Fatalf("локальная секция — роутерный yaml читан %d раз(а), не нужно", m.routerReads)
	}
}

// Роутерный yaml не читается (чистая установка) — merge пропускается
// ГРОМКО, и стадия остаётся прежним fail-safe no-op.
func TestPoliciesStage_NoRouterYamlFailSafe(t *testing.T) {
	cfg := &model.Config{}
	m := newPolicyMock() // routerYaml пуст = cat отдаёт ошибку
	r := New(cfg, false)
	r.ssh = m
	r.SetPolicyStdin(strings.NewReader(""), false)
	out := captureStdout(t, func() { r.Policies() })
	if !strings.Contains(out, "merge policies пропущен") {
		t.Fatalf("нет громкого пропуска merge:\n%s", out)
	}
	if !strings.Contains(out, "секция policies пуста") {
		t.Fatalf("fail-safe нога потеряна:\n%s", out)
	}
	if len(m.verbCalls) != 0 {
		t.Fatalf("no-op нарушен вербами: %v", m.verbCalls)
	}
}
