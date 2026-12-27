package daemon

// panel_osc_v1196_test — пин потребления OSC-конверта панелью (аудит
// контрактов 1.19.6, карточка a9903148, D1-2): /kgate/api/policy/device
// отвечает 200 с не-зелёным конвертом при sync-откате — CLI на том же
// ответе ставит rc≠0 (oscExitCode), панель обязана читать osc-поле, а не
// трактовать 200 как безусловный успех. Чисто-JS ветку юнит-тестом не
// покрыть (JS-раннера в репо нет) → пин (1) формы эндпоинта на живом
// panelServer и (2) условия в web/panel.html source-scan'ом.

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// TestPanel_PolicyDevice_OscEnvelopeShape — форма 200-ответа при провале
// мутации: верб принят ("Ok"), running-config не изменился (статическая
// фикстура = «стёк») → PV-перечитка расходится → 200 + osc=rolled_back +
// osc_report. Потребители (панель, CLI) читают тело, не код.
func TestPanel_PolicyDevice_OscEnvelopeShape(t *testing.T) {
	noPVGap(t) // PV-перечитка без реальных пауз (паттерн policy_osc_test)
	d := newPanelTestDaemon(t)
	srv := newPanelServer(d)
	var tok string
	for _, c := range panelLogin(srv, "test-pw").Result().Cookies() {
		if c.Name == cookieName {
			tok = c.Value
		}
	}
	// ndmcFn фикстуры newPanelTestDaemon: мутации "Ok", ShowRunningConfigCmd
	// ВСЕГДА возвращает «host aa:bb:cc:dd:ee:01 policy VPN» — смена на none
	// не доезжает до конфига → sync-откат
	rec := panelPost(srv, "/kgate/api/policy/device", `{"mac":"aa:bb:cc:dd:ee:01","policy":"none"}`, tok, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("sync-откат — не ошибка HTTP-слоя: code=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"osc":"rolled_back"`) {
		t.Fatalf("200 без не-зелёного конверта — форма, которую обязан читать потребитель, потеряна: %s", body)
	}
	if !strings.Contains(body, "osc_report") {
		t.Fatalf("конверт без osc_report (панель показывает его в тосте): %s", body)
	}
}

// TestPanelJS_PolicyDevice_ReadsOscEnvelope — условие в panel.html: тост
// успеха «Привязано» обязан стоять ЗА защитой конверта (osc не-зелёный →
// тост ошибки с osc_report), иначе 200-конверт снова показывался как
// безусловный успех.
func TestPanelJS_PolicyDevice_ReadsOscEnvelope(t *testing.T) {
	b, err := readFile(filepath.Join("web", "panel.html"))
	if err != nil {
		t.Fatalf("panel.html не читается: %v", err)
	}
	s := string(b)
	i := strings.Index(s, "api/policy/device")
	if i < 0 {
		t.Fatal("обработчик api/policy/device не найден в panel.html")
	}
	blk := s[i:]
	if end := strings.Index(blk, "function esc("); end >= 0 {
		blk = blk[:end] // окно = блок mutation-обработчика
	}
	iGuard := strings.Index(blk, "r.osc!=='green'")
	iErr := strings.Index(blk, "привязка не удержана")
	iToast := strings.Index(blk, "'Привязано: '+sel.value")
	if iGuard < 0 || iErr < 0 {
		t.Fatalf("защита конверта OSC пропала из panel.html (200 с rolled_back показывался как успех): guard=%d err=%d", iGuard, iErr)
	}
	if iToast < 0 {
		t.Fatal("тост успеха «Привязано» не найден в обработчике")
	}
	if iToast < iGuard {
		t.Fatalf("тост успеха стоит ДО проверки конверта — безусловный успех вернулся: guard=%d toast=%d", iGuard, iToast)
	}
}
