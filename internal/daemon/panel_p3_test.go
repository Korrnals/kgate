package daemon

// panel_p3_test — К7-C6 (panel hardening ×3): (а) cookie Secure-флаг —
// панель живёт только на TLS-листенере, флаг бесплатен; (б) сравнение
// пароля constant-time (CWE-208: наивный != отдаёт тайминговый оракул
// подбора); (в) ротация пароля инвалидирует сессии (store привязан к
// отпечатку креденшела).

import (
	"net/http"
	"strings"
	"testing"
)

// cookieOf — kgate_panel cookie из ответа (nil = не выдана).
func cookieOf(rec *http.Response) *http.Cookie {
	for _, c := range rec.Cookies() {
		if c.Name == cookieName {
			return c
		}
	}
	return nil
}

// (а) login/logout выставляют Secure-cookie (панель — только ServeTLS).
func TestPanel_CookieSecureFlag(t *testing.T) {
	d := newPanelTestDaemon(t)
	srv := newPanelServer(d)

	rec := panelLogin(srv, "test-pw")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login = %d, want 303", rec.Code)
	}
	c := cookieOf(rec.Result())
	if c == nil {
		t.Fatal("login не выдал cookie")
	}
	if !c.Secure {
		t.Error("cookie без Secure-флага — панель ходит только по TLS, флаг бесплатен (C-6а)")
	}
	if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Error("Secure-флаг не должен был вытеснить HttpOnly/SameSite=Lax")
	}

	// logout со свежей сессией: сброс тоже Secure (и сессия умирает)
	tok := c.Value
	if rec := panelGet(srv, "/kgate/api/status", tok); rec.Code != http.StatusOK {
		t.Fatalf("свежая сессия = %d, want 200", rec.Code)
	}
	out := panelPost(srv, "/kgate/logout", "", tok, "")
	lc := cookieOf(out.Result())
	if lc == nil {
		t.Fatal("logout не выставил сброс-cookie")
	}
	if !lc.Secure || lc.MaxAge >= 0 {
		t.Fatalf("сброс-cookie обязан быть Secure с MaxAge<0: %+v", lc)
	}
	if panelGet(srv, "/kgate/api/status", tok).Code == http.StatusOK {
		t.Fatal("logout обязан убить сессию")
	}
}

// (б) сравнение пароля constant-time: пин помощника (CWE-208) + сквозной
// случай «та же длина, другой байт» — класс таймингового оракула.
func TestPanel_PasswordCompare_ConstantTime(t *testing.T) {
	cases := []struct {
		provided, real string
		want           bool
	}{
		{"test-pw", "test-pw", true},
		{"test-px", "test-pw", false},  // та же длина, один байт — класс CWE-208
		{"test-p", "test-pw", false},   // короче
		{"test-pww", "test-pw", false}, // длиннее
	}
	for _, c := range cases {
		if got := passwordOK(c.provided, c.real); got != c.want {
			t.Errorf("passwordOK(%q, %q) = %v, want %v", c.provided, c.real, got, c.want)
		}
	}
	// пустой provided не проходит даже теоретически (length-mismatch ветка
	// ConstantTimeCompare; пустой real = панель выключена на конструкторе)
	if passwordOK("", "test-pw") {
		t.Error("пустой пароль обязан отклоняться")
	}

	// сквозной: неверный пароль той же длины → 401 (логин жив)
	d := newPanelTestDaemon(t)
	srv := newPanelServer(d)
	if rec := panelLogin(srv, "test-px"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("неверный пароль той же длины = %d, want 401", rec.Code)
	}
	if rec := panelLogin(srv, "test-pw"); rec.Code != http.StatusSeeOther {
		t.Fatalf("верный пароль = %d, want 303", rec.Code)
	}
}

// (в) ротация пароля инвалидирует сессии: сессия, выданная под прежним
// креденшелом, умирает при первом же запросе после смены panel.password.
func TestPanel_PasswordRotation_InvalidatesSessions(t *testing.T) {
	d := newPanelTestDaemon(t)
	srv := newPanelServer(d)

	rec := panelLogin(srv, "test-pw")
	tok := cookieOf(rec.Result()).Value
	if panelGet(srv, "/kgate/api/status", tok).Code != http.StatusOK {
		t.Fatal("сессия под прежним креденшелом обязана работать ДО ротации")
	}

	// РОТАЦИЯ: смена креденшела panelServer (мутирует p.password под p.mu —
	// контракт ротации; прод-путь — перезапуск демона с новым panel.password,
	// будущий hot-reload обязан следовать той же дисциплине мьютекса)
	srv.mu.Lock()
	srv.password = "new-secret"
	srv.mu.Unlock()

	// старая сессия: 401 мгновенно (отпечаток креденшела не сошёлся)
	if rec := panelGet(srv, "/kgate/api/status", tok); rec.Code != http.StatusUnauthorized {
		t.Fatalf("сессия под прежним креденшелом обязана умереть при ротации: %d", rec.Code)
	}
	// старый пароль больше не логинит; новый — логинит и сессия живёт
	if rec := panelLogin(srv, "test-pw"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("старый пароль обязан отклоняться после ротации: %d", rec.Code)
	}
	rec = panelLogin(srv, "new-secret")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("новый пароль обязан логинить: %d (%s)", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	ntok := cookieOf(rec.Result()).Value
	if panelGet(srv, "/kgate/api/status", ntok).Code != http.StatusOK {
		t.Fatal("сессия под новым креденшелом обязана работать")
	}
}
