package logclass

// logclass_test — приёмка G5-2 (волна G, нога D): классификация ERROR-стены
// singbox.log. Полевой образец v1.19.6 (43 МБ, ~0.5 строки/мин):
// `ERROR ... direct-ru 93.158.177.1:443 timeout` = expected-blocked
// (провайдерская блокировка прямого RU-пути); прочие ERROR — actionable.
// Критерии зафиксированы дубликатом в docs/admin/operations.md.

import "testing"

func TestClassifySingbox_Table(t *testing.T) {
	cases := []struct {
		name string
		line string
		want Class
	}{
		{"поле: direct-ru timeout (образец v1.19.6)",
			`+03 2026-12-29 03:14:15 ERROR dial direct-ru 93.158.177.1:443 timeout`, ExpectedBlocked},
		{"slog-форма direct-ru i/o timeout",
			`time=2026-12-29T03:14:15+03:00 level=error msg="dial outbound direct-ru: i/o timeout"`, ExpectedBlocked},
		{"deadline exceeded по direct-ru",
			`ERROR handshake direct-ru 77.88.55.242:443: context deadline exceeded`, ExpectedBlocked},
		// прочие ERROR — actionable: чужой outbound, чужая причина, прочий отказ
		{"ERROR sub-proxy timeout — НЕ direct-ru",
			`ERROR dial vless[sub-proxy] 185.199.108.153:443 i/o timeout`, Actionable},
		{"direct-ru, но не timeout (привязка мертва — сбой)",
			`ERROR dial direct-ru: bind: cannot assign requested address`, Actionable},
		{"ERROR dns детур",
			`ERROR dns: exchange DoH[1.1.1.1]: unexpected status 503`, Actionable},
		{"INFO не Error-класс",
			`INFO connection closed to direct-ru 93.158.177.1:443 timeout=...`, NotError},
		{"WARN direct-ru timeout — уровень не ERROR",
			`WARN dial direct-ru timeout`, NotError},
		{"ANSI-мусор поля не мешает подстроке",
			"\x1b[31mERROR\x1b[0m dial direct-ru 93.158.177.1:443 timeout", ExpectedBlocked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifySingbox(tc.line); got != tc.want {
				t.Fatalf("класс %v, want %v для %q", got, tc.want, tc.line)
			}
		})
	}
}

func TestScanSingbox_CountsAndInvariant(t *testing.T) {
	lines := []string{
		`INFO box started`,
		`ERROR dial direct-ru 93.158.177.1:443 timeout`,
		`ERROR dial direct-ru 93.158.177.2:443 timeout`,
		`ERROR dns: exchange DoH[1.1.1.1]: unexpected status 503`,
	}
	s := ScanSingbox(lines)
	if s.Expected != 2 || s.Actionable != 1 || s.Errors != 3 {
		t.Fatalf("счётчики %+#v, want expected=2 actionable=1 errors=3", s)
	}
	if s.Expected+s.Actionable != s.Errors {
		t.Fatalf("инвариант Errors сломан: %+#v", s)
	}
	if got, want := s.Line(), "singbox: 2 expected-blocked timeout, 1 actionable"; got != want {
		t.Fatalf("строка-сводка %q, want %q", got, want)
	}
}

func TestScanSingbox_Quiet(t *testing.T) {
	s := ScanSingbox([]string{"INFO x", "WARN direct-ru slow"})
	if s.Errors != 0 {
		t.Fatalf("не-ERROR строки попали в счётчик: %+#v", s)
	}
	if got, want := s.Line(), "singbox: 0 expected-blocked timeout, 0 actionable"; got != want {
		t.Fatalf("тихая сводка %q, want %q", got, want)
	}
}
