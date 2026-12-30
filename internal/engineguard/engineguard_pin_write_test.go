package engineguard

// engineguard_pin_write_test.go — E4-F1: deploy-путь получил второго писателя
// пина (internal/deploy/engine_pin.go). Формат строки и разбор — ОДИН
// канон на двух писателей (ipk postinst + deploy): FormatPin — шаблон,
// ParsePin — парсер строки (тот же, что у ReadPin), EngineVersionFromOutput —
// тот же semver-рендер, что у демона-пробы.

import (
	"os"
	"testing"
)

func TestFormatPin_Table(t *testing.T) {
	cases := []struct {
		name    string
		version string
		sha     string
		want    string
	}{
		{"оба поля", "1.14.10", "ab64", "version=1.14.10 sha256=ab64"},
		{"без версии (ipk без SB_DECL_VER — легальный weak-пин)", "", "ab64", "version= sha256=ab64"},
		{"пустой sha (декларация не вычислена)", "1.14.10", "", "version=1.14.10 sha256="},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := FormatPin(tc.version, tc.sha); got != tc.want {
				t.Fatalf("FormatPin(%q,%q) = %q, want %q", tc.version, tc.sha, got, tc.want)
			}
		})
	}
}

func TestParsePin_Table(t *testing.T) {
	cases := []struct {
		name    string
		line    string
		wantVer string
		wantSHA string
		wantErr bool
	}{
		{"канон ipk", "version=1.14.11 sha256=" + sha64("a"), "1.14.11", sha64("a"), false},
		{"без version", "sha256=" + sha64("b"), "", sha64("b"), false},
		{"sha в верхнем регистре нормализуется", "version=1.0.0 sha256=" + sha64("C"), "1.0.0", sha64("c"), false},
		{"пустая строка", "", "", "", true},
		{"мусор без ключей", "garbage", "", "", true},
		{"sha не 64 hex", "version=1.0 sha256=abc", "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ParsePin(tc.line)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParsePin(%q): хочу ошибку, получил %+v", tc.line, p)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParsePin(%q): %v", tc.line, err)
			}
			if p.Version != tc.wantVer || p.SHA256 != tc.wantSHA {
				t.Fatalf("ParsePin(%q) = %+v, want %q/%q", tc.line, p, tc.wantVer, tc.wantSHA)
			}
		})
	}
	// ReadPin поверх ParsePin — прежняя семантика файла (рефактор не ломает)
	t.Run("roundtrip", func(t *testing.T) {
		line := FormatPin("1.2.3", sha64("d"))
		path := t.TempDir() + "/engine.pin"
		if err := os.WriteFile(path, []byte(line), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := ReadPin(path)
		if err != nil || p.Version != "1.2.3" || p.SHA256 != sha64("d") {
			t.Fatalf("ReadPin roundtrip: %+v %v", p, err)
		}
	})
}

func TestEngineVersionFromOutput(t *testing.T) {
	cases := []struct {
		out  string
		want string
	}{
		{"sing-box version 1.14.10\ncommit abc\n", "1.14.10"},
		{"version 1.14.11", "1.14.11"},
		{"command not found", ""},
		{"", ""},
		// первая semver-строка — как у execEngineVersion (близнецы)
		{"warning x\nsing-box version 1.13.0\n", "1.13.0"},
	}
	for _, tc := range cases {
		if got := EngineVersionFromOutput(tc.out); got != tc.want {
			t.Fatalf("EngineVersionFromOutput(%q) = %q, want %q", tc.out, got, tc.want)
		}
	}
}

func sha64(c string) string {
	s := ""
	for len(s) < 64 {
		s += c
	}
	return s[:64]
}
