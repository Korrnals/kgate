package daemon

// sbcaps_test — capability-детект ядра sing-box (P1 24.12, инцидент
// «check отвергает пересобранный конфиг каждые ~15с на 1.14.10»):
//   - парсер версии (формат `sing-box version`, мусор, две части);
//   - порог destIPMinCore обе стороны (fake-версии, живой инцидент:
//     1.14.10 = unsupported, порог и выше = supported);
//   - отказ зонда = unsupported (легаси-рендер сохраняет apply);
//   - кэш на процесс: зонд выполняется один раз.
//
// Golden-контракт легаси-рендера — route_loop_v119x_test.go
// (TestRouteLoopGuard_NoDestIPLegacyGolden, байт-в-байт против
// buildTunSingBoxConfigFull) и TestGoldenConfig_DestIPGate_RealSingBoxCheck
// (env-gate KGATE_SINGBOX_BIN).

import (
	"strings"
	"testing"

	"kgate/internal/model"
)

func TestSemverTokenAndParts(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"sing-box version 1.14.10\n\nEnvironment: go1.26.12 linux/arm64", "1.14.10"},
		{"version 1.15.0", "1.15.0"},
		{"sg_1.24.13_musl", "1.24.13"},
		{"", ""},
		{"не семвер вообще", ""},
		{"1.14", ""},
		{"версия двенадцать", ""},
	}
	for _, c := range cases {
		if got := semverToken(c.in); got != c.want {
			t.Errorf("semverToken(%q) = %q, хочу %q", c.in, got, c.want)
		}
	}
	if _, _, _, ok := semverParts("1.14"); ok {
		t.Error("semverParts(две части) должен отказывать")
	}
	if _, _, _, ok := semverParts("a.b.c"); ok {
		t.Error("semverParts(не цифры) должен отказывать")
	}
	maj, min, pat, ok := semverParts("1.14.10")
	if !ok || maj != 1 || min != 14 || pat != 10 {
		t.Errorf("semverParts(1.14.10) = %d.%d.%d ok=%v", maj, min, pat, ok)
	}
}

// Fake-версии обе стороны порога: ниже — unsupported (легаси-рендер),
// порог и выше — supported (guarded-рендер).
func TestDestIPRules_FakeVersionsBothSides(t *testing.T) {
	logs := &logcap{}
	cases := []struct {
		out        string
		supported  bool
		wantSubstr string // в громкой строке при unsupported
	}{
		{"sing-box version 1.14.10\n\nEnvironment: go1.26.12 linux/arm64", false, "1.14.10"},
		{"sing-box version 1.14.11", false, "1.14.11"},
		{"sing-box version 1.15.0", true, ""},
		{"sing-box version 1.16.3", true, ""},
		{"sing-box version 2.0.1", true, ""},
		{"ERR(127): not found", false, "неопознанной версии"},
	}
	for _, c := range cases {
		d := &Daemon{cfg: &model.Config{}}
		d.sbVersionFn = func() string { return c.out }
		if got := d.destIPRules(logs.add); got != c.supported {
			t.Errorf("версия %q: supported=%v, хочу %v", c.out, got, c.supported)
		}
		if !c.supported {
			line := strings.Join(logs.lines, "\n")
			if !strings.Contains(line, c.wantSubstr) || !strings.Contains(line, "dest_ip") {
				t.Errorf("версия %q: громкая строка о даунгрейде не называет версию/причину: %q", c.out, line)
			}
		}
		logs.lines = nil
	}
}

// Кэш на процесс: второй вызов берёт sbDestIP, зонд не повторяется
// (бинарь меняется только деплоем с рестартом демона).
func TestDestIPRules_ProbeCachedOnce(t *testing.T) {
	calls := 0
	d := &Daemon{cfg: &model.Config{}}
	d.sbVersionFn = func() string {
		calls++
		return "sing-box version 1.14.10"
	}
	logs := &logcap{}
	if d.destIPRules(logs.add) {
		t.Fatal("1.14.10 обязан быть unsupported")
	}
	if d.destIPRules(logs.add) {
		t.Fatal("повторный вызов: кэш потерялся")
	}
	if calls != 1 {
		t.Errorf("зонд выполнился %d раз, хочу 1 (кэш на процесс)", calls)
	}
	if n := logs.count("dest_ip"); n != 1 {
		t.Errorf("громкая строка %d раз, хочу 1 (log при зонде, не на каждом тике)", n)
	}
}
