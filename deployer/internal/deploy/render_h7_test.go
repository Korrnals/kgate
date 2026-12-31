// render_h7_test.go — фикстуры слоя оформления L8/H7 (v1.19.8): рамки
// стадий/итогов, построчные списки объектов, перенос длинных WARN.
// Анти-вакуум (прецедент helpdiff-вакуума e58b30e4): каждый кейс утверждает
// НЕПУСТОЙ вывод и конкретную форму; табличные/списковые кейсы — 0/1/N.

package deploy

import (
	"strings"
	"testing"

	"kgate/internal/model"
)

func TestH7_PhaseRule_Shapes(t *testing.T) {
	line := phaseRule("deploy: files")
	if line == "" {
		t.Fatal("phaseRule вернул пустую линейку")
	}
	if !strings.HasPrefix(line, "── deploy: files ") {
		t.Fatalf("нарушена форма заголовка стадии: %q", line)
	}
	if !strings.HasSuffix(line, "─") {
		t.Fatalf("линейка не добита чертой: %q", line)
	}
	if len([]rune(line)) < renderRuleWidth {
		t.Fatalf("ширина линейки %d < %d", len([]rune(line)), renderRuleWidth)
	}
	// заголовок длиннее ширины — не режем (факт важнее косметики)
	long := phaseRule(strings.Repeat("фаза", 40))
	if !strings.Contains(long, strings.Repeat("фаза", 40)) {
		t.Fatal("длинный заголовок обрезан")
	}
	// две фазы подряд разделены пустой строкой (не «простыня»)
	r := &Runner{}
	out := captureStdout(t, func() {
		r.phase("стадия A")
		r.phase("стадия B")
	})
	if strings.Count(out, "\n── стадия A") != 1 || strings.Count(out, "\n── стадия B") != 1 {
		t.Fatalf("фазы не печатаются с пустой строкой перед линейкой:\n%q", out)
	}
	if !strings.Contains(out, "\n\n── стадия B") {
		t.Fatalf("между фазами нет пустой строки:\n%q", out)
	}
}

func TestH7_SummaryRule_Shapes(t *testing.T) {
	line := summaryRule("ОТЧЁТ PURGE")
	if !strings.HasPrefix(line, "══ ОТЧЁТ PURGE ") || !strings.HasSuffix(line, "═") {
		t.Fatalf("нарушена форма итоговой рамки: %q", line)
	}
	if strings.Contains(line, "──") {
		t.Fatalf("итог не должен использовать фазовую черту: %q", line)
	}
	r := &Runner{}
	out := captureStdout(t, func() { r.summary("ИТОГ") })
	if !strings.HasPrefix(out, "\n══ ИТОГ") {
		t.Fatalf("summary не печатает пустую строку перед рамкой: %q", out)
	}
}

func TestH7_ObjectRow_OnePerLine(t *testing.T) {
	row := objectRow("54:ae:bc:9c:de:bf", "tv", "NO-VPN", "роутерная фиксация")
	if strings.TrimSpace(row) != "54:ae:bc:9c:de:bf | tv | NO-VPN | роутерная фиксация" {
		t.Fatalf("форма строки объекта нарушена: %q", row)
	}
	// пустые поля — честный «—», не тишина
	if got := strings.TrimSpace(objectRow("aa:bb:cc:dd:ee:ff", "", "", "")); got != "aa:bb:cc:dd:ee:ff | — | — | —" {
		t.Fatalf("пустые поля не закрыты прочерком: %q", got)
	}
}

func TestH7_WrapLongWarn(t *testing.T) {
	// 0) короткая строка — без изменений (маркер и текст на месте)
	short := wrapLongWarn("  [WARN] ", "короткий факт")
	if short != "  [WARN] короткий факт" {
		t.Fatalf("короткая строка изменена: %q", short)
	}
	// 1) длинная строка — факт первой, действие продолжением; ядро
	// маркера/текста целое, склейка продолжений побайтно восстанавливает
	// исходный текст (перенос — только разбивка, не правка смысла).
	text := "роутерный kgate.yaml несёт плейсхолдеры (server) при чистом конфиге туннеля — самообновление подписки на роутере не работает; восстановите kgate subscribe update (URL: backup.state digest в /opt/etc/kgate-backup)"
	if len([]rune(text)) <= warnWrapLimit {
		t.Fatal("фикстура не длиннее порога — кейс вырожден")
	}
	out := wrapLongWarn("  [WARN] ", text)
	if !strings.HasPrefix(out, "  [WARN] роутерный kgate.yaml несёт плейсхолдеры") {
		t.Fatalf("факт уехал с первой строки: %q", out)
	}
	lines := strings.Split(out, "\n")
	if len(lines) < 2 {
		t.Fatalf("длинный WARN не разбит: %q", out)
	}
	if len([]rune(lines[0])) > warnWrapLimit {
		t.Fatalf("первая строка длиннее порога: %d", len([]rune(lines[0])))
	}
	rebuilt := lines[0][len("  [WARN] "):]
	for _, l := range lines[1:] {
		if !strings.HasPrefix(l, warnContIndent) {
			t.Fatalf("продолжение без отступа-стрелки: %q", l)
		}
		rebuilt += l[len(warnContIndent):]
	}
	if rebuilt != text {
		t.Fatalf("склейка не воспроизводит исходник:\n%q\n%q", rebuilt, text)
	}
	// 2) без разделителей фраз — не режем по словам/символам (grep-ядра
	// пинов живы), строка остаётся единой
	nosep := strings.Repeat("абвгд ", 40)
	if out := wrapLongWarn("  [WARN] ", nosep); strings.Contains(out, "\n") {
		t.Fatal("разрез без границ фраз запрещён")
	}
}

// H7 п.2: adopted-списки deploy.go — один объект = одна строка
// «объект | имя | политика | источник» вместо comma-join.
func TestH7_MergeRouterPolicies_PerLine(t *testing.T) {
	laptop := `host: 192.0.2.1
server_ip: 192.0.2.10
api:
  ca: ` + trTempCA(t) + `
policies:
  segments:
    Other: VPN
`
	router := `host: 192.0.2.1
server_ip: 192.0.2.10
policies:
  segments:
    Home: VPN
  devices:
    - mac: 54:ae:bc:9c:de:bf
      policy: NO-VPN
    - mac: aa:bb:cc:dd:ee:01
      policy: VPN
`
	r, tr := deployRunner(t, laptop)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "cat /opt/etc/kgate/kgate.yaml") {
			return router, nil
		}
		return "", nil
	}
	dst := model.Policies{Segments: map[string]string{"Other": "VPN"}}
	out := captureStdout(t, func() {
		if !r.mergeRouterPolicies(&dst) {
			t.Error("merge обязан что-то принять")
		}
	})
	for _, want := range []string{
		"adopted из роутерной фиксации (3)",
		"сегмент Home | — | VPN | роутерная фиксация",
		"устройство 54:ae:bc:9c:de:bf | — | NO-VPN | роутерная фиксация",
		"устройство aa:bb:cc:dd:ee:01 | — | VPN | роутерная фиксация",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("нет построчной adopted-записи %q:\n%s", want, out)
		}
	}
	// comma-join форма умерла (усиление пина против прежнего склеенного вида)
	if strings.Contains(out, "устройство 54:ae:bc:9c:de:bf, устройство") {
		t.Fatalf("adopted снова склеен через запятую:\n%s", out)
	}
	// детерминизм порядка: объекты отсортированы по ключу
	iSeg := strings.Index(out, "сегмент Home")
	iD1 := strings.Index(out, "устройство 54:ae")
	iD2 := strings.Index(out, "устройство aa:bb")
	if !(iSeg < iD1 && iD1 < iD2) {
		t.Fatalf("порядок строк недетерминирован: seg=%d d1=%d d2=%d:\n%s", iSeg, iD1, iD2, out)
	}
}

// H7 п.5: итог purge оформлен рамкой «══ … ══» (единообразие с deploy),
// фазы — линейками «── … ──»; тексты-ядра (ОТЧЁТ PURGE, факт-лист, свип)
// целы.
func TestH7_PurgePhasesAndReportFramed(t *testing.T) {
	defer aliveTCPStub(t)()
	rr := newPurgeRouter(t)
	rr.seedInstalled()
	r := newPurgeTestRunner(t, rr, seedClientConfig())
	out := captureStdout(t, func() {
		if err := r.Purge(); err != nil {
			t.Fatalf("Purge: %v", err)
		}
	})
	if out == "" {
		t.Fatal("пустой вывод purge (анти-вакуум)")
	}
	if !strings.Contains(out, "\n\n══ ОТЧЁТ PURGE ") {
		t.Errorf("итог purge не в итоговой рамке:\n%s", out)
	}
	for _, want := range []string{"── purge: бэкап (до стопа и удалений) ", "── purge: финальный свип "} {
		if !strings.Contains(out, want) {
			t.Errorf("фаза без границы стадии %q", want)
		}
	}
	// ядра маркеров живы
	for _, core := range []string{"факт-лист kernel-поверхностей", "do-not-touch верификация", "ОТЧЁТ PURGE"} {
		if !strings.Contains(out, core) {
			t.Errorf("потеряно ядро %q", core)
		}
	}
}
