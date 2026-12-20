package daemon

// Микро-раунд-6 каскада волна-6/7: пин пустого тега probeDelayURL,
// механический анти-дрейф тест карты advisory-ключей (go/ast: множество
// ключей warnOnce/ksWarnOnce файлов семейств ↔ строки карты), контроль-байты
// и руны truncateForLog.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// ---- волна-6/7 P3: пустой тег — явный отказ (пин решения) ----

// TestProbeDelayURL_EmptyTagPin — из call-site пустой тег недостижим
// (cur и кандидаты фильтруются на непустой Tag); пин фиксирует форму на
// случай ре-инлайна билдера в новый call-site.
func TestProbeDelayURL_EmptyTagPin(t *testing.T) {
	u, reason := probeDelayURL("http://127.0.0.1:9090", "")
	if u != "" || reason == "" {
		t.Fatalf("пустой тег прошёл барьер: url=%q reason=%q", u, reason)
	}
	if !strings.Contains(reason, "пустой тег") {
		t.Fatalf("причина пустого тега не названа: %q", reason)
	}
}

// ---- волна-6/7 P3: механический анти-дрейф карты advisory-ключей ----

// warnKeyLiterals — все строковые литералы ключей warnOnce/ksWarnOnce в
// файлах семейств; для конкатенаций ("prefix:"+x) берётся литеральный
// префикс. Ключ, не вычитываемый статически (вызов переменной), — фейл:
// карта против дрейфа обязана видеть все ключи текстом.
func warnKeyLiterals(t *testing.T, files []string) map[string]bool {
	t.Helper()
	keys := map[string]bool{}
	litOf := func(e ast.Expr) (string, bool) {
		switch v := e.(type) {
		case *ast.BasicLit:
			if v.Kind == token.STRING {
				s, err := strconv.Unquote(v.Value)
				if err == nil {
					return s, true
				}
			}
		case *ast.BinaryExpr:
			if x, ok := v.X.(*ast.BasicLit); ok && x.Kind == token.STRING {
				s, err := strconv.Unquote(x.Value)
				if err == nil {
					return s, true // префикс "prefix:" конкатенации
				}
			}
		}
		return "", false
	}
	fset := token.NewFileSet()
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("файл семейства %s не читается: %v", f, err)
		}
		file, perr := parser.ParseFile(fset, f, src, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", f, perr)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) < 2 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			name := sel.Sel.Name
			if name != "warnOnce" && name != "ksWarnOnce" {
				return true
			}
			k, ok := litOf(call.Args[1])
			if !ok {
				t.Fatalf("%s: ключ warn-вызова не строковый литерал — карта не может быть механической", f)
			}
			keys[k] = true
			return true
		})
	}
	return keys
}

// lifecycleMapRows — строки карты advisory-ключей из шапки entry_failover.go:
// key → true для строк с плейсхолдером («prefix:<значение>» → «prefix:»,
// матч по префиксу), false для полных ключей (матч только точный).
func lifecycleMapRows(t *testing.T, src string) map[string]bool {
	t.Helper()
	rows := map[string]bool{}
	rowRE := regexp.MustCompile(`^//\t(.+?)\s{2,}(entryFO|killswitch)\s`)
	inMap := false
	for _, line := range strings.Split(src, "\n") {
		if !inMap {
			if strings.Contains(line, "ключ") && strings.Contains(line, "семейство") {
				inMap = true
			}
			continue
		}
		m := rowRE.FindStringSubmatch(line)
		if m == nil {
			break // конец таблицы
		}
		for _, part := range strings.Split(m[1], ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if strings.Contains(part, "<") {
				rows[strings.TrimRight(part[:strings.Index(part, "<")], " ")] = true
			} else {
				rows[part] = false
			}
		}
	}
	if len(rows) == 0 {
		t.Fatalf("карта advisory-ключей не распознана в шапке entry_failover.go")
	}
	return rows
}

// TestLifecycleMap_CoversAllWarnKeys — карта advisory-ключей обязана быть
// точной в ОБЕ стороны (волна-6/7 P3, механический анти-дрейф):
// (1) каждый ключ warnOnce/ksWarnOnce файлов семейств представлен в карте
// (точным совпадением или префикс-строкой value-key);
// (2) каждая строка карты backed кодом (фантомные строки — класс находки
// «remap»: ключ никогда не armed, а clearWarn на него жил).
func TestLifecycleMap_CoversAllWarnKeys(t *testing.T) {
	files := []string{"entry_failover.go", "tun_apply.go", "sysctls.go"}
	src, err := os.ReadFile("entry_failover.go")
	if err != nil {
		t.Fatalf("entry_failover.go не читается: %v", err)
	}
	rows := lifecycleMapRows(t, string(src))
	codeKeys := warnKeyLiterals(t, files)

	for k := range codeKeys {
		ok := false
		for row, isPrefixRow := range rows {
			if isPrefixRow {
				if strings.HasPrefix(k, row) {
					ok = true
				}
			} else if k == row {
				ok = true
			}
			if ok {
				break
			}
		}
		if !ok {
			t.Fatalf("ключ warn-вызова %q не представлен в карте advisory-ключей (entry_failover.go, шапка) — дрейф", k)
		}
	}
	for row, isPrefixRow := range rows {
		ok := false
		for k := range codeKeys {
			if isPrefixRow {
				if strings.HasPrefix(k, row) {
					ok = true
				}
			} else if k == row {
				ok = true
			}
			if ok {
				break
			}
		}
		if !ok {
			t.Fatalf("фантомная строка карты %q: ключа warnOnce/ksWarnOnce с таким именем/префиксом нет в коде (entry_failover.go/tun_apply.go/sysctls.go)", row)
		}
	}
	// фантом «remap» снят и не вернулся как полная строка карты
	if _, phantom := rows["remap"]; phantom {
		t.Fatalf("фантомная строка «remap» вернулась в карту (ключ никогда не armed; remap-адвизори — setFoNote-строка)")
	}
}

// ---- волна-6/7 W7-sec: truncateForLog — ANSI, контроль-байты, руны ----

// TestTruncateForLog_ControlBytesAndRunes — лог-строка из чужого ответа
// чистая: ANSI-формы (в т.ч. приватные CSI/OSC/RIS) снимаются StripANSI,
// контроль-байты выкидываются, обрезка по рунам не рвёт UTF-8.
func TestTruncateForLog_ControlBytesAndRunes(t *testing.T) {
	if got := truncateForLog("evil\x1b[31m-tag\r\nsecond line"); got != "evil-tag" {
		t.Fatalf("ANSI/CRLF не вычищены: %q", got)
	}
	if got := truncateForLog("x\x7fy\x1b[?25hz\x1b]0;t\x07w\x1bcla"); got != "xyzwla" {
		t.Fatalf("0x7f/приватный CSI/OSC/RIS не сняты: %q", got)
	}
	got := truncateForLog(strings.Repeat("ы", 130))
	if n := utf8.RuneCountInString(got); n != 120 { // 117 рун + "..."
		t.Fatalf("обрезка не по рунам: %d рун (%q)", n, got)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("руна разорвана посередине: %q", got)
	}
}
