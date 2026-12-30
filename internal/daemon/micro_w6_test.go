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
			// ksWarnRoll — roll-щеколда G5-1 (loudroll.go): тот же ключевой
			// контракт armed/clear, что у ksWarnOnce (общая дисциплина
			// ksClearWarn/ksClearWarnPrefix), значит и в карте обязана быть.
			if name != "warnOnce" && name != "ksWarnOnce" && name != "ksWarnRoll" {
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
// «remap»: ключ никогда не armed, а clearWarn на него жил);
// (3) clear-сторона (микро-раунд-7, семантика прод — микро-раунд-8): каждый
// clearWarn/clearWarnPrefix/ksClearWarn/ksClearWarnPrefix бьёт по armed-
// ключу; ПОЛНЫЕ литералы clearWarn/ksClearWarn матчатся ТОЧНО (прод удаляет
// точный ключ — типографский clearWarn("pin") мимо armed «pin:<entry>»
// красит), префикс armed-семейства — только для *Prefix-методов и
// конкатенаций («pin:"+entry»: статически виден лишь литеральный префикс);
// (4) семейный guard (микро-раунд-7): warn-методы объявлены ТОЛЬКО на
// известных receiver-типах; тип вне двух картовых семейств обязан быть
// назван в scope-out шапки (перечень соседних семейств полный);
// (5) состояние-нога семейного guard'а (микро-раунд-8): тип-носитель
// warn-состояния (struct-поле map[string]bool с warn в имени поля —
// naming-конвенция, контракт в шапке entry_failover.go) обязан быть в
// registry, и каждый тип registry обязан нести такое состояние (обе
// стороны: новое семейство с новым именем метода не ускользает, переименование
// поля в обход конвенции краснит).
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

	// (3) clear-сторона: цель clear-вызова обязана бить по armed-ключу.
	// Семантика прод (микро-раунд-8): clearWarn/ksClearWarn удаляют ТОЧНЫЙ
	// ключ — полный литерал матчится ТОЧНО (типографский clearWarn("pin")
	// мимо armed «pin:<entry>» — дефект класса «remap», красит); префикс —
	// только для *Prefix-методов (clearWarnPrefix("blocked") гасит семейство
	// «blocked:<причина>») и для конкатенаций («pin:"+entry»: прод удаляет
	// точный динамический ключ, статически виден лишь литеральный префикс).
	// Пустой ключ префикс/конкат-ветки — явный отказ (микро-раунд-9,
	// W11-QA): HasPrefix(х, "") всегда true — guard был бы вакуумно armed.
	for _, c := range clearKeyLiterals(t, files) {
		if (c.name == "clearWarnPrefix" || c.name == "ksClearWarnPrefix" || c.concat) && c.key == "" {
			t.Fatalf("пустой ключ %s(\"\") — HasPrefix(…, \"\") всегда true: префикс/конкат-ветка clear-стороны вакуумно armed", c.name)
		}
		armed := false
		for k := range codeKeys {
			if c.name == "clearWarnPrefix" || c.name == "ksClearWarnPrefix" || c.concat {
				if strings.HasPrefix(k, c.key) {
					armed = true
					break
				}
				continue
			}
			if k == c.key { // полный литерал точного clearWarn/ksClearWarn
				armed = true
				break
			}
		}
		if !armed {
			t.Fatalf("clear-вызов %s(%q) не бьёт ни по одному armed-ключу файлов семейств (полный литерал — точный матч, префикс — только *Prefix/конкатенации) — дефект класса «remap» (clear по никогда не armed)", c.name, c.key)
		}
	}

	// (4) семейный guard: receiver-типы warn-методов по всему пакету.
	registry := map[string]string{
		"entryFOState":     "entry_failover.go",    // entryFO — карта
		"Daemon":           "tun_apply.go",         // killswitch (ks*-методы) — карта
		"dnsHealthMonitor": "dnshealth.go",         // scope-out
		"routeEngine":      "routes.go",            // scope-out
		"subRefreshState":  "subscribe_refresh.go", // scope-out
	}
	mapFamilies := map[string]bool{"entryFOState": true, "Daemon": true}
	scopeOutTypes := map[string]bool{}
	for typ := range registry {
		if !mapFamilies[typ] {
			scopeOutTypes[typ] = true
		}
	}
	observed := warnFamilyDecls(t)
	for typ, file := range observed {
		want, known := registry[typ]
		if !known {
			t.Fatalf("warn-метод объявлен на НОВОМ receiver-типе %q (%s) — расширь карту, scope-out шапки entry_failover.go или признай семейство механически", typ, file)
		}
		if want != file {
			t.Fatalf("warn-метод типа %q переехал: объявление в %s, registry ждёт %s", typ, file, want)
		}
		if scopeOutTypes[typ] && !strings.Contains(string(src), typ) {
			t.Fatalf("тип %q несёт warn-семейство вне карты, но не назван в scope-out шапки entry_failover.go — перечень соседних семейств неполон", typ)
		}
	}
	for typ := range registry {
		if _, ok := observed[typ]; !ok {
			t.Fatalf("registry ждёт warn-методы на %q — в коде не найдено (дрейф registry/кода)", typ)
		}
	}

	// (5) состояние-нога семейного guard'а (микро-раунд-8): детекция по
	// СОСТОЯНИЮ (struct-поле map[string]bool с warn в имени поля) не зависит
	// от имён методов — новое семейство не ускользает переименованием
	// методов, а переименование поля в обход naming-конвенции красит
	// обратную ногу. Контракт декларирован в шапке entry_failover.go.
	states := warnStateDecls(t)
	for typ, file := range states {
		if _, known := registry[typ]; !known {
			t.Fatalf("warn-состояние (map[string]bool с warn в имени поля) на НОВОМ типе %q (%s) — расширь registry/scope-out шапки entry_failover.go", typ, file)
		}
	}
	for typ := range registry {
		if _, ok := states[typ]; !ok {
			t.Fatalf("тип %q из registry не несёт warn-состояния map[string]bool (warn в имени поля) — naming-конвенция поля нарушена, состояние-нога guard'а ослепла", typ)
		}
	}

	// (6) FB-якорь бракетит семейство (микро-раунд-9, W11-QA — вторая
	// консекутивная волна с уезжающей цитатой): range-цитата шапки
	// entry_failover.go:N-M обязана бракетить ВСЕ warn/clear-сайты ключей
	// ranged-строки карты, а её конец — приходится на ПОСЛЕДНИЙ сайт
	// (строка по якорю несёт его литерал). Прежние якоря считали по дереву
	// до вставки шапки и уезжали с каждым расширением шапки; теперь любое
	// расхождение цитаты с пин-деревом (сдвиг, рост семейства ниже конца,
	// переезд в entry_fallback.go) красит тест.
	anchorRE := regexp.MustCompile(`entry_failover\.go:(\d+)-(\d+)`)
	anchors := anchorRE.FindAllStringSubmatch(string(src), -1)
	if len(anchors) == 0 {
		t.Fatalf("range-цитата reality/fb-семейства исчезла из шапки entry_failover.go")
	}
	for _, m := range anchors[1:] {
		if m[1] != anchors[0][1] || m[2] != anchors[0][2] {
			t.Fatalf("range-цитаты шапки расходятся: %s-%s и %s-%s — согласуй все вхождения (строка карты и абзац атрибуции)", anchors[0][1], anchors[0][2], m[1], m[2])
		}
	}
	fbStart, _ := strconv.Atoi(anchors[0][1])
	fbEnd, _ := strconv.Atoi(anchors[0][2])
	var rowKeys []string
	for _, line := range strings.Split(string(src), "\n") {
		if !strings.HasPrefix(line, "//\t") || !strings.Contains(line, "entry_failover.go:") || !strings.Contains(line, "entryFO") {
			continue
		}
		left := strings.Split(strings.TrimPrefix(line, "//\t"), "entryFO")[0]
		for _, part := range strings.Split(left, ",") {
			if part = strings.TrimSpace(part); part != "" {
				rowKeys = append(rowKeys, part)
			}
		}
		break
	}
	if len(rowKeys) == 0 {
		t.Fatalf("ключи ranged-строки карты не распознаны из шапки entry_failover.go")
	}
	sites := warnSitesOfKeys(t, "entry_failover.go", rowKeys)
	maxLine, maxKey := 0, ""
	for _, key := range rowKeys {
		lines, ok := sites[key]
		if !ok {
			t.Fatalf("ключ %q ranged-строки карты не имеет ни одного warn/clear-сайта в entry_failover.go — строка карты не backed кодом", key)
		}
		for _, ln := range lines {
			if ln < fbStart || ln > fbEnd {
				t.Fatalf("сайт ключа %q на строке %d вне якоря entry_failover.go:%d-%d — цитата уехала, пересчитай по пин-дереву", key, ln, fbStart, fbEnd)
			}
			if ln > maxLine {
				maxLine, maxKey = ln, key
			}
		}
	}
	if maxLine != fbEnd {
		t.Fatalf("конец якоря %d не на последнем сайте семейства (%d, ключ %q) — якорь бракетит неточно", fbEnd, maxLine, maxKey)
	}
	body := strings.Split(string(src), "\n")
	if !strings.Contains(body[maxLine-1], `"`+maxKey+`"`) {
		t.Fatalf("строка %d (конец якоря) не содержит литерал последнего сайта %q — рассинхрон плоскинга строк", maxLine, maxKey)
	}
}

// clearTarget — цель clear-вызова: имя метода (семантика прод: clearWarn/
// ksClearWarn удаляют ТОЧНЫЙ ключ, clearWarnPrefix/ksClearWarnPrefix —
// семейство по префиксу), строковый литерал цели и признак конкатенации
// (цель вида "prefix:"+x — статически виден только литеральный префикс,
// прод удаляет точный динамический ключ).
type clearTarget struct {
	name   string
	key    string
	concat bool
}

// clearKeyLiterals — литералы (и конкат-префиксы) целей clear-вызовов:
// clearWarn/clearWarnPrefix/ksClearWarn/ksClearWarnPrefix в файлах семейств.
func clearKeyLiterals(t *testing.T, files []string) []clearTarget {
	t.Helper()
	clearNames := map[string]bool{
		"clearWarn": true, "clearWarnPrefix": true,
		"ksClearWarn": true, "ksClearWarnPrefix": true,
	}
	var out []clearTarget
	litOf := func(e ast.Expr) (s string, concat bool, ok bool) {
		switch v := e.(type) {
		case *ast.BasicLit:
			if v.Kind == token.STRING {
				s, err := strconv.Unquote(v.Value)
				if err == nil {
					return s, false, true
				}
			}
		case *ast.BinaryExpr:
			if x, ok := v.X.(*ast.BasicLit); ok && x.Kind == token.STRING {
				s, err := strconv.Unquote(x.Value)
				if err == nil {
					return s, true, true // префикс "prefix:" конкатенации
				}
			}
		}
		return "", false, false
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
			if !ok || len(call.Args) < 1 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !clearNames[sel.Sel.Name] {
				return true
			}
			k, concat, ok := litOf(call.Args[0])
			if !ok {
				t.Fatalf("%s: цель clear-вызова не строковый литерал — clear-сторона карты не может быть механической", f)
			}
			out = append(out, clearTarget{name: sel.Sel.Name, key: k, concat: concat})
			return true
		})
	}
	return out
}

// warnFamilyDecls — receiver-типы, на которых в пакете daemon объявлены
// warn-методы (warnOnce/ksWarnOnce/clearWarn/clearWarnPrefix/ksClearWarn/
// ksClearWarnPrefix): type → файл объявления. Whole-package scan вместо
// хардкода files (микро-раунд-7): новое семейство на новом типе всплывает.
func warnFamilyDecls(t *testing.T) map[string]string {
	t.Helper()
	familyNames := map[string]bool{
		"warnOnce": true, "ksWarnOnce": true,
		"clearWarn": true, "clearWarnPrefix": true,
		"ksClearWarn": true, "ksClearWarnPrefix": true,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("пакет daemon не читается: %v", err)
	}
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		src, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatalf("%s не читается: %v", e.Name(), err)
		}
		file, perr := parser.ParseFile(fset, e.Name(), src, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", e.Name(), perr)
		}
		for _, d := range file.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || !familyNames[fd.Name.Name] {
				continue
			}
			if fd.Recv == nil || len(fd.Recv.List) == 0 {
				t.Fatalf("%s: функция %s без receiver — warn-семейство обязано жить на типе-носителе состояния", e.Name(), fd.Name.Name)
			}
			typ := ""
			switch rt := fd.Recv.List[0].Type.(type) {
			case *ast.StarExpr:
				if id, ok := rt.X.(*ast.Ident); ok {
					typ = id.Name
				}
			case *ast.Ident:
				typ = rt.Name
			}
			if typ == "" {
				t.Fatalf("%s: receiver %s не разрешается в именованный тип", e.Name(), fd.Name.Name)
			}
			if prev, seen := out[typ]; seen && prev != e.Name() {
				// ks*-методы одного типа обязаны жить в одном файле (дрейф
				// атрибуции — класс находки волны-6/7)
				t.Fatalf("warn-методы типа %q объявлены в двух файлах: %s и %s", typ, prev, e.Name())
			}
			out[typ] = e.Name()
		}
	}
	return out
}

// warnStateDecls — типы-носители log-once-состояния: поля struct'ов с warn
// в имени поля и типом map[string]bool (warned/ksKillWarned/pinWarned) —
// type → файл объявления. Вторая нога семейного guard'а (микро-раунд-8,
// выбор по коду): все шесть warn-состояний пакета несут warn в имени поля,
// поэтому детекция по состоянию механически точна ЗДЕСЬ и, в отличие от
// конвенции «в комментарии», не зависит от имён МЕТОДОВ — новое семейство
// не ускользает, придумав методу новое имя; naming-конвенция поля
// (log-once-состояние обязано содержать warn в имени) декларирована в
// шапке entry_failover.go как контракт guard'а.
// Микро-раунд-9 (W11-QA/design): warn ищется во ВСЕХ именах поля
// (multi-name «foo, warnedBars map[string]bool» детектируется — прежде
// смотрели только Names[0]); пределы детекции (named-type/alias-поле,
// embedded, var-уровень/ValueSpec — не детектируются намеренно, в пакете
// таких нет) декларированы честной строкой в контракте шапки
// entry_failover.go.
func warnStateDecls(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("пакет daemon не читается: %v", err)
	}
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		src, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatalf("%s не читается: %v", e.Name(), err)
		}
		file, perr := parser.ParseFile(fset, e.Name(), src, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", e.Name(), perr)
		}
		for _, d := range file.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, spec := range gd.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				for _, fld := range st.Fields.List {
					if len(fld.Names) == 0 {
						continue // embedded-поле — предел детекции, контракт в шапке
					}
					warnNamed := false
					for _, nm := range fld.Names {
						if strings.Contains(strings.ToLower(nm.Name), "warn") {
							warnNamed = true
							break
						}
					}
					if !warnNamed {
						continue
					}
					mt, ok := fld.Type.(*ast.MapType)
					if !ok {
						continue
					}
					val, ok := mt.Value.(*ast.Ident)
					if !ok || val.Name != "bool" {
						continue
					}
					if prev, seen := out[ts.Name.Name]; seen && prev != e.Name() {
						t.Fatalf("warn-состояние типа %q объявлено в двух файлах: %s и %s", ts.Name.Name, prev, e.Name())
					}
					out[ts.Name.Name] = e.Name()
				}
			}
		}
	}
	return out
}

// warnSitesOfKeys — строки warn/clear-вызовов с ТОЧНЫМ ключом из набора
// (файл, key → строки 1-based). AST-скан одного файла для ноги «FB-якорь
// бракетит семейство»: имя метода из семейного набора, аргумент ключа —
// строковый литерал (warnOnce/ksWarnOnce несут ключ вторым аргументом
// после logger, clear-методы — первым).
func warnSitesOfKeys(t *testing.T, file string, keys []string) map[string][]int {
	t.Helper()
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	familyNames := map[string]bool{
		"warnOnce": true, "ksWarnOnce": true,
		"clearWarn": true, "clearWarnPrefix": true,
		"ksClearWarn": true, "ksClearWarnPrefix": true,
	}
	out := map[string][]int{}
	fset := token.NewFileSet()
	src, err := os.ReadFile(file)
	if err != nil {
		t.Fatalf("%s не читается: %v", file, err)
	}
	pf, perr := parser.ParseFile(fset, file, src, 0)
	if perr != nil {
		t.Fatalf("parse %s: %v", file, perr)
	}
	ast.Inspect(pf, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 1 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !familyNames[sel.Sel.Name] {
			return true
		}
		argIdx := 0
		if sel.Sel.Name == "warnOnce" || sel.Sel.Name == "ksWarnOnce" {
			if len(call.Args) < 2 {
				return true
			}
			argIdx = 1
		}
		if lit, ok := call.Args[argIdx].(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if s, err := strconv.Unquote(lit.Value); err == nil && want[s] {
				out[s] = append(out[s], fset.Position(lit.Pos()).Line)
			}
		}
		return true
	})
	return out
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
