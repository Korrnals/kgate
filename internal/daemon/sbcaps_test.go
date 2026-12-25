package daemon

// sbcaps_test — capability-инфраструктура ядра sing-box (шапка sbcaps.go):
//   - парсер версии (формат `sing-box version`, мусор, две части);
//   - К7-C4 guard-by-structure: destIP-огрызок снесён (вердикт «supported»
//     для несуществующего поля + кэш sbDestIP), база capability-проб
//     (semverToken/semverParts/sbCoreVersion) СОХРАНЕНА.
//
// История: P1 24.12 (инцидент «check отвергает пересобранный конфиг каждые
// ~15с на 1.14.10») → верси-гейт; K6 24.12 (field-пробы трёх ядер:
// dest_ip не существует upstream) → гейт снят, guard рендерится ip_cidr.
// Контракт guarded-рендера — route_loop_v119x_test.go
// (TestRouteLoopGuard_GuardFormsIPCIDR и TestGoldenConfig_GuardIPCIDR_
// RealSingBoxCheck, env-gate KGATE_SINGBOX_BIN).

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"testing"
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

// TestSbcaps_DestIPStubTornDown — К7-C4 guard-by-structure: зонд dest_ip не
// имеет потребителей — огрызок (вердикт «supported» для поля, которое не
// существует ни в одной версии upstream, кэш sbDestIP, порог-таблица)
// удалён целиком, а не «закомментирован». Пин по структуре пакета: ни
// объявлений destIP*, ни поля-кэша на Daemon; база capability-проб
// (парсер версии + сеам) на месте — будущая нога строит гейт ТОЛЬКО на
// повторных field-пробах (урок K6).
func TestSbcaps_DestIPStubTornDown(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "sbcaps.go", nil, 0)
	if err != nil {
		t.Fatalf("sbcaps.go не парсится: %v", err)
	}
	tornDown := map[string]bool{
		"destIPRules":            false,
		"probeDestIPRules":       false,
		"destIPSupportedVerdict": false,
		"destIPMinCore":          false,
	}
	kept := map[string]bool{
		"semverToken":   false,
		"semverParts":   false,
		"sbCoreVersion": false,
	}
	scan := func(id *ast.Ident) {
		if id == nil {
			return
		}
		if _, ok := tornDown[id.Name]; ok {
			tornDown[id.Name] = true
		}
		if _, ok := kept[id.Name]; ok {
			kept[id.Name] = true
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.FuncDecl:
			scan(v.Name)
		case *ast.GenDecl:
			for _, spec := range v.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, name := range vs.Names {
						scan(name)
					}
				}
				if ts, ok := spec.(*ast.TypeSpec); ok {
					scan(ts.Name)
				}
			}
		}
		return true
	})
	for name, found := range tornDown {
		if found {
			t.Errorf("огрызок %s вернулся в sbcaps.go — поле dest_ip не существует upstream (K6): потребители запрещены без повторных field-проб", name)
		}
	}
	for name, found := range kept {
		if !found {
			t.Errorf("база capability-проб %s пропала — снос огрызка не должен трогать парсер версии/сеам (шапка sbcaps.go)", name)
		}
	}
	// кэш зонда снесён со структуры демона: поле без потребителей не живёт
	dt := reflect.TypeOf(Daemon{})
	if _, ok := dt.FieldByName("sbDestIP"); ok {
		t.Error("Daemon.sbDestIP вернулся — кэш зонда без потребителей запрещён (К7-C4)")
	}
}
