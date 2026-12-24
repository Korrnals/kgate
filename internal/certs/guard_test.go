package certs

// Тесты pre-flight'а kgate certs (спека OSC §2 строка certs + TL §8.4,
// инцидент x509): отказ = НОЛЬ записей в каталог (guard-by-refusal),
// --offline = осознанный обход, живой роутер без своего корня = чистая
// установка (генерация безопасна).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func dirFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("чтение каталога %s: %v", dir, err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// Хаос §6 «certs пустой каталог + роутерный ca → отказ и НОЛЬ файлов после».
func TestPreFlight_EmptyDir_RouterOwnsRoot_RefusesWithoutWrites(t *testing.T) {
	dir := t.TempDir()
	probeCalls := 0
	g, why := PreFlight(dir, false, func() (bool, bool) {
		probeCalls++
		return true, true
	})
	if g != RefuseForeignRoot {
		t.Fatalf("guard = %v, want refuse-foreign-root (%s)", g, why)
	}
	if !strings.Contains(why, "отминтила бы чужой корень") || !strings.Contains(why, "выполни deploy или удали осознанно") {
		t.Fatalf("текст отказа не из спеки: %s", why)
	}
	if probeCalls != 1 {
		t.Fatalf("проба роутера вызывалась %d раз, want 1", probeCalls)
	}
	if files := dirFiles(t, dir); len(files) != 0 {
		t.Fatalf("после отказа в каталоге файлы: %v (guard обязан отказывать ДО любых записей)", files)
	}
}

// Каталог пуст + роутер НЕДОСТУПЕН → голый отказ, только --offline.
func TestPreFlight_EmptyDir_RouterUnreachable_OnlyOffline(t *testing.T) {
	dir := t.TempDir()
	g, why := PreFlight(dir, false, func() (bool, bool) { return false, false })
	if g != RefuseNoRouter {
		t.Fatalf("guard = %v, want refuse-no-router (%s)", g, why)
	}
	if !strings.Contains(why, "--offline") {
		t.Fatalf("отказ не предлагает --offline: %s", why)
	}
	// осознанный обход открывает генерацию
	g2, why2 := PreFlight(dir, true, func() (bool, bool) {
		t.Fatal("--offline не должен опрашивать роутера")
		return true, true
	})
	if g2 != Proceed {
		t.Fatalf("offline guard = %v (%s)", g2, why2)
	}
	if files := dirFiles(t, dir); len(files) != 0 {
		t.Fatalf("после отказа файлы: %v", files)
	}
}

// Живой роутер БЕЗ своего корня = чистая установка: генерация безопасна.
func TestPreFlight_EmptyDir_FreshRouter_Proceeds(t *testing.T) {
	dir := t.TempDir()
	g, why := PreFlight(dir, false, func() (bool, bool) { return false, true })
	if g != Proceed {
		t.Fatalf("guard = %v, want proceed (%s)", g, why)
	}
}

// Локальный корень на месте → переиспользование (Ensure ничего не минтит;
// дозгенерация недостающей пары идёт ПОД существующим корнем).
func TestPreFlight_ExistingRoot_Reuse(t *testing.T) {
	dir := t.TempDir()
	if _, err := Ensure(dir, "203.0.113.10"); err != nil { // настоящий корень фикстуры
		t.Fatalf("Ensure fixture: %v", err)
	}
	caBefore, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	g, why := PreFlight(dir, false, func() (bool, bool) {
		t.Fatal("при живом локальном корне проба роутера не нужна")
		return true, true
	})
	if g != Proceed {
		t.Fatalf("guard = %v, want proceed (%s)", g, why)
	}
	created, err := Ensure(dir, "203.0.113.10")
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if created {
		t.Fatal("Ensure пересоздал существующий корень (класс инцидента x509)")
	}
	// дозгенерация пары под существующим корнем: корень байт-в-байт тот же
	if err := os.Remove(filepath.Join(dir, "client.key")); err != nil {
		t.Fatal(err)
	}
	created2, err := Ensure(dir, "203.0.113.10")
	if err != nil {
		t.Fatalf("Ensure dosegen: %v", err)
	}
	if created2 {
		t.Fatal("дозгенерация пары переминтила корень")
	}
	caAfter, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(caBefore) != string(caAfter) {
		t.Fatal("корень изменился при дозгенерации пары (класс инцидента x509)")
	}
	if files := dirFiles(t, dir); len(files) != 6 {
		t.Fatalf("после дозгенерации неполный набор: %v", files)
	}
}

// --offline без роутера генерирует (инвариант §6): полный набор файлов.
func TestOfflineGeneration_WritesFullSet(t *testing.T) {
	dir := t.TempDir()
	if _, why := PreFlight(dir, true, nil); why == "" {
		t.Fatal("санity: proceed-причина пуста")
	}
	created, err := Ensure(dir, "203.0.113.10") // фиктивный IP TEST-NET-3
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if !created {
		t.Fatal("Ensure не сгенерировал набор в пустом каталоге")
	}
	files := dirFiles(t, dir)
	if len(files) != 6 {
		t.Fatalf("файлов = %d, want 6 (ca/server/client ×crt/key): %v", len(files), files)
	}
	for _, want := range []string{"ca.crt", "ca.key", "server.crt", "server.key", "client.crt", "client.key"} {
		found := false
		for _, f := range files {
			if f == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("нет %s в %v", want, files)
		}
	}
}
