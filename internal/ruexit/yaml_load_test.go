package ruexit

import (
	"os"
	"path/filepath"
	"testing"

	"kgate/internal/model"
)

// Поле-находка ревью (P0): WriteFile вешал !!str на enabled и port —
// yaml.v3 не грузит !!str в bool/int, model.Load падал ЦЕЛИКОМ и демон
// не поднимался после рестарта. Файл обязан проходить полный Load.
func TestWriteFile_ModelLoadRoundtrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate.yaml")
	st := State{
		URI:     "hysteria2://acct:local-secret@cdn.example:443/",
		Enabled: true,
		Node:    NodeAuto,
		Sticky:  NodeCloud,
	}
	if err := WriteFile(path, st); err != nil {
		t.Fatal(err)
	}
	cfg, err := model.Load(path)
	if err != nil {
		t.Fatalf("model.Load после WriteFile: %v (теги yaml должны быть bool/int)", err)
	}
	rx := cfg.Subscription.RUExit
	if !rx.Enabled {
		t.Fatal("enabled не прочитался как bool")
	}
	if rx.Node != NodeAuto {
		t.Fatalf("node = %q, want auto", rx.Node)
	}
	if len(rx.Fronts) != 2 {
		t.Fatalf("fronts = %d, want 2 (декларация по умолчанию)", len(rx.Fronts))
	}
	if rx.Fronts[0].Port != 443 {
		t.Fatalf("port = %d, want 443 как int", rx.Fronts[0].Port)
	}
	if rx.Fronts[1].CDNHY2 != "down" || rx.Fronts[1].Address == DeadBegetIP {
		t.Fatalf("beget-фронт битый: %+v", rx.Fronts[1])
	}
	if rx.URI != st.URI {
		t.Fatal("uri потерян или переписан")
	}
	if rx.AccountRef != AccountRef {
		t.Fatalf("account_ref = %q, want %q", rx.AccountRef, AccountRef)
	}
}

func TestWriteFile_OffModelLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate.yaml")
	if err := WriteFile(path, State{Enabled: false, Node: NodeCloud}); err != nil {
		t.Fatal(err)
	}
	cfg, err := model.Load(path)
	if err != nil {
		t.Fatalf("model.Load (off): %v", err)
	}
	if cfg.Subscription.RUExit.Enabled {
		t.Fatal("off не должен читаться как true")
	}
	if cfg.Subscription.RUExit.Node != NodeCloud {
		t.Fatalf("node = %q, want cloud.ru", cfg.Subscription.RUExit.Node)
	}
}

func TestWriteFile_PreservesExistingFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate.yaml")
	const marker = "keep-me-password"
	body := "host: 192.0.2.1\npanel:\n  password: " + marker + "\n  port: 8443\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, State{Enabled: true, Node: NodeAuto}); err != nil {
		t.Fatal(err)
	}
	cfg, err := model.Load(path)
	if err != nil {
		t.Fatalf("model.Load: %v", err)
	}
	if cfg.Panel.Password != marker {
		t.Fatalf("чужое поле потеряно: %q", cfg.Panel.Password)
	}
	if cfg.Panel.Port != 8443 {
		t.Fatalf("чужой int потерян: %d", cfg.Panel.Port)
	}
}
