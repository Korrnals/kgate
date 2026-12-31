package deploy

// Тесты router-пина транспортного материала (фикс-волна 6 purge,
// task:wave-c-v1195, план-ID C7-fix6). Полевая улика 2026-12-27 (purge --yes
// на роутере): кейген router-пути шёл по $HOME-производному пути (строка
// окружения ssh-сессии — /var tmpfs), проба пала «mkdir /root/.ssh: read-only
// file system» (прошивка /root — squashfs RO). Фикс: весь транспортный
// материал router-пути пиннится в /opt/etc/kgate (transportKeyPath /
// transportKnownHosts, ssh.go), свип/реестр — purge.go.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withRouterFact ставит router-факт runningOnRouter: on=true — probe-путь
// существует (файл в tmp), on=false — гарантированно отсутствующий путь.
func withRouterFact(t *testing.T, on bool) {
	t.Helper()
	old := routerIptablesProbePath
	if on {
		f := filepath.Join(t.TempDir(), "iptables")
		if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatalf("probe-файл: %v", err)
		}
		routerIptablesProbePath = f
	} else {
		routerIptablesProbePath = filepath.Join(t.TempDir(), "absent-iptables")
	}
	t.Cleanup(func() { routerIptablesProbePath = old })
}

// withKitDir подменяет routerKitDir (var-seam) — кейген в тестах пишет в tmp,
// никогда в реальный /opt/etc/kgate.
func withKitDir(t *testing.T, dir string) {
	t.Helper()
	old := routerKitDir
	routerKitDir = dir
	t.Cleanup(func() { routerKitDir = old })
}

// TestTransportKeyPath_RouterPinEnvInvariant — ГЛАВНЫЙ пин поля 2026-12-27:
// на router-пути ключ транспорта НЕ зависит от HOME окружения (полевая
// улика: путь из окружения ssh-сессии ушёл в /var tmpfs). Любая $HOME/tilde-
// производная форма → фикс /opt/etc/kgate/purge-transport-key.
func TestTransportKeyPath_RouterPinEnvInvariant(t *testing.T) {
	withRouterFact(t, true)
	// синтетика нейтральная (колесо 8, nit same_pattern-4B: путь владельца в
	// тесте — машинный артефакт; форма «container-home» важна, имя — нет)
	homes := []string{t.TempDir(), "/root", "/home/user/.distrobox/vscode-box/home", ""}
	keys := []string{
		"~/.ssh/kgate-ed25519",
		"~/.kgate/id_ed25519",
		"/home/user/.distrobox/vscode-box/home/.ssh/kgate-ed25519",
		"/root/.ssh/kgate-ed25519",
		"relative-junk",
	}
	for _, h := range homes {
		t.Setenv("HOME", h)
		for _, k := range keys {
			if got := transportKeyPath(k); got != routerTransportKeyPath() {
				t.Errorf("HOME=%q key=%q → %q, хочу пин %q (env-инвариантность нарушена)", h, k, got, routerTransportKeyPath())
			}
		}
	}
}

// TestTransportKeyPath_RouterKitHonored — конфигурированные пути внутри
// routerKitDir (setup-комплект C1 id_ed25519 и производные) отдаются как
// есть: их pub уже установлен Д2-циклом, пин их не ломает.
func TestTransportKeyPath_RouterKitHonored(t *testing.T) {
	withRouterFact(t, true)
	withKitDir(t, "/opt/etc/kgate")
	for _, k := range []string{
		"/opt/etc/kgate/id_ed25519",
		"/opt/etc/kgate/purge-transport-key-kgate",
		"/opt/etc/kgate/id_ed25519.pub",
	} {
		if got := transportKeyPath(k); got != k {
			t.Errorf("kit-путь %q переписан в %q — комплект C1 не должен переезжать", k, got)
		}
	}
}

// TestTransportKeyPath_ClientUnchanged — клиент-путь (ноутбук) ведёт себя
// как раньше: ~ → $HOME, абсолютные пути не трогаются.
func TestTransportKeyPath_ClientUnchanged(t *testing.T) {
	withRouterFact(t, false)
	home := t.TempDir()
	t.Setenv("HOME", home)
	if got := transportKeyPath("~/.ssh/k"); got != filepath.Join(home, ".ssh", "k") {
		t.Errorf("клиентский tilde-ключ = %q, хочу %q", got, filepath.Join(home, ".ssh", "k"))
	}
	if got := transportKeyPath("/explicit/key"); got != "/explicit/key" {
		t.Errorf("клиентский абсолютный ключ переписан: %q", got)
	}
}

// TestTransportKnownHosts_RouterPin — known_hosts router-пути пиннится в
// /opt/etc/kgate (поле: mkdir /root/.ssh = read-only file system),
// defaultKnownHostsPath (все Д1-пины) наследует пин; клиент-путь — $HOME.
func TestTransportKnownHosts_RouterPin(t *testing.T) {
	withRouterFact(t, true)
	if got := transportKnownHosts(); got != routerTransportKnownHosts() {
		t.Errorf("router known_hosts = %q, хочу %q", got, routerTransportKnownHosts())
	}
	if got := defaultKnownHostsPath(); got != routerTransportKnownHosts() {
		t.Errorf("defaultKnownHostsPath (router) = %q, хочу пин %q", got, routerTransportKnownHosts())
	}
	withRouterFact(t, false)
	home := t.TempDir()
	t.Setenv("HOME", home)
	want := filepath.Join(home, ".ssh", "known_hosts")
	if got := transportKnownHosts(); got != want {
		t.Errorf("клиентский known_hosts = %q, хочу %q", got, want)
	}
}

// TestRouterKeygen_LandsInKitDir_NotHome — поведенческий кейген-тест: на
// router-пути ensureKeyPair по транспортному пину создаёт пару В kit-каталоге
// (0600 приватный), а НЕ под $HOME (полевая улика: файл возник в tmpfs-доме
// сессии). routerKitDir подменён на tmp — реальный /opt не пишется.
func TestRouterKeygen_LandsInKitDir_NotHome(t *testing.T) {
	withRouterFact(t, true)
	kit := filepath.Join(t.TempDir(), "opt", "etc", "kgate")
	withKitDir(t, kit)
	home := t.TempDir()
	t.Setenv("HOME", home)

	keyPath := transportKeyPath("~/.ssh/kgate-ed25519")
	if keyPath != filepath.Join(kit, "purge-transport-key") {
		t.Fatalf("кейген-путь = %q, хочу пин в kit (%s)", keyPath, filepath.Join(kit, "purge-transport-key"))
	}
	if _, err := ensureKeyPair(keyPath); err != nil {
		t.Fatalf("ensureKeyPair(%s): %v", keyPath, err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("приватный ключ не создан: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("права приватного ключа %v, хочу 0600", info.Mode().Perm())
	}
	if _, err := os.Stat(keyPath + ".pub"); err != nil {
		t.Errorf(".pub не создан: %v", err)
	}
	// $HOME остаётся пустым — никакого материала в home сессии
	err = filepath.Walk(home, func(p string, _ os.FileInfo, werr error) error {
		if werr != nil {
			return werr
		}
		if p != home {
			t.Errorf("ключевой материал утёк в $HOME: %s", p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk $HOME: %v", err)
	}
	// повторный вызов переиспользует ТОТ ЖЕ файл (idемпотентность пробы)
	if _, err := ensureKeyPair(keyPath); err != nil {
		t.Fatalf("повторный ensureKeyPair: %v", err)
	}
}

// TestPurgeProbe_TransportCarveoutParse — семантика carve-out на парсере:
// транспортное трио + каталог только с транспортным содержимым — НЕ остаток
// (последний P:<n> на путь выигрывает), без оверрайдов — остаток.
func TestPurgeProbe_TransportCarveoutParse(t *testing.T) {
	residue := "P:1:/opt/etc/kgate\n" +
		"P:1:/opt/etc/kgate/purge-transport-key\n" +
		"P:1:/opt/etc/kgate/purge-transport-key.pub\n" +
		"P:1:/opt/etc/kgate/purge-transport-known_hosts\n"
	overrides := "P:0:/opt/etc/kgate/purge-transport-key\n" +
		"P:0:/opt/etc/kgate/purge-transport-key.pub\n" +
		"P:0:/opt/etc/kgate/purge-transport-known_hosts\n" +
		"P:0:/opt/etc/kgate\n"

	if p := parsePurgeProbe(residue); !p.HasWork() {
		t.Error("без carve-out трио+каталог должны считаться работой (свип обязан видеть)")
	}
	p := parsePurgeProbe(residue + overrides)
	if p.HasWork() {
		t.Error("собственный след сессии (трио+каталог только с transport-материалом) посчитан остатком — шорткат «уже чисто» не сойдётся")
	}
	if n := p.PresentCount(); n != 0 {
		t.Errorf("PresentCount=%d, хочу 0", n)
	}
	// стек-содержимое каталога НЕ перекрывается carve-out: P:1 после P:0
	p2 := parsePurgeProbe(residue + overrides + "P:1:/opt/etc/kgate\n")
	if !p2.HasWork() {
		t.Error("каталог с стек-содержимым перестал быть остатком — carve-out съел вердикт")
	}
}

// TestPurgeProbeScript_CarveoutPins — прод probe-скрипт несёт оверрайды
// транспортного материала (после generic-цикла — порядок решает в парсере).
func TestPurgeProbeScript_CarveoutPins(t *testing.T) {
	script := purgeProbeScript([]string{"5399"}, false)
	mustHave := []string{
		"for t in /opt/etc/kgate/purge-transport-key /opt/etc/kgate/purge-transport-key.pub /opt/etc/kgate/purge-transport-known_hosts",
		`echo "P:0:$t"`,
		`grep -v '^purge-transport'`,
		`echo "P:0:/opt/etc/kgate"`,
	}
	for _, m := range mustHave {
		if !strings.Contains(script, m) {
			t.Errorf("probe-скрипт без carve-out элемента %q", m)
		}
	}
	// оверрайды ПОСЛЕ generic-цикла (парсер берёт последний маркер на путь)
	loopIdx := strings.Index(script, `[ -e "$p" ] && echo "P:1:$p" || echo "P:0:$p"; done`)
	carveIdx := strings.Index(script, `echo "P:0:/opt/etc/kgate"`)
	if loopIdx < 0 || carveIdx < 0 || carveIdx < loopIdx {
		t.Errorf("carve-out (idx %d) должен идти после generic-цикла (idx %d)", carveIdx, loopIdx)
	}
}

// TestPurge_TransportTrioRegistryAndSweep — трио в свипе (purgePaths) и в
// реестре purge (план+парити): материал router-пути обязан иметь явную чистку.
func TestPurge_TransportTrioRegistryAndSweep(t *testing.T) {
	want := []string{
		"/opt/etc/kgate/purge-transport-key",
		"/opt/etc/kgate/purge-transport-key.pub",
		"/opt/etc/kgate/purge-transport-known_hosts",
	}
	pp := purgePaths()
	for _, w := range want {
		ok := false
		for _, p := range pp {
			if p == w {
				ok = true
			}
		}
		if !ok {
			t.Errorf("purgePaths без %q — свип слеп к материалу router-пути", w)
		}
	}
	byID := map[string]bool{}
	for _, it := range purgeRegistry() {
		byID[it.ID] = true
	}
	for _, id := range []string{"run-purge-transport-key", "run-purge-transport-knownhosts"} {
		if !byID[id] {
			t.Errorf("реестр purge без %q", id)
		}
	}
	// парити: rm-скрипт покрывает трио каталогом /opt/etc/kgate
	tokens := scriptPathTokens(purgeFilesScript())
	reg := regFSPaths()
	for _, p := range want {
		if !reg[p] {
			t.Errorf("реестр (regFSPaths) без %q", p)
		}
		if !regItemCoveredByScript(p, tokens) {
			t.Errorf("rm-скрипт не покрывает %q", p)
		}
	}
}
