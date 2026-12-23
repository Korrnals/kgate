package model

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"kgate/internal/policy"
)

func TestExpandHomesTildePaths(t *testing.T) {
	home, _ := os.UserHomeDir()
	c := &Config{}
	c.API.CA = "~/.kgate/ca.crt"
	c.API.Cert = "~/x/client.crt"
	c.SSHKey = "~/.ssh/k"
	expandHomes(c)
	if c.API.CA != filepath.Join(home, ".kgate", "ca.crt") {
		t.Fatalf("CA=%q", c.API.CA)
	}
	if c.API.Cert != filepath.Join(home, "x", "client.crt") {
		t.Fatalf("Cert=%q", c.API.Cert)
	}
	if c.SSHKey != filepath.Join(home, ".ssh", "k") {
		t.Fatalf("SSHKey=%q", c.SSHKey)
	}
}

func TestExpandHomesLeavesAbsolute(t *testing.T) {
	c := &Config{}
	c.API.CA = "/opt/etc/kgate/ca.crt"
	c.SSHKey = "/root/.ssh/k"
	expandHomes(c)
	if c.API.CA != "/opt/etc/kgate/ca.crt" || c.SSHKey != "/root/.ssh/k" {
		t.Fatalf("absolute paths must not change: %q %q", c.API.CA, c.SSHKey)
	}
}

// integration: the v1.3.1 regression class — a tilde path arriving via yaml
// AND via env must be expanded AFTER all sources merge (Load order).
func TestLoadExpandsTildeFromYamlAndEnv(t *testing.T) {
	home, _ := os.UserHomeDir()
	yamlPath := filepath.Join(t.TempDir(), "kgate.yaml")
	err := os.WriteFile(yamlPath, []byte("ssh_key: ~/from-yaml\napi:\n  ca: ~/.kgate/ca.crt\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KGATE_SSH_KEY", "~/from-env")
	c, err := Load(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	if c.SSHKey != filepath.Join(home, "from-env") {
		t.Fatalf("env tilde not expanded: %q", c.SSHKey)
	}
	if c.API.CA != filepath.Join(home, ".kgate", "ca.crt") {
		t.Fatalf("yaml tilde not expanded: %q", c.API.CA)
	}
}

// 1.8.0: секция policies парсится из yaml; пустая секция валидна.
func TestLoadPoliciesSection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate.yaml")
	body := `
policies:
  segments:
    Home: VPN
    Bridge2: NO-VPN
  devices:
    - mac: "54:AE:BC:9C:DE:BF"
      policy: NO-VPN
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Policies.Segments["Home"] != "VPN" || c.Policies.Segments["Bridge2"] != "NO-VPN" {
		t.Fatalf("segments = %v", c.Policies.Segments)
	}
	if len(c.Policies.Devices) != 1 || c.Policies.Devices[0].MAC != "54:AE:BC:9C:DE:BF" || c.Policies.Devices[0].Policy != "NO-VPN" {
		t.Fatalf("devices = %+v", c.Policies.Devices)
	}
	if err := c.Policies.Validate(); err != nil {
		t.Fatalf("валидная декларация отклонена: %v", err)
	}
}

// Конфиг без секции policies — пустая декларация (валидно, fail-safe прямой дефолт).
func TestLoadWithoutPoliciesSection(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Policies.Segments) != 0 || len(c.Policies.Devices) != 0 {
		t.Fatalf("ожидалась пустая декларация: %+v", c.Policies)
	}
	if err := c.Policies.Validate(); err != nil {
		t.Fatalf("пустая декларация отклонена: %v", err)
	}
}

// panel-секция веб-панели (v1.9.0): парсинг + дефолты + env.
func TestLoadPanelSection(t *testing.T) {
	f := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(f, []byte("panel:\n  password: secret\n  port: 9444\n  return_url: http://10.0.0.1/\n"), 0644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if c.Panel.Password != "secret" || c.Panel.Port != 9444 || c.Panel.ReturnURL != "http://10.0.0.1/" {
		t.Fatalf("panel = %+v", c.Panel)
	}
	// пустая секция/нет секции: панель off, но дефолты на месте
	c2, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c2.Panel.Password != "" || c2.Panel.Port != 8443 || c2.Panel.ReturnURL != "http://192.168.1.1/" {
		t.Fatalf("panel defaults = %+v", c2.Panel)
	}
	// env перекрывает yaml
	t.Setenv("KGATE_PANEL_PORT", "9000")
	t.Setenv("KGATE_PANEL_PASSWORD", "env-pw")
	c3, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	if c3.Panel.Port != 9000 || c3.Panel.Password != "env-pw" {
		t.Fatalf("panel env = %+v", c3.Panel)
	}
}

// dns.aaaa (1.11.0): yaml-политика читается, валидатор держит enum.
func TestLoadDNSAAAASection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate.yaml")
	body := `
dns:
  aaaa: deny
  hosts:
    router.abyss.lab: 192.168.1.1
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.DNS.AAAA != "deny" {
		t.Fatalf("dns.aaaa = %q, want deny", c.DNS.AAAA)
	}
	if err := c.DNS.Validate(); err != nil {
		t.Fatalf("валидная декларация отклонена: %v", err)
	}
	// дефолт без секции = легаси-поведение (allow)
	c2, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c2.DNS.AAAA != "" {
		t.Fatalf("dns.aaaa по умолчанию = %q, want пусто (allow)", c2.DNS.AAAA)
	}
}

func TestDNSValidateAAAAEnum(t *testing.T) {
	for _, ok := range []string{"", "allow", "deny"} {
		d := DNS{AAAA: ok}
		if err := d.Validate(); err != nil {
			t.Fatalf("aaaa=%q должен проходить, got %v", ok, err)
		}
	}
	for _, bad := range []string{"block", "DENY", "yes", "1"} {
		d := DNS{AAAA: bad}
		if err := d.Validate(); err == nil {
			t.Fatalf("aaaa=%q должен отклоняться", bad)
		} else if !strings.Contains(err.Error(), "dns.aaaa") {
			t.Fatalf("ошибка %v не называет элемент конфига dns.aaaa", err)
		}
	}
}

// env-оверрайд KGATE_DNS_AAAA поверх yaml (та же дисциплина приоритетов, что у остальных полей).
func TestDNSAAAAEnvOverride(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kgate.yaml")
	if err := os.WriteFile(path, []byte("dns:\n  aaaa: allow\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KGATE_DNS_AAAA", "deny")
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.DNS.AAAA != "deny" {
		t.Fatalf("env KGATE_DNS_AAAA не применился: aaaa = %q", c.DNS.AAAA)
	}
}

// --- ADR-0002 п. 1–4, 14: dual-stack routing-матрица (kgate-007) -----------

// repoRoot — корень репо относительно этого файла (internal/model → вверх
// две ступени), для легаси-фикстур.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller не сработал — не найти легаси-фикстуры")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
}

// (1) Легаси-конфиги владельца валидны БАЙТ-В-БАЙТ: точные байты файлов
// парсятся и валидируются без единой правки схемы. examples/kgate.yaml.example
// трекается (policies/dns секции в нём закомментированы — пустая декларация);
// владельческий kgate.yaml в корне НЕ трекается (gitignore) — на машинах без
// него тест честно пропускается. Содержимое владельческого файла (адреса,
// mac, пути) наружу не выводится — только шейп-ассерты.
func TestLoadLegacyFixturesByteForByte(t *testing.T) {
	root := repoRoot(t)
	example := filepath.Join(root, "examples", "kgate.yaml.example")
	c, err := Load(example)
	if err != nil {
		t.Fatalf("легаси-пример %s не парсится: %v", example, err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("легаси-пример отклонён валидатором: %v", err)
	}
	if len(c.Policies.Segments) != 0 || len(c.Policies.Devices) != 0 {
		t.Fatalf("легаси-пример без секций policies не должен давать привязок: %+v", c.Policies)
	}
	if c.DNS.AAAA != "" || c.Tun.KillSwitch != KillSwitchStrict || c.Policies.IPv6.Mode != IPv6Block {
		t.Fatalf("дефолты сломаны на легаси-примере: aaaa=%q kill_switch=%q mode=%q",
			c.DNS.AAAA, c.Tun.KillSwitch, c.Policies.IPv6.Mode)
	}

	owner := filepath.Join(root, "kgate.yaml")
	if _, statErr := os.Stat(owner); statErr != nil {
		t.Skipf("владельческий kgate.yaml отсутствует (не трекается git'ом) — пропускаю")
	}
	c2, err := Load(owner)
	if err != nil {
		t.Fatalf("владельческий kgate.yaml не парсится байт-в-байт: %v", err)
	}
	if err := c2.Validate(); err != nil {
		t.Fatalf("владельческий kgate.yaml отклонён валидатором: %v", err)
	}
	for seg, pol := range c2.Policies.Segments {
		bind, ok := c2.Policies.SegmentBindings[seg]
		if !ok || bind.Policy != pol {
			t.Fatalf("вьюхи сегмента %q разошлись: легаси=%q, union=%+v", seg, pol, bind)
		}
		if bind.IPv6 != IPv6Inherit {
			t.Fatalf("легаси-строковая форма %q должна дать ipv6=inherit, получено %q", seg, bind.IPv6)
		}
		if bind.Protocols != "" || bind.Split != "" || bind.RU != "" {
			t.Fatalf("легаси-строковая форма %q задала routing-оси: %+v", seg, bind)
		}
	}
	for i, d := range c2.Policies.Devices {
		if !policy.ValidMAC(d.MAC) {
			t.Fatalf("device[%d] легаси-конфига потерял mac: %q", i, d.MAC)
		}
		if d.Protocols != "" || d.Split != "" || d.RU != "" {
			t.Fatalf("легаси-устройство[%d] задало оверрайды: %+v", i, d)
		}
	}
}

// (2) Строковая форма сегмента = легаси {policy, ipv6: inherit}: обе вьюхи
// согласованы, оси пусты до Effective*.
func TestSegmentStringFormUnion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	body := "policies:\n  segments:\n    Home: VPN\n  devices:\n    - mac: \"54:AE:BC:9C:DE:BF\"\n      policy: NO-VPN\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Policies.Segments["Home"] != "VPN" {
		t.Fatalf("легаси-вьюха = %v", c.Policies.Segments)
	}
	bind := c.Policies.SegmentBindings["Home"]
	if bind.Policy != "VPN" || bind.IPv6 != IPv6Inherit {
		t.Fatalf("строковая форма = %+v, want {VPN, inherit}", bind)
	}
	if c.Policies.Devices[0].Protocols != "" || c.Policies.Devices[0].Split != "" || c.Policies.Devices[0].RU != "" {
		t.Fatalf("легаси-устройство получило оверрайды: %+v", c.Policies.Devices[0])
	}
	// наследование: inherit на сегменте → глобальный mode (дефолт block)
	if got := c.Policies.EffectiveIPv6("Home"); got != IPv6Block {
		t.Fatalf("EffectiveIPv6(Home) = %q, want block (дефолт)", got)
	}
	// дефолты осей применяются в Effective*, сырые поля пусты
	if got := c.Policies.EffectiveProtocols("", "Home"); got != ProtocolsAll {
		t.Fatalf("EffectiveProtocols = %q, want all", got)
	}
	if got := c.Policies.EffectiveSplit("", "Home"); got != SplitGeo {
		t.Fatalf("EffectiveSplit = %q, want geo", got)
	}
	if got := c.Policies.EffectiveRU("", "Home"); got != RUDirect {
		t.Fatalf("EffectiveRU = %q, want direct", got)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("строковая форма отклонена: %v", err)
	}
}

// (3) Объектная форма сегмента: полная матрица комбинаций осей — валидные
// проходят с точным round-trip, конфликтные (ru × split: off) отвергаются
// разбором. Политика VPN (не-исключение) — конфликты NO-VPN отдельно.
func TestSegmentObjectFormAxisMatrix(t *testing.T) {
	for _, ipv6 := range []string{"inherit", "tunnel", "block"} {
		for _, proto := range []string{"all", "tcp", "udp"} {
			for _, split := range []string{"geo", "off"} {
				for _, ru := range []string{"", "direct", "tunnel"} {
					conflict := split == SplitOff && ru != ""
					name := fmt.Sprintf("ipv6=%s/protocols=%s/split=%s/ru=%s", ipv6, proto, split, ru)
					t.Run(name, func(t *testing.T) {
						path := filepath.Join(t.TempDir(), "kgate.yaml")
						body := fmt.Sprintf("policies:\n  segments:\n    Home:\n      policy: VPN\n      ipv6: %s\n      protocols: %s\n      split: %s\n", ipv6, proto, split)
						if ru != "" {
							body += fmt.Sprintf("      ru: %s\n", ru)
						}
						if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
							t.Fatal(err)
						}
						c, err := Load(path)
						if conflict {
							if err == nil {
								t.Fatalf("ru=%q при split: off должен отвергаться разбором", ru)
							}
							if !strings.Contains(err.Error(), "split: off") {
								t.Fatalf("ошибка %v не называет конфликт ru×split: off", err)
							}
							return
						}
						if err != nil {
							t.Fatalf("валидная комбинация отвергнута: %v", err)
						}
						sp := c.Policies.SegmentBindings["Home"]
						if sp.IPv6 != ipv6 || sp.Protocols != proto || sp.Split != split || sp.RU != ru {
							t.Fatalf("round-trip сломан: %+v", sp)
						}
						if c.Policies.Segments["Home"] != "VPN" {
							t.Fatalf("легаси-вьюха не получила политику: %v", c.Policies.Segments)
						}
						if err := c.Validate(); err != nil {
							t.Fatalf("валидная комбинация отклонена валидатором: %v", err)
						}
						// Effective* отражают заданные оси; ipv6 inherit/"" резолвится
						// в глобальный mode (дефолт block, глобального mode тут нет)
						wantIPv6 := ipv6
						if wantIPv6 == IPv6Inherit {
							wantIPv6 = IPv6Block
						}
						if got := c.Policies.EffectiveIPv6("Home"); got != wantIPv6 {
							t.Fatalf("EffectiveIPv6 = %q, want %q", got, wantIPv6)
						}
						if got := c.Policies.EffectiveProtocols("", "Home"); got != proto {
							t.Fatalf("EffectiveProtocols = %q, want %q", got, proto)
						}
						if got := c.Policies.EffectiveSplit("", "Home"); got != split {
							t.Fatalf("EffectiveSplit = %q, want %q", got, split)
						}
						wantRU := ru
						if wantRU == "" {
							wantRU = RUDirect
						}
						if got := c.Policies.EffectiveRU("", "Home"); got != wantRU {
							t.Fatalf("EffectiveRU = %q, want %q", got, wantRU)
						}
					})
				}
			}
		}
	}
}

// (4) Наследование и оверрайды: явное значение сильнее наследования;
// устройство переопределяет ось сегмента только если поле задано;
// v6-ось — сегмент → глобальный mode (устройств в v6 нет, anti-scope п. 11).
func TestInheritanceAndOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	body := `
policies:
  ipv6:
    mode: tunnel
  segments:
    Home:
      policy: VPN
      ipv6: block
      protocols: udp
    Guests:
      policy: NO-VPN
    Office: VPN
  devices:
    - mac: "54:AE:BC:9C:DE:BF"
      policy: VPN
      protocols: tcp
      ru: tunnel
    - mac: "34:F3:9A:B5:13:19"
      policy: VPN
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// v6: явная ось сегмента сильнее глобального mode
	if got := c.Policies.EffectiveIPv6("Home"); got != IPv6Block {
		t.Fatalf("явный block сегмента перекрыт глобальным tunnel: %q", got)
	}
	if got := c.Policies.EffectiveIPv6("Office"); got != IPv6Tunnel {
		t.Fatalf("inherit сегмента должен уйти в глобальный tunnel: %q", got)
	}
	// NO-VPN-сегмент без routing-осей (исключение без матрицы) валиден
	if err := c.Validate(); err != nil {
		t.Fatalf("NO-VPN без routing-осей отклонён: %v", err)
	}
	// protocols: устройство tcp перекрывает сегментную udp...
	if got := c.Policies.EffectiveProtocols("54:ae:bc:9c:de:bf", "Home"); got != ProtocolsTCP {
		t.Fatalf("оверрайд устройства потерян: %q", got)
	}
	// ...и сегментную ось all на Office (устройство без своей оси = inherit)
	if got := c.Policies.EffectiveProtocols("34:f3:9a:b5:13:19", "Home"); got != ProtocolsUDP {
		t.Fatalf("inherit устройства должен взять ось сегмента: %q", got)
	}
	if got := c.Policies.EffectiveProtocols("34:f3:9a:b5:13:19", "Office"); got != ProtocolsAll {
		t.Fatalf("пустые оси устройства и сегмента = дефолт all: %q", got)
	}
	// ru: устройство tunnel; сегмент не задан → дефолт direct у другого узла
	if got := c.Policies.EffectiveRU("54:ae:bc:9c:de:bf", "Office"); got != RUTunnel {
		t.Fatalf("оверрайд ru устройства потерян: %q", got)
	}
	if got := c.Policies.EffectiveRU("34:f3:9a:b5:13:19", "Office"); got != RUDirect {
		t.Fatalf("дефолт ru = direct: %q", got)
	}
	// split: устройства не задают → сегмент/дефолт
	if got := c.Policies.EffectiveSplit("54:ae:bc:9c:de:bf", "Home"); got != SplitGeo {
		t.Fatalf("дефолт split = geo: %q", got)
	}
	// устройство вне декларации → сегмент → дефолт
	if got := c.Policies.EffectiveProtocols("aa:bb:cc:dd:ee:ff", "Home"); got != ProtocolsUDP {
		t.Fatalf("нет устройства — должна работать ось сегмента: %q", got)
	}
}

// (5) Строгие ошибки схемы: неизвестные подполя и структурные конфликты —
// на разборе (Load), перечисления значений — на валидации (Config.Validate).
func TestStrictSchemaErrors(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		stage   string // "load" — ошибка разбора, "validate" — ошибка валидации
		wantErr string
	}{
		{"unknown segment subfield", "policies:\n  segments:\n    Home:\n      policy: VPN\n      ipvs: tunnel\n", "load", "неизвестное поле"},
		{"unknown device subfield", "policies:\n  devices:\n    - mac: \"54:AE:BC:9C:DE:BF\"\n      policy: VPN\n      mode6: x\n", "load", "неизвестное поле"},
		{"ipv6 on device forbidden", "policies:\n  segments:\n    Home: VPN\n  devices:\n    - mac: \"54:AE:BC:9C:DE:BF\"\n      policy: VPN\n      ipv6: tunnel\n", "load", "ipv6 на устройстве запрещено"},
		{"NO-VPN segment with routing axis", "policies:\n  segments:\n    Guests:\n      policy: NO-VPN\n      split: off\n", "load", "исключает сегмент из туннеля целиком"},
		{"none segment with routing axis", "policies:\n  segments:\n    Guests:\n      policy: none\n      protocols: tcp\n", "load", "исключает сегмент из туннеля целиком"},
		{"NO-VPN device with routing axis", "policies:\n  devices:\n    - mac: \"54:AE:BC:9C:DE:BF\"\n      policy: NO-VPN\n      ru: tunnel\n", "load", "исключает устройство из туннеля целиком"},
		{"segment ru x split off", "policies:\n  segments:\n    Home:\n      policy: VPN\n      split: off\n      ru: direct\n", "load", "split: off"},
		{"device ru x split off", "policies:\n  devices:\n    - mac: \"54:AE:BC:9C:DE:BF\"\n      policy: VPN\n      split: off\n      ru: tunnel\n", "load", "split: off"},
		{"bad ipv6 enum", "policies:\n  segments:\n    Home:\n      policy: VPN\n      ipv6: tunel\n", "validate", "разрешены inherit|tunnel|block"},
		{"bad protocols enum", "policies:\n  segments:\n    Home:\n      policy: VPN\n      protocols: icmp\n", "validate", "разрешены all|tcp|udp"},
		{"bad split enum", "policies:\n  segments:\n    Home:\n      policy: VPN\n      split: geoip\n", "validate", "разрешены geo|off"},
		{"bad ru enum", "policies:\n  segments:\n    Home:\n      policy: VPN\n      ru: home\n", "validate", "разрешены direct|tunnel"},
		{"bad global mode", "policies:\n  ipv6:\n    mode: tunel\n", "validate", "policies.ipv6.mode"},
		{"bad kill_switch", "tun:\n  kill_switch: off\n", "validate", "tun.kill_switch"},
		{"dup tun segment", "tun:\n  segments:\n    - Home\n    - Home\n", "validate", "дважды"},
		{"unsafe tun name", "tun:\n  segments:\n    - \"Home; reboot\"\n", "validate", "tun.segments"},
		// ревью P3-R1: имя сегмента обязано быть ndm-токеном ([A-Za-z0-9_-]) —
		// тем же барьером, что baseline и ndm-вербы; мягкий blacklist пропускал
		// бы имена, которые пост-чтение записало в baseline и сделало вечный
		// «baseline неизвестен». Отвергается на границе конфига (fail-loud).
		{"dot in segment name", "policies:\n  segments:\n    Home.wifi: VPN\n", "validate", "не ndm-токен"},
		{"cyrillic segment name", "policies:\n  segments:\n    Дом: VPN\n", "validate", "не ndm-токен"},
		{"object-form dot segment", "policies:\n  segments:\n    Home.v2:\n      policy: VPN\n", "validate", "не ndm-токен"},
		{"unsafe tun name not token", "tun:\n  segments:\n    - \"Home.v2\"\n", "validate", "не ndm-токен"},
		// entry_failover (поле 15.12/16.12): charset-барьер токена — шелл-метасимволы
		// и host:port-формы отвергаются на границе конфига
		{"shell in entry token", "tun:\n  entry_failover:\n    - \"a$(reboot).x\"\n", "validate", "не IP/hostname-токен"},
		{"colon in entry token", "tun:\n  entry_failover:\n    - \"1.2.3.4:4443\"\n", "validate", "не IP/hostname-токен"},
		{"dup entry", "tun:\n  entry_failover:\n    - 1.2.3.4\n    - 1.2.3.4\n", "validate", "дважды"},
		// ru_exit.exit_devices (per-device RU-EXIT v1.18.8): hostname-токен,
		// без пустых записей и дублей; без tun.segments — мёртвая декларация
		{"shell in exit device", "tun:\n  segments:\n    - Home\nsubscription:\n  ru_exit:\n    exit_devices:\n      - \"a$(reboot)\"\n", "validate", "не имя устройства"},
		{"empty exit device", "tun:\n  segments:\n    - Home\nsubscription:\n  ru_exit:\n    exit_devices:\n      - \"\"\n", "validate", "не имя устройства"},
		{"dup exit device", "tun:\n  segments:\n    - Home\nsubscription:\n  ru_exit:\n    exit_devices:\n      - pc\n      - pc\n", "validate", "дважды"},
		{"exit devices without tun", "subscription:\n  ru_exit:\n    exit_devices:\n      - pc\n", "validate", "поверхности нет"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "kgate.yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := Load(path)
			if tc.stage == "load" {
				if err == nil {
					t.Fatalf("ожидается ошибка разбора, конфиг принят")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ошибка %v не содержит %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("на разборе не должно быть ошибки: %v", err)
			}
			err = c.Validate()
			if err == nil {
				t.Fatalf("ожидается ошибка валидации")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ошибка %v не содержит %q", err, tc.wantErr)
			}
		})
	}
}

// Строковая форма устройства парсится (union), но mac негде взять —
// валидатор даёт направляющее сообщение.
func TestDeviceStringFormNeedsMAC(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(path, []byte("policies:\n  devices:\n    - NO-VPN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("строковая форма устройства должна разбираться (union): %v", err)
	}
	if c.Policies.Devices[0].Policy != "NO-VPN" {
		t.Fatalf("политика строковой формы потеряна: %+v", c.Policies.Devices[0])
	}
	err = c.Validate()
	if err == nil || !strings.Contains(err.Error(), "строковая форма задаёт только политику") {
		t.Fatalf("ожидается направляющая ошибка про mac, получено: %v", err)
	}
}

// Перечень политик не расширяется: VPN|NO-VPN|none; канонический сэнтинел
// unbind — нижнерегистровый "none" из policy.ValidPolicies().
func TestPolicyEnumNotExtended(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(path, []byte("policies:\n  segments:\n    Home:\n      policy: none\n    Office: VPN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("политика none (unbind) должна проходить: %v", err)
	}
	if c.Policies.Segments["Home"] != policy.PolicyNone {
		t.Fatalf("легаси-вьюха потеряла none: %v", c.Policies.Segments)
	}
	for _, pol := range []string{"DIRECT", "NONE", "vpn"} {
		p := &Policies{Segments: map[string]string{"Home": pol}}
		err := p.Validate()
		if err == nil || !strings.Contains(err.Error(), "разрешены VPN|NO-VPN") {
			t.Fatalf("политика %q должна отвергаться с перечнем VPN|NO-VPN|none, получено: %v", pol, err)
		}
	}
}

// (6) dns.aaaa: auto проходит валидацию (спящая семантика ADR-0002 п. 4),
// всё кроме ""|allow|deny|auto отвергается как раньше.
func TestDNSAAAAAutoSleeping(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(path, []byte("dns:\n  aaaa: auto\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("aaaa: auto не разобрался: %v", err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("aaaa: auto отклонён валидатором: %v", err)
	}
	for _, bad := range []string{"manual", "block", "tunnel"} {
		d := DNS{AAAA: bad}
		if err := d.Validate(); err == nil || !strings.Contains(err.Error(), "dns.aaaa") {
			t.Fatalf("aaaa=%q должен отвергаться с именем dns.aaaa, получено: %v", bad, err)
		}
	}
	// env-оверрайд в auto тоже валиден
	t.Setenv("KGATE_DNS_AAAA", "auto")
	c2, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c2.Validate(); err != nil {
		t.Fatalf("env aaaa=auto отклонён: %v", err)
	}
}

// Поле 16.12 (гигиена лога): дефолт ротации kgate.log — 50MB (без ротации
// лог разросся до 466MB за месяц); явное значение сохраняется, отрицательное
// — сознательное отключение.
func TestFillDefaults_LogRotation(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Daemon.LogMaxMB != 50 {
		t.Fatalf("дефолт log_max_mb = %d, want 50", c.Daemon.LogMaxMB)
	}
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	body := "daemon:\n  log_max_mb: 20\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Daemon.LogMaxMB != 20 {
		t.Fatalf("явный log_max_mb затёрт дефолтом: %d, want 20", c2.Daemon.LogMaxMB)
	}
}

// autoup-гэп (v1.18.10): недекларированный boot_autoup больше НЕ глушит
// стартовый подъём Proxy0 (поле 2026-11-11 холодный деплой; 23.12 деплой 3) —
// ключ стал *bool с дефолтом true. Явный false уважается (documented opt-out),
// env перекрывает yaml.
func TestFillDefaultsBootAutoup(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Daemon.BootAutoup == nil || !*c.Daemon.BootAutoup {
		t.Fatalf("недекларированный boot_autoup: %v, want *true (default up)", c.Daemon.BootAutoup)
	}
	dir := t.TempDir()
	offPath := filepath.Join(dir, "off.yaml")
	if err := os.WriteFile(offPath, []byte("daemon:\n  boot_autoup: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(offPath)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Daemon.BootAutoup == nil || *c2.Daemon.BootAutoup {
		t.Fatalf("явный boot_autoup: false затёрт дефолтом: %v", c2.Daemon.BootAutoup)
	}
	onPath := filepath.Join(dir, "on.yaml")
	if err := os.WriteFile(onPath, []byte("daemon:\n  boot_autoup: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KGATE_DAEMON_BOOT_AUTOUP", "false")
	c3, err := Load(onPath)
	if err != nil {
		t.Fatal(err)
	}
	if c3.Daemon.BootAutoup == nil || *c3.Daemon.BootAutoup {
		t.Fatalf("env KGATE_DAEMON_BOOT_AUTOUP=false не перекрыл yaml: %v", c3.Daemon.BootAutoup)
	}
}

// (7) Дефолты fillDefaults (ADR-0002 п. 1/6/14): mode=block, ipv6=inherit
// на сегментах, kill_switch=strict; явные значения сохраняются; оси
// protocols/split/ru остаются сырыми (дефолты — в Effective*).
func TestFillDefaultsDualStack(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Policies.IPv6.Mode != IPv6Block {
		t.Fatalf("дефолт mode = %q, want block", c.Policies.IPv6.Mode)
	}
	if c.Tun.KillSwitch != KillSwitchStrict {
		t.Fatalf("дефолт kill_switch = %q, want strict", c.Tun.KillSwitch)
	}
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	body := `
policies:
  ipv6:
    mode: tunnel
  segments:
    Home:
      policy: VPN
      ipv6: block
      protocols: tcp
      split: geo
      ru: tunnel
    Guests: VPN
tun:
  segments:
    - Home
  kill_switch: backup
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Policies.IPv6.Mode != IPv6Tunnel || c2.Tun.KillSwitch != KillSwitchBackup {
		t.Fatalf("явные значения затёрты дефолтами: mode=%q kill_switch=%q", c2.Policies.IPv6.Mode, c2.Tun.KillSwitch)
	}
	home := c2.Policies.SegmentBindings["Home"]
	if home.IPv6 != IPv6Block || home.Protocols != "tcp" || home.Split != "geo" || home.RU != "tunnel" {
		t.Fatalf("явные оси Home затёрты: %+v", home)
	}
	guests := c2.Policies.SegmentBindings["Guests"]
	if guests.IPv6 != IPv6Inherit {
		t.Fatalf("дефолт ipv6 сегмента = %q, want inherit", guests.IPv6)
	}
	if guests.Protocols != "" || guests.Split != "" || guests.RU != "" {
		t.Fatalf("осы Guests должны остаться сырыми (дефолт в Effective*): %+v", guests)
	}
	if got := c2.Policies.EffectiveProtocols("", "Guests"); got != ProtocolsAll {
		t.Fatalf("EffectiveProtocols Guests = %q, want all", got)
	}
}

// (8) Секция tun — спящая семантика: парсится, валидируется, на поведение
// не влияет (tun data-path — kgate-008/009).
func TestTunSectionSleeping(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	body := "tun:\n  segments:\n    - Home\n    - Bridge2\n  kill_switch: backup\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Tun.Segments) != 2 || c.Tun.Segments[0] != "Home" || c.Tun.KillSwitch != KillSwitchBackup {
		t.Fatalf("tun = %+v", c.Tun)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("валидная секция tun отклонена: %v", err)
	}
	// пустая/отсутствующая секция валидна (дефолт strict)
	c2, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if err := c2.Tun.Validate(); err != nil {
		t.Fatalf("пустая секция tun отклонена: %v", err)
	}
}

// --- поле 16.12: tun.mtu (эксперимент MTU 9000, Ultra arm64, 1G-тариф) ----

// Дефолт: 0/не задано = 1500 (поведение байт-в-байт); явное значение парсится
// из yaml (omitempty: 0 не сериализуется обратно в декларацию).
func TestTunMTUDefaultAndYAML(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Tun.MTU != TunDefaultMTU {
		t.Fatalf("дефолт tun.mtu = %d, want %d", c.Tun.MTU, TunDefaultMTU)
	}
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	body := "tun:\n  segments:\n    - Home\n  mtu: 9000\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c2, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Tun.MTU != 9000 {
		t.Fatalf("tun.mtu из yaml = %d, want 9000", c2.Tun.MTU)
	}
	if err := c2.Validate(); err != nil {
		t.Fatalf("mtu 9000 отклонён полным гейтом: %v", err)
	}
}

// Валидация tun.mtu: вне 68..65535 — громкая ошибка, называющая поле
// (68 — минимальный IP-MTU по RFC 791, 65535 — max IP total length);
// границы включительно валидны; 0 = «не задано» (дефолт расставит
// fillDefaults) — не ошибка: Validate зовут и на рукопостроенных структурах.
func TestTunMTUValidateBounds(t *testing.T) {
	cases := []struct {
		name    string
		mtu     int
		wantErr string
	}{
		{"не задано", 0, ""},
		{"минимальная граница", 68, ""},
		{"максимальная граница", 65535, ""},
		{"эксперимент 9000", 9000, ""},
		{"ниже минимума", 67, "tun.mtu"},
		{"отрицательный", -1, "tun.mtu"},
		{"выше максимума", 65536, "tun.mtu"},
	}
	for _, tc := range cases {
		tun := TunConfig{MTU: tc.mtu}
		err := tun.Validate()
		if tc.wantErr == "" {
			if err != nil {
				t.Errorf("%s: mtu %d отклонён: %v", tc.name, tc.mtu, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: mtu %d должен отказать с %q, got %v", tc.name, tc.mtu, tc.wantErr, err)
		}
	}
	// полный гейт (config Validate): Load с mtu ниже минимума валит конфиг
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	body := "tun:\n  segments:\n    - Home\n  mtu: 67\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "tun.mtu") {
		t.Fatalf("mtu 67 обязан отказать полным гейтом (tun.mtu), got %v", err)
	}
}

// --- каскад fix-wave-1: дубликат MAC и kill_switch без segments ------------

// каскад P3: дубликат MAC — форма, которую владелец не декларировал (обе
// записи несут одну привязку и один /32-оверрайд).
func TestValidateDuplicateMACRejected(t *testing.T) {
	p := Policies{
		Segments: map[string]string{"Home": "VPN"},
		Devices: []DevicePolicy{
			{MAC: "AA:BB:CC:DD:EE:01", Policy: "VPN", RU: RUTunnel},
			{MAC: "aa:bb:cc:dd:ee:01", Policy: "VPN", Split: SplitOff}, // тот же MAC в другом регистре
		},
	}
	err := p.Validate()
	if err == nil {
		t.Fatal("дубликат MAC обязан отклоняться")
	}
	if !strings.Contains(err.Error(), "указан дважды") {
		t.Errorf("ошибка не называет причину (дубликат): %v", err)
	}
	// одиночная запись валидна
	p.Devices = p.Devices[:1]
	if err := p.Validate(); err != nil {
		t.Fatalf("одиночный MAC отклонён: %v", err)
	}
}

// каскад P1/регресс R7: kill_switch задан, tun.segments пуст — легаси-конфиг
// валиден (спящая семантика), демон обязан быть no-op.
func TestLoadKillSwitchWithoutSegmentsLegacyOK(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	body := "tun:\n  kill_switch: strict\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Tun.Segments) != 0 || c.Tun.KillSwitch != KillSwitchStrict {
		t.Fatalf("tun = %+v", c.Tun)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("kill_switch без segments обязан проходить валидацию (легаси no-op): %v", err)
	}
}

// каскад P2 (Code-F5): неизвестное dns.aaaa через env KGATE_DNS_AAAA — полный
// Validate() громко отклоняет (serve по нему отказывает в старте).
func TestValidateUnknownAAAAViaEnv(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(path, []byte("dns:\n  aaaa: allow\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KGATE_DNS_AAAA", "sometimes")
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err == nil {
		t.Fatal("неизвестный dns.aaaa из env обязан отклонять полный Validate")
	} else if !strings.Contains(err.Error(), "sometimes") {
		t.Errorf("ошибка не называет значение: %v", err)
	}
}

// ---- tun.entry_failover (поле 15.12/16.12: авто-фейловер hy2-входа) ----

// Токен входа — charset-барьер: IP/hostname-форма, шелл-метасимволы и
// host:port-формы отвергаются на границе конфига (fail-loud), не на рантайме
// демона перед правкой живого конфига.
func TestTunEntryFailover_Declaration(t *testing.T) {
	body := "tun:\n  entry_failover:\n    - cdn.srwx.app\n    - 198.51.100.10\n"
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("декларация с entry_failover должна разбираться: %v", err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("валидные IP/hostname-токены отвергнуты: %v", err)
	}
	want := []string{"cdn.srwx.app", "198.51.100.10"}
	if len(c.Tun.EntryFailover) != 2 || c.Tun.EntryFailover[0] != want[0] || c.Tun.EntryFailover[1] != want[1] {
		t.Fatalf("порядок списка (он же приоритет) потерян: %v", c.Tun.EntryFailover)
	}
	// round-trip: marshal возвращает то же поле
	b, err := yaml.Marshal(&c.Tun)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "entry_failover:") {
		t.Fatalf("marshal потерял entry_failover: %s", b)
	}
}

// ---- tun.private_throws (нога route-loop v1.19.x: анти-петля direct) ----

// Валидация: CIDR private-пространства без дублей; публичный пул, голый IP
// и хост/сеть-дубль той же сети отклоняются на границе (класс молчаливого
// неприменения запрещён — форма ловится до рендера).
func TestTunPrivateThrows_Validation(t *testing.T) {
	cases := []struct {
		name  string
		body  string
		valid bool
		want  string // подстрока ошибки для невалидных
	}{
		{"ok", "tun:\n  private_throws:\n    - 192.168.4.0/24\n    - 10.1.10.0/24\n    - fd00:abcd::/64\n", true, ""},
		{"host form ok", "tun:\n  private_throws: [10.54.1.5/30]\n", true, ""},
		{"public rejected", "tun:\n  private_throws: [8.8.8.0/24]\n", false, "вне private-пространства"},
		{"bare ip rejected", "tun:\n  private_throws: [192.168.4.7]\n", false, "не CIDR"},
		{"dup same net rejected", "tun:\n  private_throws:\n    - 192.168.4.0/24\n    - 192.168.4.7/24\n", false, "дважды"},
	}
	for _, tc := range cases {
		path := filepath.Join(t.TempDir(), "kgate.yaml")
		if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatalf("%s: разбор: %v", tc.name, err)
		}
		verr := c.Validate()
		if tc.valid && verr != nil {
			t.Errorf("%s: валидная декларация отвергнута: %v", tc.name, verr)
		}
		if !tc.valid {
			if verr == nil || !strings.Contains(verr.Error(), tc.want) {
				t.Errorf("%s: хочу отказ %q, получил %v", tc.name, tc.want, verr)
			}
		}
	}
}

// Легаси-совместимость: поля нет — список пуст, Validate зелёный, yaml не
// пухнет от omitempty-ключа, fillDefaults сюда не пишет.
func TestTunPrivateThrows_Absent_IsOffAndOmitted(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Tun.PrivateThrows) != 0 {
		t.Fatalf("легаси: хочу пустой PrivateThrows, получил %v", c.Tun.PrivateThrows)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("легаси-конфиг обязан проходить валидацию: %v", err)
	}
	b, err := yaml.Marshal(&c.Tun)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "private_throws") {
		t.Errorf("marshal добавил мёртвый ключ: %s", b)
	}
}

// Байт-в-байт совместимость: секции tun нет (или пуста) — поле отсутствует и
// в структуре, и в yaml-рендере; fillDefaults в entry_failover не пишет.
func TestTunEntryFailover_Absent_IsOffAndOmitted(t *testing.T) {
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Tun.EntryFailover) != 0 {
		t.Fatalf("легаси-конфиг обязан иметь пустой EntryFailover, получено %v", c.Tun.EntryFailover)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("легаси-конфиг обязан проходить валидацию: %v", err)
	}
	b, err := yaml.Marshal(&c.Tun)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "entry_failover") {
		t.Fatalf("omitempty нарушен — пустая секция рендерит entry_failover: %s", b)
	}
	// и у kill_switch-дефолта поле не появляется (fillDefaults не трогает список)
	b, err = yaml.Marshal(c.Tun)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "entry_failover") {
		t.Fatalf("fillDefaults пишет в entry_failover — байт-в-байт совместимость сломана: %s", b)
	}
}

// ---- subscription.ru_exit.exit_devices (per-device RU-EXIT v1.18.8) ----

// Opt-in список имён: разбирается, валидируется, порядок сохраняется,
// round-trip через marshal возвращает поле. Пустой/отсутствующий список —
// легаси-форма (байт-в-байт совместимость с v1.18.7).
func TestRUExitDevices_Declaration(t *testing.T) {
	body := "tun:\n  segments:\n    - Home\nsubscription:\n  ru_exit:\n    enabled: true\n    exit_devices:\n      - abyss\n      - My-Host1.example\n"
	path := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("декларация с exit_devices должна разбираться: %v", err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("валидный список отвергнут: %v", err)
	}
	want := []string{"abyss", "My-Host1.example"}
	if len(c.Subscription.RUExit.ExitDevices) != 2 ||
		c.Subscription.RUExit.ExitDevices[0] != want[0] || c.Subscription.RUExit.ExitDevices[1] != want[1] {
		t.Fatalf("порядок opt-in списка потерян: %v", c.Subscription.RUExit.ExitDevices)
	}
	// round-trip: marshal возвращает то же поле
	b, err := yaml.Marshal(&c.Subscription.RUExit)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "exit_devices:") {
		t.Fatalf("marshal потерял exit_devices: %s", b)
	}
	// отсутствие поля = легаси-форма: пустой слайс, omitempty не рендерит
	c2, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if len(c2.Subscription.RUExit.ExitDevices) != 0 {
		t.Fatalf("легаси-конфиг обязан иметь пустой ExitDevices, получено %v", c2.Subscription.RUExit.ExitDevices)
	}
	b2, err := yaml.Marshal(&c2.Subscription.RUExit)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b2), "exit_devices") {
		t.Fatalf("omitempty нарушен — пустой список рендерит exit_devices: %s", b2)
	}
}

func TestValidEntryToken(t *testing.T) {
	ok := []string{"cdn.srwx.app", "198.51.100.10", "a.b", "My-Host1.example", "1.2.3.4"}
	bad := []string{"", ".a", "a.", "-a", "a-", "a..b", "1.2.3.4:4443", "a b",
		"a;reboot", "a$(x)", "a`x", "a|x", "a\"x", "a\\x", "a'x", "[1::2]", "a\nb"}
	for _, s := range ok {
		if !ValidEntryToken(s) {
			t.Errorf("ValidEntryToken(%q) = false, хочу true", s)
		}
	}
	for _, s := range bad {
		if ValidEntryToken(s) {
			t.Errorf("ValidEntryToken(%q) = true, хочу false", s)
		}
	}
}

// ---- subscription.auto_refresh (v1.17.0) ----

func TestValidateAutoRefreshRequiresURL(t *testing.T) {
	c := &Config{}
	c.Subscription.AutoRefresh.Enabled = true
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "subscription.url") {
		t.Fatalf("enabled=true без url — хочу громкий отказ с указанием на subscription.url, got: %v", err)
	}
	// выключенное автообновление без URL легаси-легитимно (подписка не настроена)
	c.Subscription.AutoRefresh.Enabled = false
	if err := c.Validate(); err != nil {
		t.Fatalf("enabled=false без url — легаси, валидация не должна ругаться: %v", err)
	}
	// включённое с URL проходит
	c.Subscription.AutoRefresh.Enabled = true
	c.Subscription.URL = "https://sub.srwx.app/sub/<SUBID>"
	if err := c.Validate(); err != nil {
		t.Fatalf("enabled=true с url — хочу успех: %v", err)
	}
}

func TestAutoRefreshDurations(t *testing.T) {
	c := &Config{}
	if got := c.AutoRefreshInterval(); got != SubRefreshDefaultInterval {
		t.Fatalf("пустой interval — дефолт %v, got %v", SubRefreshDefaultInterval, got)
	}
	if got := c.AutoRefreshJitter(); got != SubRefreshDefaultJitter {
		t.Fatalf("пустой jitter — дефолт %v, got %v", SubRefreshDefaultJitter, got)
	}
	c.Subscription.AutoRefresh.Interval = "1h"
	c.Subscription.AutoRefresh.Jitter = "10m"
	if got := c.AutoRefreshInterval(); got != time.Hour {
		t.Fatalf("interval 1h — хочу 1h, got %v", got)
	}
	if got := c.AutoRefreshJitter(); got != 10*time.Minute {
		t.Fatalf("jitter 10m — хочу 10m, got %v", got)
	}
	// мусор и неположительные значения = дефолт (семантика Dur)
	c.Subscription.AutoRefresh.Interval = "garbage"
	c.Subscription.AutoRefresh.Jitter = "-5m"
	if got := c.AutoRefreshInterval(); got != SubRefreshDefaultInterval {
		t.Fatalf("interval garbage — дефолт, got %v", got)
	}
	if got := c.AutoRefreshJitter(); got != SubRefreshDefaultJitter {
		t.Fatalf("jitter -5m — дефолт, got %v", got)
	}
}

func TestAutoRefreshZeroValueIsDisabled(t *testing.T) {
	// нулевое значение секции = выключено: легаси-поведение без конфига
	var c Config
	if c.Subscription.AutoRefresh.Enabled {
		t.Fatal("нулевая секция auto_refresh должна быть выключенной")
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("нулевой конфиг валиден (легаси): %v", err)
	}
}

// SourcePath — runtime-метаданные Load (hotfix4 state-load poison-guard):
// файл-источник для громких строк гвардов; не сериализуется в yaml.
func TestLoadSetsSourcePath(t *testing.T) {
	p := filepath.Join(t.TempDir(), "kgate.yaml")
	if err := os.WriteFile(p, []byte("host: 192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.SourcePath != p {
		t.Fatalf("SourcePath = %q, want %q", c.SourcePath, p)
	}
	// yaml:"-" — поле не участвует в сериализации (круговой маршалинг чист)
	b, err := yaml.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "SourcePath") || strings.Contains(string(b), "sourcepath") {
		t.Fatalf("SourcePath утёк в yaml-сериализацию:\n%s", b)
	}
	// программно собранный конфиг — пустой источник (гвард даёт честный ярлык)
	if (&Config{}).SourcePath != "" {
		t.Fatal("нулевая Config: SourcePath должен быть пуст")
	}
}
