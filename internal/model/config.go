package model

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"kgate/internal/policy"
)

// Config is the single kgate configuration file (kgate.yaml).
// The same file lives on the router and on the operator workstation:
// the client/deployer read the host/api sections, the daemon on the
// router reads the api/daemon sections.
type Config struct {
	Host     string `yaml:"host"`      // router address (client/deployer)
	ServerIP string `yaml:"server_ip"` // hy2 exit server IP (used for the ndm route pin)
	SSHPort  int    `yaml:"ssh_port"`  // ssh used by the deployer
	SSHUser  string `yaml:"ssh_user"`
	SSHKey   string `yaml:"ssh_key"`

	Subscription struct {
		URL string `yaml:"url"` // провайдер подписки (см. kgate subscribe)
		// DropProtocols — протоколы, вырезаемые из подписки до применения.
		// mipsle-сборки ship sing-box без QUIC: нода hysteria2/tuic валит
		// движок на старте (field 2026-12-05: hysteria2-only фид на KN-1810).
		DropProtocols []string `yaml:"drop_protocols"`
	} `yaml:"subscription"`

	// Policies — декларативные hotspot-привязки (1.8.0): применяются стадией
	// deploy policies (после ndm, идемпотентно), снимаются destroy'ом.
	// Логические политики VPN|NO-VPN маппятся 1:1 на ndm-объекты, создаваемые
	// ndm-commands.sh (VPN несёт описание «Туннель - весь трафик идет через VPN»).
	Policies Policies `yaml:"policies"`

	// DNS — декларативные статические host-записи (1.10.0): применяются стадией
	// deploy DNSHosts (после policies, идемпотентно), снимаются destroy'ом.
	// AAAA (1.11.0): "deny" — фильтр AAAA-ответов для LAN (REDIRECT 53 на
	// локальный листенер демона); ""/"allow" — легаси DNAT на upstream.
	DNS DNS `yaml:"dns"`

	API struct {
		Port int    `yaml:"port"` // daemon mTLS API port on the router
		CA   string `yaml:"ca"`   // local client cert paths
		Cert string `yaml:"cert"`
		Key  string `yaml:"key"`
	} `yaml:"api"`

	Panel struct {
		// Панель включена ТОЛЬКО если задан password (пусто/нет секции = off,
		// одна строка в логе старта — fail-safe).
		Password  string `yaml:"password"`
		Port      int    `yaml:"port"`
		ReturnURL string `yaml:"return_url"` // href кнопки «← Приложения»
	} `yaml:"panel"`

	Daemon struct {
		SingBoxBin      string `yaml:"singbox_bin"`
		SingBoxConfig   string `yaml:"singbox_config"`
		SingBoxLog      string `yaml:"singbox_log"`
		XrayBin         string `yaml:"xray_bin"`
		XrayConfig      string `yaml:"xray_config"`
		XrayLog         string `yaml:"xray_log"`
		RelayListen     string `yaml:"relay_listen"`
		RelayUpstream   string `yaml:"relay_upstream"`
		DNSFilterListen string `yaml:"dns_filter_listen"` // dns.aaaa: deny (1.11.0): адрес фильтра AAAA, по умолчанию ":5399"
		RlimitNofile    uint64 `yaml:"rlimit_nofile"`
		Interval        string `yaml:"supervisor_interval"` // supervisor tick
		BootAutoup      bool   `yaml:"boot_autoup"`         // raise Proxy0 after startup
		AutoupDelay     string `yaml:"autoup_delay"`
		APIListen       string `yaml:"api_listen"` // ":9443"
		WebRoot         string `yaml:"web_root"`   // server CA/certs on the router
		Log             string `yaml:"log"`
		LogTZ           string `yaml:"log_tz"` // таймзона логов демона (пусто = системная/UTC)
	} `yaml:"daemon"`
}

// DevicePolicy — MAC-привязка устройства к логической политике (VPN|NO-VPN).
type DevicePolicy struct {
	MAC    string `yaml:"mac"`
	Policy string `yaml:"policy"` // VPN | NO-VPN
}

// Policies — секция policies в kgate.yaml. Ключ Segments — ndm-имя интерфейса
// РОВНО КАК ЕГО ОТДАЁТ running-config (`policy Home VPN`), НЕ description:
// резолвер описаний kgate не используется (bug 3de63d9e — show отдаёт
// description, ndm-имя резолвится в пустоту; применяется напрямую).
type Policies struct {
	Segments map[string]string `yaml:"segments"` // ndm-имя интерфейса → VPN|NO-VPN
	Devices  []DevicePolicy    `yaml:"devices"`
}

// Validate проверяет декларацию: enum VPN|NO-VPN, форма MAC, ndm-безопасный
// токен сегмента. Каждое сообщение называет оскорбивший элемент конфига.
func (p *Policies) Validate() error {
	validPol := func(v string) bool { return v == policy.PolicyVPN || v == policy.PolicyNoVPN }
	for seg, pol := range p.Segments {
		if !validPol(pol) {
			return fmt.Errorf("policies.segments[%q]: политика %q — разрешены VPN|NO-VPN", seg, pol)
		}
		if seg == "" || strings.ContainsAny(seg, "\"'`$;&|<>\\\n\r\t ") {
			return fmt.Errorf("policies.segments[%q]: имя сегмента пустое или содержит недопустимые для ndm символы", seg)
		}
	}
	for i, d := range p.Devices {
		if !validPol(d.Policy) {
			return fmt.Errorf("policies.devices[%d] (mac %q): политика %q — разрешены VPN|NO-VPN", i, d.MAC, d.Policy)
		}
		if !policy.ValidMAC(d.MAC) {
			return fmt.Errorf("policies.devices[%d]: mac %q не похож на MAC (aa:bb:cc:dd:ee:ff)", i, d.MAC)
		}
	}
	return nil
}

// DNS — секция dns в kgate.yaml: декларативные статические host-записи
// (fqdn → IPv4). Truth table 12.11 (живой роутер): bind — `ip host <fqdn> <ip>`
// (появляется в running-config top-level строкой), unbind — `no ip host <fqdn>`.
// AAAA (1.11.0) — политика фильтра AAAA-ответов для LAN-DNS:
//
//	"" / "allow" — фильтра нет, SBREDIRECT DNAT'ит 53 на upstream (легаси);
//	"deny"       — SBREDIRECT REDIRECT'ит 53 на локальный листенер демона
//	               (dns_filter_listen), AAAA-запросы получают пустой NOERROR.
//
// Мотивация и полевой кейс — docs/admin/dns.md (роутер без глобального
// IPv6-маршрута: клиенты, выбирающие AAAA первыми, виснут до таймаута).
type DNS struct {
	Hosts map[string]string `yaml:"hosts"` // fqdn → IPv4
	AAAA  string            `yaml:"aaaa"`  // ""|allow|deny (1.11.0)
}

// dnsFqdnRE — ndm-безопасная форма fqdn: только [a-z0-9.-], метки без
// ведущего/хвостового дефиса, ровно по одной точке между метками (кавычки,
// метасимволы и shell-токены отсечены самим charset'ом — тот же дух, что
// в Policies.Validate).
var dnsFqdnRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// Validate проверяет декларацию dns.hosts: ndm-безопасный fqdn и строгая
// IPv4-форма адреса, плюс политику aaaa (1.11.0: enum ""|allow|deny).
// Каждое сообщение называет оскорбивший элемент конфига.
func (d *DNS) Validate() error {
	switch d.AAAA {
	case "", "allow", "deny":
	default:
		return fmt.Errorf("dns.aaaa: %q — разрешены allow|deny (deny = фильтр AAAA-ответов для LAN)", d.AAAA)
	}
	for fqdn, ip := range d.Hosts {
		if !dnsFqdnRE.MatchString(fqdn) {
			return fmt.Errorf("dns.hosts[%q]: fqdn пустой, не в нижнем регистре, без точки или содержит недопустимые для ndm символы", fqdn)
		}
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.To4() == nil {
			return fmt.Errorf("dns.hosts[%q]: адрес %q — не IPv4 (ожидается форма 192.168.1.10)", fqdn, ip)
		}
	}
	return nil
}

func (c *Config) fillDefaults() {
	if c.Host == "" {
		c.Host = "192.168.1.1"
	}
	if c.SSHPort == 0 {
		c.SSHPort = 222
	}
	if c.SSHUser == "" {
		c.SSHUser = "root"
	}
	if c.SSHKey == "" {
		// self-managed key: generated on demand and bootstrapped onto the router
		c.SSHKey = os.Getenv("HOME") + "/.kgate/id_ed25519"
	}
	if c.API.Port == 0 {
		c.API.Port = 9443
	}
	if c.Panel.Port == 0 {
		c.Panel.Port = 8443
	}
	if c.Panel.ReturnURL == "" {
		c.Panel.ReturnURL = "http://192.168.1.1/"
	}
	home := os.Getenv("HOME") + "/.kgate"
	if c.API.CA == "" {
		c.API.CA = home + "/ca.crt"
	}
	if c.API.Cert == "" {
		c.API.Cert = home + "/client.crt"
	}
	if c.API.Key == "" {
		c.API.Key = home + "/client.key"
	}
	d := &c.Daemon
	if d.SingBoxBin == "" {
		d.SingBoxBin = "/opt/sbin/sing-box"
	}
	if d.SingBoxConfig == "" {
		d.SingBoxConfig = "/opt/etc/sing-box/config.json"
	}
	if d.SingBoxLog == "" {
		d.SingBoxLog = "/opt/var/log/singbox.log"
	}
	if d.XrayBin == "" {
		d.XrayBin = "/opt/sbin/xray"
	}
	if d.XrayConfig == "" {
		d.XrayConfig = "/opt/etc/xray/config.json"
	}
	if d.XrayLog == "" {
		d.XrayLog = "/opt/var/log/xray.log"
	}
	if d.RelayListen == "" {
		d.RelayListen = "127.0.0.1:1090"
	}
	if d.RelayUpstream == "" {
		d.RelayUpstream = "127.0.0.1:1080"
	}
	if d.DNSFilterListen == "" {
		d.DNSFilterListen = ":5399"
	}
	if d.RlimitNofile == 0 {
		d.RlimitNofile = 8192
	}
	if d.Interval == "" {
		d.Interval = "15s"
	}
	if d.AutoupDelay == "" {
		d.AutoupDelay = "25s"
	}
	if d.APIListen == "" {
		d.APIListen = ":9443"
	}
	if d.WebRoot == "" {
		d.WebRoot = "/opt/etc/kgate"
	}
	if d.Log == "" {
		d.Log = "/opt/var/log/kgate.log"
	}
}

// Load reads the YAML config; a missing file yields defaults.
func Load(path string) (*Config, error) {
	c := &Config{}
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		if err == nil {
			if err := yamlUnmarshal(b, c); err != nil {
				return nil, err
			}
		}
	}
	c.fillDefaults()
	applyEnv(c)
	expandHomes(c)
	return c, nil
}

// expandHome rewrites a leading ~ (or ~/) with the user's home directory:
// yaml/env values arrive as literals and os.ReadFile does not expand them
// (the shipped template uses ~/.kgate/... — found by the full
// destroy→config create→deploy E2E).
func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(strings.TrimPrefix(p, "~"), "/"))
		}
	}
	return p
}

// expandHomes expands ~ in the client-side file paths after all config
// sources (yaml > defaults > env) have been merged.
func expandHomes(c *Config) {
	c.SSHKey = expandHome(c.SSHKey)
	c.API.CA = expandHome(c.API.CA)
	c.API.Cert = expandHome(c.API.Cert)
	c.API.Key = expandHome(c.API.Key)
}

// applyEnv применяет переменные окружения KGATE_* поверх yaml.
// Приоритет: env > yaml > встроенные дефолты. Именование зеркалит yaml-пути.
func applyEnv(c *Config) {
	envStr := func(key string, dst *string) {
		if v := os.Getenv(key); v != "" {
			*dst = v
		}
	}
	envInt := func(key string, dst *int) {
		if v := os.Getenv(key); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				*dst = n
			}
		}
	}
	envBool := func(key string, dst *bool) {
		if v := os.Getenv(key); v != "" {
			*dst = v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
		}
	}

	envStr("KGATE_HOST", &c.Host)
	envStr("KGATE_SUBSCRIBE_URL", &c.Subscription.URL)
	envStr("KGATE_SERVER_IP", &c.ServerIP)
	envInt("KGATE_SSH_PORT", &c.SSHPort)
	envStr("KGATE_SSH_USER", &c.SSHUser)
	envStr("KGATE_SSH_KEY", &c.SSHKey)

	envInt("KGATE_API_PORT", &c.API.Port)
	envStr("KGATE_API_CA", &c.API.CA)
	envStr("KGATE_API_CERT", &c.API.Cert)
	envStr("KGATE_API_KEY", &c.API.Key)

	envStr("KGATE_PANEL_PASSWORD", &c.Panel.Password)
	envInt("KGATE_PANEL_PORT", &c.Panel.Port)
	envStr("KGATE_PANEL_RETURN_URL", &c.Panel.ReturnURL)

	envStr("KGATE_DAEMON_SINGBOX_BIN", &c.Daemon.SingBoxBin)
	envStr("KGATE_DAEMON_SINGBOX_CONFIG", &c.Daemon.SingBoxConfig)
	envStr("KGATE_DAEMON_SINGBOX_LOG", &c.Daemon.SingBoxLog)
	envStr("KGATE_DAEMON_RELAY_LISTEN", &c.Daemon.RelayListen)
	envStr("KGATE_DAEMON_RELAY_UPSTREAM", &c.Daemon.RelayUpstream)
	envStr("KGATE_DAEMON_DNSFILTER_LISTEN", &c.Daemon.DNSFilterListen)
	envStr("KGATE_DNS_AAAA", &c.DNS.AAAA)
	envStr("KGATE_DAEMON_API_LISTEN", &c.Daemon.APIListen)
	envStr("KGATE_DAEMON_WEB_ROOT", &c.Daemon.WebRoot)
	envStr("KGATE_DAEMON_LOG", &c.Daemon.Log)
	if v := os.Getenv("KGATE_DAEMON_RLIMIT_NOFILE"); v != "" {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			c.Daemon.RlimitNofile = n
		}
	}
	envBool("KGATE_DAEMON_BOOT_AUTOUP", &c.Daemon.BootAutoup)
}

func Dur(s string, def time.Duration) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return def
	}
	return d
}
