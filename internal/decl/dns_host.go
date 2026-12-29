package decl

// dns_host.go — строка dns.hosts (fqdn → IPv4, статическая A-запись) в
// ЕДИНОМ ДОМЕ декларации (K7-B). Волна C C4b (вишлист №7, карточка 68a885ef):
// `kgate dns pin` должен фиксировать результат в декларации тем же путём,
// которым читают drift/deploy — иначе класс C1 «применилось тихо, deploy
// снесёт» (полевой факт Т-4 policies-семьи). Потребители:
//   - демон /api/v1/dns/hosts — роутерный kgate.yaml (SourcePath демона);
//   - клиент kgate dns pin — ноутбучный kgate.yaml (c.SourcePath).
//
// Формы записи — полная структурная симметрия с policies-адоптом: правка
// значения существующего ключа, добавление пары, снятие (ip == "") с уборкой
// опустевшего hosts-мэпа. Идемпотентность: ключ, уже несущий целевое
// значение, не переписывается (changed=false).

import (
	"fmt"
	"net"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"kgate/internal/model"
	"kgate/internal/yamlx"
)

// dnsHostTokenRE — hostname-токен-барьер декларации (тот же charset, что у
// entryFailoverTokenRE в model: буквы/цифры/точки/дефисы, метки без ведущих/
// хвостовых дефисов, ≤253). Defense-in-depth: вызывающие валидируют тем же
// барьером через model.ValidEntryToken, но decl сам себе дверь закрывает —
// единый дом не доверяет разбору чужого файла.
//
// Круг 12 security F-3-класс (C16 A11): для НОВОЙ ЗАПИСИ (ip != "") этого
// барьера мало — dns.hosts требует model.DNSFqdnOK (точку): dotless-форма
// проходила писателя на token-уровне, валидация декларации (dnsFqdnRE) и
// destroy-unbind её отвергали, и пин оставлял осиротевший redirect, который
// снимается только ручным `no ip host`. Снятие записи (ip == "") остаётся
// token-уровня — иначе dotless-наследие пре-фиксных конфигов не вычистить
// той же ручкой. Твин барьеров запинен в dns_host_test
// (TestDNSHostWriterValidatorTwin_C16), handler-граница — в daemon
// (TestDNSHostsHandler_DotlessBarrier_C16).
var dnsHostTokenRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$`)

// AdoptDNSHostLine — adopt строки dns.hosts в yaml по пути path. ip == ""
// снимает запись. Возвращает changed (false = декларация уже несёт целевое
// значение / снимать было нечего — без записи на диск).
func AdoptDNSHostLine(path, host, ip string) (bool, error) {
	root, err := ReadYamlRoot(path)
	if err != nil {
		return false, err
	}
	changed, err := adoptDNSHostLine(root.Content[0], host, ip)
	if err != nil {
		return false, fmt.Errorf("%s: dns.hosts %s: %w", path, host, err)
	}
	if !changed {
		return false, nil
	}
	return true, WriteYamlRoot(path, root)
}

// adoptDNSHostLine — правка map-узла dns.hosts в корне.
func adoptDNSHostLine(root *yaml.Node, host, ip string) (bool, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || len(host) > 253 || !dnsHostTokenRE.MatchString(host) {
		return false, fmt.Errorf("host %q вне hostname-токен-барьера (буквы/цифры/./-, метки без дефисов по краям)", host)
	}
	if ip != "" && !model.DNSFqdnOK(host) {
		// C16 A11: dns.hosts = fqdn с точкой — тот же барьер, что
		// Config.Validate и dnsUnbindScript (см. комментарий dnsHostTokenRE).
		return false, fmt.Errorf("host %q: dns.hosts требует fqdn с точкой (барьер model.DNSFqdnOK, как валидация и destroy-unbind) — dotless-pin пишет осиротевший redirect; снятие dotless-записи легально (ip == \"\")", host)
	}
	if ip != "" {
		p := net.ParseIP(strings.TrimSpace(ip))
		if p == nil || p.To4() == nil {
			return false, fmt.Errorf("ip %q — не IPv4-литерал (dns.hosts несёт IPv4: ndm-верб `ip host <fqdn> <ip4>`)", ip)
		}
		ip = p.To4().String() // канонизация IPv4-mapped IPv6 — ndm двоеточия не принимает
	}
	dnsNode := yamlx.EnsureMapping(root, "dns")
	hosts := yamlx.EnsureMapping(dnsNode, "hosts")
	for i := 0; i+1 < len(hosts.Content); i += 2 {
		k, v := hosts.Content[i], hosts.Content[i+1]
		if !strings.EqualFold(strings.TrimSpace(k.Value), host) {
			continue
		}
		if ip == "" {
			hosts.Content = append(hosts.Content[:i], hosts.Content[i+2:]...)
			if len(hosts.Content) == 0 {
				yamlx.RemoveField(dnsNode, "hosts") // опустевший мэп не оставляем
			}
			return true, nil
		}
		if v.Kind == yaml.ScalarNode && v.Value == ip {
			return false, nil // уже задекларировано — flash/комментарии не трогаем
		}
		v.Value = ip
		v.Tag = "!!str"
		return true, nil
	}
	if ip == "" {
		return false, nil // снимать нечего — честный no-op, не «записали»
	}
	hosts.Content = append(hosts.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: host, Tag: "!!str"},
		&yaml.Node{Kind: yaml.ScalarNode, Value: ip, Tag: "!!str"})
	return true, nil
}
