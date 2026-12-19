package model

// bootstrap_dns_test — валидация subscription.bootstrap_dns (слайс
// subscribe-bootstrap 19.12): только голые IP-литералы — это bootstrap-пины
// hostname-узлов подписки, а не общий резолвер роутера. Пусто/нет секции =
// легаси (ошибкой не является).

import "testing"

func TestValidateBootstrapDNS(t *testing.T) {
	// валидные: IPv4 и IPv6 литералы
	c := &Config{}
	c.Subscription.BootstrapDNS = []string{"9.9.9.9", "2001:db8::1"}
	if err := c.Validate(); err != nil {
		t.Fatalf("валидные IP отклонены: %v", err)
	}

	// легаси: секция отсутствует — ошибка не поднимается
	if err := (&Config{}).Validate(); err != nil {
		t.Fatalf("пустой bootstrap_dns не должен валидацию валить: %v", err)
	}

	// невалидные: hostname (рекурсия в мёртвый DNS), host:port, мусор
	bad := []string{"dns.example.net", "1.1.1.1:53", "не ip", "", " 9.9.9.9x"}
	for _, b := range bad {
		c := &Config{}
		c.Subscription.BootstrapDNS = []string{b}
		err := c.Validate()
		if err == nil {
			t.Fatalf("элемент %q обязан отклоняться валидацией", b)
		}
	}
}
