package deploy

// deploy_subfetch_test — FetchSubscriptionState (слайс subscribe-bootstrap
// 19.12): CLI apply достаёт пины hostname→IP из роутерного состояния
// (/opt/etc/kgate/subscribe-state.json) для hostname-узлов, которые
// ноутбучный DNS не резолвит. Паттерн — мок-ssh fakeTransport
// (deploy_ndm_test.go): маркер-протокол зеркалит FetchLiveSingBoxConfig,
// чтение обязано идти через pty (полевой дефект Entware sshd 19.12:
// non-pty run() интермиттентно пуст).

import (
	"strings"
	"testing"
)

const fetchStateMarkerBody = `{"url":"https://sub.srwx.app/sub/<SUBID>","nodes":["sub-a"],"resolved":{"cdn.example.net":"203.0.113.10"}}`

func TestFetchSubscriptionState_PresentThroughPty(t *testing.T) {
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "subscribe-state.json") {
			return "KGATE_SUB_STATE=present\n" + fetchStateMarkerBody + "\n", nil
		}
		return "", nil
	}}
	r := ndmTestRunner(t, tr)
	b, err := r.FetchSubscriptionState()
	if err != nil {
		t.Fatalf("present обязан читаться: %v", err)
	}
	if !strings.Contains(string(b), `"resolved":{"cdn.example.net":"203.0.113.10"}`) {
		t.Fatalf("тело состояния потеряно: %q", b)
	}
	if tr.ptyCalls < 1 {
		t.Fatal("чтение состояния обязано идти через pty (non-pty run() пустой на Entware — полевой дефект 19.12)")
	}
}

func TestFetchSubscriptionState_AbsentIsNilNil(t *testing.T) {
	tr := &fakeTransport{respond: func(script string) (string, error) {
		return "KGATE_SUB_STATE=absent\n", nil
	}}
	r := ndmTestRunner(t, tr)
	b, err := r.FetchSubscriptionState()
	if err != nil {
		t.Fatalf("absent = bootstrap (первый apply), не ошибка: %v", err)
	}
	if b != nil {
		t.Fatalf("absent обязан давать nil-тело: %q", b)
	}
}

func TestFetchSubscriptionState_FailLoudStates(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want string
	}{
		{"empty", "KGATE_SUB_STATE=empty\n", "ПУСТ"},
		{"readfail", "KGATE_SUB_STATE=present\nKGATE_SUB_STATE=readfail\n", "не читается"},
		{"no-marker", "мусор транспорта\r\n", "без маркера состояния"},
		{"unknown-marker", "KGATE_SUB_STATE=wtf\n", "неизвестный маркер"},
	}
	for _, c := range cases {
		tr := &fakeTransport{respond: func(string) (string, error) { return c.out, nil }}
		r := ndmTestRunner(t, tr)
		b, err := r.FetchSubscriptionState()
		if err == nil {
			t.Fatalf("%s: обязан быть fail-loud (молча потерять пины нельзя), получено %q", c.name, b)
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: текст ошибки без %q: %v", c.name, c.want, err)
		}
	}
}
