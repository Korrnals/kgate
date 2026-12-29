package deploy

// Тесты ssh-пробы роутерного ca.crt для guard'а kgate certs (К3): маркерная
// форма (паттерн rideThroughFetchStateScript), транспорт/неопознанный вывод
// = «роутер не отвечает осмысленно» (fail-closed — PreFlight отвергнет
// генерацию вслепую).

import (
	"errors"
	"testing"
)

func TestProbeRouterCA_Present(t *testing.T) {
	tr := &fakeTransport{respond: func(string) (string, error) {
		return "KGATE_CA=present\n", nil
	}}
	r := ndmTestRunner(t, tr)
	present, reachable := r.ProbeRouterCA()
	if !present || !reachable {
		t.Fatalf("present=%v reachable=%v, want true/true", present, reachable)
	}
	if !ranScriptContaining(tr, "/opt/etc/kgate/ca.crt") {
		t.Fatal("проба не проверяет существование роутерного ca.crt")
	}
}

func TestProbeRouterCA_Absent(t *testing.T) {
	tr := &fakeTransport{respond: func(string) (string, error) {
		return "KGATE_CA=absent\n", nil
	}}
	r := ndmTestRunner(t, tr)
	present, reachable := r.ProbeRouterCA()
	if present || !reachable {
		t.Fatalf("present=%v reachable=%v, want false/true", present, reachable)
	}
}

// Транспорт упал / неопознанный вывод — роутер «не отвечает осмысленно»:
// reachable=false (PreFlight даст RefuseNoRouter, генерация вслепую не
// стартует).
func TestProbeRouterCA_TransportDownAndGarbage(t *testing.T) {
	tr := &fakeTransport{respond: func(string) (string, error) {
		return "", errors.New("ssh: connection refused")
	}}
	r := ndmTestRunner(t, tr)
	if present, reachable := r.ProbeRouterCA(); present || reachable {
		t.Fatalf("транспорт упал: present=%v reachable=%v, want false/false", present, reachable)
	}

	tr2 := &fakeTransport{respond: func(string) (string, error) {
		return "bash: line 1: kgate: command not found\n", nil
	}}
	r2 := ndmTestRunner(t, tr2)
	if present, reachable := r2.ProbeRouterCA(); present || reachable {
		t.Fatalf("мусорный вывод: present=%v reachable=%v, want false/false", present, reachable)
	}
}
