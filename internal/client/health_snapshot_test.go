package client

// HealthSnapshot через настоящий mTLS-раунд (httptest): сервер в форме
// HealthSnapshotResponse (daemon контракт osc_state_test.go) → оси непустые.
// Голый ParseSnapshot на конверте — ловушка «оси пустые» (v1.19.5):
// schema-чек проходил по верхнему полю, оси терялись молча в zero-value.

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"kgate/internal/certs"
	"kgate/internal/model"
	"kgate/internal/osc"
)

// oscTLSServer — mTLS-httptest в дисциплине демона (client cert обязателен,
// CA из certs.Ensure: IP-SAN 127.0.0.1 гарантирован); handler — на усмотрение
// теста (конверт / HTTP 500 / ...). Возвращает конфиг, готовый к HealthSnapshot.
func oscTLSServer(t *testing.T, handler http.HandlerFunc) *model.Config {
	t.Helper()
	dir := t.TempDir()
	if _, err := certs.Ensure(dir, "127.0.0.1"); err != nil {
		t.Fatalf("тестовые серты: %v", err)
	}
	srvCert, err := tls.LoadX509KeyPair(dir+"/server.crt", dir+"/server.key")
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(dir + "/ca.crt")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("тестовый CA не импортирован в pool")
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert, // демон-дисциплина: клиент обязан предъявить серт
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	var portNum int
	if _, err := fmt.Sscanf(port, "%d", &portNum); err != nil {
		t.Fatal(err)
	}
	c := &model.Config{Host: "127.0.0.1"}
	c.API.Port = portNum
	c.API.CA = dir + "/ca.crt"
	c.API.Cert = dir + "/client.crt"
	c.API.Key = dir + "/client.key"
	return c
}

// envelopeHandler — ответ конвертом в форме демона (osc_state_test контракт).
func envelopeHandler(inner []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/health-snapshot" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprintf(w, `{"schema":%q,"snapshot":%s}`, osc.SnapshotSchema, inner)
	}
}

func TestHealthSnapshot_EnvelopeAxesPopulated(t *testing.T) {
	want := osc.Snapshot{
		Schema:  osc.SnapshotSchema,
		Cmd:     "api",
		TakenAt: "2026-12-27T10:00:00Z",
		Proxy0:  osc.Axis{OK: true, Detail: "state: up"},
		NDM:     osc.Axis{OK: true, Detail: "ndm ok"},
	}
	inner, err := osc.MarshalSnapshot(want)
	if err != nil {
		t.Fatal(err)
	}
	c := oscTLSServer(t, envelopeHandler(inner))

	got, err := HealthSnapshot(c)
	if err != nil {
		t.Fatalf("HealthSnapshot через mTLS-конверт: %v", err)
	}
	if got.TakenAt != want.TakenAt || got.Cmd != want.Cmd {
		t.Fatalf("taken_at/cmd = %q/%q", got.TakenAt, got.Cmd)
	}
	if !got.Proxy0.OK || got.Proxy0.Detail != "state: up" || !got.NDM.OK {
		t.Fatalf("оси пустые/неполные (ловушка «оси пустые» воспроизвелась бы здесь): %+v", got)
	}
	if osc.SnapshotLooksEmpty(got) {
		t.Fatal("guard не должен флагить населённый снапшот")
	}
}

// A4 (re-review): ветка code>=400 — err несёт и код, и тело ответа
// (client.go HealthSnapshot; без теста ветка жила с релиза envelope-фикса).
func TestHealthSnapshot_HTTP500FailLoud(t *testing.T) {
	c := oscTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "snapshot health crashed", http.StatusInternalServerError)
	})
	_, err := HealthSnapshot(c)
	if err == nil {
		t.Fatal("HTTP 500 обязан быть fail-loud")
	}
	for _, want := range []string{"HTTP 500", "snapshot health crashed"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("err обязан нести %q: %v", want, err)
		}
	}
}
