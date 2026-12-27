package client

// p3fix_v1196_test — P3-пачка аудита контрактов 1.19.6 (карточка a9903148):
// (а) не-JSON при живом ответе ≠ «старый демон» — громкий rc≠0, легаси-ветка
// (валидный JSON без osc) сохранена; (в) apiRaw сообщает об обрыве тела,
// а не возвращает урезанное как успех. exitip TrimSpace — in-process теста
// нет: путь FetchExitIP упирается в проверку TLS-серта настоящего
// api.ipify.org (фальшивый CA не внедрить без подмены доверия) — фикс
// тривиален и покрыт сборкой/смоуком пакета.

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// TestToggle_GarbageLoudOne — toggle с мусорным телом: rc=1, FAIL на stdout
// (раньше мусор трактовался как «старый демон» → pretty + rc=0).
func TestToggle_GarbageLoudOne(t *testing.T) {
	c := oscTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/toggle" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, "<html>proxy error</html>")
	}))
	if rc := Toggle(c, "on"); rc != 1 {
		t.Fatalf("мусорный ответ toggle: rc = %d, want 1", rc)
	}
}

// TestToggle_LegacyJSONStillZero — честный старый демон (валидный JSON без
// osc-полей) сохраняет легаси-ветку: pretty-вывод и rc=0.
func TestToggle_LegacyJSONStillZero(t *testing.T) {
	c := oscTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/toggle" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprint(w, `{"ndmc":"ok","proxy0":"up"}`)
	}))
	if rc := Toggle(c, "on"); rc != 0 {
		t.Fatalf("легаси-JSON без osc: rc = %d, want 0 (ветка старого демона сохранена)", rc)
	}
}

// TestOscExitCode_GarbageLoudOne — мусор для policy-верб: rc=1 (старый пин
// «мусор → 0» снят карточкой a9903148).
func TestOscExitCode_GarbageLoudOne(t *testing.T) {
	if rc := oscExitCode([]byte("не-JSON мусор")); rc != 1 {
		t.Fatalf("не-JSON: rc = %d, want 1 (мусор не легаси-демон)", rc)
	}
}

// TestApiRaw_TruncatedBodyIsError — демон оборвал тело посреди ответа:
// apiRaw обязан вернуть ошибку (и code), а не урезанное тело как успех.
func TestApiRaw_TruncatedBodyIsError(t *testing.T) {
	c := oscTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "200")
		fmt.Fprint(w, `{"partial":`)  // заявлено 200 байт, отдано 11 — обрыв
		w.(http.Flusher).Flush()      // заголовки + хвост уходят клиенту ДО паники
		panic(http.ErrAbortHandler)   // рвём соединение без лога (семантика http.Server)
	}))
	_, _, err := apiRaw(c, "GET", "/api/v1/whatever", nil, 0)
	if err == nil {
		t.Fatal("обрыв тела обязан вернуться ошибкой (read-ошибка io.ReadAll), получено «успех»")
	}
	if !strings.Contains(err.Error(), "тело ответа не дочитано") {
		t.Fatalf("ошибка потеряла контекст обрыва тела: %v", err)
	}
}
