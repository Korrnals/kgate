package osc

// Конверт /api/v1/health-snapshot (полевой фикс v1.19.5 «оси пустые»):
// демон отдаёт {schema, snapshot} (контракт osc_state_test.go), а голый
// ParseSnapshot на конверте проходил schema-чек по ВЕРХНЕМУ полю и молча
// терял оси → zero-value → EnsureDetail лепил ложный маркер OSC-2
// («вероятен ndmc-таймаут»). Классификация триажа (а): клиент терял
// причины при валидном ответе демона.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// goldenEnvelope — конверт в форме HealthSnapshotResponse (daemon.go:
// json.NewEncoder(w).Encode(HealthSnapshotResponse{Schema, Snapshot})).
func goldenEnvelope() []byte {
	inner, err := MarshalSnapshot(Snapshot{
		Schema:   SnapshotSchema,
		Cmd:      "api",
		TakenAt:  "2026-12-27T10:00:00Z",
		Proxy0:   Axis{OK: true, Detail: "state: up"},
		NDM:      Axis{OK: true, Detail: "ndm ok"},
		DNSIn:    Axis{OK: true, Detail: "dns healthy"},
		NdnProxy: Axis{OK: true, Detail: "canary answering"},
		Bindings: map[string]string{"aa:bb:cc:dd:ee:01": "VPN"},
	})
	if err != nil {
		panic(err)
	}
	return []byte(fmt.Sprintf(`{"schema":%q,"snapshot":%s}`, SnapshotSchema, inner))
}

// Исполнимая проба триажа и её же regression-pin: ParseSnapshot на КОНВЕРТЕ
// «успешен» (schema-чек по верхнему полю) и возвращает zero-value оси.
func TestParseSnapshot_EnvelopeGivesEmptyAxes(t *testing.T) {
	snap, err := ParseSnapshot(goldenEnvelope())
	if err != nil {
		t.Fatalf("ловушка: ParseSnapshot на конверте обязан «успешно» вернуть пустоту: %v", err)
	}
	if snap.TakenAt != "" || snap.Proxy0.OK || snap.NDM.OK || snap.DNSIn.OK || snap.NdnProxy.OK || len(snap.Bindings) != 0 {
		t.Fatalf("ожидаю zero-value оси (ловушка документирована): %+v", snap)
	}
	if !SnapshotLooksEmpty(snap) {
		t.Fatal("SnapshotLooksEmpty обязан опознать пустоту конвертного парса (guard oscGateAxes/captureOscPreAxes)")
	}
}

// ParseSnapshotEnvelope: golden-конверт в форме демона → оси населены.
func TestParseSnapshotEnvelope_Golden(t *testing.T) {
	snap, err := ParseSnapshotEnvelope(goldenEnvelope())
	if err != nil {
		t.Fatalf("golden-конверт обязан разбираться: %v", err)
	}
	if snap.TakenAt != "2026-12-27T10:00:00Z" || snap.Cmd != "api" {
		t.Fatalf("taken_at/cmd = %q/%q", snap.TakenAt, snap.Cmd)
	}
	for name, ax := range map[string]Axis{"proxy0": snap.Proxy0, "ndm": snap.NDM, "dns_in": snap.DNSIn, "ndnproxy": snap.NdnProxy} {
		if !ax.OK || strings.TrimSpace(ax.Detail) == "" {
			t.Fatalf("ось %s пустая в распарсенном снапшоте: %+v", name, ax)
		}
	}
	if snap.Bindings["aa:bb:cc:dd:ee:01"] != "VPN" {
		t.Fatalf("биндинги конверта потеряны: %+v", snap.Bindings)
	}
}

// Конверт БЕЗ ключа snapshot (и прочие нарушения формы) — fail-loud, не
// молча: тихий пропуск оставлял бы zero-value оси с nil-ошибкой.
func TestParseSnapshotEnvelope_MissingSnapshotFailLoud(t *testing.T) {
	cases := map[string][]byte{
		"нет ключа snapshot": []byte(fmt.Sprintf(`{"schema":%q}`, SnapshotSchema)),
		"snapshot null":      []byte(fmt.Sprintf(`{"schema":%q,"snapshot":null}`, SnapshotSchema)),
		"чужая schema":       []byte(`{"schema":"other/1","snapshot":{"schema":"other/1"}}`),
		"не json":            []byte("не json"),
		"голый артефакт":     []byte(fmt.Sprintf(`{"schema":%q,"cmd":"api"}`, SnapshotSchema)),
		"snapshot скаляр":    []byte(fmt.Sprintf(`{"schema":%q,"snapshot":5}`, SnapshotSchema)),
	}
	for name, b := range cases {
		if _, err := ParseSnapshotEnvelope(b); err == nil {
			t.Fatalf("%s: обязан быть fail-loud", name)
		}
	}
}

// Свёртка эвристики в парсер (re-review A1): валидная schema + тело snapshot
// без taken_at и без единой причины = fail-loud «тело пустое/битое» —
// легальной пустоты нет (daemon.go ставит taken_at безусловно). Контраст:
// то же тело С taken_at разбирается штатно.
func TestParseSnapshotEnvelope_EmptyBodyFailLoud(t *testing.T) {
	inner, err := MarshalSnapshot(Snapshot{Schema: SnapshotSchema, Cmd: "api"})
	if err != nil {
		t.Fatal(err)
	}
	emptyBody := []byte(fmt.Sprintf(`{"schema":%q,"snapshot":%s}`, SnapshotSchema, inner))
	snap, perr := ParseSnapshot(emptyBody)
	if perr != nil || !SnapshotLooksEmpty(snap) {
		t.Fatalf("проба: тело без taken_at/причин «валидно» для ParseSnapshot (класс ловушки): %+v / %v", snap, perr)
	}
	if _, err := ParseSnapshotEnvelope(emptyBody); err == nil {
		t.Fatal("конверт с пустым телом snapshot обязан быть fail-loud (свёртка A1)")
	}
	withTaken := []byte(fmt.Sprintf(`{"schema":%q,"snapshot":%s}`, SnapshotSchema,
		mustMarshal(t, Snapshot{Schema: SnapshotSchema, Cmd: "api", TakenAt: "2026-12-27T10:00:00Z"})))
	if _, err := ParseSnapshotEnvelope(withTaken); err != nil {
		t.Fatalf("то же тело с taken_at обязано разбираться: %v", err)
	}
}

func mustMarshal(t *testing.T, s Snapshot) []byte {
	t.Helper()
	b, err := MarshalSnapshot(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// SnapshotLooksEmpty: реальный снапшот демона (taken_at + населённые оси)
// пустотой НЕ считается — guard (defense-in-depth, osc_deploy) и парсер
// ловят только нарушенный контракт.
func TestSnapshotLooksEmpty_RealSnapshotNotFlagged(t *testing.T) {
	alive := Snapshot{Schema: SnapshotSchema, TakenAt: "2026-12-27T10:00:00Z", NDM: Axis{OK: true}}
	if SnapshotLooksEmpty(alive) {
		t.Fatal("снапшот с taken_at не пуст (guard не должен срабатывать)")
	}
	redWithReason := Snapshot{NDM: Axis{OK: false, Detail: "breaker открыт"}}
	if SnapshotLooksEmpty(redWithReason) {
		t.Fatal("красная ось с причиной — не пустота (честный красный легален)")
	}
}

// TestDeployerSeam_HealthSnapshotEnvelopePin_C15 — source-scan-pin (паттерн
// TestAPIReboot_NdmcBypassPin): сеам осей обязан идти через
// client.HealthSnapshot (разбор конверта); прямой osc.ParseSnapshot /
// HealthSnapshotRaw в носителях сеама = ловушка «оси пустые» (v1.19.5).
// Счётчик зажат на ровно 2 (волна D wave-2): deploy-гейт (сеам финального
// PV осей, SetOscAxesFn) + reinstall-гейт (тот же конверт-контракт осей).
// Носители: до волны F Phase 2 оба сеама жили в main.go; после F2 main.go —
// 54 строки, швы переехали в internal/deployer (stages.go — deploy-гейт;
// deployer.go — reinstall-гейт), и пин ходил красным, читая уже не тот файл
// (круг 11, бриф C15 п.11): имя и скан переведены на ФАКТИЧЕСКИЙ носитель,
// семантика счётчика не изменена. Третий вызов = новый мутационный гейт —
// пин обязан потребовать ревизии, не молчаливый сдвиг. Анти-регресс на
// возврат сеамов в main.go: ноль вызовов envelope-API там же.
func TestDeployerSeam_HealthSnapshotEnvelopePin_C15(t *testing.T) {
	carriers := []string{
		filepath.Join("..", "deployer", "stages.go"),
		filepath.Join("..", "deployer", "deployer.go"),
	}
	total := 0
	for _, c := range carriers {
		b, err := os.ReadFile(c)
		if err != nil {
			t.Fatalf("%s не читается: %v", c, err)
		}
		s := string(b)
		total += strings.Count(s, "client.HealthSnapshot(")
		if n := strings.Count(s, "osc.ParseSnapshot("); n != 0 {
			t.Fatalf("osc.ParseSnapshot( в %s = %d — голый парс на конверте терял оси молча (ловушка v1.19.5); используй client.HealthSnapshot", c, n)
		}
		if n := strings.Count(s, "client.HealthSnapshotRaw("); n != 0 {
			t.Fatalf("client.HealthSnapshotRaw( в %s = %d — сырые байты в сеаме оставляют разбор конверта вызывающему (та же ловушка); используй client.HealthSnapshot", c, n)
		}
	}
	if total != 2 {
		t.Fatalf("вызовов client.HealthSnapshot( в носителях (internal/deployer) = %d, want ровно 2 (deploy-гейт stages.go + reinstall-гейт deployer.go, оба через разбор конверта); третий вызов — новый мутационный гейт, ревизия пина обязательна", total)
	}
	m, err := os.ReadFile(filepath.Join("..", "..", "main.go"))
	if err != nil {
		t.Fatalf("main.go не читается: %v", err)
	}
	if n := strings.Count(string(m), "client.HealthSnapshot("); n != 0 {
		t.Fatalf("client.HealthSnapshot( в main.go = %d — после волны F Phase 2 сеамы живут в internal/deployer; возврат шва в корневой мейн требует ревизии пина и носителя осознанно", n)
	}
}
