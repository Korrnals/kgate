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
	"os/exec"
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
// Счётчик (круг 12 C16 A3, CR-087): на КАЖДОМ носителе ровно 1 вызов
// client.HealthSnapshot( — deploy-гейт (сеам финального PV осей,
// SetOscAxesFn) в stages.go и reinstall-гейт (тот же конверт-контракт осей)
// в deployer.go. Прежняя сумма total==2 пропускала перекос 2+0 (сеам удвоен
// в одном носителе, во втором — пропал). Третий вызов = новый мутационный
// гейт —
// пин обязан потребовать ревизии, не молчаливый сдвиг.
// Носители: до волны F Phase 2 оба сеама жили в main.go; после F2 main.go —
// 54 строки, швы переехали в internal/deployer, и пин ходил красным, читая
// уже не тот файл (круг 11, бриф C15 п.11): имя и скан переведены на
// ФАКТИЧЕСКИЙ носитель (ре-пин C16). Анти-регресс на возврат сеамов в main.go (круг 12
// C16 A3 — sub-check'и восстановлены, при переносе носителя их сняли без
// test-change маркера): в main.go ноль ВСЕХ трёх surface-API — и верного
// шва client.HealthSnapshot(, и голых osc.ParseSnapshot(/client.
// HealthSnapshotRaw(: возврат «голого парса» в корневой мейн краснит, а не
// только «не тот шов». Финальный набор СТРОЖЕ базы f2a7559.
func TestDeployerSeam_HealthSnapshotEnvelopePin_C15(t *testing.T) {
	// C18 P3 (круг 14): носители ЭНУМЕРИРУЮТСЯ по ls-files-скоупу, а не
	// хардкод-списком: третий файл с client.HealthSnapshot( (новый
	// мутационный гейт) не может пройти мимо count==1-проверки — он красит
	// либо составом, либо своей единицей. Волна F F3 (ADR-0006): сеамы
	// переехали в модуль kgate/deployer — путь перечисления обновлён тем же
	// актом; ожидаемый состав зафиксирован явно, расширение — осознанный
	// ре-пин пина.
	var list []string
	scoped := filepath.Join("..", "..")
	pat := "deployer/internal/deployer/*.go"
	tracked, terr := exec.Command("git", "-C", scoped, "ls-files", "-z", pat).Output()
	others, oerr := exec.Command("git", "-C", scoped, "ls-files", "--others", "--exclude-standard", "-z", pat).Output()
	switch {
	case terr == nil && oerr == nil:
		for _, out := range [][]byte{tracked, others} {
			for _, f := range strings.Split(string(out), "\x00") {
				if f != "" {
					list = append(list, f)
				}
			}
		}
	case terr != nil && oerr != nil:
		// F3b (волна F; сила фолбэка поправлена R16 A2/A3): кластерный pretag
		// — распаковка `git archive` без .git, где прежний fail-loud красил пин
		// exit 128. R16 A2: прежний filepath.Glob был ПЛОСКИМ и молчал на
		// вложенном носителе скоупа (git-pathspec `*` матчит `/`, Glob — нет;
		// вложенный пакет компилируется и был бы замечен в git-режиме). Теперь
		// фолбэк = WalkDir того же фикс-каталога носителей на всю глубину:
		// множество совпадает с git-скоупом (проверка R16: comm ls-files↔find
		// по *.go в скоупе пуст). Фолбэк анонсирован громко (t.Logf, не t.Skip),
		// ассерты ниже не тронуты: пустой/чужой состав по-прежнему краснит
		// (known-состав + анти-вакуум len(carriers)!=2). В git-окружении путь
		// прежний; эквивалентность фолбэка гарантирована для чистого
		// archive-дерева (ignored-носитель глубже скоупа — лишним материалом,
		// его красит known-состав, а не молчит).
		t.Logf("git ls-files нечитаем (tracked=%v; others=%v) — вне git-checkout (F3b): перечисление носителей файловым WalkDir фикс-каталога deployer/internal/deployer (R16 A2: не плоский glob)", terr, oerr)
		dir := filepath.Join(scoped, "deployer", "internal", "deployer")
		if werr := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			rel, rerr := filepath.Rel(scoped, p)
			if rerr != nil {
				return rerr
			}
			list = append(list, filepath.ToSlash(rel))
			return nil
		}); werr != nil {
			t.Fatalf("WalkDir фикс-каталога носителей (вне git) не удался: %v — сбой чтения дерева, а не пустой/чужой состав", werr)
		}
	default:
		// A3/R16: частичный сбой git — отдельный текст, не «скоуп пуст» и не
		// анонс F3b: archive-окружении нечитаемы ОБА вызова.
		t.Fatalf("частичный сбой git ls-files (tracked err=%v; --others err=%v): это НЕ окружение git-archive (там нечитаемы оба вызова) — почини git-окружение; молча заменять его файловым обходом нельзя", terr, oerr)
	}
	seen := map[string]bool{}
	carriers := []string{}
	for _, rel := range list {
		if seen[rel] {
			continue
		}
		seen[rel] = true
		c := filepath.Join("..", "..", filepath.FromSlash(rel))
		b, err := os.ReadFile(c)
		if err != nil {
			t.Fatalf("%s не читается: %v", c, err)
		}
		s := string(b)
		if n0 := strings.Count(s, "client.HealthSnapshot("); n0 == 0 {
			continue // файл не носитель сеама
		}
		carriers = append(carriers, filepath.ToSlash(rel))
		if n := strings.Count(s, "client.HealthSnapshot("); n != 1 {
			t.Fatalf("вызовов client.HealthSnapshot( в %s = %d, want ровно 1 (один мутационный гейт на носитель; больше — новый гейт, ревизия пина обязательна, меньше — сеам пропал)", c, n)
		}
		if n := strings.Count(s, "osc.ParseSnapshot("); n != 0 {
			t.Fatalf("osc.ParseSnapshot( в %s = %d — голый парс на конверте терял оси молча (ловушка v1.19.5); используй client.HealthSnapshot", c, n)
		}
		if n := strings.Count(s, "client.HealthSnapshotRaw("); n != 0 {
			t.Fatalf("client.HealthSnapshotRaw( в %s = %d — сырые байты в сеаме оставляют разбор конверта вызывающему (та же ловушка); используй client.HealthSnapshot", c, n)
		}
	}
	// Состав носителем фиксирован явно (C18 P3): ровно два известных файла;
	// третий носитель или исчезнувший сеам — красный с направлением ревизии.
	known := map[string]bool{"deployer/internal/deployer/stages.go": true, "deployer/internal/deployer/deployer.go": true} // волна F F3: модуль kgate/deployer
	if len(carriers) != len(known) {
		t.Fatalf("носителей client.HealthSnapshot( в internal/deployer = %v, want ровно [deployer.go stages.go] — новый мутационный гейт/исчезнувший сеам, ревизия пина обязательна (C18 P3)", carriers)
	}
	for _, c := range carriers {
		if !known[c] {
			t.Fatalf("неожиданный носитель сеама %s — вне зафиксированного состава [deployer.go stages.go] (C18 P3)", c)
		}
	}
	m, err := os.ReadFile(filepath.Join("..", "..", "main.go"))
	if err != nil {
		t.Fatalf("main.go не читается: %v", err)
	}
	sm := string(m)
	if n := strings.Count(sm, "client.HealthSnapshot("); n != 0 {
		t.Fatalf("client.HealthSnapshot( в main.go = %d — после F2 сеамы живут в internal/deployer; возврат шва в корневой мейн требует ревизии пина и носителя осознанно", n)
	}
	if n := strings.Count(sm, "osc.ParseSnapshot("); n != 0 {
		t.Fatalf("osc.ParseSnapshot( в main.go = %d — голый парс на конверте терял оси молча (ловушка v1.19.5); сеам после F2 — в internal/deployer через client.HealthSnapshot", n)
	}
	if n := strings.Count(sm, "client.HealthSnapshotRaw("); n != 0 {
		t.Fatalf("client.HealthSnapshotRaw( в main.go = %d — сырые байты оставляют разбор конверта вызывающему (та же ловушка); используй client.HealthSnapshot", n)
	}
}
