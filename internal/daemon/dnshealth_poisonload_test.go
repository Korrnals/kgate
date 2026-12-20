package daemon

// dnshealth_poisonload_test — регресс-пины гвáрда state-load (hotfix4,
// полевой вердикт MAIN 21.12: ndm-чистка убила dial-флуд, но x509-шторм
// возобновился со второго источника — health-монитор нёс kgate-up-0 (яд) из
// pre-sanitize СТЕЙТ-файлов демона; стейт пережил санитизацию конфига).
//
// Контракт: апстрим с poison-подписью (registry policy.PoisonUpstreams —
// единый источник правды с санитайзером) НЕ попадает в рабочий набор
// монитора (не пробуется, резолва через него нет, ndm-вербов нет), громкая
// строка на каждый отказ; чистый стейт — no-op без громких строк (кри-волф);
// все-ядо декларация — громкая честная деградация (роутер/движок не тронуты).
//
// УРОВЕНЬ ПИНА «НУЛЬ DIAL'ОВ»: демон-сеам dial'а — m.probeFn (прод-реализация
// probeUpstream → internal/dnsprobe → реальные сокеты; в dnsprobe dialer-шва
// нет). Пин = подсчёт вызовов probeFn per-ID: poison-апстрим не получает ни
// одного вызова — «монитор не включил апстрим в пробу»; реальные dial'ы
// исключены самим устройством сеама (без probeFn-вызова сокета не открываются).

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"kgate/internal/model"
)

// guardSource — файл-источник стейта в фикстурах (форма громкой строки).
const guardSource = "/opt/etc/kgate/kgate.yaml"

// guardCfg — конфиг с декларацией и файлом-источником (поле Config.SourcePath).
func guardCfg(ups []model.DNSUpstream) *model.Config {
	return &model.Config{Host: testBridgeHost, SourcePath: guardSource, DNS: model.DNS{Upstreams: ups}}
}

// captureLogs — коллектор строк лога (формат поверхности демона). Геттер
// замыканием: возврат самого слайса дал бы копию заголовка ДО аппендов
// (классическая ловушка nil-слайса — аппенды видит только замыкание).
func captureLogs() (func() []string, func(string)) {
	var logs []string
	return func() []string { return logs }, func(s string) { logs = append(logs, s) }
}

// loudLine — каноническая форма громкой строки отказа (пин формата аддендума
// hotfix4: `kgate: poison upstream %q отклонён из стейта (маркер %q) —
// источник: <файл>`).
func loudLine(id, marker, source string) string {
	return fmt.Sprintf("kgate: poison upstream %q отклонён из стейта (маркер %q) — источник: %s", id, marker, source)
}

// Регресс-пин MAIN 21.12: декларация с ядом (SNI-форма и голая форма
// 77.88.8.8:853) + чистые апстримы → яд вычеркнут из рабочего набора,
// громкие строки с именем маркера и файлом-источником, чистые пробуются
// (ноль вызовов probeFn на poison — уровень пина в шапке файла).
func TestDNSStateLoad_GuardRejectsPoison(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "77.88.8.8", Proto: model.DNSProtoDOT, SNI: "dns.yandex.ru", SPKI: testSPKIPin(), Priority: 3}, // поле: kgate-up-0, SNI-форма
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, SNI: "cloudflare-dns.com", SPKI: testSPKIPin(), Priority: 2},
		{Server: "77.88.8.8", Proto: model.DNSProtoDOT, SPKI: testSPKIPin(), Priority: 1}, // голая форма (EffPort-дефолт 853, маркер 3)
		{Server: "8.8.8.8", Proto: model.DNSProtoUDP},
	}
	getLogs, logger := captureLogs()
	m := newDNSHealthMonitor(guardCfg(ups), func(string) string { return "" }, logger)

	// рабочий набор без яда, чистые — в порядке декларации
	var ids []string
	for _, up := range m.ups {
		ids = append(ids, up.ID())
	}
	if len(ids) != 2 || ids[0] != "dot:1.1.1.1:853" || ids[1] != "udp:8.8.8.8" {
		t.Fatalf("рабочий набор после гварда = %v, want [dot:1.1.1.1:853 udp:8.8.8.8]", ids)
	}

	// громкие строки: обе формы, маркеры named, файл-источник назван
	want := []string{
		loudLine("dot:77.88.8.8:853", "yandex-sni-dns.yandex.ru", guardSource),
		loudLine("dot:77.88.8.8:853", "yandex-dot-853-bare-ip", guardSource),
	}
	for _, w := range want {
		found := false
		for _, l := range getLogs() {
			if l == w {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("нет громкой строки %q в логе: %v", w, getLogs())
		}
	}
	if len(getLogs()) != len(want) {
		t.Fatalf("кри-волф-гигиена: громких строк %d, want %d: %v", len(getLogs()), len(want), getLogs())
	}

	// ноль dial'ов к poison: probeFn (демон-сеам dial) не зовётся для
	// вычеркнутых; чистые пробуются
	probes := map[string]int{}
	m.probeFn = func(up model.DNSUpstream, _ time.Duration) (time.Duration, error) {
		probes[up.ID()]++
		return 5 * time.Millisecond, nil
	}
	m.ndnFn = func(time.Duration) (time.Duration, error) { return 1 * time.Millisecond, nil }
	m.round()
	if probes["dot:77.88.8.8:853"] != 0 {
		t.Fatalf("poison-апстрим пробовался %d раз — гвард state-load протек", probes["dot:77.88.8.8:853"])
	}
	if probes["dot:1.1.1.1:853"] == 0 || probes["udp:8.8.8.8"] == 0 {
		t.Fatalf("чистые апстримы не пробуются: %v", probes)
	}
}

// Кри-волф: чистый стейт — гвард no-op (рабочий набор = декларация,
// ноль громких строк при загрузке).
func TestDNSStateLoad_CleanStateSilent(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "77.88.8.8", Proto: model.DNSProtoUDP}, // udp:53 чист по реестру
		{Server: "1.1.1.1", Proto: model.DNSProtoDOT, SNI: "cloudflare-dns.com", SPKI: testSPKIPin()},
		{Server: "https://9.9.9.9/dns-query", Proto: model.DNSProtoDOH, SNI: "dns.quad9.net"},
	}
	getLogs, logger := captureLogs()
	m := newDNSHealthMonitor(guardCfg(ups), func(string) string { return "" }, logger)
	if len(getLogs()) != 0 {
		t.Fatalf("чистый стейт зашумел при загрузке: %v", getLogs())
	}
	if len(m.ups) != len(ups) {
		t.Fatalf("гвард перекроил чистую декларацию: %d != %d", len(m.ups), len(ups))
	}
	for i, up := range m.ups {
		if up.ID() != ups[i].ID() {
			t.Fatalf("порядок декларации нарушен: [%d] %s != %s", i, up.ID(), ups[i].ID())
		}
	}
}

// Все-ядо декларация: громкая честная деградация — per-апстримные отказы +
// агрегатная строка, рабочий набор пуст, проб нет, ndm-вербов нет
// (роутер/движок не тронуты), remediation отрабатывает штатный all-dead
// CRITICAL (fail-current), status честен.
func TestDNSStateLoad_AllPoisonFailLoud(t *testing.T) {
	ups := []model.DNSUpstream{
		{Server: "77.88.8.8", Proto: model.DNSProtoDOT, SNI: "dns.yandex.ru", SPKI: testSPKIPin()},
		{Server: "77.88.8.8", Proto: model.DNSProtoDOT, SPKI: testSPKIPin(), Priority: 1},
	}
	getLogs, logger := captureLogs()
	ndm := newHealthNDM("")
	m := newDNSHealthMonitor(guardCfg(ups), func(cmd string) string {
		if strings.Contains(cmd, "show running-config") {
			return ndm.show()
		}
		return ndm.verb(cmd)
	}, logger)
	if m.ups != nil {
		t.Fatalf("все-ядо: рабочий набор = %+v, want nil", m.ups)
	}
	if len(getLogs()) != 3 { // 2 отказа + агрегат
		t.Fatalf("все-ядо: строк %d, want 3 (2 отказа + агрегат): %v", len(getLogs()), getLogs())
	}
	agg := getLogs()[2]
	if !strings.Contains(agg, "все 2 апстримов стейта ядовиты") || !strings.Contains(agg, "деградирует") || !strings.Contains(agg, guardSource) {
		t.Fatalf("агрегатная строка деградации не на месте: %q", agg)
	}

	probes := 0
	m.probeFn = func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		probes++
		return 0, fmt.Errorf("dial must not happen")
	}
	m.ndnFn = func(time.Duration) (time.Duration, error) { return 1 * time.Millisecond, nil }
	m.round()
	if probes != 0 {
		t.Fatalf("все-ядо: выполнено %d проб — пробовать нечего", probes)
	}
	if len(ndm.verbs) != 0 {
		t.Fatalf("все-ядо: ndm-вербы исполнялись (%v) — роутер не должен трогаться", ndm.verbs)
	}
	// честная деградация remediation (штатный all-dead CRITICAL)
	foundCritical := false
	for _, l := range getLogs() {
		if strings.Contains(l, "CRITICAL: все декларативные апстримы нездоровы") {
			foundCritical = true
		}
	}
	if !foundCritical {
		t.Fatalf("нет all-dead CRITICAL в логе: %v", getLogs())
	}
	if st := m.statusString(); st != "unmanaged" {
		t.Fatalf("все-ядо: status = %q, want unmanaged (проб нет)", st)
	}
}

// Ярлык источника для программно собранного конфига (SourcePath пуст):
// строка честно называет «конфиг», не пустоту.
func TestDNSStateLoad_EmptySourceLabeled(t *testing.T) {
	getLogs, logger := captureLogs()
	cfg := &model.Config{DNS: model.DNS{Upstreams: []model.DNSUpstream{
		{Server: "77.88.8.8", Proto: model.DNSProtoDOT, SNI: "dns.yandex.ru"},
	}}}
	newDNSHealthMonitor(cfg, func(string) string { return "" }, logger)
	// одиночный poison = все-ядо: отказ + агрегат (2 строки), ярлык в первой
	if len(getLogs()) != 2 || !strings.HasSuffix(getLogs()[0], "— источник: конфиг") {
		t.Fatalf("ярлык пустого источника не на месте: %v", getLogs())
	}
}

// Детур-фид генератора: poison, вычеркнутый при state-load, в dns-блок
// движка не попадает (второй источник шторма); чистая декларация едет как
// прежде (контракт «детур кормится декларацией», пробы не важны).
func TestHealthyDNSUpstreams_DetourFeedPoisonFiltered(t *testing.T) {
	ups := append(detourUps(), model.DNSUpstream{
		Server: "77.88.8.8", Proto: model.DNSProtoDOT, SNI: "dns.yandex.ru",
		Detour: model.DNSDetourTunnel, Priority: 5, // поле: kgate-up-0, detour-форма
	})
	cfg := &model.Config{DNS: model.DNS{Upstreams: ups}}
	d := &Daemon{cfg: cfg}
	d.dnsH = newTestMonitor(t, ups, newHealthNDM(""), func(model.DNSUpstream, time.Duration) (time.Duration, error) {
		return 0, fmt.Errorf("down") // даже все мертвы — блок рождается (детур)
	})
	got := d.healthyDNSUpstreams()
	if len(got) != 2 {
		t.Fatalf("детур-фид = %d апстримов, want 2 (без poison): %+v", len(got), got)
	}
	for _, up := range got {
		if up.Server == "77.88.8.8" {
			t.Fatalf("poison просочился в детур-фид: %+v", up)
		}
	}
	if got[0].Server != "1.1.1.1" {
		t.Fatalf("детур-фид: порядок приоритета нарушен, got[0] = %+v", got[0])
	}
}
