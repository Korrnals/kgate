package daemon

// configgen_drift_test — OSC-выравнивание v1.19.2 K4 (поле 24.12,
// single-control-plane): в живом config.json роутера завелося РУЧНОЕ
// dest-only правило (map ip_cidr Яндекс-подсетей → ru-exit БЕЗ
// source_ip_cidr, добавлено человеком при DNS-инциденте) и пережило
// рендер-цикл: старая чистка rebuildRouteRules снимала только правила с
// source_ip_cidr (свои артефакты + рукописные source-правила), dest-only
// форма проезжала в кандидат. Контракты нога за ногой:
//   - посторонние dest-only правила (ip_cidr/dest_ip без source_ip_cidr)
//     сносятся с ГРОМКОЙ строкой «config drift: снято постороннее правило…»;
//   - снос идемпотентен: re-render снивелированного вывода байт-в-байт и без
//     строк — громкость только на самом факте дрейфа;
//   - генератор dest-only форм не рендерит вовсе (guard-формы несут
//     source_ip_cidr 0.0.0.0/0, матрица source-only) — снос не задевает
//     свою продукцию;
//   - re-render ПОСЛЕ ручного правила применяем реальным check
//     (env-gate KGATE_SINGBOX_BIN): кандидат после чистки несёт guard
//     ip_cidr-формы (K6 — dest_ip не существует upstream, гейт P1 снят),
//     не содержит ни dest_ip, ни посторонних dest-only (K4) — check
//     обязан пропускать на ЛЮБОМ ядре.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fieldManualRules — посторонние правила живого конфига роутера 24.12:
// правило №3 (dest-only ip_cidr → ru-exit) и dest_ip-форма без source
// (вторая рукописная форма того же класса). source-артефакт guard'а прошлого
// guarded-рендера (source_ip_cidr+dest_ip) в этот набор НЕ входит: он
// снимается молча легаси-ногой чистки — отдельный ассерт в golden ниже.
func fieldManualRules() []map[string]any {
	return []map[string]any{
		{
			"ip_cidr":  []string{"77.88.0.0/18", "93.158.128.0/17", "5.255.255.0/24", "213.180.193.0/24"},
			"outbound": "ru-exit",
		},
		{
			"dest_ip":  []string{"10.54.1.0/30"},
			"outbound": "direct",
		},
	}
}

// skelWithManualRules — скелет с посторонними правилами в голове route.rules
// (ручная правка встаёт ВЫШЕ per-device правил — first match wins).
func skelWithManualRules(t *testing.T) []byte {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal(testSkeleton(t), &cfg); err != nil {
		t.Fatalf("скелет-фикстура не парсится: %v", err)
	}
	route, _ := cfg["route"].(map[string]any)
	rules, _ := route["rules"].([]any)
	var out []any
	for _, r := range fieldManualRules() {
		out = append(out, r)
	}
	out = append(out, rules...)
	// source-артефакты прошлого guarded-рендера: снимаются МОЛЧА (легаси-нога
	// чистки по source_ip_cidr — чистка своих, не дрейф). Две формы: dest_ip
	// (рендеры до K6 — поле ещё живёт на роутере до первого K6-рендера) и
	// ip_cidr (рендеры K6+)
	out = append(out, map[string]any{
		"source_ip_cidr": []string{guardAnySource},
		"dest_ip":        []string{"192.168.67.178/32"},
		"outbound":       uplinkDirectTag,
	})
	out = append(out, map[string]any{
		"source_ip_cidr": []string{guardAnySource},
		"ip_cidr":        []string{"192.168.67.178/32"},
		"outbound":       uplinkDirectTag,
	})
	route["rules"] = out
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

// K4 golden: ручной мусор снят, громкая строка называет правило (dest-список
// и цель), свои source-артефакты снимаются молча, матрица на месте.
func TestRebuildRouteRules_ForeignDestOnlyStrippedLoud(t *testing.T) {
	skel := skelWithManualRules(t)
	segs := []tunSegmentInput{baseSeg()}
	clean, err := buildTunSingBoxConfig(testSkeleton(t), segs, tunMTU)
	if err != nil {
		t.Fatalf("чистый рендер: %v", err)
	}
	var out []byte
	stderr := captureStderr(t, func() {
		out, err = buildTunSingBoxConfig(skel, segs, tunMTU)
	})
	if err != nil {
		t.Fatalf("рендер скелета с ручными правилами отказал: %v", err)
	}
	// правило №3 и dest_ip-форма НЕ доезжают до кандидата
	v := unmarshalGen(t, out)
	for i, r := range v.Route.Rules {
		if len(r.IPCIDR) > 0 || len(r.DestIP) > 0 {
			t.Fatalf("правило %d с dest-семантикой проехало в кандидат: %+v", i, r)
		}
	}
	// кандидат = чистый рендер (база без мусора + та же матрица)
	if !bytes.Equal(out, clean) {
		t.Errorf("кандидат после чистки НЕ равен рендеру чистого скелета (%d vs %d байт) — single-control-plane нарушен", len(out), len(clean))
	}
	// громкие строки: по одной на каждое постороннее правило, форма контракта
	// «что снесено + как задекларировать» (архком 25.12: рецепт возврата воли
	// в декларацию обязателен в самой строке)
	want1 := "config drift: снято постороннее правило (dest 77.88.0.0/18,93.158.128.0/17,5.255.255.0/24,213.180.193.0/24 → ru-exit) — конфиг теперь только из декларации; верни волю декларацией (kgate.yaml: tun.private_throws / dns.hosts / соотв. секция) и kgate deploy — ручные правки живого конфига не переживают рендер"
	want2 := "config drift: снято постороннее правило (dest 10.54.1.0/30 → direct) — конфиг теперь только из декларации; верни волю декларацией (kgate.yaml: tun.private_throws / dns.hosts / соотв. секция) и kgate deploy — ручные правки живого конфига не переживают рендер"
	if got := strings.Count(stderr, "config drift:"); got != 2 {
		t.Errorf("громких строк сноса: %d, хочу 2\nstderr:\n%s", got, stderr)
	}
	for _, want := range []string{want1, want2} {
		if !strings.Contains(stderr, want) {
			t.Errorf("в stderr нет строки %q\nstderr:\n%s", want, stderr)
		}
	}
	// source-артефакт прошлого рендера снят МОЛЧА (чистка своих — не дрейф)
	if strings.Contains(stderr, uplinkDirectTag) {
		t.Errorf("свой source-артефакт зашумлён как дрейф:\n%s", stderr)
	}
}

// Re-render после ручного правила: кандидат первого рендера как скелет
// второго — идемпотентно (байт-в-байт) и БЕЗ громких строк (дрейф снят один
// раз; строки не штормят каждый тик).
func TestRebuildRouteRules_DriftIdempotentReapply(t *testing.T) {
	skel := skelWithManualRules(t)
	segs := []tunSegmentInput{baseSeg()}
	var out1 []byte
	var err error
	stderr1 := captureStderr(t, func() {
		out1, err = buildTunSingBoxConfig(skel, segs, tunMTU)
	})
	if err != nil {
		t.Fatalf("первый рендер: %v", err)
	}
	if n := strings.Count(stderr1, "config drift:"); n != 2 {
		t.Fatalf("первый рендер: громких строк %d, хочу 2", n)
	}
	var out2 []byte
	stderr2 := captureStderr(t, func() {
		out2, err = buildTunSingBoxConfig(out1, segs, tunMTU)
	})
	if err != nil {
		t.Fatalf("повторный рендер: %v", err)
	}
	if !bytes.Equal(out1, out2) {
		t.Errorf("повторный рендер НЕ идемпотентен (%d vs %d байт)", len(out2), len(out1))
	}
	if s := strings.TrimSpace(stderr2); s != "" {
		t.Errorf("повторный рендер шумит в stderr — громкость обязана молчать на чистом скелете:\n%s", s)
	}
}

// Инвариант-основание чистки: генератор НЕ рендерит dest-only правила —
// dest-семантика всегда несёт source-маркер 0.0.0.0/0. K6 24.12: guard
// pin/throw ездят через ip_cidr (dest_ip не существует upstream и не
// эмитится вовсе), ip_cidr у генератора бывает ТОЛЬКО в этой связке;
// матрица source-only. Снять dest-only в базе поэтому безопасно: там
// только чужое.
func TestRebuildRouteRules_GeneratorNeverEmitsDestOnly(t *testing.T) {
	skel := skelWithServer(t, testSkeleton(t), "hy2-out", "192.168.67.178")
	segs := []tunSegmentInput{baseSeg()}
	guard := tunGuardInput{
		PrivateThrows: []string{"192.168.4.0/24", "10.1.10.0/24"},
		UplinkIface:   "eth3",
	}
	out, err := buildTunSingBoxConfigGuarded(skel, segs, nil, tunMTU, "", guard)
	if err != nil {
		t.Fatalf("генерация guarded: %v", err)
	}
	v := unmarshalGen(t, out)
	ipCidrForms, marked := 0, 0
	for i, r := range v.Route.Rules {
		if len(r.DestIP) > 0 {
			t.Errorf("правило %d несёт dest_ip — поле не существует upstream, генератор его не эмитит (K6): %+v", i, r)
		}
		if len(r.IPCIDR) > 0 {
			ipCidrForms++
			if len(r.SourceIPCIDR) == 1 && r.SourceIPCIDR[0] == guardAnySource {
				marked++
			} else {
				t.Errorf("ip_cidr без source-маркера 0.0.0.0/0 (чистка K4 снесла бы своё): правило %d %+v", i, r)
			}
		}
	}
	if ipCidrForms == 0 || ipCidrForms != marked {
		t.Errorf("ip_cidr-формы генератора: %d, помечены source-маркером: %d — фиксация сломана", ipCidrForms, marked)
	}
}

// Real-check golden (env-gate KGATE_SINGBOX_BIN, паттерн
// TestGoldenConfig_GuardIPCIDR_RealSingBoxCheck): re-render ПОСЛЕ ручного
// правила применяем реальным движком. Кандидат (чистка K4 + guard K6 в
// ip_cidr-форме) не содержит ни dest_ip, ни посторонних dest-only — check
// обязан пропускать на ЛЮБОМ ядре.
func TestGoldenConfig_DriftCleanup_RealSingBoxCheck(t *testing.T) {
	bin := os.Getenv("KGATE_SINGBOX_BIN")
	if bin == "" {
		t.Skip("KGATE_SINGBOX_BIN не задан — золотая проба с реальным sing-box пропущена")
	}
	skel := skelWithManualRules(t)
	segs := []tunSegmentInput{baseSeg()}
	candidate, err := buildTunSingBoxConfigGuarded(skel, segs, nil, tunMTU, "",
		tunGuardInput{PrivateThrows: []string{"192.168.4.0/24"}, UplinkIface: "eth3"})
	if err != nil {
		t.Fatalf("рендер скелета с ручными правилами отказал: %v", err)
	}
	v := unmarshalGen(t, candidate)
	for i, r := range v.Route.Rules {
		if len(r.DestIP) > 0 {
			t.Fatalf("кандидат несёт dest_ip (правило %d) — поле не существует upstream (K6): %+v", i, r)
		}
		if len(r.IPCIDR) > 0 && !(len(r.SourceIPCIDR) == 1 && r.SourceIPCIDR[0] == guardAnySource) {
			t.Fatalf("dest-only ip_cidr проехал в кандидат (правило %d) — чистка K4 не сработала: %+v", i, r)
		}
	}
	path := filepath.Join(t.TempDir(), "drift-cleaned.json")
	if err := os.WriteFile(path, candidate, 0600); err != nil {
		t.Fatal(err)
	}
	if check := sh(shQuote(bin) + " check -c " + shQuote(path)); strings.HasPrefix(check, "ERR(") {
		t.Fatalf("кандидат после чистки дрейфа отвергнут реальным check: %s", check)
	}
}
