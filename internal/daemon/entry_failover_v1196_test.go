package daemon

// Волна-Е E5 (поле 28.12, Netcraze v1.19.6-test.1): «blocked: 3 кандидатов с
// server, однозначного нет» переживает purge→deploy→subscribe update —
// кандидаты различаются СТРУКТУРОЙ (путь туннеля route.final/участие в
// селекторе) и ТИПОМ, а не угадыванием. Инференция ремапа детеминированна:
// путь туннеля → служебные owned-теги (reality-out/ru-exit) не кандидаты →
// tie-break по ожидаемому типу входа (hysteria2 — контракт фичи); после всего
// >1 — честный blocked СО СПИСКОМ И КОМАНДОЙ REMEDY, стабильный между
// ре-деривами. Плюс один источник Status.Failover: словарь не лжёт «hy2-out»
// до/без резолва (мигание blocked↔hy2-out после рестарта демона).

import (
	"strings"
	"testing"
	"time"
)

// netcrazeSkel — улика поля 1 (backup-step1-1195test4.tgz,
// /opt/etc/sing-box/config.json, читано локально): теги/типы/членство 1:1,
// IP — плейсхолдеры RFC5737. Три outbound'а с server различаются ФАКТИЧЕСКИ:
//
//	sub-cdn.srwx.app — hysteria2, УЧАСТНИК селектора sub-proxy (=route.final,
//	                 default) — это и есть переименованный merge-ом вход;
//	reality-out      — vless(+tls.reality), операторский транспортный фолбэк
//	                 (subscribe.RuntimeTagFallback), В СЕЛЕКТОР НЕ ВХОДИТ;
//	ru-exit          — hysteria2, kgate-рендер из subscription.ru_exit
//	                 (subscribe.RuntimeTagRUExit), цель route-правил ru,
//	                 В СЕЛЕКТОР НЕ ВХОДИТ.
//
// Тип один (hy2 у двух!) не различает — различает путь туннеля + owned-теги.
const netcrazeSkel = `{"outbounds":[
	{"type":"direct","tag":"direct"},
	{"type":"hysteria2","tag":"sub-cdn.srwx.app","server":"203.0.113.20","server_port":443},
	{"type":"selector","tag":"sub-proxy","outbounds":["sub-cdn.srwx.app"],"default":"sub-cdn.srwx.app"},
	{"type":"vless","tag":"reality-out","server":"203.0.113.20","server_port":443},
	{"type":"direct","tag":"direct-ru"},
	{"type":"hysteria2","tag":"ru-exit","server":"203.0.113.20","server_port":443}
],"route":{"final":"sub-proxy"}}`

// ambiguousSkel — истинно неоднозначный ландшафт ПОСЛЕ E5-лестницы: два
// hy2-участника селектора (ни путь, ни owned-фильтр, ни тип не различают) —
// единственный легитимный исход «несколько кандидатов» в новом контракте.
const ambiguousSkel = `{"outbounds":[
	{"type":"hysteria2","tag":"sub-a","server":"203.0.113.20","server_port":443},
	{"type":"hysteria2","tag":"sub-c","server":"198.51.100.10","server_port":443},
	{"type":"selector","tag":"sub-proxy","outbounds":["sub-a","sub-c"]}
],"route":{"final":"sub-proxy"}}`

// TestEntryFailover_Netcraze3Candidates_DeterministicRemap — регресс поля
// 28.12: ровно этот ландшафт обязан РЕМАПИТЬСЯ детеминированно на
// sub-cdn.srwx.app (участник селектора route.final), а не блокироваться;
// повторный ре-дерив — тот же вердикт без спاما.
func TestEntryFailover_Netcraze3Candidates_DeterministicRemap(t *testing.T) {
	d, h := entryFODriverConfig(t, netcrazeSkel, "203.0.113.20", "198.51.100.10")
	var probedURL string
	d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
		*h.probeN++
		probedURL = u
		return probeOK()
	}
	h.step(d)
	if h.logs.has("ЗАБЛОКИРОВАН") {
		t.Fatalf("netcraze-ландшафт блокируется вместо детеминированного ремапа: %v", h.logs.lines)
	}
	if *h.probeN == 0 {
		t.Fatalf("проба не пошла — ремап не состоялся: %v", h.logs.lines)
	}
	if !strings.Contains(probedURL, "/proxies/sub-cdn.srwx.app/delay") {
		t.Fatalf("проба бьёт не по участнику селектора: %s", probedURL)
	}
	if !h.logs.has("РЕМАП") || !h.logs.has("sub-cdn.srwx.app") {
		t.Fatalf("нет громкого ремапа с тегом: %v", h.logs.lines)
	}
	st1 := d.failoverStatusField()
	if !strings.HasPrefix(st1, "remap: sub-cdn.srwx.app") {
		t.Fatalf("failover status = %q, хочу remap: sub-cdn.srwx.app …", st1)
	}
	// повторный ре-дерив того же конфига: тот же вердикт, blocked не
	// появляется, РЕМАП-строка same-tag не повторяется
	h.advance(d, time.Minute)
	h.step(d)
	if st2 := d.failoverStatusField(); st2 != st1 {
		t.Fatalf("вердикт дрейфует между ре-деривами: %q → %q", st1, st2)
	}
	if h.logs.has("ЗАБЛОКИРОВАН") {
		t.Fatalf("стабильный ремап окрасился блокировкой: %v", h.logs.lines)
	}
	if c := h.logs.count("РЕМАП"); c != 1 {
		t.Fatalf("РЕМАП-лог повторился на том же теге (%d), хочу 1: %v", c, h.logs.lines)
	}
}

// TestEntryFailover_DeterministicInference_Table — матрица инференции:
// (структура route.final/селектора) → (owned-фильтр reality-out/ru-exit) →
// (tie-break типом hysteria2) → иначе ЧЕСТНЫЙ blocked со списком и remedy.
func TestEntryFailover_DeterministicInference_Table(t *testing.T) {
	cases := []struct {
		name string
		skel string
		// wantKind: "remap" — детеминированный ремап на wantTag (проба идёт);
		// "blocked" — стабильная блокировка (пробы нет, кандидаты названы в
		// логе и в заметке, remedy-команда в обоих).
		wantKind  string
		wantTag   string
		wantBasis string   // подстрока лога — основание выбора
		wantList  []string // blocked: теги кандидатов обязаны быть названы
		wantRemed bool     // remedy «kgate subscribe update» в логе и статусе
	}{
		{
			// route.final САМ outbound с server — путь туннеля очевиден.
			name:     "final-direct-outbound",
			skel:     `{"outbounds":[{"type":"hysteria2","tag":"sub-a","server":"203.0.113.20","server_port":443},{"type":"vless","tag":"sub-b","server":"198.51.100.10","server_port":443}],"route":{"final":"sub-a"}}`,
			wantKind: "remap", wantTag: "sub-a", wantBasis: "route.final",
		},
		{
			// селектор с единственным участником с server (форма netcraze).
			name:     "selector-unique-member",
			skel:     netcrazeSkel,
			wantKind: "remap", wantTag: "sub-cdn.srwx.app", wantBasis: "селектор",
		},
		{
			// смешанные типы участников — tie-break по ожидаемому типу входа
			// (hysteria2 — контракт фичи и скелета hy2-out).
			name:     "selector-mixed-types-type-tiebreak",
			skel:     `{"outbounds":[{"type":"hysteria2","tag":"sub-h","server":"203.0.113.20"},{"type":"vless","tag":"sub-v","server":"198.51.100.10"},{"type":"selector","tag":"sub-proxy","outbounds":["sub-h","sub-v"]},{"type":"direct","tag":"direct"}],"route":{"final":"sub-proxy"}}`,
			wantKind: "remap", wantTag: "sub-h", wantBasis: "hysteria2",
		},
		{
			// два hy2-участника — НЕ угадываем: blocked + список + remedy.
			name:     "selector-two-hy2-ambiguous",
			skel:     ambiguousSkel,
			wantKind: "blocked", wantList: []string{"sub-a", "sub-c"}, wantRemed: true,
		},
		{
			// route.final нет (легаси/битый route) — owned-дубли отсеяны
			// структурно, остаётся единственный туннельный.
			name:     "no-route-owned-excluded",
			skel:     `{"outbounds":[{"type":"hysteria2","tag":"sub-a","server":"203.0.113.20"},{"type":"vless","tag":"reality-out","server":"203.0.113.20"},{"type":"hysteria2","tag":"ru-exit","server":"203.0.113.20"}]}`,
			wantKind: "remap", wantTag: "sub-a", wantBasis: "служеб",
		},
		{
			// единственный кандидат — СЛУЖЕБНЫЙ: прежний код ремапился на него
			// (проба/правка чужого outbound'а). Теперь — честный blocked.
			name:     "owned-only-single-not-tunnel",
			skel:     `{"outbounds":[{"type":"hysteria2","tag":"ru-exit","server":"203.0.113.20"},{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`,
			wantKind: "blocked", wantList: []string{"ru-exit"}, wantRemed: true,
		},
		{
			// ru-exit притворяется участником селектора (битый merge) —
			// owned-фильтр сильнее членства.
			name:     "selector-member-owned-excluded",
			skel:     `{"outbounds":[{"type":"hysteria2","tag":"sub-a","server":"203.0.113.20"},{"type":"hysteria2","tag":"ru-exit","server":"198.51.100.10"},{"type":"selector","tag":"sub-proxy","outbounds":["sub-a","ru-exit"]}],"route":{"final":"sub-proxy"}}`,
			wantKind: "remap", wantTag: "sub-a", wantBasis: "селектор",
		},
		{
			// final=direct без server — путь туннеля не доказан; кандидаты
			// смешанные по типу: tie-break типом решает.
			name:     "final-no-server-type-tiebreak",
			skel:     `{"outbounds":[{"type":"direct","tag":"direct"},{"type":"vless","tag":"sub-v","server":"198.51.100.10"},{"type":"hysteria2","tag":"sub-h","server":"203.0.113.20"}],"route":{"final":"direct"}}`,
			wantKind: "remap", wantTag: "sub-h", wantBasis: "hysteria2",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, h := entryFODriverConfig(t, tc.skel, "203.0.113.20", "198.51.100.10")
			var probedURL string
			d.entryProbeGet = func(u string, timeout time.Duration) (int, []byte, error) {
				*h.probeN++
				probedURL = u
				return probeOK()
			}
			h.step(d)
			switch tc.wantKind {
			case "remap":
				if h.logs.has("ЗАБЛОКИРОВАН") {
					t.Fatalf("хотели детеминированный ремап, получили блокировку: %v", h.logs.lines)
				}
				if *h.probeN == 0 {
					t.Fatalf("ремап не состоялся (проб 0): %v", h.logs.lines)
				}
				if !strings.Contains(probedURL, "/proxies/"+tc.wantTag+"/delay") {
					t.Fatalf("проба бьёт не по %q: %s", tc.wantTag, probedURL)
				}
				if !h.logs.has("РЕМАП") {
					t.Fatalf("нет громкого РЕМАП: %v", h.logs.lines)
				}
				if tc.wantBasis != "" && !h.logs.has(tc.wantBasis) {
					t.Fatalf("в логе ремапа нет основания %q: %v", tc.wantBasis, h.logs.lines)
				}
				if st := d.failoverStatusField(); !strings.HasPrefix(st, "remap: "+tc.wantTag) {
					t.Fatalf("failover status = %q, хочу remap: %s …", st, tc.wantTag)
				}
			case "blocked":
				if *h.probeN != 0 {
					t.Fatalf("неоднозначный ландшафт полез в пробу (%d): %v", *h.probeN, h.logs.lines)
				}
				if !h.logs.has("ЗАБЛОКИРОВАН") {
					t.Fatalf("нет громкой блокировки: %v", h.logs.lines)
				}
				for _, tag := range tc.wantList {
					if !h.logs.has(tag) {
						t.Fatalf("список кандидатов не называет %q: %v", tag, h.logs.lines)
					}
				}
				if tc.wantRemed {
					if !h.logs.has("kgate subscribe update") {
						t.Fatalf("в blocked-WARN нет remedy-команды: %v", h.logs.lines)
					}
					st := d.failoverStatusField()
					if !strings.HasPrefix(st, "blocked:") || !strings.Contains(st, "kgate subscribe update") {
						t.Fatalf("в статусе нет blocked+remedy: %q", st)
					}
				}
				// СТАБИЛЬНОСТЬ ВЕРДИКТА: повторный ре-дерив — то же значение,
				// WARN log-once на эпизод (не мигает, не спамит).
				st1 := d.failoverStatusField()
				h.advance(d, time.Minute)
				h.step(d)
				if st2 := d.failoverStatusField(); st2 != st1 {
					t.Fatalf("blocked-вердикт мигает между ре-деривами: %q → %q", st1, st2)
				}
			}
		})
	}
}

// TestEntryFailover_OwnedOnlyCandidates_BlockedNotRemap — регресс старого
// поведения: единственный кандидат ru-exit прежде получал «РЕМАП на
// единственный туннельный outbound» — проба и server-правка били бы по
// чужому outbound'у фичи (ru-exit принадлежит subscription.ru_exit). Теперь
// это blocked с remedy.
func TestEntryFailover_OwnedOnlyCandidates_BlockedNotRemap(t *testing.T) {
	skel := `{"outbounds":[{"type":"hysteria2","tag":"reality-out","server":"203.0.113.20"},{"type":"hysteria2","tag":"ru-exit","server":"203.0.113.20"}],"route":{"final":"sub-proxy"}}`
	d, h := entryFODriverConfig(t, skel, "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })
	h.step(d)
	if *h.probeN != 0 {
		t.Fatal("служебные outbound'ы — не туннель, пробовать нечего")
	}
	if h.logs.has("РЕМАП") {
		t.Fatalf("ремап на служебный outbound недопустим: %v", h.logs.lines)
	}
	if !h.logs.has("ЗАБЛОКИРОВАН") || !h.logs.has("kgate subscribe update") {
		t.Fatalf("нет честной блокировки с remedy: %v", h.logs.lines)
	}
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "blocked:") {
		t.Fatalf("статус = %q, хочу blocked: …", st)
	}
}

// ---- Т2: один источник Status.Failover (мигание blocked↔hy2-out) ----
// Корень мигания поля 28.12: failoverStatusField при пустой заметке
// возвращал хардкод канона «hy2-out», не завися от живого конфига. После
// purge→deploy→subscribe update (рестарт демона) поле жило с пустой заметкой
// до первого резолв-тика (~минута) — статус лгал «hy2-out», затем первый
// резолв возвращал blocked. Единый источник: поле = заметка РЕЗОЛВЕРА
// (canonical теперь тоже пишет заметку); до первого резолва — честный
// pending, никакого «hy2-out» без доказательства тега.

func TestFailoverStatusField_PendingBeforeFirstResolve(t *testing.T) {
	d, _ := entryFODriverConfig(t, netcrazeSkel, "203.0.113.20", "198.51.100.10")
	st := d.failoverStatusField()
	if st == entryProbeOutbound {
		t.Fatalf("статус до первого резолва лжёт каноном %q — именно это мигание наблюдали на поле", st)
	}
	if !strings.HasPrefix(st, "pending:") {
		t.Fatalf("статус до первого резолва = %q, хочу pending: …", st)
	}
}

func TestFailoverStatusField_NoBlinkAcrossRestart(t *testing.T) {
	// машина в поле blocked (неоднозначный селектор); «рестарт демона» =
	// свежий Daemon с тем же живым конфигом: между пустой заметкой и первым
	// резолвом статус НЕ должен становиться «hy2-out».
	d1, h1 := entryFODriverConfig(t, ambiguousSkel, "203.0.113.20", "198.51.100.10")
	scriptProbe(d1, func() (int, []byte, error) { return probeOK() })
	h1.step(d1)
	st1 := d1.failoverStatusField()
	if !strings.HasPrefix(st1, "blocked:") {
		t.Fatalf("первый резолв дал %q, хочу blocked: …", st1)
	}
	// «рестарт»: тот же живой конфиг, состояние демона чистое
	d2, h2 := entryFODriverConfig(t, ambiguousSkel, "203.0.113.20", "198.51.100.10")
	scriptProbe(d2, func() (int, []byte, error) { return probeOK() })
	if st := d2.failoverStatusField(); st == entryProbeOutbound || strings.HasPrefix(st, "remap:") {
		t.Fatalf("до первого резолва после рестарта статус = %q (ложный hy2-out/ремап — мигание)", st)
	}
	h2.step(d2)
	if st2 := d2.failoverStatusField(); st2 != st1 {
		t.Fatalf("вердикт после рестарта уехал: %q → %q (стабильный blocked обязан воспроизводиться байт-в-байт)", st1, st2)
	}
}

// TestFailoverStatusField_CanonicalWritesNote — канонический тег тоже пишет
// заметку (единый источник): поле = заметка резолвера всегда, fallback-
// константы в словаре нет.
func TestFailoverStatusField_CanonicalWritesNote(t *testing.T) {
	skel := `{"outbounds":[{"type":"hysteria2","tag":"hy2-out","server":"203.0.113.20","server_port":443}],"route":{"final":"hy2-out"}}`
	d, h := entryFODriverConfig(t, skel, "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })
	if st := d.failoverStatusField(); !strings.HasPrefix(st, "pending:") {
		t.Fatalf("до первого резолва статус = %q, хочу pending: …", st)
	}
	h.step(d)
	if st := d.failoverStatusField(); st != entryProbeOutbound {
		t.Fatalf("после canonical-резолва статус = %q, хочу %q", st, entryProbeOutbound)
	}
	if note := d.foNoteSnapshot(); note != entryProbeOutbound {
		t.Fatalf("канон-резолв обязан писать заметку (единый источник), получили %q", note)
	}
}

// Blocked-заметка E5 называет кандидатов и remedy: status/verify печатают
// одно и то же (один источник).
func TestEntryFailover_BlockedListInBothSurfaces(t *testing.T) {
	d, h := entryFODriverConfig(t, ambiguousSkel, "203.0.113.20", "198.51.100.10")
	scriptProbe(d, func() (int, []byte, error) { return probeOK() })
	h.step(d)
	note := d.foNoteSnapshot()
	for _, tag := range []string{"sub-a", "sub-c"} {
		if !strings.Contains(note, tag) {
			t.Fatalf("заметка статуса не называет кандидата %q: %q", tag, note)
		}
	}
	if !strings.Contains(note, "kgate subscribe update") {
		t.Fatalf("заметка статуса без remedy: %q", note)
	}
	if c := h.logs.count("ЗАБЛОКИРОВАН"); c != 1 {
		t.Fatalf("blocked-WARN %d, хочу 1 (log-once на эпизод): %v", c, h.logs.lines)
	}
}
