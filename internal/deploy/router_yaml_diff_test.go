package deploy

// router_yaml_diff_test.go — E4-F4 (KN-1810 28.12): клиентский push молча
// перетирал роутерный kgate.yaml. Полевая фактура: dns.upstreams владельца
// (внесённые руками на роутере) исчез при apply без единой строки; монитор
// ЧЕСТНО отдрейфовал ndm к пустой декларации — семантика заявлена,
// наблюдаемость нулевая. Фикс: перед выкатом рендера — громкий diff
// УДАЛЯЕМЫХ блоков роутерного yaml (таблица «секция: N → M» в WARN), доки —
// docs/admin/operations.md (секция дрейф-доктрины).

import (
	"strings"
	"testing"
)

func TestRemovedRouterSections(t *testing.T) {
	cases := []struct {
		name string
		old  string
		new  string
		want []string // подстроки строк-делильт «path: N → M» (порядок сортированный)
		none bool     // инверсия: деликт не ожидается
	}{
		{
			name: "dns.upstreams владельца 3→0",
			old: `dns:
  hosts: {}
  upstreams:
    - server: 1.1.1.1
      proto: dot
    - server: 8.8.8.8
      proto: dot
    - server: https://dns.google/dns-query
      proto: doh
`,
			new:  "dns:\n  hosts: {}\n  upstreams: []\n",
			want: []string{"dns.upstreams: 3 → 0"},
		},
		{
			name: "секция исчезла целиком",
			old:  "adopted:\n  a: 1\n  b: 2\nhost: 1.2.3.4\n",
			new:  "host: 1.2.3.4\n",
			want: []string{"adopted: 2 → 0"},
		},
		{
			name: "скаляр удалён",
			old:  "daemon:\n  dns_filter_listen: \":5399\"\n  x: y\n",
			new:  "daemon:\n  x: y\n",
			want: []string{"daemon.dns_filter_listen: 1 → 0"},
		},
		{
			name: "укорочение списка 2→1 — тот же класс потери",
			old:  "dns:\n  upstreams:\n    - server: a\n    - server: b\n",
			new:  "dns:\n  upstreams:\n    - server: a\n",
			want: []string{"dns.upstreams: 2 → 1"},
		},
		{
			name: "добавки — не деликт",
			old:  "host: 1.2.3.4\n",
			new:  "host: 1.2.3.4\ndns:\n  upstreams:\n    - server: a\n",
			none: true,
		},
		{
			name: "identical — молчим",
			old:  "dns:\n  upstreams:\n    - server: a\n    - server: b\n",
			new:  "dns:\n  upstreams:\n    - server: a\n    - server: b\n",
			none: true,
		},
		{
			name: "значения скаляров меняются — не удаление",
			old:  "host: 1.2.3.4\n",
			new:  "host: 5.6.7.8\n",
			none: true,
		},
		{
			name: "старый yaml не парсится — деликт не выдумываем",
			old:  "\t: : : мусор\n [[[",
			new:  "host: 1.2.3.4\n",
			none: true,
		},
		{
			name: "нет старого файла (пусто) — не деликт",
			old:  "",
			new:  "host: 1.2.3.4\n",
			none: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			deltas := removedRouterSections([]byte(tc.old), []byte(tc.new))
			if tc.none {
				if len(deltas) != 0 {
					t.Fatalf("хотели тишину, получили %+v", deltas)
				}
				return
			}
			got := make([]string, 0, len(deltas))
			for _, d := range deltas {
				got = append(got, d.String())
			}
			joined := strings.Join(got, "; ")
			for _, w := range tc.want {
				if !strings.Contains(joined, w) {
					t.Fatalf("деликт %q отсутствует: %v", w, got)
				}
			}
		})
	}
}

// Wiring: выкат yaml в ConfigAndCerts обязан напечатать WARN-таблицу
// удаляемых блоков ДО upload (роутер ещё не тронут — строка предупреждает,
// а не констатирует).
func TestConfigAndCerts_LoudDiffAtApply(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	routerYaml := `host: 192.0.2.1
server_ip: 192.0.2.10
dns:
  hosts: {}
  upstreams:
    - server: 1.1.1.1
      proto: dot
    - server: 8.8.8.8
      proto: dot
    - server: https://dns.google/dns-query
      proto: doh
`
	laptop := `host: 192.0.2.1
server_ip: 192.0.2.10
api:
  ca: PLACEHOLDER
subscription:
  ru_exit:
    enabled: true
    uri: hysteria2://local:not-a-secret@laptop.example:443/
`
	r, tr := deployRunner(t, strings.Replace(laptop, "PLACEHOLDER", trTempCA(t), 1))
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "cat /opt/etc/kgate/kgate.yaml") {
			return routerYaml, nil
		}
		if strings.Contains(script, "sha256sum") {
			return "KGATE_CA=absent", nil
		}
		return "", nil
	}
	out := captureStdout(t, func() { r.ConfigAndCerts(r.c) })
	// F6 (security, каскад-Е): путь в notice() проходит strconv.Quote —
	// ключи yaml с контрольными символами (ESC/BS) не должны печататься в
	// консоль оператора сырыми; форма пина — в кавычках.
	if !strings.Contains(out, `"dns.upstreams": 3 → 0`) {
		t.Fatalf("нет WARN-таблицы удаляемого блока роутерного yaml:\n%s", out)
	}
	if !strings.Contains(out, "ГРОМКИЙ") && !strings.Contains(out, "перезапис") {
		t.Fatalf("строка не называет событие (перезапись роутерного yaml):\n%s", out)
	}
	if len(tr.uploads) == 0 {
		t.Fatal("yaml не выкачен (гейт не должен отменять apply)")
	}
}

// F6 (security, каскад-Е): notice() кавотирует ключ — YAML-ключ с ESC/BEL
// (атакерский роутерный kgate.yaml) не печатает управляющие байты в терминал
// оператора; String() остаётся чистой dot-формой (табличные пины выше).
func TestYamlDeltaNotice_QuotesControlChars(t *testing.T) {
	// YAML double-quoted key с escapes: при разборе даёт реальные ESC/BS в имени
	deltas := removedRouterSections([]byte("host: 1.2.3.4\n\"own\\x1B\\x08X\": {a: 1}\n"), []byte("host: 1.2.3.4\n"))
	if len(deltas) != 1 {
		t.Fatalf("деликт на атакерский ключ не найден: %+v", deltas)
	}
	n := deltas[0].notice()
	if strings.Contains(n, "\x1b") || strings.Contains(n, "\n") {
		t.Fatalf("notice() печатает контрольные символы сырыми: %q", n)
	}
	if !strings.Contains(n, `\x1b`) {
		t.Fatalf("ключ не прошёл strconv.Quote (нет escape-формы): %q", n)
	}
	if strings.Contains(deltas[0].String(), `"`) {
		t.Fatal("String() (внутренняя форма/табличные пины) не должен кавотировать — квота только в notice()")
	}
}

// Клиентская декларация = роутерный блок → деликта нет, тишина.
func TestConfigAndCerts_LoudDiffSilentWhenDeclared(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	body := `host: 192.0.2.1
server_ip: 192.0.2.10
dns:
  hosts: {}
  upstreams:
    - server: 1.1.1.1
      proto: dot
`
	laptop := `host: 192.0.2.1
server_ip: 192.0.2.10
dns:
  upstreams:
    - server: 1.1.1.1
      proto: dot
api:
  ca: PLACEHOLDER
subscription:
  ru_exit:
    enabled: true
    uri: hysteria2://local:not-a-secret@laptop.example:443/
`
	r, tr := deployRunner(t, strings.Replace(laptop, "PLACEHOLDER", trTempCA(t), 1))
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "cat /opt/etc/kgate/kgate.yaml") {
			return body, nil
		}
		if strings.Contains(script, "sha256sum") {
			return "KGATE_CA=absent", nil
		}
		return "", nil
	}
	out := captureStdout(t, func() { r.ConfigAndCerts(r.c) })
	if strings.Contains(out, "→ 0") {
		t.Fatalf("ложный деликт при совпадающей декларации:\n%s", out)
	}
}

// dry-run: таблица деликтов не печатается (вердикт по dry-конвенции —
// «роутер не трогается», merge-чтение — прежнее поведение).
func TestConfigAndCerts_LoudDiffDryNoNotice(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	routerYaml := "host: 192.0.2.1\ndns:\n  upstreams:\n    - server: 1.1.1.1\n      proto: dot\n"
	r, tr := deployRunner(t, "host: 192.0.2.1\nserver_ip: 192.0.2.10\napi:\n  ca: PLACEHOLDER\n")
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "cat /opt/etc/kgate/kgate.yaml") {
			return routerYaml, nil
		}
		return "", nil
	}
	r.dry = true
	out := captureStdout(t, func() { r.ConfigAndCerts(r.c) })
	if strings.Contains(out, "→ 0") {
		t.Fatalf("dry-run эмитит деликт роутерного yaml:\n%s", out)
	}
}
