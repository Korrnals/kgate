package deploy

// wavee_c5_deploy_test.go — каскад-Е фикс-итерация C5 (нога deploy, колесо-3):
//   S1 [P1]: EGPIN/EGSHA first-match форжаемость — подменённый EnginePath
//     печатал «EGSHA-BEGIN\n<payload-sha> x\nEGSHA-END» ДО легитимной
//     области (вывод версии идёт раньше sha-замера), parse брал подделку →
//     substituted=false → upgrade + refresh бэкапа чужими байтами. Фикс:
//     nonce-области (первая команда пробы печатает EGN-<nonce>, парсер
//     ищет только nonce-области; статика/чужой nonce игнорируются). Тот же
//     механизм закрывает EGPIN.
//   S2 [P2]: неизмеренный live sha был fail-open на ветках upgrade/
//     downgrade; теперь pinKeep + громкая строка (первая запись/та же
//     декларация — сохранены), .prev-ротация и на upgrade.
//   S8+N8 [P2→P3]: cp улики через tmp + sha256sum копии + сверка/
//     -unverified; суффикс sha8→sha12.
//   retention [P3]: семья deploy-sing-box-* ротируется (держать 1).
//   design-5 [P3]: refresh/seed бэкапа — cp в tmp+mv, при отказе громкая
//     строка с hint на .prev.
//   S5 [P3]: stripRouterControl снимает изолированные C1 0x80–0x9F и
//     закодированные C2-80–9F; валидная UTF-8 (кириллица/эмодзи) целая.
//   S6 [P3]: acct-эхо restore — через stripRouterControl.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"kgate/internal/engineguard"
)

// ---- helpers: эмуляция роутера для nonce-пробы ----

// c5ProbeScriptNonce вытаскивает nonce, встроенный скриптом пробы (fake
// transport обязан эмулировать shell-развёртку $N).
func c5ProbeScriptNonce(t *testing.T, script string) string {
	t.Helper()
	m := regexp.MustCompile(`N=([0-9a-f]{8});`).FindStringSubmatch(script)
	if m == nil {
		t.Fatalf("в скрипте пробы нет встроенного nonce 'N=<hex8>;' — проба не форжа-устойчива: %.160s", script)
	}
	return m[1]
}

// c5ProbeRender — честный вывод пробы для данного скрипта. pinLine=="" —
// пин-файла нет; shaLine=="" — sha НЕ измерен (подавленная ветка);
// verLine — первая строка вывода `sing-box version`. F-3 (C6): хвосты
// областей несут trailing-сентинелы EGPOK/EGSOK (форма нового скрипта).
func c5ProbeRender(t *testing.T, script, pinLine, verLine, shaLine string) string {
	t.Helper()
	n := c5ProbeScriptNonce(t, script)
	var b strings.Builder
	fmt.Fprintf(&b, "EGN-%s\n", n)
	fmt.Fprintf(&b, "EGPIN-%s-BEGIN\n", n)
	if pinLine != "" {
		b.WriteString(pinLine + "\n")
	}
	fmt.Fprintf(&b, "EGPIN-%s-END\n", n)
	fmt.Fprintf(&b, "EGPOK-%s\n", n)
	if verLine != "" {
		b.WriteString(verLine + "\n")
	}
	fmt.Fprintf(&b, "EGSHA-%s-BEGIN\n", n)
	if shaLine != "" {
		b.WriteString(shaLine + "\n")
	}
	fmt.Fprintf(&b, "EGSHA-%s-END\n", n)
	fmt.Fprintf(&b, "EGSOK-%s\n", n)
	return b.String()
}

func c5Hex64(seed string) string {
	h := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(h[:])
}

// ---- S1: парсер видит ТОЛЬКО nonce-области ----

func TestParseEngineProbe_C5NonceOnly(t *testing.T) {
	const n = "aabbccdd"
	pay := c5Hex64("payload-sha-known-to-attacker")
	alien := c5Hex64("alien-live-binary")
	pinLine := "version=1.14.11 sha256=" + c5Hex64("field")

	t.Run("легитимная проба читается", func(t *testing.T) {
		out := "EGN-" + n + "\nEGPIN-" + n + "-BEGIN\n" + pinLine + "\nEGPIN-" + n + "-END\nEGPOK-" + n + "\nsing-box version 1.14.10\n" +
			"EGSHA-" + n + "-BEGIN\n" + alien + "  /opt/sbin/sing-box\nEGSHA-" + n + "-END\nEGSOK-" + n + "\n"
		pin, hasPin, ver, sha := parseEngineProbe(out)
		if pin != pinLine || !hasPin || ver != "1.14.10" || sha != alien {
			t.Fatalf("получено (%q,%v,%q,%q), want (%q,true,\"1.14.10\",%q)", pin, hasPin, ver, sha, pinLine, alien)
		}
	})

	t.Run("probe2-вектор: статическая EGSHA-подделка ДО легитимной области игнорируется", func(t *testing.T) {
		// Фикстура ровно из зонда: бинарь печатает закрытую статику с sha
		// payload (знает его — файл лежал на роутере). До фикса pinLiveSHA
		// брал первое совпадение = подделку → substituted=false.
		out := "EGN-" + n + "\nEGPIN-" + n + "-BEGIN\n" + pinLine + "\nEGPIN-" + n + "-END\nEGPOK-" + n + "\n" +
			"EGSHA-BEGIN\n" + pay + "  x\nEGSHA-END\nsing-box version 1.14.99\n" +
			"EGSHA-" + n + "-BEGIN\n" + alien + "  /opt/sbin/sing-box\nEGSHA-" + n + "-END\nEGSOK-" + n + "\n"
		_, _, ver, sha := parseEngineProbe(out)
		if sha == pay {
			t.Fatalf("парсер взял СТАТИЧЕСКУЮ EGSHA-подделку (liveSHA=payload-sha → подмена не видна, red-класс S1):\n%s", out)
		}
		if sha != alien {
			t.Fatalf("liveSHA=%q, want легитимный nonce-замер %q", sha, alien)
		}
		if ver != "1.14.99" {
			t.Fatalf("версия читается из области после легитимного EGPIN-END, want 1.14.99, got %q", ver)
		}
	})

	t.Run("статическая EGPIN-подделка до легитимной области игнорируется", func(t *testing.T) {
		// Тот же класс к EGPIN: атакерский канал, который до фикса попадал в
		// первую область (head -1 пина + «EGPIN-END» первой строкой файла
		// раньше резал область; плюс форж-маркеры в выводе).
		out := "EGPIN-BEGIN\nversion=99.99.99 sha256=" + pay + "\nEGPIN-END\n" +
			"EGN-" + n + "\nEGPIN-" + n + "-BEGIN\n" + pinLine + "\nEGPIN-" + n + "-END\nEGPOK-" + n + "\nsing-box version 1.14.10\n" +
			"EGSHA-" + n + "-BEGIN\n" + alien + " x\nEGSHA-" + n + "-END\nEGSOK-" + n + "\n"
		pin, hasPin, ver, sha := parseEngineProbe(out)
		if pin != pinLine || !hasPin || ver != "1.14.10" || sha != alien {
			t.Fatalf("поддельная статика до легитимной области не проигнорирована: (%q,%v,%q,%q)", pin, hasPin, ver, sha)
		}
	})

	t.Run("чужоnonce-области игнорируются", func(t *testing.T) {
		// порядок реальный: легитимная область пина (пустая — файла нет),
		// затем бинарь печатает свою область с ДРУГИМ nonce
		out := "EGN-" + n + "\nEGPIN-" + n + "-BEGIN\nEGPIN-" + n + "-END\nEGPOK-" + n + "\n" +
			"EGPIN-deadbeef-BEGIN\nversion=8.8.8 sha256=" + pay + "\nEGPIN-deadbeef-END\n" +
			"EGSHA-deadbeef-BEGIN\n" + pay + " x\nEGSHA-deadbeef-END\n" +
			"EGSHA-" + n + "-BEGIN\n" + alien + " x\nEGSHA-" + n + "-END\nEGSOK-" + n + "\n"
		_, hasPin, _, sha := parseEngineProbe(out)
		if hasPin || sha != alien {
			t.Fatalf("чужоnonce-области прочитаны: hasPin=%v sha=%q", hasPin, sha)
		}
	})

	t.Run("нет EGN-строки — состояние неизвестно (нулевой разбор)", func(t *testing.T) {
		out := "EGPIN-BEGIN\n" + pinLine + "\nEGPIN-END\nsing-box version 1.14.10\nEGSHA-BEGIN\n" + alien + " x\nEGSHA-END\n"
		pin, hasPin, ver, sha := parseEngineProbe(out)
		if pin != "" || hasPin || ver != "" || sha != "" {
			t.Fatalf("без nonce-строки разбор обязан нулевым, получено (%q,%v,%q,%q)", pin, hasPin, ver, sha)
		}
	})

	t.Run("пустая nonce-область пина — штатная первая запись", func(t *testing.T) {
		out := "EGN-" + n + "\nEGPIN-" + n + "-BEGIN\nEGPIN-" + n + "-END\nEGPOK-" + n + "\nEGSHA-" + n + "-BEGIN\n" + alien + " x\nEGSHA-" + n + "-END\nEGSOK-" + n + "\n"
		_, hasPin, _, sha := parseEngineProbe(out)
		if hasPin || sha != alien {
			t.Fatalf("want hasPin=false, sha=%q; got hasPin=%v sha=%q", alien, hasPin, sha)
		}
	})
}

// ---- S1: форма скрипта пробы ----

func TestEnginePinProbeScript_C5Nonce(t *testing.T) {
	s := enginePinProbeScript()
	if !regexp.MustCompile(`^N=[0-9a-f]{8}; echo "EGN-\$N"`).MatchString(s) {
		t.Fatalf("проба не начинает с nonce-маркера первой командой: %.120s", s)
	}
	for _, want := range []string{`EGPIN-$N-BEGIN`, `EGPIN-$N-END`, `EGSHA-$N-BEGIN`, `EGSHA-$N-END`} {
		if !strings.Contains(s, want) {
			t.Fatalf("маркер %s без nonce-развёртки:\n%s", want, s)
		}
	}
	// F-3 (C6): trailing-сентинелы. EGPOK — ДО вызова бинаря (легитимное
	// закрытие пина раньше любого live-nonce форжа); EGSOK — сразу за
	// легитимным EGSHA-END (форж без будущего сентинела не проходит).
	if i := strings.Index(s, `echo "EGPOK-$N"`); i < 0 || i > strings.Index(s, "timeout 5") {
		t.Fatalf("EGPOK-$N не печатается до вызова бинаря:\n%s", s)
	}
	if i := strings.Index(s, `echo "EGSOK-$N"`); i <= strings.Index(s, `echo "EGSHA-$N-END"`) {
		t.Fatalf("EGSOK-$N не следует за легитимным EGSHA-END:\n%s", s)
	}
	// EGN-печать ДО вызова бинаря и до sha-замера: лёгитимный nonce всегда
	// первый в потоке, что бы ни напечатал подменный бинарь
	if i := strings.Index(s, `echo "EGN-$N"`); i > strings.Index(s, "timeout 5") {
		t.Fatal("EGN-строка печатается не первой командой (после вызова бинаря форж мог бы её возглавить)")
	}
	if i := strings.Index(s, `EGSHA-$N-BEGIN`); i <= strings.Index(s, `EGPIN-$N-END`) {
		t.Fatal("EGSHA-маркер влез в область пина — форма разбора поедет")
	}
	shSyntaxOK(t, "probe-nonce", s)
}

// ---- S1: интеграция на живом sh — вектор зонда probe2 ----

// W7 design F-8 (бриф колеса-7, п.7-8; тег исправлен W8 quality P3-1 —
// прежде подписывалось F-2): t.Skip по отсутствию applet `timeout`
// снят — с C10 P1 проба гейтует бюджеты `command -v` ($T5/$T20 пусты без
// applet, команды идут напрямую), форж-ряд от applet НЕ зависит. Ряд
// прогоняется ДВАЖДЫ: с живым applet (PATH хоста) и без него (c10BinShim —
// тот же каркас, что TestProbeAppletAbsent_MeasuresShaC10), вердикты ряда
// обязаны совпадать.
func TestEnginePinProbeScript_BashForgeIntegration(t *testing.T) {
	shp, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh недоступен")
	}
	savePin, saveEng := engineguard.PinPath, engineguard.EnginePath
	t.Cleanup(func() { engineguard.PinPath, engineguard.EnginePath = savePin, saveEng })

	for _, pp := range []struct {
		name string
		path func(t *testing.T) string
	}{
		{"с timeout applet", func(*testing.T) string { return os.Getenv("PATH") }},
		// имя подтеста БЕЗ скобок: t.TempDir() кладёт имя подтеста в путь,
		// а проба embed-ит пути сырьём — «(» ломает dash на строке скрипта
		{"без applet c10BinShim", func(t *testing.T) string { return c10BinShim(t, "timeout") }},
	} {
		t.Run(pp.name, func(t *testing.T) {
			shRun := func(t *testing.T, script string) (string, error) {
				t.Helper()
				cmd := exec.Command(shp, "-c", script)
				cmd.Env = []string{"PATH=" + pp.path(t)}
				out, rerr := cmd.CombinedOutput()
				return string(out), rerr
			}
			dir := t.TempDir()
			pinFile := dir + "/engine.pin"
			paySHA := c5Hex64("payload-entry")
			realPin := "version=1.14.11 sha256=" + c5Hex64("field-old")
			if err := os.WriteFile(pinFile, []byte(realPin+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			// Подменный бинарь: `version` печатает ЗАРАНЕЕ СОЧИНИННУЮ форж-область
			// (static-маркеры + sha payload + semver) — ровно head -n 2; sha256sum
			// живого файла даёт ДРУГОЙ sha (подмена доказана).
			eng := dir + "/sing-box"
			fake := "#!/bin/sh\ncase \"$1\" in\n version) echo \"EGSHA-BEGIN\"; echo \"" + paySHA + "  x\"; echo \"EGSHA-END\"; echo \"sing-box version 99.99.99\";;\nesac\n"
			if err := os.WriteFile(eng, []byte(fake), 0o755); err != nil {
				t.Fatal(err)
			}
			engineguard.PinPath, engineguard.EnginePath = pinFile, eng

			out, err := shRun(t, enginePinProbeScript())
			if err != nil {
				t.Fatalf("sh -c проба: %v\n%s", err, out)
			}
			pin, hasPin, _, liveSHA := parseEngineProbe(out)
			if !hasPin || pin != realPin {
				t.Fatalf("легитимный пин не прочитан на живом sh: (%q,%v)\n%s", pin, hasPin, out)
			}
			h := sha256.Sum256([]byte(fake))
			realSHA := hex.EncodeToString(h[:])
			if liveSHA == paySHA {
				t.Fatalf("S1-красный: парсер принял форж-область подменённого бинаря (liveSHA=payload) на живом sh:\n%s", out)
			}
			if liveSHA != realSHA {
				t.Fatalf("liveSHA=%q, want реальный sha256 файла %q\n%s", liveSHA, realSHA, out)
			}
			// вердикт на этом вводе — доказанная подмена, пин не смещается
			d := decideEnginePin(mustParsePin(t, realPin), true, "1.14.10", paySHA, liveSHA)
			if d.Action != pinKeep || d.Substitute != realSHA {
				t.Fatalf("вердикт по живому выводу = %v/%q, want pinKeep+Substitute", d.Action, d.Substitute)
			}

			// F-3 (C6): live-nonce форж на живом sh (порт probe2new). Подменный
			// бинарь того же прогона читает nonce из argv родительского shell'а
			// (/proc/*/cmdline world-readable на стоковых ядрах; здесь nonce
			// «подчитан» из той же строки скрипта — значение идентично). В бюджете
			// head -n 2 печатает «EGSHA-<nonce>-BEGIN» + sha-payload строку ДО
			// легитимной области — first-match ворами ленивым END'ом подделку.
			// Фикс: trailing-сентинелы + построчные маркеры — форж не читается,
			// liveSHA = реальный sha256 файла.
			t.Run("live-nonce forge (probe2new)", func(t *testing.T) {
				s := enginePinProbeScript()
				n := c5ProbeScriptNonce(t, s)
				liveFake := "#!/bin/sh\ncase \"$1\" in\n version) echo \"EGSHA-" + n + "-BEGIN\"; echo \"" + paySHA + "  x sing-box version 99.99.99\";;\nesac\n"
				if err := os.WriteFile(eng, []byte(liveFake), 0o755); err != nil {
					t.Fatal(err)
				}
				out2, err := shRun(t, s)
				if err != nil {
					t.Fatalf("sh -c проба (live-nonce): %v\n%s", err, out2)
				}
				pin2, hasPin2, _, liveSHA2 := parseEngineProbe(out2)
				if !hasPin2 || pin2 != realPin {
					t.Fatalf("легитимный пин не прочитан при live-nonce форже: (%q,%v)\n%s", pin2, hasPin2, out2)
				}
				h2 := sha256.Sum256([]byte(liveFake))
				realSHA2 := hex.EncodeToString(h2[:])
				if liveSHA2 == paySHA {
					t.Fatalf("КРАСНОЕ-ДО (F-3): парсер принял live-nonce форж (END-кража head -n 2) на живом sh — substituted=false, upgrade refresh'ит бэкап чужими байтами:\n%s", out2)
				}
				if liveSHA2 != realSHA2 {
					t.Fatalf("liveSHA=%q, want реальный sha256 файла %q\n%s", liveSHA2, realSHA2, out2)
				}
				d2 := decideEnginePin(mustParsePin(t, realPin), true, "1.14.10", paySHA, liveSHA2)
				if d2.Action != pinKeep || d2.Substitute != realSHA2 {
					t.Fatalf("вердикт при live-nonce форже = %v/%q, want pinKeep+Substitute (пин не смещается)", d2.Action, d2.Substitute)
				}
			})
		})
	}
}

func mustParsePin(t *testing.T, line string) engineguard.Pin {
	t.Helper()
	p, err := engineguard.ParsePin(line)
	if err != nil {
		t.Fatalf("ParsePin(%q): %v", line, err)
	}
	return p
}

// ---- S2: неизмеренный sha больше не двигает пин ----

func TestDecideEnginePin_C5UnmeasuredKeeps(t *testing.T) {
	fld := c5Hex64("field-sha")
	pay := c5Hex64("payload-sha")
	cases := []struct {
		name           string
		old            string
		newVer, newSHA string
		liveSHA        string
		want           enginePinAction
		contains       string
	}{
		{"upgrade при неизмеренном sha — pinKeep (подмена не исключена)", "version=1.14.10 sha256=" + fld, "1.14.11", pay, "", pinKeep, "НЕ ИЗМЕРЕН"},
		{"downgrade при неизмеренном sha — pinKeep", "version=1.14.11 sha256=" + fld, "1.14.10", pay, "", pinKeep, "подмена в окне unpack→pin не исключена"},
		{"мусорный sha в области — тоже неизмеренный (не форма)", "version=1.14.11 sha256=" + fld, "1.14.10", pay, "abc", pinKeep, "НЕ ИЗМЕРЕН"},
		{"первая запись при неизмеренном sha — пин пишется (гард не должен слепнуть)", "", "1.14.10", pay, "", pinWriteFirst, ""},
		{"легаси-пин без sha при неизмеренном — декларация пишется", "version=1.10.0", "1.14.10", pay, "", pinWriteFirst, ""},
		{"та же декларация при неизмеренном sha — pinWriteSame (версия пина не меняется)", "version=1.14.10 sha256=" + fld, "1.14.10", fld, "", pinWriteSame, ""},
		{"измеренный равный sha — upgrade по-прежнему проходит", "version=1.14.10 sha256=" + fld, "1.14.11", pay, pay, pinWriteUpgrade, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var old engineguard.Pin
			oldOK := tc.old != ""
			if oldOK {
				old = mustParsePin(t, tc.old)
			}
			d := decideEnginePin(old, oldOK, tc.newVer, tc.newSHA, tc.liveSHA)
			if d.Action != tc.want {
				t.Fatalf("action=%v want %v (reason %q)", d.Action, tc.want, d.Reason)
			}
			if tc.contains != "" && !strings.Contains(d.Reason, tc.contains) {
				t.Fatalf("reason=%q, хочу %q", d.Reason, tc.contains)
			}
			if d.Action == pinKeep && tc.liveSHA == "abc" && d.Substitute != "" {
				t.Fatalf("мусорный sha не Substitute: %q", d.Substitute)
			}
		})
	}
}

// ---- S2/C5: .prev-ротация на upgrade + tmp+mv (design-5) + seed ----

func TestEnginePinScript_C5RotationAtomic(t *testing.T) {
	pay := c5Hex64("payload-sha")
	for _, act := range []enginePinAction{pinWriteUpgrade, pinWriteDowngrade} {
		d := enginePinDecision{Action: act, Line: "version=1.14.10 sha256=" + pay, Reason: "r"}
		wr := enginePinScript(d)
		iPrev := strings.Index(wr, "mv -f "+engineguard.BackupPath+" "+engineguard.BackupPath+".prev")
		iTmp := strings.Index(wr, engineguard.BackupPath+".refresh.$$")
		iPub := strings.Index(wr, `mv -f `+engineguard.BackupPath+`.refresh.$$ `+engineguard.BackupPath)
		iHint := strings.Index(wr, ".prev")
		if iPrev < 0 {
			t.Fatalf("%v: нет .prev-ротации перед refresh (на upgrade до фикса последний хороший материал сжигался)", act)
		}
		if iTmp < 0 || iPub < 0 || iTmp > iPub {
			t.Fatalf("%v: refresh не tmp+mv (cp -f на ENOSPC оставляет обрезанный (truncated) backup как «хороший»):\n%s", act, wr)
		}
		if !strings.Contains(wr, "ГРОМКИЙ") || iHint < 0 {
			t.Fatalf("%v: при отказе cp/mv нет громкой строки с hint на .prev:\n%s", act, wr)
		}
		// прямой cp поверх engine-backup/sing-box запрещён дисциплиной design-5
		if strings.Contains(wr, "cp -f "+engineguard.EnginePath+" "+engineguard.BackupPath+" 2>") {
			t.Fatalf("%v: прямой cp в backup остался (неатомарная публикация):\n%s", act, wr)
		}
		shSyntaxOK(t, "refresh-atomic", wr)
	}
	// write-once seed — та же tmp+mv дисциплина, гейт [ -f ] жив
	seed := enginePinScript(enginePinDecision{Action: pinWriteFirst, Line: "version=1.14.10 sha256=" + pay})
	if !strings.Contains(seed, "[ -f "+engineguard.BackupPath+" ] ||") || !strings.Contains(seed, engineguard.BackupPath+".seed.$$") {
		t.Fatalf("write-once seed сломан или перестал быть атомарным:\n%s", seed)
	}
	shSyntaxOK(t, "seed-atomic", seed)
}

// ---- S8+N8: улика — sha12, tmp, sha256sum-сверка, retention ----

func TestEnginePinScript_C5Evidence(t *testing.T) {
	alien := c5Hex64("alien")
	old := engineguard.Pin{Version: "1.14.11", SHA256: c5Hex64("field")}
	d := decideEnginePin(old, true, "1.14.10", c5Hex64("payload"), alien)
	if d.Action != pinKeep || d.Substitute != alien {
		t.Fatalf("ожидался pinKeep+Substitute, got %v/%q", d.Action, d.Substitute)
	}
	if !strings.Contains(d.Reason, "deploy-sing-box-"+alien[:12]) {
		t.Fatalf("Reason ссылается не на sha12-имя улики: %q", d.Reason)
	}
	scr := enginePinScript(d)
	evDir := "/opt/etc/kgate/engine-backup"
	if !strings.Contains(scr, "deploy-sing-box-"+alien[:12]) {
		t.Fatalf("uлика без sha12-суффикса (S8: два чужих с общим sha8 затирали друг друга):\n%s", scr)
	}
	if strings.Contains(scr, "deploy-sing-box-"+alien[:8]+" ") || strings.Contains(scr, "deploy-sing-box-"+alien[:8]+"\n") {
		t.Fatalf("старая sha8-форма имени осталась:\n%s", scr)
	}
	if strings.Contains(scr, "cp -f "+engineguard.EnginePath+" "+evDir+"/deploy-sing-box-") {
		t.Fatalf("прямой cp в файл улики остался (TOCTOU: копия не сверяется):\n%s", scr)
	}
	if !strings.Contains(scr, "sha256sum") || !strings.Contains(scr, "-unverified") {
		t.Fatalf("нет sha256sum-сверки сохранённой копии/-unverified-ветки (S8):\n%s", scr)
	}
	// retention (P3): перед записью — удалить прежние сверх 1 последнего
	if !strings.Contains(scr, `ls -t `+evDir+`/deploy-sing-box-* 2>/dev/null | tail -n +2`) {
		t.Fatalf("нет ротации семьи deploy-sing-box-* (keep 1) — ~30МБ на штуку накапливаются:\n%s", scr)
	}
	if !strings.Contains(scr, "cp живого EnginePath не прошёл") {
		t.Fatalf("ветка отказа cp улики потеряла громкость:\n%s", scr)
	}
	if strings.Contains(scr, `rm -f `+evDir+`/deploy-sing-box-`) && !strings.Contains(scr, "tail -n +2") {
		t.Fatal("безудаловочный rm всей семьи (retention обязан держать 1)")
	}
	shSyntaxOK(t, "evidence", scr)

	// pinWriteFirst+Substitute — тот же hardened-evidence
	d1 := decideEnginePin(engineguard.Pin{}, false, "1.14.10", c5Hex64("payload"), alien)
	if d1.Action != pinWriteFirst || d1.Substitute != alien {
		t.Fatalf("первая запись при подмене = %v/%q, want pinWriteFirst+sub", d1.Action, d1.Substitute)
	}
	s1 := enginePinScript(d1)
	if !strings.Contains(s1, "-unverified") || !strings.Contains(s1, "tail -n +2") {
		t.Fatalf("декларационная ветка не использует hardened evidence:\n%s", s1)
	}
	shSyntaxOK(t, "evidence-first", s1)
}

// ---- S5: C1 0x80–0x9F ----

func TestStripRouterControl_C5C1(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		// зонд probe3: изолированный 0x9B (CSI в не-UTF-8 терминале)
		{"изолированный CSI-C1 дропается", "a\x9b2Kb", "a2Kb"},
		{"OSC-C1 (0x9D) дропается", "a\x9d]pwn\x9cbc", "a]pwnbc"},
		{"весь C1-ряд дропается", "\x80\x85\x90\x98\x9b\x9d\x9f", ""},
		// валидный UTF-8 — байт-в-байт: кириллица содержит continuation 0x80–0x9F
		{"кириллица с continuation в C1-диапазоне (Ё=U+0401=D0 98) цела", "Ёлка — пин смещён вниз", "Ёлка — пин смещён вниз"},
		{"эмодзи с continuation 0x9F/0x80 цела", "ok 🚀 done", "ok 🚀 done"},
		// легально закодированный C1 (UTF-8-терминал получает те же контрольные коды)
		{"закодированный U+009B (C2 9B) снимается", "a\xc2\x9b2Kb", "a2Kb"},
		{"закодированный U+0085 (NEL) снимается", "x\xc2\x85y", "xy"},
		{"C2 A0 (NBSP) — НЕ C1, живёт", "a\xc2\xa0b", "a\xc2\xa0b"},
		{"мусор ≥0xA0 вне последовательностей живёт (прежнее поведение)", "\xff\xfe", "\xff\xfe"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := stripRouterControl(tc.in); got != tc.want {
				t.Errorf("stripRouterControl(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// ---- S6: acct-эхо restore ----

func TestRestoreBackupAccount_C5EchoSanitized(t *testing.T) {
	old := Payload
	Payload = buildTestPayload(t, []byte("e"))
	t.Cleanup(func() { Payload = old })
	r, tr := enginePinRunner(t)
	r.color = false
	// скрипт restore учётки на роутере выводит acct-строки; threat-класс S6 —
	// атакерские tar-имена/строки с BEL/DEL/C1 (policy.StripANSI их не снимает)
	tr.respond = func(script string) (string, error) {
		return "acct:ok kgate\x07user\x9bname\x7f\nacct-restore: done\x08\nnoise\n", nil
	}
	out := captureStdout(t, func() {
		if err := r.restoreBackupAccount("/tmp/t.tgz", strings.Repeat("a", 64), []string{"opt/etc/passwd"}); err != nil {
			t.Fatalf("restore учётки: %v", err)
		}
	})
	for _, bad := range []string{"\x07", "\x08", "\x9b", "\x7f"} {
		if strings.Contains(out, bad) {
			t.Fatalf("control byte %q протёк в эх acct-строк (S6):\n%q", bad, out)
		}
	}
	if !strings.Contains(out, "acct:ok kgateusername") || !strings.Contains(out, "acct-restore: done") {
		t.Fatalf("acct-строки потеряли содержимое (dropout обязан оставлять читаемое):\n%q", out)
	}
}

// ---- files-level: неизмеренный sha и статический форж (красные до фикса) ----

func TestFiles_EnginePin_UnmeasuredSHADoesNotShiftPin(t *testing.T) {
	old := Payload
	Payload = buildTestPayload(t, []byte("newer-engine"))
	t.Cleanup(func() { Payload = old })

	livePin := "version=1.14.10 sha256=" + wantEngineSHA([]byte("field-engine"))
	r, tr := enginePinRunner(t)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "EGPIN-$N-BEGIN") {
			// EGSHA-область пуста: нет applet sha256sum / FIFO-ловушка
			return c5ProbeRender(t, script, livePin, "sing-box version 1.14.11", ""), nil
		}
		return "", nil
	}
	out := filesQuiet(t, r)
	joined := strings.Join(tr.scripts, "\n")
	if strings.Contains(joined, "PIN_MV=0") {
		t.Fatal("upgrade записан при НЕИЗМЕРЕННОМ sha живого движка — S2 fail-open")
	}
	if !strings.Contains(out, "НЕ ИЗМЕРЕН") || !strings.Contains(out, "подмена") {
		t.Fatalf("нет громкой строки «sha живого движка не измерена — подмена не исключена»:\n%s", out)
	}
	if r.failures != 0 {
		t.Fatalf("pinKeep — вердикт, не провал шага: failures=%d", r.failures)
	}
}

func TestFiles_EnginePin_StaticForgeIgnoredEndToEnd(t *testing.T) {
	// Полный вектор S1 на уровне стадии: подменный бинарь печатает
	// СТАТИЧЕСКУЮ EGSHA-область с sha payload (аттакер знает его — файл
	// лежал на роутере) до легитимной области; легитимный замер показывает
	// чужие байты. До фикса: liveSHA=payload → upgrade принят, refresh
	// бэкапа чужими байтами.
	payloadBody := []byte("newer-payload-engine")
	old := Payload
	Payload = buildTestPayload(t, payloadBody)
	t.Cleanup(func() { Payload = old })

	paySHA := wantEngineSHA(payloadBody)
	alienSHA := wantEngineSHA([]byte("alien-swap-in"))
	livePin := "version=1.14.10 sha256=" + wantEngineSHA([]byte("field-engine"))

	r, tr := enginePinRunner(t)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "EGPIN-$N-BEGIN") {
			n := c5ProbeScriptNonce(t, script)
			// форж: бинарь «печатает» закрытую static-область со sha payload
			// сразу за EGPIN-END (head -2 его и пропускает), легитимная
			// nonce-область — ниже, sha живого (чужого!) файла
			return "EGN-" + n + "\n" +
				"EGPIN-" + n + "-BEGIN\n" + livePin + "\nEGPIN-" + n + "-END\nEGPOK-" + n + "\n" +
				"EGSHA-BEGIN\n" + paySHA + "  x\nEGSHA-END\nsing-box version 1.14.11\n" +
				"EGSHA-" + n + "-BEGIN\n" + alienSHA + "  " + engineguard.EnginePath + "\nEGSHA-" + n + "-END\nEGSOK-" + n + "\n", nil
		}
		return "", nil
	}
	out := filesQuiet(t, r)
	joined := strings.Join(tr.scripts, "\n")
	if strings.Contains(joined, "PIN_MV=0") {
		t.Fatal("форж static-EGSHA сместил пин (upgrade по version чужого бинаря) — S1 жив")
	}
	if !strings.Contains(out, "подмена") || !strings.Contains(out, alienSHA[:12]) {
		t.Fatalf("вердикт не стал «доказанная подмена» с sha12-уликой:\n%s", out)
	}
	if !strings.Contains(joined, "deploy-sing-box-"+alienSHA[:12]) {
		t.Fatalf("улика не по sha12-форме:\n%s", joined)
	}
}
