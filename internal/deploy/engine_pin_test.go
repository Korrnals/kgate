package deploy

// engine_pin_test.go — E4-F1 (поле Netcraze 28.12): deploy-путь писал стек,
// но НЕ писал engine.pin — engine-guard на деплой-установке молчал
// «пин отсутствует — чек пропущен (легаси-инсталляция)», защита подмены
// движка была жива только на ipk-пути (postinst). Фикс: Files() после
// раскладки считает sha256 sing-box ИЗ PAYLOAD (декларативный артефакт, не
// полевое измерение) и пишет пин в том же формате, что ipk
// («version=<v> sha256=<hex>» + write-once бэкап); поверх живого пина —
// зеркало ipk-решения: равный sha → та же декларация, строго старше —
// принимается, иначе ГРОМКО держим старый пин (апгрейд-поверх-живого не
// регрессит защиту).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"math/rand"
	"os"
	"regexp"
	"strings"
	"testing"

	"kgate/internal/engineguard"
)

// buildTestPayload — минимальный payload-тар с движком (entry «sing-box»,
// имя совпадает с Makefile payload-common) и шумом-соседями.
func buildTestPayload(t *testing.T, engineBody []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	// placeholder-гейт Files(): len(Payload) >= 1MiB ПОСЛЕ gzip — нужен
	// несжимаемый шум (детерминированный PRNG-поток, фиксированное семя).
	rnd := rand.New(rand.NewSource(7))
	noise := make([]byte, 2<<20)
	rnd.Read(noise)
	entries := map[string][]byte{
		"kgate-arm64":     noise,
		"S99kgate":        []byte("#!/bin/sh\n"),
		"ndm-commands.sh": []byte("#!/bin/sh\n"),
	}
	if engineBody != nil {
		entries["sing-box"] = engineBody
	}
	for name, body := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func wantEngineSHA(body []byte) string {
	h := sha256.Sum256(body)
	return hex.EncodeToString(h[:])
}

// ---- sha движка из payload ----

func TestPayloadEngineSHA(t *testing.T) {
	body := []byte("fake sing-box bytes")
	sha, err := payloadEngineSHA(buildTestPayload(t, body))
	if err != nil {
		t.Fatalf("sha из валидного payload: %v", err)
	}
	if want := wantEngineSHA(body); sha != want {
		t.Fatalf("sha payload-движка = %s, want %s", sha, want)
	}
	// нет entry sing-box → честная ошибка (не пустая строка)
	noEng := buildTestPayload(t, nil)
	if _, err := payloadEngineSHA(noEng); err == nil {
		t.Fatal("payload без sing-box: хочу ошибку, получил success")
	}
	// мусор вместо тара
	if _, err := payloadEngineSHA([]byte("не gzip")); err == nil {
		t.Fatal("нечитаемый payload: хочу ошибку")
	}
}

// ---- разбор пробы (пин + версия с роутера) ----

func TestParseEngineProbe(t *testing.T) {
	cases := []struct {
		name       string
		out        string
		wantPin    string
		wantHasPin bool
		wantVer    string
	}{
		{
			name:       "нет пина, версия есть",
			out:        "EGPIN-BEGIN\nEGPIN-END\nsing-box version 1.14.10\ncommit deadbeef\n",
			wantPin:    "",
			wantHasPin: false,
			wantVer:    "1.14.10",
		},
		{
			name:       "живой пин + версия (upgrade-over-live)",
			out:        "EGPIN-BEGIN\nversion=1.14.11 sha256=64063d77000000000000000000000000000000000000000000000000000000aa\nEGPIN-END\nsing-box version 1.14.10\n",
			wantPin:    "version=1.14.11 sha256=64063d77000000000000000000000000000000000000000000000000000000aa",
			wantHasPin: true,
			wantVer:    "1.14.10",
		},
		{
			name:       "битый вывод версии — пин всё равно читается",
			out:        "EGPIN-BEGIN\nversion= sha256=aaa\nEGPIN-END\ncommand not found\n",
			wantPin:    "version= sha256=aaa",
			wantHasPin: true,
			wantVer:    "",
		},
		{
			name:       "маркеры потеряны (транспорт обрезал) — без пина, без версии",
			out:        "",
			wantPin:    "",
			wantHasPin: false,
			wantVer:    "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pin, hasPin, ver := parseEngineProbe(tc.out)
			if pin != tc.wantPin || hasPin != tc.wantHasPin || ver != tc.wantVer {
				t.Fatalf("получено (%q,%v,%q), want (%q,%v,%q)", pin, hasPin, ver, tc.wantPin, tc.wantHasPin, tc.wantVer)
			}
		})
	}
}

// ---- решение о записи (зеркало ipk postinst) ----

func TestDecideEnginePin(t *testing.T) {
	const (
		fldSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" // пин поля
		paySHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" // sha из payload
		invSHA = "0000000000000000000000000000000000000000000000000000000000000000" // невалидный sha
	)
	mustPin := func(s string) engineguard.Pin {
		p, err := engineguard.ParsePin(s)
		if err != nil {
			t.Fatalf("ParsePin(%q): %v", s, err)
		}
		return p
	}
	_ = mustPin
	cases := []struct {
		name     string
		old      string // содержимое живого пина ("" = файла нет)
		newVer   string
		newSHA   string
		wantAct  enginePinAction
		contains string // подстрока Reason
	}{
		{"нет пина (свежий deploy после purge)", "", "1.14.10", fldSHA, pinWriteFirst, ""},
		{"битый пин", "мутор-не-пин", "1.14.10", fldSHA, pinWriteFirst, ""},
		{"легаси-пин без sha", "version=1.10.0", "1.14.10", fldSHA, pinWriteFirst, ""},
		{"равный sha — та же декларация (идемпотентный deploy)", "version=1.14.10 sha256=" + fldSHA, "1.14.10", fldSHA, pinWriteSame, ""},
		{"равный sha, пин без version-label — дополняем label", "version= sha256=" + fldSHA, "1.14.10", fldSHA, pinWriteSame, ""},
		// класс инцидента 25.12: равная версия с ДРУГИМИ байтами — не апгрейд
		{"равная версия, другой sha (tamper-класс) — держим пин", "version=1.14.11 sha256=" + fldSHA, "1.14.11", paySHA, pinKeep, "строго старше"},
		{"движок СТАРШЕ пина — держим пин (no regress)", "version=1.14.11 sha256=" + fldSHA, "1.14.10", paySHA, pinKeep, "строго старше"},
		{"движок строго младше пина — легитимный даунгрейд-апгрейд: пишем", "version=1.14.10 sha256=" + fldSHA, "1.14.11", paySHA, pinWriteUpgrade, ""},
		{"пин без version-label + другой sha — возраст пина=0, payload старше: пишем (зеркало ipk eg_ver_gt)", "version= sha256=" + fldSHA, "1.14.11", paySHA, pinWriteUpgrade, ""},
		{"payload-версия не измерена — возраст не доказать: держим", "version=1.14.10 sha256=" + fldSHA, "", paySHA, pinKeep, "не измерена"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var old engineguard.Pin
			// нечитаемый живой пин = oldOK=false (тот же путь, что у вызывающего:
			// ParsePin падает — «нет истории», зеркало ipk с пустым EG_OLD_SHA)
			oldOK := tc.old != ""
			if oldOK {
				if p, perr := engineguard.ParsePin(tc.old); perr == nil {
					old = p
				} else {
					oldOK = false
				}
			}
			d := decideEnginePin(old, oldOK, tc.newVer, tc.newSHA)
			if d.Action != tc.wantAct {
				t.Fatalf("action = %v, want %v (reason %q)", d.Action, tc.wantAct, d.Reason)
			}
			if tc.contains != "" && !strings.Contains(d.Reason, tc.contains) {
				t.Fatalf("reason = %q, хочу подстроку %q", d.Reason, tc.contains)
			}
			// формат строки пина — канон ipk («version=X sha256=Y»), читается парсером гарда
			if d.Action != pinKeep {
				p, err := engineguard.ParsePin(d.Line)
				if err != nil {
					t.Fatalf("строка пина не парсится гардом: %q: %v", d.Line, err)
				}
				if p.SHA256 != tc.newSHA && tc.newSHA != invSHA {
					t.Fatalf("sha в строке пина %q != payload sha", d.Line)
				}
			}
		})
	}
}

// ---- версионное сравнение (семья eg_ver_gt из build-ipk.sh) ----

func TestPinVersionGT(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"1.14.11", "1.14.10", true},
		{"1.14.10", "1.14.11", false},
		{"1.14.10", "1.14.10", false}, // равные — НЕ строго старше (класс инцидента)
		{"1.15.0", "1.14.11", true},
		{"2.0.0", "1.99.99", true},
		{"", "1.0.0", false}, // не-возраст не доказывает апгрейд
		{"1.15", "1.14.9", true},
		{"1.0.0", "", true}, // пин без label = возраст 0: любой измеримый старше
	}
	for _, tc := range cases {
		if got := pinVersionGT(tc.a, tc.b); got != tc.want {
			t.Fatalf("pinVersionGT(%q,%q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// ---- рендер скрипта записи ----

func TestEnginePinScript(t *testing.T) {
	sha := wantEngineSHA([]byte("x"))
	// кейсы pinWrite* НЕ содержат «> pin» без предварительного mkdir, а pinKeep
	// — НИКОГДА не содержит записи в пин/бэкап (no regress на уровне скрипта).
	write := enginePinScript(enginePinDecision{Action: pinWriteFirst, Line: "version=1.14.10 sha256=" + sha})
	if !strings.Contains(write, "mkdir -p /opt/etc/kgate/engine-backup") {
		t.Fatal("write-скрипт не создаёт engine-backup")
	}
	if !strings.Contains(write, "version=1.14.10 sha256="+sha) || !strings.Contains(write, "/opt/etc/kgate/engine.pin") {
		t.Fatalf("write-скрипт не пишет пин: %s", write)
	}
	if !strings.Contains(write, "[ -f /opt/etc/kgate/engine-backup/sing-box ] ||") {
		t.Fatal("first-запись не сеет бэкап write-once (зеркало ipk)")
	}
	up := enginePinScript(enginePinDecision{Action: pinWriteUpgrade, Line: "version=1.14.11 sha256=" + sha})
	if !strings.Contains(up, "cp -f /opt/sbin/sing-box /opt/etc/kgate/engine-backup/sing-box") {
		t.Fatal("upgrade-запись не обновляет бэкап (бэкап = объявленный движок, зеркало ipk accept-ветки)")
	}
	keep := enginePinScript(enginePinDecision{Action: pinKeep, Reason: "не строго старше"})
	if strings.Contains(keep, "> /opt/etc/kgate/engine.pin") || strings.Contains(keep, "engine.pin\"") && strings.Contains(keep, " > ") {
		t.Fatalf("keep-ветка пишет пин (регресс защиты):\n%s", keep)
	}
	if !strings.Contains(keep, "ГРОМКИЙ") {
		t.Fatal("keep-ветка обязана быть громкой")
	}
	// инъекция: sha/version вне беллиста не доезжают до скрипта
	bad := enginePinScript(enginePinDecision{Action: pinWriteFirst, Line: "version=1 sha256=abc\"; reboot; #"})
	if strings.Contains(bad, "reboot") {
		t.Fatal("sha/version вне беллиста протёк в скрипт")
	}
}

// ---- паритет формата с ipk postinst (единственный источник формата) ----

func TestEnginePinFormatParityIPK(t *testing.T) {
	// ipk пишет ровно одну строку «version=$EG_DECL_VER sha256=$EG_DECL_SHA»;
	// FormatPin обязан совпадать по шаблону (порядок ключей, разделители).
	format := engineguard.FormatPin("1.14.10", strings.Repeat("ab", 32))
	if !regexp.MustCompile(`^version=1\.14\.10 sha256=[0-9a-f]{64}$`).MatchString(format) {
		t.Fatalf("FormatPin вне канона ipk: %q", format)
	}
	// шаблон постинста: тот же порядок/разделители (читаем скрипт сборки)
	scr, err := os.ReadFile("../../scripts/build-ipk.sh")
	if err != nil {
		t.Fatalf("build-ipk.sh: %v", err)
	}
	if !strings.Contains(string(scr), `echo "version=$EG_DECL_VER sha256=$EG_DECL_SHA" > "$EG_PIN"`) {
		t.Fatal("шаблон pin-строки в build-ipk.sh изменился — синхронизируй FormatPin (канон близнецов)")
	}
}

// ---- wiring: Files() пишет пин после раскладки ----

// enginePinRunner — deployRunner без роутерного yaml-дефолта (Files() его не
// читает) + HOME в temp (subscribe-состояние оператора не подкладывается).
func enginePinRunner(t *testing.T) (*Runner, *fakeTransport) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	r, tr := deployRunner(t, "host: 192.0.2.1\nserver_ip: 192.0.2.10\napi:\n  ca: PLACEHOLDER\n")
	return r, tr
}

// filesQuiet — Files() с перехватом fatal-сеама: fatal обязан НЕ случаться
// в happy-кругах пина; если всё же — текст попадает в возвращённый вывод.
func filesQuiet(t *testing.T, r *Runner) string {
	t.Helper()
	saved := deployExitFn
	deployExitFn = func(int) { panic(fakeExit{}) }
	defer func() { deployExitFn = saved }()
	// recover ВНУТРИ fn: fatal печатает в подменённый stdout до выхода —
	// иначе паника разворачивается мимо чтения пайпа и текст теряется
	out := captureStdout(t, func() {
		defer func() {
			if rec := recover(); rec != nil {
				t.Logf("fatal перехвачен: %v", rec)
			}
		}()
		r.Files()
	})
	if deployExitFn != nil {
		t.Logf("Files() stdout:\n%s", out)
	}
	return out
}

func TestFiles_WritesEnginePin_FreshInstall(t *testing.T) {
	old := Payload
	Payload = buildTestPayload(t, []byte("engine-v1"))
	t.Cleanup(func() { Payload = old })

	r, tr := enginePinRunner(t)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "EGPIN-BEGIN") {
			return "EGPIN-BEGIN\nEGPIN-END\nsing-box version 1.14.10\n", nil
		}
		return "", nil
	}
	filesQuiet(t, r)

	want := wantEngineSHA([]byte("engine-v1"))
	var pinScript string
	untarAt, pinAt := -1, -1
	for i, s := range tr.scripts {
		if strings.Contains(s, "tar -xzf /tmp/payload.tgz") {
			untarAt = i
		}
		if strings.Contains(s, engineguard.PinPath) && strings.Contains(s, "sha256="+want) {
			pinScript, pinAt = s, i
		}
	}
	if pinScript == "" {
		t.Fatalf("Files() не записал engine.pin с sha payload (%s…) — защита подмены мертва на deploy-пути", want[:12])
	}
	if pinAt < untarAt {
		t.Fatal("пин пишется ДО раскладки стека — порядок не соблюдён")
	}
	if !strings.Contains(pinScript, "version=1.14.10") {
		t.Fatalf("пин без version-label с поля: %s", pinScript)
	}
}

// upgrade-поверх-живого: payload-движок НЕ строго старше живого пина —
// пин обязан остаться прежним (no regress), скрипт-регресс не emission.
func TestFiles_EnginePin_UpgradeOverLiveNoRegress(t *testing.T) {
	old := Payload
	Payload = buildTestPayload(t, []byte("older-engine"))
	t.Cleanup(func() { Payload = old })

	livePin := "version=1.14.11 sha256=" + wantEngineSHA([]byte("newer-engine"))
	r, tr := enginePinRunner(t)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "EGPIN-BEGIN") {
			return "EGPIN-BEGIN\n" + livePin + "\nEGPIN-END\nsing-box version 1.14.10\n", nil
		}
		return "", nil
	}
	out := filesQuiet(t, r)

	joined := strings.Join(tr.scripts, "\n")
	if strings.Contains(joined, "> "+engineguard.PinPath) {
		t.Fatal("deploy перезаписал живой пин движком НЕ строго старше — защита регрессит")
	}
	if !strings.Contains(out, "ГРОМКИЙ") {
		t.Fatalf("нет громкой строки о удержанном пине:\n%s", out)
	}
}

// тот же payload поверх своего же пина (идемпотентный повторный deploy):
// равный sha — пин остаётся тем же объявлением (запись той же строки
// допустима, регресса нет).
func TestFiles_EnginePin_IdempotentSameEngine(t *testing.T) {
	body := []byte("same-engine")
	old := Payload
	Payload = buildTestPayload(t, body)
	t.Cleanup(func() { Payload = old })

	sha := wantEngineSHA(body)
	r, tr := enginePinRunner(t)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "EGPIN-BEGIN") {
			return "EGPIN-BEGIN\nversion=1.14.10 sha256=" + sha + "\nEGPIN-END\nsing-box version 1.14.10\n", nil
		}
		return "", nil
	}
	filesQuiet(t, r)
	for _, s := range tr.scripts {
		if strings.Contains(s, "> "+engineguard.PinPath) && !strings.Contains(s, "sha256="+sha) {
			t.Fatalf("идемпотентный deploy пишет ДРУГУЮ строку пина: %s", s)
		}
	}
}

// Клип транспорта (маркеры пробы потерялись) — НЕ «пина нет»: живой пин под
// обрезанным выводом различить нельзя, и запись была бы тихим регрессом
// защиты. Вердикт: громкий прокэйп (WARN, не FAIL — стек на роутере легитимно
// развёрнут; пин попробует следующий прогон).
func TestFiles_EnginePin_TruncatedProbeSkips(t *testing.T) {
	old := Payload
	Payload = buildTestPayload(t, []byte("some-engine"))
	t.Cleanup(func() { Payload = old })
	livePin := "version=1.14.11 sha256=" + wantEngineSHA([]byte("newer-engine"))
	r, tr := enginePinRunner(t)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "EGPIN-BEGIN") {
			return "EGPIN-BEGIN\n" + livePin[:20], nil // клик по середине пина
		}
		return "", nil
	}
	out := filesQuiet(t, r)
	joined := strings.Join(tr.scripts, "\n")
	if strings.Contains(joined, "> "+engineguard.PinPath) {
		t.Fatal("по обрезанной пробе записан пин — возможный регресс живого пина")
	}
	if !strings.Contains(out, "пропуск") && !strings.Contains(out, "пропущен") {
		t.Fatalf("нет громкой строки о пропуске пина:\n%s", out)
	}
}

// dry-run не связывается с роутером (конвенция deploy).
func TestFiles_EnginePin_DryNoSSH(t *testing.T) {
	old := Payload
	Payload = buildTestPayload(t, []byte("engine"))
	t.Cleanup(func() { Payload = old })
	r, tr := enginePinRunner(t)
	r.dry = true
	filesQuiet(t, r)
	for _, s := range tr.scripts {
		if strings.Contains(s, "engine.pin") {
			t.Fatalf("dry-run мутировал роутер: %s", s)
		}
	}
}
