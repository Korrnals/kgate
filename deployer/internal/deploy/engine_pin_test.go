package deploy

// engine_pin_test.go — E4-F1 (поле Netcraze 28.12): deploy-путь писал стек,
// но НЕ писал engine.pin — engine-guard на деплой-установке молчал
// «пин отсутствует — чек пропущен (легаси-инсталляция)», защита подмены
// движка была жива только на ipk-пути (postinst). Фикс: Files() после
// раскладки считает sha256 sing-box ИЗ PAYLOAD (декларативный артефакт, не
// полевое измерение) и пишет пин в том же формате, что ipk
// («version=<v> sha256=<hex>» + write-once бэкап); поверх живого пина —
// D-F3 (арбитраж каскада-Е, заменило ipk-зеркало): равный sha → та же декларация;
// payload строго НОВЕЕ пина → принимаем; payload строго СТАРШЕ → на
// deploy-пути пин смещается ВНИЗ ГРОМКО (перманентный mismatch
// «движок≠пин» с откатной подсказкой дороже осознанного даунгрейда стека);
// равная версия с другими байтами (tamper 25.12) / недоказуемый возраст —
// ГРОМКО держим старый пин.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"math/rand"
	"os"
	"os/exec"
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
	// C5 (S1): области nonce-маркированы; статические маркеры из атакерского
	// вывода парсером не читаются (форж-кейсы — TestParseEngineProbe_C5NonceOnly).
	// C8 (F-3): области несут trailing-сентинелы EGPOK/EGSOK (форма пробы C6).
	const n = "aabbccdd"
	pinned := func(body string) string {
		return "EGN-" + n + "\nEGPIN-" + n + "-BEGIN\n" + body + "EGPIN-" + n + "-END\nEGPOK-" + n + "\n"
	}
	shad := func(body string) string {
		if body == "" {
			return "EGSHA-" + n + "-BEGIN\nEGSHA-" + n + "-END\nEGSOK-" + n + "\n"
		}
		return "EGSHA-" + n + "-BEGIN\n" + body + "\nEGSHA-" + n + "-END\nEGSOK-" + n + "\n"
	}
	cases := []struct {
		name       string
		out        string
		wantPin    string
		wantHasPin bool
		wantVer    string
		wantSHA    string // измеренный sha живого EnginePath ("" — не измерено)
	}{
		{
			name:       "нет пина, версия есть",
			out:        pinned("") + "sing-box version 1.14.10\ncommit deadbeef\n",
			wantPin:    "",
			wantHasPin: false,
			wantVer:    "1.14.10",
			wantSHA:    "",
		},
		{
			name:       "живой пин + версия (upgrade-over-live)",
			out:        pinned("version=1.14.11 sha256=64063d77000000000000000000000000000000000000000000000000000000aa\n") + "sing-box version 1.14.10\n",
			wantPin:    "version=1.14.11 sha256=64063d77000000000000000000000000000000000000000000000000000000aa",
			wantHasPin: true,
			wantVer:    "1.14.10",
			wantSHA:    "",
		},
		{
			name:       "битый вывод версии — пин всё равно читается",
			out:        pinned("version= sha256=aaa\n") + "command not found\n",
			wantPin:    "version= sha256=aaa",
			wantHasPin: true,
			wantVer:    "",
			wantSHA:    "",
		},
		{
			name:       "маркеры потеряны (транспорт обрезал) — без пина, без версии",
			out:        "",
			wantPin:    "",
			wantHasPin: false,
			wantVer:    "",
			wantSHA:    "",
		},
		{
			// F-3 (каскад-Е C4): sha-область пробы
			name:       "EGSHA: sha256sum-форма (hex64 + путь)",
			out:        pinned("") + "sing-box version 1.14.10\n" + shad(strings.Repeat("ab", 32)+"  /opt/sbin/sing-box"),
			wantPin:    "",
			wantHasPin: false,
			wantVer:    "1.14.10",
			wantSHA:    strings.Repeat("ab", 32),
		},
		{
			name:       "EGSHA пусто (нет applet/файл пропал) — sha НЕ измерен",
			out:        pinned("") + shad(""),
			wantPin:    "",
			wantHasPin: false,
			wantVer:    "",
			wantSHA:    "",
		},
		{
			name:       "EGSHA мусор (таймаут-клип, короткий hex) — не форма",
			out:        shad("abc123  /opt/sbin/sing-box") + pinned(""),
			wantPin:    "",
			wantHasPin: false,
			wantVer:    "",
			wantSHA:    "",
		},
		{
			name:       "EGSHA без маркеров области — только EGSHA-строка в выводе движка не считается",
			out:        pinned("") + "sha256: EGSHA-" + n + "-BEGIN " + strings.Repeat("cd", 32) + "\n",
			wantPin:    "",
			wantHasPin: false,
			wantVer:    "",
			wantSHA:    "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pin, hasPin, ver, sha := parseEngineProbe(tc.out)
			if pin != tc.wantPin || hasPin != tc.wantHasPin || ver != tc.wantVer || sha != tc.wantSHA {
				t.Fatalf("получено (%q,%v,%q,%q), want (%q,%v,%q,%q)", pin, hasPin, ver, sha, tc.wantPin, tc.wantHasPin, tc.wantVer, tc.wantSHA)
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
		liveSHA  string // измеренный sha256 живого EnginePath ("" — не измерено)
		wantAct  enginePinAction
		wantSub  bool   // вердикт обязан нести Substitute (подмена доказана)
		contains string // подстрока Reason
	}{
		{"нет пина (свежий deploy после purge)", "", "1.14.10", fldSHA, "", pinWriteFirst, false, ""},
		{"битый пин", "мутор-не-пин", "1.14.10", fldSHA, "", pinWriteFirst, false, ""},
		{"легаси-пин без sha", "version=1.10.0", "1.14.10", fldSHA, "", pinWriteFirst, false, ""},
		{"равный sha — та же декларация (идемпотентный deploy)", "version=1.14.10 sha256=" + fldSHA, "1.14.10", fldSHA, "", pinWriteSame, false, ""},
		{"равный sha, пин без version-label — дополняем label", "version= sha256=" + fldSHA, "1.14.10", fldSHA, "", pinWriteSame, false, ""},
		// класс инцидента 25.12: равная версия с ДРУГИМИ байтами — не апгрейд,
		// единственный (помимо нечитаемого возраста/sha-мусора) класс keep
		{"равная версия, другой sha (tamper-класс) — держим пин", "version=1.14.11 sha256=" + fldSHA, "1.14.11", paySHA, paySHA, pinKeep, false, "sha differs"},
		// D-F3 (арбитраж каскада-Е): downgrade на deploy-пути — пин смещается
		// вниз ГРОМКО; «держим» остаётся за tamper-классом (равная версия,
		// другие байты) и sha-мусором — см. TestFiles_EnginePin_TamperKeepsPin.
		{"движок СТАРШЕ пина — даунгрейд deploy-путём: пишем громко (D-F3)", "version=1.14.11 sha256=" + fldSHA, "1.14.10", paySHA, paySHA, pinWriteDowngrade, false, "смещён вниз"},
		{"движок строго новее пина — апгрейд: пишем", "version=1.14.10 sha256=" + fldSHA, "1.14.11", paySHA, paySHA, pinWriteUpgrade, false, "строго новее"},
		{"пин без version-label + другой sha — возраст пина=0, payload строго новее: пишем (зеркало ipk eg_ver_gt)", "version= sha256=" + fldSHA, "1.14.11", paySHA, paySHA, pinWriteUpgrade, false, ""},
		{"payload-версия не измерена — возраст не доказать: держим", "version=1.14.10 sha256=" + fldSHA, "", paySHA, paySHA, pinKeep, false, "не измерена"},
		// S1 (security, каскад-Е): невалидный old.Version — в Reason только
		// placeholder, сырой токен (shell-меты) не едет ни в echo, ни в терминал
		{"нечитаемая версия живого пина — placeholder в Reason (S1)", "version=99.0.0$(id>/tmp/x) sha256=" + fldSHA, "1.14.10", paySHA, paySHA, pinWriteDowngrade, false, "нечитаемая версия"},
		// F-3 (design, каскад-Е C4): вердикт по ВЕРСИИ живого бинаря
		// недействителен при доказанной подмене (live sha ≠ payload sha).
		{"F-3: downgrade при доказанной подмене — pinKeep, не смещение", "version=1.14.11 sha256=" + fldSHA, "1.14.10", paySHA, strings.Repeat("ee", 32), pinKeep, true, "подмена"},
		{"F-3: upgrade при доказанной подмене — pinKeep (версия чужого не аргумент)", "version=1.14.10 sha256=" + fldSHA, "1.14.11", paySHA, strings.Repeat("ee", 32), pinKeep, true, "подмена"},
		{"F-3: равная версия/другой sha + подмена — pinKeep с формулировкой подмены", "version=1.14.11 sha256=" + fldSHA, "1.14.11", paySHA, strings.Repeat("ee", 32), pinKeep, true, "подмена"},
		{"F-3: первой записи подмена не мешает декларации (гард не должен слепнуть)", "", "1.14.10", paySHA, strings.Repeat("ee", 32), pinWriteFirst, true, "подмена"},
		{"F-3: та же декларация при подмене пишется, но бэкап не refresh", "version=1.14.10 sha256=" + paySHA, "1.14.10", paySHA, strings.Repeat("ee", 32), pinWriteSame, true, "подмена"},
		// S2 (каскад-Е C5): не измерено ≠ безопасно — на ветках СМЕНЫ версии
		// pinKeep: вердикт «старше/новее» по неподтверждённым байрам
		// недействителен, подмена не исключена (первая запись/та же
		// декларация — см. строки выше и TestDecideEnginePin_C5UnmeasuredKeeps).
		{"C5 S2: live sha не измерен на downgrade — pinKeep, пин держим", "version=1.14.11 sha256=" + fldSHA, "1.14.10", paySHA, "", pinKeep, false, "НЕ ИЗМЕРЕН"},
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
			d := decideEnginePin(old, oldOK, tc.newVer, tc.newSHA, tc.liveSHA)
			if d.Action != tc.wantAct {
				t.Fatalf("action = %v, want %v (reason %q)", d.Action, tc.wantAct, d.Reason)
			}
			if (d.Substitute != "") != tc.wantSub {
				t.Fatalf("Substitute=%q, хочу установленность %v", d.Substitute, tc.wantSub)
			}
			if tc.wantSub && d.Substitute != tc.liveSHA {
				t.Fatalf("Substitute=%q != live sha пробы %q", d.Substitute, tc.liveSHA)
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
		{"1.14.10", "1.14.10", false}, // равные — НЕ строго новее (класс инцидента)
		{"1.15.0", "1.14.11", true},
		{"2.0.0", "1.99.99", true},
		{"", "1.0.0", false}, // не-возраст не доказывает апгрейд
		{"1.15", "1.14.9", true},
		{"1.0.0", "", true}, // пин без label = возраст 0: любой измеримый новее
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
	for _, act := range []enginePinAction{pinWriteUpgrade, pinWriteDowngrade} {
		wr := enginePinScript(enginePinDecision{Action: act, Line: "version=1.14.11 sha256=" + sha})
		if !strings.Contains(wr, "cp -f /opt/sbin/sing-box /opt/etc/kgate/engine-backup/sing-box") {
			t.Fatalf("запись (%v) не обновляет бэкап (бэкап = объявленный движок, зеркало ipk accept-ветки)", act)
		}
	}
	keep := enginePinScript(enginePinDecision{Action: pinKeep, Reason: "не строго новее"})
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

// F-3 (design, каскад-Е C4): downgrade-sha-gate на уровне скрипта. До фикса
// скрипт mv-ит (фактически cp -f EnginePath→backup) БЕЗ гейта: вердикт
// «payload старше/новее» считался по ВЕРСИИ живого бинаря, а подмена в окне
// unpack→pin-step смещала пин по версии подмены И затирала engine-backup
// байтами подмены — restore-подсказка вела к отравленному бэкапу. Фикс:
// приняты-upgrade/downgrade и refresh бэкапа гейтятся live-sha==payload-sha;
// при доказанном неравенстве — pinKeep + сохранение чужого в
// engine-backup/deploy-sing-box-* (зеркало ipk-формы build-ipk.sh:134);
// легитимный downgrade ротирует backup→backup.prev перед перезаписью
// («как минимум» из находки — не сжигать последний хороший материал).
func TestEnginePinScript_LiveShaGateOnDowngrade(t *testing.T) {
	sha := wantEngineSHA([]byte("x"))
	alien := strings.Repeat("ee", 32)
	old := engineguard.Pin{Version: "1.14.11", SHA256: strings.Repeat("aa", 32)}

	// вердикт downgrade при live sha ≠ payload — смещения нет
	d := decideEnginePin(old, true, "1.14.10", sha, alien)
	if d.Action == pinWriteDowngrade || d.Action == pinWriteUpgrade {
		t.Fatalf("подмена не сместила вердикт в keep (D-F3 без sha-гейта = red): %v", d.Action)
	}
	if d.Action != pinKeep || d.Substitute != alien {
		t.Fatalf("ожидался pinKeep+Substitute, получено %v/%q", d.Action, d.Substitute)
	}
	// маркер «пин пишется» — PIN_MV=0 (инициализация write-ветки): свип
	// tmp-семей (W7 design F-7; с W8-D5 — tmpSweepLines на вершине скрипта,
	// до C11 он жил в evidence-блоке) тоже упоминает engine.pin.tmp.* в
	// rm-глобах, «.tmp» как подстрока больше не различает ветки.
	scr := enginePinScript(d)
	if strings.Contains(scr, "PIN_MV=0") {
		t.Fatalf("keep-ветка подмены пишет пин:\n%s", scr)
	}
	if strings.Contains(scr, "cp -f "+engineguard.EnginePath+" "+engineguard.BackupPath) {
		t.Fatalf("keep-ветка подмены refresh'ит бэкап байтами чужого (отравленный restore-источник):\n%s", scr)
	}
	if !strings.Contains(scr, "engine-backup/deploy-sing-box-"+alien[:12]) {
		t.Fatalf("чужой не сохранён уликой в ipk-зеркальной форме:\n%s", scr)
	}
	if !strings.Contains(scr, "ГРОМКИЙ") || !strings.Contains(scr, "подмена") {
		t.Fatalf("keep-подмена обязана быть громкой и называть подмену:\n%s", scr)
	}
	shSyntaxOK(t, "keep-substitution", scr)

	// легитимный downgrade (live sha == payload): пин смещён, бэкап refresh,
	// но prev-ротация ДО перезаписи
	ok := decideEnginePin(old, true, "1.14.10", sha, sha)
	if ok.Action != pinWriteDowngrade {
		t.Fatalf("живой sha равен payload — даунгрейд обязан приниматься (D-F3): %v", ok.Action)
	}
	wr := enginePinScript(ok)
	iPrev := strings.Index(wr, "mv -f "+engineguard.BackupPath+" "+engineguard.BackupPath+".prev")
	iCP := strings.Index(wr, "cp -f "+engineguard.EnginePath+" "+engineguard.BackupPath)
	if iPrev < 0 || iCP < 0 || iPrev > iCP {
		t.Fatalf("downgrade не ротирует backup→.prev перед refresh (потеря последнего хорошего материала):\n%s", wr)
	}
	shSyntaxOK(t, "downgrade-prev", wr)
}

// S1 (security, каскад-Е): old.Version из живого пина проходит ParsePin без
// валидации (engineguard.go:209-211 — произвольный токен) и раньше попадал в
// d.Reason сырым, а из Reason — в `echo "…"` роутерского sh (pinKeep/pinWrite-
// ветки). Врайт пина (скомпрометированный opkg-пакет — ровно threat-класс
// гарда) получал root-шелл на роутере; тот же Reason печатался в терминал
// оператора. Фикс: pinVerRE-валидация до подстановки (placeholder «нечитаемая
// версия») + shQuote всего embed-аргумента. Вектор: pin вида
// version=99.0.0$(id>/tmp/x).
func TestEnginePinScript_KeepReasonInjection(t *testing.T) {
	const fldSHA = "64063d77000000000000000000000000000000000000000000000000000000aa"
	old := engineguard.Pin{Version: "99.0.0$(id>/tmp/x)", SHA256: fldSHA}
	paySHA := strings.Repeat("bb", 32)

	check := func(name, scr string) {
		// W8 design D5: скрипт начинается с mkdir evDir + константного
		// tmp-свипа (tmpSweepLines). Свип законно несёт двойные кавычки
		// при-loop-дисциплины («rm без word-splitting», тот же класс F-4) и
		// литералы $p/$$ — данных в нём нет. Снимаем mkdir-строку и свип
		// перед кавычечными проверками; если свип перестал стоять сразу за
		// mkdir (или исчез) — это дрейф формы C12, тест краснеет здесь.
		if i := strings.Index(scr, "\n"); i < 0 || !strings.HasPrefix(scr, "mkdir -p ") {
			t.Fatalf("%s: скрипт потерял mkdir-префикс (форма enginePinScript):\n%s", name, scr)
		} else {
			scr = scr[i+1:]
		}
		if !strings.HasPrefix(scr, tmpSweepLines()) {
			t.Fatalf("%s: tmp-свип не на позиции НАЧАЛА (после mkdir) скрипта (W8-D5):\n%s", name, scr)
		}
		scr = scr[len(tmpSweepLines()):]
		for _, meta := range []string{"$(id", "`", `"; `, "$(("} {
			if strings.Contains(scr, meta) {
				t.Fatalf("%s: shell-мета %q протекла в скрипт:\n%s", name, meta, scr)
			}
		}
		// кавычки: после shQuote и снятия свипа скрипт не содержит ДВОЙНЫХ
		// кавычек вообще, а одинарные сбалансированы (последовательность
		// '\'' — экранирование)
		if strings.Contains(scr, `"`) {
			t.Fatalf("%s: echo-embed в двойных кавычках остался (канал $()/backtick):\n%s", name, scr)
		}
		if c := strings.Count(strings.ReplaceAll(scr, `'\''`, ""), "'"); c%2 != 0 {
			t.Fatalf("%s: незакрытые одинарные кавычки (%d):\n%s", name, c, scr)
		}
	}

	// keep (tamper-равенство чисел: {99,0,0} vs 99.0.0 — та же версия);
	// live sha == payload (подмены нет) — иначе F-3-гейт уводит вердикт в
	// подменную ветку раньше tamper-сравнения
	keepD := decideEnginePin(old, true, "99.0.0", paySHA, paySHA)
	if keepD.Action != pinKeep {
		t.Fatalf("tamper-класс должен держать пин, получили %v (reason %q)", keepD.Action, keepD.Reason)
	}
	if strings.Contains(keepD.Reason, "99.0.0$(id") || !strings.Contains(keepD.Reason, "нечитаемая версия") {
		t.Fatalf("сырой old.Version протёк в Reason (терминал-канал S1): %q", keepD.Reason)
	}
	check("pinKeep", enginePinScript(keepD))

	// downgrade-write (payload численно младше) — Reason с placeholder;
	// live sha == payload (F-3-гейт открыт)
	dg := decideEnginePin(old, true, "1.14.10", paySHA, paySHA)
	if dg.Action != pinWriteDowngrade {
		t.Fatalf("даунгрейд deploy-путём обязан писать пин (D-F3), получили %v", dg.Action)
	}
	if strings.Contains(dg.Reason, "99.0.0$(id") {
		t.Fatalf("сырой old.Version в downgrade-Reason: %q", dg.Reason)
	}
	scr := enginePinScript(dg)
	check("pinWriteDowngrade", scr)
	if !strings.Contains(scr, "смещён вниз") {
		t.Fatalf("downgrade не громкий в echo роутера:\n%s", scr)
	}

	// прямое построение решения с инъекционным Reason (глубина обороны): даже
	// мимо decideEnginePin embed квотирует весь аргумент. Проверяем не строкой
	// (заквотированный текст обязан остаться читаемым), а синтаксисом:
	// sh -n ловит разрыв кавытации/висячий оператор; плюс паритет кавычек.
	sneaky := enginePinScript(enginePinDecision{Action: pinKeep, Reason: "x'); reboot; echo ('y"})
	shSyntaxOK(t, "sneaky-Reason", sneaky)
	shSyntaxOK(t, "keep", enginePinScript(keepD))
	shSyntaxOK(t, "downgrade", scr)
}

// shSyntaxOK — скрипт вердикта обязан быть валидным POSIX sh (синтаксис —
// первое, что ломает quote-разрыв; исполнения нет).
func shSyntaxOK(t *testing.T, name, script string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "pin-script-*.sh")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(script); err != nil {
		t.Fatal(err)
	}
	f.Close()
	out, err := exec.Command("sh", "-n", f.Name()).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: sh -n отверг скрипт (%v): %s\n%s", name, err, out, script)
	}
}

// F5 (security, каскад-Е): проба `sing-box version` без бюджета — чужой/битый
// бинарь на роутере вешает ssh-сессию деплоя. Бюджет 5с — семья
// execEngineVersion (daemon, ctx 5s). Ветка обрезанной пробы (маркеры
// потеряны) остаётся — timeout режет ХВОСТ версии, не пин.
// C10 P1 (переписаны ЛИТЕРАЛЬНЫЕ пины вызовов): на поле (Netcraze 29.12)
// applet timeout нет в PATH — бюджеты живут в присваиваниях гейта
// (`T5="timeout 5"`/`T20="timeout 20"`), вызовы идут через $T5/$T20.
// Смысл пинов сохранён: бюджет над вызовом существует, чтение пина — вне
// бюджета, sha-бюджет отдельный и щедрее.
func TestEnginePinProbeScript_Budget(t *testing.T) {
	probe := enginePinProbeScript()
	if !strings.Contains(probe, `T5="timeout 5"`) || !strings.Contains(probe, `$T5 `+engineguard.EnginePath+` version`) {
		t.Fatalf("проба версии без бюджета timeout 5 (гейт/вызов $T5) — бюджет не выше демоновского ctx:\n%s", probe)
	}
	if !strings.Contains(probe, "| head -n 2") {
		t.Fatal("best-effort хвост пробы потерян (W7 design F-8: head -n форма)")
	}
	// W7 design F-1: оба вызова EnginePath — под [ -f ]-stat-гейтом
	// (FIFO/chardev отсекаются до висячего open; симметрия с postinst).
	if !strings.Contains(probe, `[ -f `+engineguard.EnginePath+` ] && $T5 `+engineguard.EnginePath+` version`) ||
		!strings.Contains(probe, `[ -f `+engineguard.EnginePath+` ] && $T20 sha256sum `+engineguard.EnginePath) {
		t.Fatalf("проба потеряла [ -f EnginePath ]-гейт вызовов:\n%s", probe)
	}
	// маркеры пина — вне бюджета timeout: пин читается всегда (C5: маркеры
	// nonce-развёрнутые, литерал в скрипте — $N). Якорь — САМ ВЫЗОВ $T5
	// (гейт-присваивание обязано стоять после EGPOK — TestEnginePinProbeScript_AppletGateC10).
	if i := strings.Index(probe, "$T5 "); i < strings.Index(probe, `EGPIN-$N-END`) {
		t.Fatal("вызов бюджета $T5 поставлен ДО EGPIN-END — пин пробы под бюджетом")
	}
	// F-3 (каскад-Е C4): sha живого EnginePath — часть пробы. Бюджет отдельный
	// и щедрее версии (sha256sum ~30MB на мультисекундных CPU не влезает в
	// 5s; висячий спец-файл гасится тем же timeout — C10: когда applet есть),
	// область — за EGPIN-END (маркеры пина вне бюджетов),
	// форма вывода — sha256sum + head -1.
	if !strings.Contains(probe, "sha256sum "+engineguard.EnginePath) {
		t.Fatalf("проба не меряет sha256 живого EnginePath (гейт подмены F-3):\n%s", probe)
	}
	if !strings.Contains(probe, `T20="timeout 20"`) || !strings.Contains(probe, `$T20 sha256sum `+engineguard.EnginePath) {
		t.Fatalf("sha256sum не под бюджетом $T20 (timeout 20):\n%s", probe)
	}
	if i := strings.Index(probe, `EGSHA-$N-BEGIN`); i <= strings.Index(probe, `EGPIN-$N-END`) {
		t.Fatal("EGSHA-маркер влез в область пина — форма разбора поедет")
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
	// шаблон постинста: тот же порядок/разделители (читаем скрипт сборки).
	// C10 P2 (design D2): публикация пина — через tmp+mv+read-back, но
	// ШАБЛОН СТРОКИ неизменен и пишется в "$EG_PT" (обе write-ветки).
	scr, err := os.ReadFile("../../../scripts/build-ipk.sh")
	if err != nil {
		t.Fatalf("build-ipk.sh: %v", err)
	}
	s := string(scr)
	if !strings.Contains(s, `echo "version=$EG_DECL_VER sha256=$EG_DECL_SHA" > "$EG_PT"`) {
		t.Fatal("шаблон pin-строки в build-ipk.sh изменился — синхронизируй FormatPin (канон близнецов)")
	}
	if strings.Contains(s, `sha256=$EG_DECL_SHA" > "$EG_PIN"`) {
		t.Fatal("пин postinst снова пишется неатомарно (echo прямо в $EG_PIN)")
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
		if strings.Contains(script, "EGPIN-$N-BEGIN") {
			return c5ProbeRender(t, script, "", "sing-box version 1.14.10", ""), nil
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

// D-F3 (арбитраж каскада-Е, находка design F3): downgrade на deploy-пути
// — payload старше живого пина — раньше оставлял ПЕРМАНЕНТНЫЙ mismatch
// «движок≠пин»: демон вменяет его подменой с откатной подсказкой, а стек
// легитимно другой (purge→deploy другого артефакта). Решение: пин смещается
// вниз вместе со стеком ГРОМКО («пин смещён вниз N→M (deploy-путь,
// осознанно)»); «держим» остаётся только для tamper-класса (равная версия,
// другие байты) и sha-мусора — см. TestFiles_EnginePin_TamperKeepsPin.
// Прежний пин этого вектора — TestFiles_EnginePin_UpgradeOverLiveNoRegress
// (no regress) — снят арбитражем осознанно.
func TestFiles_EnginePin_DowngradeWritesLoud(t *testing.T) {
	old := Payload
	Payload = buildTestPayload(t, []byte("older-engine"))
	t.Cleanup(func() { Payload = old })

	livePin := "version=1.14.11 sha256=" + wantEngineSHA([]byte("newer-engine"))
	r, tr := enginePinRunner(t)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "EGPIN-$N-BEGIN") {
			// легитимный downgrade: sha живого == sha payload (иначе C5 S2
			// держит пин: неизмеренный/чужой sha не аргумент для смещения)
			return c5ProbeRender(t, script, livePin, "sing-box version 1.14.10",
				wantEngineSHA([]byte("older-engine"))+"  "+engineguard.EnginePath), nil
		}
		return "", nil
	}
	out := filesQuiet(t, r)

	joined := strings.Join(tr.scripts, "\n")
	if !strings.Contains(joined, "PIN_MV=0") {
		t.Fatal("downgrade deploy-путём не сместил пин — mismatch «движок≠пин» вечен (D-F3)")
	}
	if !strings.Contains(joined, "version=1.14.10 sha256="+wantEngineSHA([]byte("older-engine"))) {
		t.Fatalf("пин не равен payload-декларации (старый пин смещён не тем значением):\n%s", joined)
	}
	if !strings.Contains(joined, "смещён вниз") {
		t.Fatalf("echo роутера не громкое про смещение:\n%s", joined)
	}
	if !strings.Contains(out, "ГРОМКИЙ") {
		t.Fatalf("нет громкой консоли о смещении пина вниз:\n%s", out)
	}
	// бэкап refresh — зеркало accept-ветки ipk (бэкап = объявленный движок)
	if !strings.Contains(joined, "cp -f /opt/sbin/sing-box /opt/etc/kgate/engine-backup/sing-box") {
		t.Fatal("downgrade-запись не обновила бэкап restore-источника")
	}
}

// tamper-класс (инцидент 25.12): равная версия payload с ДРУГИМИ байтами —
// пин держится (no regress живой защиты), скрипт-регресс не emission.
func TestFiles_EnginePin_TamperKeepsPin(t *testing.T) {
	old := Payload
	Payload = buildTestPayload(t, []byte("same-version-other-bytes"))
	t.Cleanup(func() { Payload = old })

	livePin := "version=1.14.10 sha256=" + wantEngineSHA([]byte("field-engine"))
	r, tr := enginePinRunner(t)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "EGPIN-$N-BEGIN") {
			// sha живого == payload (байты на поле — из этого же deploy),
			// пин поля с другим sha равной версии → tamper-класс
			return c5ProbeRender(t, script, livePin, "sing-box version 1.14.10",
				wantEngineSHA([]byte("same-version-other-bytes"))+"  "+engineguard.EnginePath), nil
		}
		return "", nil
	}
	out := filesQuiet(t, r)

	joined := strings.Join(tr.scripts, "\n")
	if strings.Contains(joined, "PIN_MV=0") {
		t.Fatal("deploy перезаписал пин движком РАВНОЙ версии с другими байтами — tamper не замечен")
	}
	if !strings.Contains(out, "ГРОМКИЙ") {
		t.Fatalf("нет громкой строки об удержанном пине:\n%s", out)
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
		if strings.Contains(script, "EGPIN-$N-BEGIN") {
			return c5ProbeRender(t, script, "version=1.14.10 sha256="+sha, "sing-box version 1.14.10", sha+"  "+engineguard.EnginePath), nil
		}
		return "", nil
	}
	filesQuiet(t, r)
	for _, s := range tr.scripts {
		if strings.Contains(s, "PIN_MV=0") && !strings.Contains(s, "sha256="+sha) {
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
		if strings.Contains(script, "EGPIN-$N-BEGIN") {
			n := c5ProbeScriptNonce(t, script)
			// клик по середине пина: nonce-строка есть, закрытия области нет
			return "EGN-" + n + "\nEGPIN-" + n + "-BEGIN\n" + livePin[:20], nil
		}
		return "", nil
	}
	out := filesQuiet(t, r)
	joined := strings.Join(tr.scripts, "\n")
	if strings.Contains(joined, "PIN_MV=0") {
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
