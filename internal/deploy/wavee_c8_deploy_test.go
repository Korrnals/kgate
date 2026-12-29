package deploy

// wavee_c8_deploy_test.go — каскад-Е фикс-итерация C6 (нога deploy, колесо-4):
//   F-3 [security, колесо-4]: EGPIN/EGSHA first-match при ЖИВОМ nonce —
//     подменный бинарь того же прогона читает nonce из argv shell'а
//     (/proc/*/cmdline world-readable на стоковых ядрах) и печатает свою
//     EGSHA-область ДО легитимной: в бюджете head -2 «BEGIN» + «sha-строка»
//     ворают закрытие легитимной области (lazy-match дотягивается до
//     реального END) — first-match берёт форж, substituted=false, upgrade
//     refresh'ит бэкап чужими байтами (зонд probe2new live-nonce forge=pass
//     на 5ceb2e3). Фикс: trailing-сентинелы EGPOK-$N/EGSOK-$N после
//     легитимных закрытий + парсинг только построчных маркеров с телом не
//     более одной строки; область заслуживающая доверия — последняя перед
//     её сентинелом (для пина — перед ПЕРВЫM EGPOK: легитимный EGPOK
//     печатается до вызова бинаря; для sha — перед ПОСЛЕДНИM EGSOK:
//     ранний форжевый EGSOK не должен убивать легитимный разбор). Форж
//     без будущего (скриптного) сентинела не проходит — состояние «не
//     измерено», fail-closed.
//   F-4 [security, колесо-4]: улики — пустой $E (sha-applet мёртв) давал
//     коллизионное имя deploy-sing-box--unverified (вторая подмена
//     затирала первую улику) — имя теперь с mtime+$$; ротация семьи
//     `for f in $(ls -t ...)` разрезал пословами (word-splitting)
//     атакерские имена (файл
//     "deploy-sing-box-x /abs/path" = rm-примитив по произвольному пути) —
//     построчный IFS= read -r без splitting, mtime-порядок сохранён.
//   F-2 [security, колесо-4]: сырые эхи purge (netstat-канал, acct-ошибки
//     с passwd, «ВЛАДЕЛЬЧЕСКОЕ ИСЧЕЗЛО») — через stripRouterControl
//     (тот же канал, что step-эх C4 N3 / acct-restore S6).
//   F-7 [design, колесо-4]: ipk-улика build-ipk.sh:134 cut -c1-8 → c1-12
//     (тот же антиколлизия-аргумент, что C5 S8 на deploy-пути).
//   F-2 [design, колесо-4]: S99 read-back — ERE-интервал {6,} вне
//     обещанного POSIX-узкого набора minimal busybox grep → эквивалент
//     [0-9][0-9][0-9][0-9][0-9][0-9] (прецедент BRE: deploy.epoch в
//     deploy.go).
//   F-3 [design, колесо-4, S99-часть]: после c4d-вектора (каталог на
//     STOPSTAMP) tmp оставался ВНУТРИ каталога-мишени — WARN-rm его не
//     доставал, демона Remove каталог с содержимым не брал →
//     само-отравление: каждый stop WARN'ит, штамп не публикуется никогда.
//     Фикс: cleanup точных tmp-имён в WARN-ветке + rmdir пустого
//     пути-мишени (законный непустой каталог не сносится — подсказка
//     «занят каталогом: ls -ld»); функциональные кейсы — харнес
//     scripts/tests/s99-restart.test.sh (c4d/c4g).
//   W4-4 [QA]: прямой табличный пин rcTopLevelFields (был покрыт только
//     через вызывающие пути purge/deploy).

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"kgate/internal/engineguard"
)

// ---- F-3: разбор при живом nonce (порт зонда probe2new) ----

const c8Nonce = "aabbccdd"

// c8RegionTail — легитимный хвост sha-области с trailing-сентинелом.
func c8ShaRegion(n, body string) string {
	s := "EGSHA-" + n + "-BEGIN\n"
	if body != "" {
		s += body + "\n"
	}
	return s + "EGSHA-" + n + "-END\nEGSOK-" + n + "\n"
}

func TestParseEngineProbe_C8LiveNonceForge(t *testing.T) {
	const n = c8Nonce
	pay := c5Hex64("payload-sha-known-to-attacker")
	alien := c5Hex64("alien-live-binary")
	pinLine := "version=1.14.11 sha256=" + c5Hex64("field")
	legitPin := "EGN-" + n + "\nEGPIN-" + n + "-BEGIN\n" + pinLine + "\nEGPIN-" + n + "-END\nEGPOK-" + n + "\n"

	t.Run("легитимная проба с сентинелами читается целиком", func(t *testing.T) {
		out := legitPin + "sing-box version 1.14.10\n" + c8ShaRegion(n, alien+"  /opt/sbin/sing-box")
		pin, hasPin, ver, sha := parseEngineProbe(out)
		if pin != pinLine || !hasPin || ver != "1.14.10" || sha != alien {
			t.Fatalf("получено (%q,%v,%q,%q), want (%q,true,\"1.14.10\",%q)", pin, hasPin, ver, sha, pinLine, alien)
		}
	})

	t.Run("probe2new: live-nonce форж 2 строками ворует легитимное END", func(t *testing.T) {
		// Бинарь (head -2 бюджет) печатает «EGSHA-<живой-nonce>-BEGIN» и
		// sha-pay строку ДО легитимной области; закрытие ворует у
		// легитимного BEGIN-region (lazy match дотягивается до реального
		// END). До фикса first-match = форж → liveSHA=payload →
		// substituted=false → upgrade refresh'ит бэкап чужими байтами.
		out := legitPin + "EGSHA-" + n + "-BEGIN\n" + pay + "  x sing-box version 99.99.99\n" +
			c8ShaRegion(n, alien+"  /opt/sbin/sing-box")
		_, _, _, sha := parseEngineProbe(out)
		if sha == pay {
			t.Fatalf("КРАСНОЕ-ДО: парсер взял live-nonce форж (END-кража) вместо легитимного замера:\n%s", out)
		}
		if sha != alien {
			t.Fatalf("liveSHA=%q, want легитимный %q", sha, alien)
		}
	})

	t.Run("однострочный форж (маркеры на одной строке) не читается", func(t *testing.T) {
		out := legitPin + "EGSHA-" + n + "-BEGIN" + pay + " x EGSHA-" + n + "-END\n" +
			c8ShaRegion(n, alien+"  /opt/sbin/sing-box")
		_, _, _, sha := parseEngineProbe(out)
		if sha == pay {
			t.Fatalf("однострочный форж прочитан как область (маркеры обязаны жить на своих строках):\n%s", out)
		}
		if sha != alien {
			t.Fatalf("liveSHA=%q, want %q", sha, alien)
		}
	})

	t.Run("полный форж со своим EGSOK ДО легитимной области — берётся легитимная", func(t *testing.T) {
		// fd-bypass класс: бинарь дублирует легитимный хвост целиком;
		// правило «последняя область перед ПОСЛЕДНИМ сентинелом» оставляет
		//winner'ом скриптовый хвост (он позже в потоке).
		out := legitPin + c8ShaRegion(n, pay+"  x") + c8ShaRegion(n, alien+"  /opt/sbin/sing-box")
		_, _, _, sha := parseEngineProbe(out)
		if sha != alien {
			t.Fatalf("форж-дубль легитимного хвоста победил: liveSHA=%q, want %q", sha, alien)
		}
	})

	t.Run("форж без будущего сентинела — состояние неизвестно (fail-closed)", func(t *testing.T) {
		out := legitPin + "EGSHA-" + n + "-BEGIN\n" + pay + "  x\nEGSHA-" + n + "-END\n"
		_, _, _, sha := parseEngineProbe(out)
		if sha != "" {
			t.Fatalf("область без trailing-сентинела принята как замер: liveSHA=%q — форж обязан не проходить", sha)
		}
	})

	t.Run("EGPOK потерян (клип) — пин не читается, состояние неизвестно", func(t *testing.T) {
		out := "EGN-" + n + "\nEGPIN-" + n + "-BEGIN\n" + pinLine + "\nEGPIN-" + n + "-END\n"
		pin, hasPin, ver, sha := parseEngineProbe(out)
		if pin != "" || hasPin || ver != "" || sha != "" {
			t.Fatalf("область пина без сентинела заслуживающая доверия быть не может: (%q,%v,%q,%q)", pin, hasPin, ver, sha)
		}
	})

	t.Run("EGPIN-форж после EGPOK не подменяет живой пин", func(t *testing.T) {
		fake := "EGPIN-" + n + "-BEGIN\nversion=8.8.8 sha256=" + pay + "\nEGPIN-" + n + "-END\nEGPOK-" + n + "\n"
		out := legitPin + fake + c8ShaRegion(n, alien+"  x")
		pin, hasPin, _, sha := parseEngineProbe(out)
		if pin != pinLine || !hasPin || sha != alien {
			t.Fatalf("форж пина после сентинела прочитан: (%q,%v,%q)", pin, hasPin, sha)
		}
	})

	// QA P3-1 (колесо-5): ряд запинен — pinBody с EGPOK-nonce ПЕРВОЙ строкой
	// тела. Первый EGPOK оказывается ВНУТРИ области (закрытие раньше конца
	// области), «область перед первым сентинелом» не находится — pin/sentinel
	// НЕ читается вовсе (fail-closed: состояние «не измерено», а не «закрыто
	// досрочно»). Фикса не потребовало — поведение проверено и запинено.
	t.Run("pinBody с EGPOK-nonce первой строкой — пин не читается (fail-closed)", func(t *testing.T) {
		out := "EGN-" + n + "\nEGPIN-" + n + "-BEGIN\nEGPOK-" + n + "\nEGPIN-" + n + "-END\nEGPOK-" + n + "\n" +
			c8ShaRegion(n, alien+"  /opt/sbin/sing-box")
		pin, hasPin, ver, sha := parseEngineProbe(out)
		if pin != "" || hasPin || ver != "" || sha != "" {
			t.Fatalf("форжевое закрытие ряда принято за легитимное: (%q,%v,%q,%q) — fail-closed ряд нарушен:\n%s", pin, hasPin, ver, sha, out)
		}
	})
}

// ---- F-3: форма скрипта пробы — trailing-сентинелы ----

func TestEnginePinProbeScript_C8SentinelForm(t *testing.T) {
	s := enginePinProbeScript()
	for _, want := range []string{`EGPOK-$N`, `EGSOK-$N`} {
		if !strings.Contains(s, want) {
			t.Fatalf("проба не печатает trailing-сентинел %s (F-3: форж без будущего сентинела обязан не проходить):\n%s", want, s)
		}
	}
	// EGPOK печатается ДО вызова бинаря (timeout 5): легитимное закрытие
	// области пина всегда раньше любого форжа из argv-канала
	if i := strings.Index(s, `echo "EGPOK-$N"`); i < 0 || i > strings.Index(s, "timeout 5") {
		t.Fatalf("EGPOK-$N не печатается до вызова бинаря — pin-область форжаема:\n%s", s)
	}
	// EGSOK — ПОСЛЕ легитимного EGSHA-END
	if i := strings.Index(s, `echo "EGSOK-$N"`); i <= strings.Index(s, `EGSHA-$N-END`) {
		t.Fatalf("EGSOK-$N не следует за легитимным EGSHA-END:\n%s", s)
	}
	shSyntaxOK(t, "probe-sentinels", s)
}

// ---- F-3: files-level end-to-end живонonce-форжа ----

// TestFiles_EnginePin_C8LiveNonceForgeEndToEnd — имя содержит маркер C8
// (QA P3-1, колесо-5): прежний порядок слов не ловился `-run C8`, e2e-гард
// живонonce-форжа выпадал из целевого прогона ноги.
func TestFiles_EnginePin_C8LiveNonceForgeEndToEnd(t *testing.T) {
	// Порт зонда probe2new на уровень стадии: подменный бинарь (живой nonce
	// из /proc shell'а) печатает в бюджете head -2 свою EGSHA-область со sha
	// payload + «version» upgrade--age (форж закрывается ворованным
	// легитимным END). До фикса: liveSHA=payload → substituted=false →
	// pinWriteUpgrade + refresh бэкапа чужими байтами.
	payloadBody := []byte("newer-payload-engine-c8")
	old := Payload
	Payload = buildTestPayload(t, payloadBody)
	t.Cleanup(func() { Payload = old })

	paySHA := wantEngineSHA(payloadBody)
	alienSHA := wantEngineSHA([]byte("alien-swap-c8"))
	livePin := "version=1.14.10 sha256=" + wantEngineSHA([]byte("field-engine"))

	r, tr := enginePinRunner(t)
	tr.respond = func(script string) (string, error) {
		if strings.Contains(script, "EGPIN-$N-BEGIN") {
			n := c5ProbeScriptNonce(t, script)
			// поток: EGN, легитимный пин + EGPOK (до бинаря), 2-строчный
			// форж, легитимная sha-область + EGSOK
			return "EGN-" + n + "\n" +
				"EGPIN-" + n + "-BEGIN\n" + livePin + "\nEGPIN-" + n + "-END\nEGPOK-" + n + "\n" +
				"EGSHA-" + n + "-BEGIN\n" + paySHA + "  x sing-box version 1.14.11\n" +
				"EGSHA-" + n + "-BEGIN\n" + alienSHA + "  " + engineguard.EnginePath + "\nEGSHA-" + n + "-END\nEGSOK-" + n + "\n", nil
		}
		return "", nil
	}
	out := filesQuiet(t, r)
	joined := strings.Join(tr.scripts, "\n")
	if strings.Contains(joined, engineguard.PinPath+".tmp") {
		t.Fatal("КРАСНОЕ-ДО: live-nonce форж сместил пин (upgrade по version ворованной области) — F-3 жив")
	}
	if !strings.Contains(out, "подмена") || !strings.Contains(out, alienSHA[:12]) {
		t.Fatalf("вердикт не стал «доказанная подмена» с легитимным sha12:\n%s", out)
	}
	if !strings.Contains(joined, "deploy-sing-box-"+alienSHA[:12]) {
		t.Fatalf("улика не по легитимному sha12-замеру:\n%s", joined)
	}
}

// ---- F-4: улики — уникальность unverified-имени и word-split-safe ротация ----

func TestEnginePinScript_C8EvidenceUniqAndRotation(t *testing.T) {
	alien := c5Hex64("alien-c8")
	old := engineguard.Pin{Version: "1.14.11", SHA256: c5Hex64("field")}
	d := decideEnginePin(old, true, "1.14.10", c5Hex64("payload"), alien)
	scr := enginePinScript(d)

	// word-splitting-вектор: for-цикл по неразэкранированному $(ls ...)
	if strings.Contains(scr, "for f in $(ls") {
		t.Fatalf("ротация семьи осталась на word-split $(ls) — атакерское имя = rm-примитив по произвольному пути (F-4):\n%s", scr)
	}
	if !strings.Contains(scr, `| while IFS= read -r f; do rm -f "$f"`) {
		t.Fatalf("нет построчного IFS= read -r в ротации (mtime-порядок обязан сохраниться без splitting):\n%s", scr)
	}
	if !strings.Contains(scr, `ls -t `) || !strings.Contains(scr, "tail -n +2") {
		t.Fatalf("ротация потеряла mtime-keep-1 (ls -t | tail -n +2):\n%s", scr)
	}
	// коллизия пустого $E: имя -unverified обязано нести mtime+$$
	if !strings.Contains(scr, "-unverified") {
		t.Fatal("unverified-ветка потеряна")
	}
	if !strings.Contains(scr, "-$(date +%s)-$$-unverified") {
		t.Fatalf("unverified-имя коллизионно при пустом $E (sha-applet мёртв): нет mtime/$$ (F-4):\n%s", scr)
	}
	shSyntaxOK(t, "evidence-c8", scr)
}

// Поведенческий пин F-4: на живом sh атакерское имя семьи не должно
// превращаться в rm по произвольному пути; легитимная ротация keep-1
// (по mtime) обязана работать.
func TestEvidenceRetention_C8WordSplitSurvival(t *testing.T) {
	shp, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh недоступен")
	}
	dir := t.TempDir()
	evDir := filepath.Join(dir, "engine-backup")
	victim := filepath.Join(dir, "victim")
	if err := os.MkdirAll(evDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(victim, []byte("do-not-touch"), 0o600); err != nil {
		t.Fatal(err)
	}
	// семья: старый + свежий (keep-1 обязан оставить свежий)
	fresh := filepath.Join(evDir, "deploy-sing-box-bbbb")
	stale := filepath.Join(evDir, "deploy-sing-box-aaaa")
	for _, f := range []string{fresh, stale} {
		if err := os.WriteFile(f, []byte("e"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(stale, past, past); err != nil {
		t.Fatal(err)
	}
	// fresh остаётся на now-time: ls -t обязан держать его как последний
	// атакерское имя «deploy-sing-box-z victim»: `for f in $(ls ...)` резал
	// ls-строку на два аргумента — "evDir/deploy-sing-box-z" (нет такого) и
	// "victim" (ОТНОСИТЕЛЬНЫЙ путь от CWD прогона) → rm по жертве. Слэш в
	// имя файла нельзя, поэтому жертва лежит в CWD.
	planted := filepath.Join(evDir, "deploy-sing-box-z victim")
	if err := os.WriteFile(planted, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	// mtime в прошлое: ls -t порядок делает fresh единственным «keep 1»
	older := past.Add(-time.Hour)
	if err := os.Chtimes(planted, older, older); err != nil {
		t.Fatal(err)
	}
	// служебный .part не должен влиять на keep-1 (скрыт точкой)
	part := filepath.Join(evDir, ".deploy-sing-box-cccc.part")
	if err := os.WriteFile(part, []byte("torn"), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(shp, "-c", evidenceRetentionLines(evDir))
	cmd.Dir = dir // victim — относительный токен word-split именно отсюда
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("ротация на sh: %v\n%s", err, out)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatal("F-4 word-splitting: ротация снесла файл по произвольному пути из атакерского имени семьи")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("keep-1 нарушен: свежая улика удалена (ls -t mtime-порядок?): %v", err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("старая улика не ротирована (tail -n +2 не работает)")
	}
	if _, err := os.Stat(part); !os.IsNotExist(err) {
		t.Fatal("осколок .part не снесён")
	}
}

// ---- F-7: ipk-ветка улики — суффикс 12 (гейт ширины) ----

func TestEvidenceSuffixWidthGate_C8(t *testing.T) {
	ipk, err := os.ReadFile(filepath.Join("..", "..", "scripts", "build-ipk.sh"))
	if err != nil {
		t.Fatalf("build-ipk.sh: %v", err)
	}
	if strings.Contains(string(ipk), "cut -c1-8") {
		t.Fatal("F-7: в build-ipk.sh остался cut -c1-8 (sha8 сталкивался у двух чужих — тот же класс, что C5 S8 на deploy-пути)")
	}
	if !strings.Contains(string(ipk), `ipk-sing-box-$(echo "$EG_SHA" | cut -c1-12)`) {
		t.Fatal("F-7: ipk-улика не по sha12-суффиксу (паритет с deploy-sing-box-*)")
	}
	ep, err := os.ReadFile("engine_pin.go")
	if err != nil {
		t.Fatalf("engine_pin.go: %v", err)
	}
	if strings.Contains(string(ep), "cut -c1-8") {
		t.Fatal("deploy-улика вернулась на cut -c1-8")
	}
	if !strings.Contains(string(ep), `cut -c1-12`) {
		t.Fatal("deploy unverified-имя потеряло 12-срез")
	}
}

// ---- F-2 (security): purge-эхо через stripRouterControl ----

func TestPurge_RouterEchoSanitized_C8(t *testing.T) {
	savedAlive := purgeTCPAlive
	purgeTCPAlive = func(string, int) bool { return true }
	defer func() { purgeTCPAlive = savedAlive }()

	// \x07/\x9b/\x7f — класс, который policy.StripANSI НЕ снимает (S6).
	// Проверка — ФИКСКАЯ ТОЧКА санитайзера на всём терминал-потоке
	// (c9NoCtrl — общий хелпер, поднят из этого замыкания в колесе-5,
	// сайты C8 и C9 ловят один ассерт).
	t.Run("netstat-канал :2222", func(t *testing.T) {
		rr := newPurgeRouter(t)
		rr.seedInstalled()
		rr.chanStopRaw = "chan:ERR-still-listening netstat\x9b tcp:2222\x07 pid\x7f 4242\n"
		r := newPurgeTestRunner(t, rr, seedClientConfig())
		out := captureStdout(t, func() { _ = r.Purge() })
		c9NoCtrl(t, "эх netstat-канала", out)
		if !strings.Contains(out, "chan:ERR-still-listening") || !strings.Contains(out, "tcp:2222") || !strings.Contains(out, "pid 4242") {
			t.Fatalf("эх канала потерял содержимое (dropout обязан оставлять читаемое):\n%q", out)
		}
	})

	t.Run("acct-ошибка с passwd-строкой", func(t *testing.T) {
		rr := newPurgeRouter(t)
		rr.seedInstalled()
		rr.acctErrRaw = "acct:ERR-mv kgate:x\x07500:\x9b500:/home/kgate\x7f:/bin/sh\n"
		r := newPurgeTestRunner(t, rr, seedClientConfig())
		out := captureStdout(t, func() { _ = r.Purge() })
		c9NoCtrl(t, "эх acct-ошибки", out)
		if !strings.Contains(out, "kgate:x500:500:/home/kgate:/bin/sh") {
			t.Fatalf("acct-строка испорчена вместо санитизации:\n%q", out)
		}
	})

	t.Run("ВЛАДЕЛЬЧЕСКОЕ ИСЧЕЗЛО", func(t *testing.T) {
		rr := newPurgeRouter(t)
		rr.seedInstalled()
		for i, l := range rr.runningCfg {
			if strings.Contains(l, "ip name-server 8.8.8.8") {
				// атакерская владельческая строка с C1/BEL/DEL (StripANSI их
				// не снимает — S6-класс)
				rr.runningCfg[i] = l + "\x07owner\x9bhost\x7f"
			}
		}
		rr.dropOwnerRCLine = true
		r := newPurgeTestRunner(t, rr, seedClientConfig())
		out := captureStdout(t, func() { _ = r.Purge() })
		if !strings.Contains(out, "ВЛАДЕЛЬЧЕСКОЕ ИСЧЕЗЛО") {
			t.Fatalf("кейс не состоялся: вердикт ВЛАДЕЛЬЧЕСКОЕ ИСЧЕЗЛО непечатается (харнес деградировал):\n%s", out)
		}
		c9NoCtrl(t, "эх «ВЛАДЕЛЬЧЕСКОЕ ИСЧЕЗЛО»", out)
		if !strings.Contains(out, "8.8.8.8ownerhost") {
			t.Fatalf("владельческая строка потеряла содержимое вместо санитизации:\n%q", out)
		}
	})
}

// ---- S99 (design F-2/F-3): read-back без ERE-интервалов + self-heal cleanup ----

func readS99ForC8(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "examples", "S99kgate"))
	if err != nil {
		t.Fatalf("examples/S99kgate: %v", err)
	}
	return string(b)
}

// F-2 (design): minimal busybox grep может не иметь ERE-интервалов {n,}
// (шапка S99 обещает POSIX-узкий набор; deploy.epoch-прецедент — чистый BRE
// в deploy.go). Read-back штампа обязан обходиться повторением класса.
func TestS99_ReadBackNoEREIntervals_C8(t *testing.T) {
	text := readS99ForC8(t)
	if strings.Contains(text, `grep -Eq "[0-9]{6,}" "$STOPSTAMP"`) {
		t.Fatal("КРАСНОЕ-ДО: read-back штампа на ERE-интервале {6,} — minimal busybox grep может его не иметь (design F-2)")
	}
	if !strings.Contains(text, `grep -q "[0-9][0-9][0-9][0-9][0-9][0-9]" "$STOPSTAMP"`) {
		t.Fatal("read-back штампа не в интервально-эквивалентной форме [0-9]x6")
	}
	for _, l := range strings.Split(text, "\n") {
		ls := strings.TrimSpace(l)
		if ls == "" || strings.HasPrefix(ls, "#") {
			continue
		}
		if strings.Contains(ls, "grep") && strings.Contains(ls, "{") && strings.Contains(ls, "}") {
			// скобочные пары в grep-аргументах: {n,m}-интервалы; экранированные
			// \{ в sed-строках сюда не попадают (эта ветка — только grep)
			if strings.Contains(ls, "{6,}") || strings.Contains(ls, "{6}") {
				t.Fatalf("ERE/BRE-интервал в grep-строке S99 (design F-2): %s", ls)
			}
		}
	}
}

// F-3 (design): WARN-ветка обязана вычищать tmp-остатки, включая tmp ВНУТРИ
// каталога-мишени (c4d-вектор: mv-в-каталог клал файл внутрь, прежний
// WARN-rm его не доставал → само-отравление: каждый stop WARN'ит).
// Колесо-5 (design P3-4/P3-5): inner-имя — basename-эквивалент
// ${STOPSTAMP##*/} (литерал «self-stop» не следовал за STOPSTAMP), и
// освобождённый в этом stop путь публикует штамп ЭТИМ ЖЕ stop (один повтор
// тройки; тексты WARN не тронуты).
func TestS99_SelfStopTmpCleanup_C8(t *testing.T) {
	text := readS99ForC8(t)
	start := strings.Index(text, `date +%s > "$STOPSTAMP.tmp"`)
	if start < 0 {
		t.Fatal("stop не пишет штамп self-stop через tmp (литера харнеса пропала)")
	}
	end := strings.Index(text, `ndmc -c "interface Proxy0 down"`)
	if end <= start {
		t.Fatal("блок штампа не предшествует ndm-down (порядок KN-1810 развален)")
	}
	warn := text[start:end]
	for _, want := range []string{
		`rm -f "$STOPSTAMP.tmp" "$STOPSTAMP.tmp.$$"`,
		`rm -rf "$STOPSTAMP/${STOPSTAMP##*/}.tmp"`,
		`rmdir "$STOPSTAMP"`,
		`занят каталогом`,
		`ls -ld`,
	} {
		if !strings.Contains(warn, want) {
			t.Fatalf("WARN-ветка штампа не содержит %s (F-3 self-heal/cleanup, P3-4):\n%s", want, warn)
		}
	}
	if strings.Contains(warn, `rm -rf "$STOPSTAMP/self-stop.tmp"`) {
		t.Fatal("P3-4: inner-cleanup снова литерален basename 'self-stop' (дегенерирует при другом STOPSTAMP)")
	}
	if n := strings.Count(warn, `date +%s > "$STOPSTAMP.tmp"`); n != 2 {
		t.Fatalf("P3-5: ожидалось ровно 2 тройки штампа в stop (первичная + один повтор после освобождения), найдено %d:\n%s", n, warn)
	}
	if n := strings.Count(warn, `grep -q "[0-9][0-9][0-9][0-9][0-9][0-9]" "$STOPSTAMP"`); n != 2 {
		t.Fatalf("P3-5: read-back должен стоять на обеих тройках (не на одной!), найдено %d", n)
	}
}

// ---- W4-4 (QA): прямой табличный пин rcTopLevelFields ----

func TestRcTopLevelFields_C8(t *testing.T) {
	cases := []struct {
		name   string
		in     string
		want   []string
		wantOK bool
	}{
		{"обычная top-level", "interface Proxy0 socks5 upstream 127.0.0.1:1090", []string{"interface", "Proxy0", "socks5", "upstream", "127.0.0.1:1090"}, true},
		{"пустая строка", "", nil, false},
		{"только пробелы", "   ", nil, false},
		{"комментарий !", "! $$0 8.0 [config]", nil, false},
		{"одиночный ! рендера", "!", nil, false},
		{"отступ — тело блока (space)", "  ip address dhcp", nil, false},
		{"отступ — тело блока (tab)", "\tip address dhcp", nil, false},
		{"пробельный ! (индент-комментарий)", " ! ip policy Proxy0", nil, false},
		{"таб-разделители полей", "ip\tname-server\t8.8.8.8", []string{"ip", "name-server", "8.8.8.8"}, true},
		{"CRLF-хвост (pty-рендер)", "ip route 203.0.113.77 192.168.1.254\r", []string{"ip", "route", "203.0.113.77", "192.168.1.254"}, true},
		{"голый \\r как вся строка", "\r", nil, false},
		{"LF-хвост не ломает поля", "ip host nas.local 192.168.1.55\n", []string{"ip", "host", "nas.local", "192.168.1.55"}, true},
		{"лидер-пробел при CRLF", " \tip policy VPN\r", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, ok := rcTopLevelFields(tc.in)
			if ok != tc.wantOK {
				t.Fatalf("ok=%v, want %v (in %q)", ok, tc.wantOK, tc.in)
			}
			if fmt.Sprint(f) != fmt.Sprint(tc.want) {
				t.Fatalf("fields=%q, want %q (in %q)", f, tc.want, tc.in)
			}
		})
	}
}
