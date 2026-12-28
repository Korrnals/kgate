package daemon

// selfstop_v1196_test.go — волна-E E6, находки KN-1810 (mipsel, v1.19.6-test.1,
// поле 28.12 16:45–17:05).
//
// F1 [P1] «self-initiated stop читается супервизором как владелецский тумблер»:
// S99kgate stop выполняет `interface Proxy0 down` ДО SIGTERM живому демону;
// тик flapSelfHeal в зазоре stop→start видит down при живом движке,
// proxyUpSeen=true и intent=up — и принимает его как «веб-тумблер»
// (writeIntent down). После рестарта bootAutoup читает intent=down и тихо
// пропускает подъём: при WiFi=VPN + kill_switch=strict сегмент висит в чёрной
// дыре до ручного toggle on (~10 мин в поле).
//
// Фикс — штамп self-stop: скрипт stop пишет различимый след ДО своего ndm-down;
// супервизор в живом окне штампа не принимает down вообще (ни adoption, ни
// crash-heal — симметрично doctrine «живое окно владеет машиной» из
// operationWindowOwns); окно закрывается стартом демона (снимается при boot-
// capture) либо TTL. Восстановимость: если при старте intent=down, а штамп
// был свеж (предыдущий супервизор всё же принял down — legacy-бинарь, гонка,
// сбой записи) — ГРОМКАЯ строка с remedy вместо тихого пропуска.
//
// F2 [P2] «окно egress-гейта короче mipsel-прогрева»: после красного вердикта
// «второй переподъём не делаю» (17:04:43) egress озеленился сам через ~57c
// (первые dial'ы движка на softfloat — контексты 1m21s). Фикс — РОВНО ОДНА
// отложенная серия подтверждения (~+60c, семья API-first лестниц); ГРОМКО —
// только если и она красная; доктрина ровно-один-переподъём не тронута.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- F1: flapSelfHeal — окно self-stop глушит принятие down ----

// writeSelfStopStamp — фикстура штампа в тот же каталог штампов, где живут
// intent/deploy.epoch (windowStateDir).
func writeSelfStopStamp(t *testing.T, d *Daemon, age time.Duration) string {
	t.Helper()
	body := fmt.Sprint(time.Now().Add(-age).Unix()) + "\n"
	if err := os.WriteFile(d.selfStopStampPath(), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return body
}

// flapAdoptionFixture — состояние поля из отчёта: туннель был поднят
// (proxyUpSeen), движок жив давно, супервизор видит Proxy0 down при intent=up.
func flapAdoptionFixture(t *testing.T) (*Daemon, *policySetFake, string) {
	t.Helper()
	d, fake := policyTestDaemon(t)
	dir := t.TempDir()
	d.intentPath = filepath.Join(dir, "intent")
	d.singboxAliveFn = func() bool { return true }
	d.singboxStartedAt = time.Now().Add(-3 * time.Minute) // >90с — adoption-ветка открыта
	d.proxyUpSeen.Store(true)
	fake.responses["show interface Proxy0"] = "state: down"
	if err := os.WriteFile(d.intentPath, []byte("up\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return d, fake, dir
}

// Красный контур F1-1: свежий штамп self-stop — adoption НЕ пишет intent=down,
// печатает названное окно-строку; вербов нет. Прежний код на этом фикстуре
// угоняет intent (прецедент TestSuperviseProxy_ExternalDown_AdoptedAsIntent).
func TestSelfStop_Flap_FreshWindow_NoAdoption(t *testing.T) {
	d, fake, _ := flapAdoptionFixture(t)
	writeSelfStopStamp(t, d, 5*time.Second)

	var logs []string
	d.flapSelfHeal(func(s string) { logs = append(logs, s) })

	b, err := os.ReadFile(d.intentPath)
	if err != nil || strings.TrimSpace(string(b)) != "up" {
		t.Fatalf("intent в окне self-stop угнан: %q (%v) — логи %v", b, err, logs)
	}
	joined := strings.Join(logs, "\n")
	if strings.Contains(joined, "опущен вне kgate") {
		t.Fatalf("adoption сработало в живом окне self-stop: %v", logs)
	}
	if !strings.Contains(joined, "self-stop") {
		t.Fatalf("подавление не названо в логе (оператор должен видеть окно): %v", logs)
	}
	for _, c := range fake.cmds {
		if strings.Contains(c, "interface Proxy0 up") || strings.Contains(c, "interface Proxy0 down") {
			t.Fatalf("в окне self-stop вербов быть не должно: %v", fake.cmds)
		}
	}
}

// Красный контур F1-1b: тот же шов глушит и crash-heal (окно владеет машиной
// целиком — симметрично operationWindowOwns): подъём сделает autoup.
func TestSelfStop_Flap_FreshWindow_NoCrashHeal(t *testing.T) {
	d, fake, _ := flapAdoptionFixture(t)
	d.singboxAliveFn = func() bool { return false } // движок «мёртв» — прежний код пошёл бы в heal
	writeSelfStopStamp(t, d, 5*time.Second)

	var logs []string
	d.flapSelfHeal(func(s string) { logs = append(logs, s) })

	for _, c := range fake.cmds {
		if strings.Contains(c, "interface Proxy0 up") {
			t.Fatalf("crash-heal в окне self-stop не поднимает Proxy0 (рестарт владеет): %v", fake.cmds)
		}
	}
}

// Протухший штамп — окно закрыто TTL, легитимный веб-тумблер принимается как
// прежде (не сломать D6-семью/приёмку 2026-11-11).
func TestSelfStop_Flap_StaleWindow_AdoptionResumes(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)
	writeSelfStopStamp(t, d, selfStopWindow+5*time.Minute)

	var logs []string
	d.flapSelfHeal(func(s string) { logs = append(logs, s) })

	b, _ := os.ReadFile(d.intentPath)
	if strings.TrimSpace(string(b)) != "down" {
		t.Fatalf("после истечения окна adoption обязан вернуться: intent=%q, logs=%v", b, logs)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "опущен вне kgate") {
		t.Fatalf("прежняя adoption-строка потеряна: %v", logs)
	}
}

// Нечитаемый штамп — fail-closed (окно считается живым, как в
// reinstallWindowLive): цена ложного подавления (adopt споздня, ≤TTL) ниже
// цены угона intent посреди рестарт-последовательности.
func TestSelfStop_Flap_GarbageStamp_FailClosed(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)
	if err := os.WriteFile(d.selfStopStampPath(), []byte("не эпоха\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var logs []string
	d.flapSelfHeal(func(s string) { logs = append(logs, s) })

	if b, _ := os.ReadFile(d.intentPath); strings.TrimSpace(string(b)) != "up" {
		t.Fatalf("нечитаемый штамп обязан считаться живым окном (fail-closed): intent=%q, logs=%v", b, logs)
	}
}

// Логонс: повторные тики в одном окне не печатают строку подавления заново
// (поле: kgate.log растёт, ticker 15с).
func TestSelfStop_Flap_SuppressionLogOnce(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)
	writeSelfStopStamp(t, d, 5*time.Second)

	var logs []string
	lf := func(s string) { logs = append(logs, s) }
	d.flapSelfHeal(lf)
	d.flapSelfHeal(lf)
	d.flapSelfHeal(lf)

	n := 0
	for _, l := range logs {
		if strings.Contains(l, "self-stop") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("строка подавления печатается на каждый тик (%d), хочу log-once на штамп: %v", n, logs)
	}
}

// ---- F1: boot capture — старт демона закрывает окно, но помнит его ----

func TestSelfStop_BootCapture_ConsumesAndCloses(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)
	writeSelfStopStamp(t, d, 3*time.Second)

	d.consumeSelfStopAtBoot(func(string) {})
	if !d.selfStopAtBoot {
		t.Fatal("свежий штамп при старте не зафиксирован — bootAutoup потеряет сигнал remedy")
	}
	if _, err := os.Stat(d.selfStopStampPath()); !os.IsNotExist(err) {
		t.Fatalf("окно само-стопа обязано закрываться стартом демона (штамп снят): %v", err)
	}
}

func TestSelfStop_BootCapture_StaleDoesNotArm(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)
	writeSelfStopStamp(t, d, selfStopWindow+5*time.Minute)

	d.consumeSelfStopAtBoot(func(string) {})
	if d.selfStopAtBoot {
		t.Fatal("протухший штамп не вооружает remedy-ветку (обычный долгий стоп ≠ рестарт)")
	}
	if _, err := os.Stat(d.selfStopStampPath()); !os.IsNotExist(err) {
		t.Fatalf("штамп всё равно обязан быть снят стартом: %v", err)
	}
}

// Красный контур F1-2: восстановление — intent=down + свежий при старте штамп
// = тихий пропуск превращается в ГРОМКУЮ строку с remedy (в т.ч. для легаси-
// урона, внесённого прежним бинарём до фикса).
func TestSelfStop_BootAutoup_DownIntentWithFreshStamp_LoudRemedy(t *testing.T) {
	d, fake, _ := flapAdoptionFixture(t)
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeSelfStopStamp(t, d, 3*time.Second)
	d.consumeSelfStopAtBoot(func(string) {})
	d.waitPortFn = func(string, time.Duration) bool { return true }

	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })

	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "ГРОМКО") || !strings.Contains(joined, "self-stop") {
		t.Fatalf("громкая remedy-строка не напечатана: %v", lines)
	}
	if !strings.Contains(joined, "kgate toggle on") {
		t.Fatalf("remedy не назван (подъём руками): %v", lines)
	}
	if strings.Contains(joined, "пропущен — intent=down (туннель явно выключен владельцем)") {
		t.Fatalf("легитимная формулировка владельца применена к stop-артефакту: %v", lines)
	}
	for _, c := range fake.cmds {
		if strings.Contains(c, "interface Proxy0") {
			t.Fatalf("remedy-ветка не имеет права лить вербы (intent уважается): %v", fake.cmds)
		}
	}
	if b, _ := os.ReadFile(d.intentPath); strings.TrimSpace(string(b)) != "down" {
		t.Fatalf("intent=down затёрт remedy-веткой: %q", b)
	}
}

// Легитимный владелец (kgate toggle off / веб-тумблер без рестарт-окна) —
// прежняя тихая строка бит-в-бит, ГРОМКО нет (прецедент TestBootAutoup_IntentDown_Respected).
func TestSelfStop_BootAutoup_DownIntentNoStamp_QuietAsBefore(t *testing.T) {
	d, _, _ := flapAdoptionFixture(t)
	if err := os.WriteFile(d.intentPath, []byte("down\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d.waitPortFn = func(string, time.Duration) bool { return true }

	var lines []string
	d.bootAutoup(func(s string) { lines = append(lines, s) })

	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "autoup: пропущен — intent=down (туннель явно выключен владельцем)") {
		t.Fatalf("прежняя тихая строка легитимного off потеряна: %v", lines)
	}
	if strings.Contains(joined, "ГРОМКО") {
		t.Fatalf("легитимный off не обязан шуметь: %v", lines)
	}
}

// ---- F1↔S99 контракт: имя штампа общее у скрипта и демона ----

// examples/S99kgate пишет штамп в тот же файл, который читает демон
// (прецедент s99_marker_pin_test.go: маркер-литеры пинуются с двух сторон).
func TestSelfStop_S99StampNamePin(t *testing.T) {
	s99, err := os.ReadFile("../../examples/S99kgate")
	if err != nil {
		t.Fatalf("examples/S99kgate не читается: %v", err)
	}
	text := string(s99)
	if !strings.Contains(text, `STOPSTAMP=/opt/etc/kgate/self-stop`) {
		t.Fatal("S99kgate потерял STOPSTAMP=/opt/etc/kgate/self-stop — путь разошёлся с демоном (selfStopStampPath)")
	}
	// порядок: запись штампа ОБЯЗАНА предшествовать down-вербу (смысл окна).
	// C2 (security S2, каскад-Е): форма записи — АТОМАРНАЯ (tmp + mv -f):
	// прямой `> "$STOPSTAMP"` запрещён (рваная запись = битой формы штамп,
	// а до mtime-границы в демоне такое окно было вечным).
	iStamp := strings.Index(text, `> "$STOPSTAMP.tmp"`)
	iMV := strings.Index(text, `mv -f "$STOPSTAMP.tmp" "$STOPSTAMP"`)
	if iMV < 0 {
		t.Fatal("штамп self-stop пишется неатомарно (нет tmp+mv -f) — S99kgate деградировал (C2/S2)")
	}
	iDown := strings.Index(text, `ndmc -c "interface Proxy0 down"`)
	if iStamp < 0 || iDown < 0 {
		t.Fatalf("нет пиновемых строк (stamp=%d, down=%d)", iStamp, iDown)
	}
	if iStamp > iDown {
		t.Fatal("штамп self-stop пишется ПОСЛЕ ndm-down — окно стартует задним числом (adoption в зазоре не закрыт)")
	}
	if d := (&Daemon{intentPath: "/opt/etc/kgate/intent"}); filepath.Base(d.selfStopStampPath()) != "self-stop" {
		t.Fatalf("демон читает %q — имя разошлось со скриптом", d.selfStopStampPath())
	}
}

// ---- F2: отложенная серия подтверждения после красного вердикта ----

// reraiseConfirmDaemon — уже-up + ранний up недоказуем (daemonStartedAt нет),
// egress красная до переподъёма; счётчик проб по фазам — что делает ветка.
func reraiseConfirmDaemon(t *testing.T) (*Daemon, *fakeNDM, func(), *[]string, *int) {
	t.Helper()
	d, fake, done := autoupDaemon(t, nil)
	d.waitPortFn = func(string, time.Duration) bool { return true }
	proxy0Stateful(fake, d, "up")
	wireEgress(d, func(string) error { return errors.New("EOF") })
	var lines []string
	probes := 0
	inner := d.egressProbeFn
	d.egressProbeFn = func(a string) error { probes++; return inner(a) }
	return d, fake, done, &lines, &probes
}

// Красный контур F2-1: первая серия подтверждения красная, отложенная зелёная —
// ГРОМКО-дыра не объявляется; ровно ОДНА отложенная серия (проверка счётчикам).
func TestSelfStop_ConfirmReraise_DelayedGreen_NoLoud(t *testing.T) {
	d, fake, done, lines, probes := reraiseConfirmDaemon(t)
	defer done()
	// фазы: окно до переподъёма (attempts) → окно подтверждения (attempts) →
	// отложенная серия: первая проба зелёная (счётчик inner ведём ВСЕГДА,
	// чтобы общий счётчик проб не отставал от фазового)
	n := 0
	inner := d.egressProbeFn
	d.egressProbeFn = func(a string) error {
		n++
		err := inner(a)
		if n > 2*bootEgressProbeAttempts {
			return nil
		}
		return err
	}
	runAutoup(d, lines)

	joined := strings.Join(*lines, "\n")
	if strings.Contains(joined, "второй переподъём не делаю") {
		t.Fatalf("ГРОМКО-вердикт напечатан при зелёной отложенной серии: %v", *lines)
	}
	if !strings.Contains(joined, "отложенная egress-серия") || !strings.Contains(joined, "озеленилась") {
		t.Fatalf("исход отложенной серии не назван в логе: %v", *lines)
	}
	if dn, up := verbCount(fake, "interface Proxy0 down"), verbCount(fake, "interface Proxy0 up"); dn != 1 || up != 1 {
		t.Fatalf("вербы down=%d up=%d, хочу ровно 1/1 (доктрина ровно-один-переподъём): %v", dn, up, fake.cmds)
	}
	// ровно одно окно после задержки: первая зелёная закрывает (не дозаполняет)
	if want := 2*bootEgressProbeAttempts + 1; *probes != want {
		t.Fatalf("egress-проб %d, want %d (два красных окна + первая зелёная отложенной): цикл-мутант жёг бы больше", *probes, want)
	}
}

// Красный контур F2-2: отложенная серия тоже красная — ГРОМКО ровно один раз,
// remedy прежний; второго переподъёма и бесконечного ретрая нет.
func TestSelfStop_ConfirmReraise_DelayedRed_LoudOnceNoLoop(t *testing.T) {
	d, fake, done, lines, probes := reraiseConfirmDaemon(t)
	defer done()
	runAutoup(d, lines)

	joined := strings.Join(*lines, "\n")
	if !strings.Contains(joined, "второй переподъём не делаю") {
		t.Fatalf("красная отложенная серия обязана дать ГРОМКО с прежним remedy: %v", *lines)
	}
	if n := strings.Count(joined, "ГРОМКО"); n != 1 {
		t.Fatalf("ГРОМКО-строк %d, хочу ровно 1 (без шторма): %v", n, *lines)
	}
	if !strings.Contains(joined, "отложенная") {
		t.Fatalf("ГРОМКО не рапортует, что отложенная серия тоже красная: %v", *lines)
	}
	if want := 3 * bootEgressProbeAttempts; *probes != want {
		t.Fatalf("egress-проб %d, want %d (три полных окна — ровно одна отложенная серия, не лестница)", *probes, want)
	}
	if dn, up := verbCount(fake, "interface Proxy0 down"), verbCount(fake, "interface Proxy0 up"); dn != 1 || up != 1 {
		t.Fatalf("вербы down=%d up=%d, хочу ровно 1/1: %v", dn, up, fake.cmds)
	}
	// честность окна: каждое сожжённое окно рапортовано поштучно
	if n := strings.Count(joined, " красная"); n != *probes {
		t.Fatalf("красных строк %d, проб %d — окно рапортовано нечестно", n, *probes)
	}
}

// Красный контур F2-3: стоп-сигнал в окне подтверждения — отложенная серия
// ОТМЕНЯЕТСЯ, ГРОМКО не печатается (Code-F3: вердикта нет — не кричим на
// умирающий процесс).
func TestSelfStop_ConfirmReraise_StoppingDuringDelay_Cancel(t *testing.T) {
	d, _, done, lines, probes := reraiseConfirmDaemon(t)
	defer done()
	n := 0
	inner := d.egressProbeFn
	d.egressProbeFn = func(a string) error {
		n++
		if n == 2*bootEgressProbeAttempts { // последняя проба окна подтверждения
			d.stopping.Store(true)
		}
		return inner(a)
	}
	runAutoup(d, lines)

	joined := strings.Join(*lines, "\n")
	if strings.Contains(joined, "второй переподъём не делаю") {
		t.Fatalf("ГРОМКО намирающемуся демону (Code-F3): %v", *lines)
	}
	if !strings.Contains(joined, "отменена стоп-сигналом") {
		t.Fatalf("отмена отложенной серии не названа в логе: %v", *lines)
	}
	if want := 2 * bootEgressProbeAttempts; *probes != want {
		t.Fatalf("после стоп-сигнала пробы не идут: %d, want %d", *probes, want)
	}
}

// Красный контур F2-4: off-клик владельца в окне задержки — серия отменяется с
// честной причиной, вербов нет (intent уважается мгновенно, без ГРОМКО).
func TestSelfStop_ConfirmReraise_OffClickDuringDelay_Respected(t *testing.T) {
	d, _, done, lines, probes := reraiseConfirmDaemon(t)
	defer done()
	n := 0
	inner := d.egressProbeFn
	d.egressProbeFn = func(a string) error {
		n++
		if n == 2*bootEgressProbeAttempts {
			if err := os.WriteFile(d.intentPath, []byte("down\n"), 0o644); err != nil {
				t.Error(err)
			}
		}
		return inner(a)
	}
	runAutoup(d, lines)

	joined := strings.Join(*lines, "\n")
	if strings.Contains(joined, "второй переподъём не делаю") {
		t.Fatalf("ГРОМКО после владелецского off (дыра легитимна, крик — нет): %v", *lines)
	}
	if !strings.Contains(joined, "intent=down") {
		t.Fatalf("отмена серии не названа off-кликом: %v", *lines)
	}
	if want := 2 * bootEgressProbeAttempts; *probes != want {
		t.Fatalf("после off-клика пробы не идут: %d, want %d", *probes, want)
	}
}
