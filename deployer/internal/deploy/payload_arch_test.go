package deploy

// payload_arch_test.go — H6 (волна H, срез v1.19.8, KN-1810): гейт
// «архитектура цели vs встроенный payload» на deploy/reinstall-путах.
// Класс дефекта — INC-1712 (arm64↔mipsle путаница артефактов снимала стек
// вместе с сетью): релизный/локальный деплойер несёт ОДИН embed-слот
// kgate-arm64, payload-mipsel кладёт в него mipsle-бинарь (Makefile,
// INC-1712-гигиена), значит имя члена — не истина и архитектура читается из
// ELF-заголовков. Мутация для shows-red: ослабить/убрать гейт в Preflight →
// TestPreflight_RoleMixFailLoudBeforeAnyPush краснеет (push уйдёт молча).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"math/rand"
	"strings"
	"testing"

	"kgate/internal/model"
)

// ELF-заголовки (20 байт) ровно в форме одовских гейтов Makefile/build-ipk:
// aarch64 = class64+EM 183 (b7 00); mipsle = class32+EM 8 (08 00); LE.
func elfHeader(arch string) []byte {
	h := make([]byte, 20)
	copy(h, []byte("\x7fELF"))
	switch arch {
	case "aarch64":
		h[4] = 2
		h[5] = 1
		h[18] = 0xb7
		h[19] = 0x00
	case "mipsle":
		h[4] = 1
		h[5] = 1
		h[18] = 0x08
		h[19] = 0x00
	case "mipsbe":
		h[4] = 1
		h[5] = 2 // big-endian — вне матрицы
		h[18] = 0x08
		h[19] = 0x00
	case "garbage":
		copy(h, []byte("NOT-AN-ELF-PAYLOAD-MEMBER"))
	}
	return h
}

// buildArchPayload — payload.tar.gz с членами kgate-arm64/sing-box заданных
// архитектур и ≥1MiB размером (несжимаемый детерминированный шум — тот же
// приём, что buildTestPayload в engine_pin_test), чтобы payloadIsPlaceholder
// не глушил гейт. sbArch="" — член sing-box не кладётся.
func buildArchPayload(t *testing.T, kgateArch, sbArch string) []byte {
	t.Helper()
	rnd := rand.New(rand.NewSource(11))
	noise := make([]byte, 2<<20)
	rnd.Read(noise)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	mk := func(name string, arch string) {
		body := append(elfHeader(arch), noise...)
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	mk("kgate-arm64", kgateArch)
	if sbArch != "" {
		mk("sing-box", sbArch)
	}
	mk("S99kgate", "garbage") // сосед-нечитаемый: гейт берёт только бинарные слоты
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPayloadELFArchs(t *testing.T) {
	archs, err := payloadELFArchs(buildArchPayload(t, "mipsle", "mipsle"))
	if err != nil {
		t.Fatal(err)
	}
	// имя слота kgate-arm64 — НЕ истина: внутри mipsle (payload-mipsel)
	if archs["kgate-arm64"] != "mipsle" || archs["sing-box"] != "mipsle" {
		t.Fatalf("archs=%v", archs)
	}
	if _, err := payloadELFArchs(buildArchPayload(t, "aarch64", "")); err != nil {
		t.Fatalf("payload без sing-box читается (sing-box опционален): %v", err)
	}
	// не-ELF член, BE-ELF, мусор-тар, отсутствие kgate-члена — честные ошибки
	if _, err := payloadELFArchs(buildArchPayload(t, "garbage", "aarch64")); err == nil {
		t.Fatal("не-ELF kgate-член обязан давать ошибку")
	}
	if _, err := payloadELFArchs(buildArchPayload(t, "mipsbe", "aarch64")); err == nil {
		t.Fatal("big-endian член вне матрицы обязан давать ошибку")
	}
	if _, err := payloadELFArchs([]byte("это не gzip-тар")); err == nil {
		t.Fatal("битый payload обязан давать ошибку")
	}
	noKg := buildArchPayload(t, "aarch64", "aarch64")
	// вырежем kgate-члена: пересоберём без него
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	body := append(elfHeader("aarch64"), []byte("sb")...)
	_ = tw.WriteHeader(&tar.Header{Name: "sing-box", Mode: 0o755, Size: int64(len(body))})
	_, _ = tw.Write(body)
	_ = tw.Close()
	_ = zw.Close()
	_ = noKg
	if _, err := payloadELFArchs(buf.Bytes()); err == nil || !strings.Contains(err.Error(), "kgate-arm64") {
		t.Fatalf("payload без kgate-члена обязан быть назван явно: %v", err)
	}
}

func TestRouterArchFromOutput(t *testing.T) {
	cases := []struct{ in, want string }{
		{"uptime: 1234s\narch: aarch64\n", "aarch64"},
		{"arch: mips\nNOTE: legacy mipsel — сборка без QUIC\n", "mips"},
		{"\x1b[31march: arm64\x1b[0m\n", "arm64"}, // ANSI-шум прошивки
		{"arch:  mipsel  \n", "mipsel"},
		{"mips\n", "mips"}, // голая uname-проба (reinstall)
		{"Entware NOT mounted\n", ""},
		{"", ""},
		{"arch:\n", ""},
	}
	for _, c := range cases {
		if got := routerArchFromOutput(c.in); got != c.want {
			t.Fatalf("routerArchFromOutput(%q)=%q want %q", c.in, got, c.want)
		}
	}
}

func TestMapRouterArch(t *testing.T) {
	cases := map[string]string{
		"aarch64": "aarch64", "arm64": "aarch64",
		"mips": "mipsle", "mipsel": "mipsle", "mipsle": "mipsle",
		"riscv64": "", "armv7l": "", "x86_64": "", "mips64": "",
	}
	for in, want := range cases {
		if got := mapRouterArch(in); got != want {
			t.Fatalf("mapRouterArch(%q)=%q want %q", in, got, want)
		}
	}
}

// swapPayload — замена embed-слота на фикстуру с восстановлением.
func swapPayload(t *testing.T, kgateArch, sbArch string) {
	t.Helper()
	old := Payload
	Payload = buildArchPayload(t, kgateArch, sbArch)
	t.Cleanup(func() { Payload = old })
}

func TestPayloadArchMismatchCases(t *testing.T) {
	// KN-1810: mipsel-роутер + arm64-payload → громкий отказ с инструкцией
	swapPayload(t, "aarch64", "aarch64")
	err := payloadArchMismatch("arch: mips\n")
	if err == nil {
		t.Fatal("arm64-payload на mipsel обязан быть отклонён")
	}
	for _, want := range []string{"INC-1712", "opkg install", "mipsel-1_mipsel-3.4.ipk", "make build-mipsel"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("текст отказа обязан нести %q: %v", want, err)
		}
	}
	// зеркало: aarch64-роутер + mipsle-payload (INC-1712-гигиена) — тоже отказ
	swapPayload(t, "mipsle", "mipsle")
	if err := payloadArchMismatch("arch: aarch64\n"); err == nil || !strings.Contains(err.Error(), "make payload") {
		t.Fatalf("mipsle-payload на aarch64 обязан краснеть с make-payload подсказкой: %v", err)
	}
	// совпадение (имя слота kgate-arm64 обманчиво — доверяем ELF)
	if err := payloadArchMismatch("arch: mips\n"); err != nil {
		t.Fatalf("mipsel-роутер + mipsle-payload обязан проходить: %v", err)
	}
	// sing-box член обязан сверяться так же
	swapPayload(t, "mipsle", "aarch64")
	if err := payloadArchMismatch("arch: mips\n"); err == nil || !strings.Contains(err.Error(), "sing-box") {
		t.Fatalf("mipsle kgate + aarch64 sing-box обязан краснеть по sing-box: %v", err)
	}
	// вне матрицы / не прочитано
	swapPayload(t, "aarch64", "aarch64")
	if err := payloadArchMismatch("arch: riscv64\n"); err == nil || !strings.Contains(err.Error(), "вне матрицы") {
		t.Fatalf("riscv64 обязан быть отклонён: %v", err)
	}
	if err := payloadArchMismatch("Entware NOT mounted\n"); err == nil || !strings.Contains(err.Error(), "не прочитана") {
		t.Fatalf("пустая arch-строка обязана быть отклонена (вслепую нельзя): %v", err)
	}
	// битый payload (мусор размером с настоящий) — честная ошибка чтения
	oldP := Payload
	Payload = []byte(strings.Repeat("x", 2<<20))
	if err := payloadArchMismatch("arch: aarch64\n"); err == nil || !strings.Contains(err.Error(), "не читается") {
		Payload = oldP
		t.Fatalf("битый payload обязан быть отклонён: %v", err)
	}
	Payload = oldP
}

// captureStdoutErr — captureStdout (прецедент deploy_ndm_test.go) поверх
// функции, возвращающей ошибку.
func captureStdoutErr(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	var err error
	out := captureStdout(t, func() { err = fn() })
	return out, err
}

// preflightRunner — Runner с fakeTransport, отвечающим на составной
// preflight-скрипт (Entware/uptime/arch) заданной arch-строкой.
func preflightRunner(t *testing.T, archLine string) (*Runner, *fakeTransport) {
	t.Helper()
	c := &model.Config{}
	c.Host = "192.0.2.1"
	c.ServerIP = "192.0.2.10"
	r := New(c, false)
	tr := &fakeTransport{respond: func(script string) (string, error) {
		if strings.Contains(script, "uname -m") {
			return "uptime: 1234s\narch: " + archLine + "\n", nil
		}
		return "", nil
	}}
	r.ssh = tr
	return r, tr
}

// fatalQuiet — Preflight с перехваченным fatal-сеамом: возвращает печать и
// факт отказа (panic-sentinel — прецедент filesQuiet/engine_pin_test).
func fatalQuiet(t *testing.T, fn func()) (out string, died bool) {
	t.Helper()
	saved := deployExitFn
	deployExitFn = func(int) { panic(fakeExit{}) }
	defer func() { deployExitFn = saved }()
	out = captureStdout(t, func() {
		defer func() {
			if rec := recover(); rec != nil {
				died = true
			}
		}()
		fn()
	})
	return out, died
}

// KN-1810 (б): релизный деплойер (arm64-payload) против mipsel-роутера —
// громкий ОТКАЗ в preflight, НИКАКИХ upload/мутаций (push Payload произошёл
// бы на следующей стадии; журнал транспорта обязан остаться только с
// read-only пробой).
func TestPreflight_RoleMixFailLoudBeforeAnyPush(t *testing.T) {
	swapPayload(t, "aarch64", "aarch64")
	r, tr := preflightRunner(t, "mips")
	out, died := fatalQuiet(t, r.Preflight)
	if !died {
		t.Fatalf("mismatch обязан r.fatal: %s", out)
	}
	if !strings.Contains(out, "INC-1712") || !strings.Contains(out, "opkg install") {
		t.Fatalf("отказ обязан несть инструкцию легального канала: %s", out)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.uploads) != 0 {
		t.Fatalf("payload push случился при красной сверке: %d upload", len(tr.uploads))
	}
	if len(tr.scripts) != 1 || !strings.Contains(tr.scripts[0], "uname -m") {
		t.Fatalf("после отказа исполнялись другие скрипты: %q", tr.scripts)
	}
}

func TestPreflight_MatchPasses(t *testing.T) {
	cases := []struct {
		kgateArch, sbArch, uname string
	}{
		{"aarch64", "aarch64", "aarch64"},
		{"mipsle", "mipsle", "mips"},
		{"mipsle", "mipsle", "mipsel"}, // uname-форма Entware на других прошивках
	}
	for _, c := range cases {
		swapPayload(t, c.kgateArch, c.sbArch)
		r, _ := preflightRunner(t, c.uname)
		out, died := fatalQuiet(t, r.Preflight)
		if died {
			t.Fatalf("%s payload на %s: ложный отказ: %s", c.kgateArch, c.uname, out)
		}
	}
}

// Заглушка-payload (релизный бинарь без стека) остаётся на прежнем адресе —
// fatal стадии Files(), а не на нечитаемом ELF в preflight.
func TestPreflight_StubPayloadLeavesFatalToFiles(t *testing.T) {
	// Payload = коммит-заглушка (45B) — гейт обязан молчать даже на mismatch
	if !payloadIsPlaceholder() {
		t.Skip("тест предполагает коммитную заглушку payload.embed.tgz")
	}
	r, tr := preflightRunner(t, "mips") // arch цели не важен: заглушка блокирует гейт
	out, died := fatalQuiet(t, r.Preflight)
	if died {
		t.Fatalf("preflight не должен fatal'ить на заглушке (адрес — Files()): %s", out)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.uploads) != 0 {
		t.Fatal("на заглушке что-то уехало на роутер")
	}
}

// dry не контактирует с роутером (конвенция deploy): гейт — no-op без ssh.
func TestPreflight_DryNoSSH(t *testing.T) {
	swapPayload(t, "aarch64", "aarch64")
	c := &model.Config{}
	c.Host = "192.0.2.1"
	c.ServerIP = "192.0.2.10"
	r := New(c, true)
	tr := &fakeTransport{}
	r.ssh = tr
	out, died := fatalQuiet(t, r.Preflight)
	if died {
		t.Fatalf("dry не отказывает (payload никуда не едет): %s", out)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.scripts) != 0 {
		t.Fatalf("dry дёрнул транспорт: %q", tr.scripts)
	}
}

// ---- reinstall (g3b): тот же гейт на пути reinstall ----

// KN-1810 (б): reinstall с arm64-payload против mipsel-цели обязан отказаться
// в зелёной фазе — до CA-чтения, до бэкапа, до staging; lease отпущен
// (defer), файловая система роутера не тронута.
func TestReinstall_PayloadArchGateFailLoudBeforeWindow(t *testing.T) {
	stubReinstallTimers(t)
	stubReinstallPull(t)
	swapPayload(t, "aarch64", "aarch64")
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.unameArch = "mips"
	c := reinstallTestConfig(t, routerCAContent)
	r := newReinstallTestRunner(t, rr, c)
	out, err := captureStdoutErr(t, func() error { return r.Reinstall(reinstallOptionsFor()) })
	if err == nil || !strings.Contains(err.Error(), "INC-1712") {
		t.Fatalf("reinstall под чужой payload обязан отказываться с инструкцией:\nerr=%v\n%s", err, out)
	}
	if r.Failures() == 0 {
		t.Fatal("гейт reinstall не поднял failures")
	}
	if !rr.saw("uname-probe") {
		t.Fatalf("проба arch не исполнялась: %v", rr.events)
	}
	if rr.eventIndex("probe") > rr.eventIndex("uname-probe") {
		t.Fatalf("arch-проба обязана идти ПОСЛЕ проб живого стека (ранние дешёвые гейты): %v", rr.events)
	}
	for _, e := range []string{"ca-read", "backup", "staging", "window-arm", "payload-upload"} {
		if rr.saw(e) {
			t.Fatalf("reinstall дошёл до %q при красном arch-гейте: %v", e, rr.events)
		}
	}
	if !rr.saw("lease-release") {
		t.Fatalf("lease не отпущен после отказа: %v", rr.events)
	}
}

// Совпадение (mipsle-payload против mips-цели): зелёная фаза проходит гейт и
// штатно доходит до staging; пин порядка — проба раньше мутаций.
func TestReinstall_PayloadArchMatchProceedsToStaging(t *testing.T) {
	stubReinstallTimers(t)
	stubReinstallPull(t)
	swapPayload(t, "mipsle", "mipsle")
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.unameArch = "mips"
	c := reinstallTestConfig(t, routerCAContent)
	r := newReinstallTestRunner(t, rr, c)
	out, err := captureStdoutErr(t, func() error { return r.Reinstall(reinstallOptionsFor()) })
	if err != nil {
		t.Fatalf("mipsle-payload на mips-цели обязан проходить: %v\n%s", err, out)
	}
	ui, bi, si := rr.eventIndex("uname-probe"), rr.eventIndex("backup"), rr.eventIndex("staging")
	if !(ui < bi && ui < si) {
		t.Fatalf("порядок g3→g3b→мутации сломан: %v", rr.events)
	}
}

// installIPK прод-ветка (root-модуль, kgate/internal/update) пинится своим
// тестом; здесь — зеркал-проверка, что payload с подменённым kgate-членом
// (mipsle под именем kgate-arm64) проходит гейт ровно по ELF, а не по имени:
// регрессия «имя слота как истина» (INC-1712-класс на reader'е).
func TestPayloadArchGateTrustsELFNotSlotName(t *testing.T) {
	swapPayload(t, "mipsle", "aarch64") // kgate mipsle, sing-box aarch64 — смешанная подделка
	if err := payloadArchMismatch("arch: mips\n"); err == nil || !strings.Contains(err.Error(), "sing-box") {
		t.Fatalf("смешанный payload обязан краснеть по sing-box, не проходить по имени kgate-слота: %v", err)
	}
	swapPayload(t, "mipsle", "mipsle")
	if err := payloadArchMismatch("arch: mips\n"); err != nil {
		t.Fatalf("полностью mipsle payload обязан проходить: %v", err)
	}
}

// buildLiveLayoutPayload — H11 (поле 31.12): живой layout payload-тара из
// Makefile (tar -C build kgate-arm64 sing-box S99kgate ndm-commands.sh root):
// после бинарных слотов идут КАТАЛОГИ, включая root/opt/etc/sing-box/.
// Именно этот каталог ронял прежний Base()-матчинг гейта: base=«sing-box»,
// данных нет → io.ReadFull=EOF → ложный «payload не читается» на валидном
// embed (плоские фикстуры buildArchPayload дефект не накрывали).
func buildLiveLayoutPayload(t *testing.T, kgateArch, sbArch string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	mkFile := func(name, arch string) {
		body := append(elfHeader(arch), make([]byte, 64)...)
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	mkDir := func(name string) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Typeflag: tar.TypeDir}); err != nil {
			t.Fatal(err)
		}
	}
	mkFile("kgate-arm64", kgateArch)
	mkFile("sing-box", sbArch)
	mkFile("S99kgate", "aarch64")
	mkDir("root/")
	mkDir("root/opt/")
	mkDir("root/opt/etc/")
	mkDir("root/opt/etc/sing-box/") // ← base «sing-box», TypeDir — живой триггер
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// H11: валидный двухслотовый payload с каталогом root/opt/etc/sing-box/ обязан
// резолвиться (каталоги — не члены), а не крашиться «чтение ELF-заголовка: EOF».
func TestPayloadELFArchs_LiveLayoutDirNotMatched_H11(t *testing.T) {
	p := buildLiveLayoutPayload(t, "aarch64", "aarch64")
	archs, err := payloadELFArchs(p)
	if err != nil {
		t.Fatalf("живой layout с каталогом sing-box обязан читаться: %v", err)
	}
	if archs["kgate-arm64"] != "aarch64" || archs["sing-box"] != "aarch64" {
		t.Fatalf("обе regular-записи обязаны быть прочитаны: %v", archs)
	}
	// mipsle-ветка (тот же layout, ELF mipsle) — селектор H6 сверяет её же
	p2 := buildLiveLayoutPayload(t, "mipsle", "mipsle")
	a2, e2 := payloadELFArchs(p2)
	if e2 != nil || a2["kgate-arm64"] != "mipsle" || a2["sing-box"] != "mipsle" {
		t.Fatalf("mipsle layout: %v %v", a2, e2)
	}
	// регресс негатива не ослаблен: без kgate-arm64 — прежний честный отказ
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	mkDir := func(name string) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Typeflag: tar.TypeDir}); err != nil {
			t.Fatal(err)
		}
	}
	mkDir("root/opt/etc/sing-box/")
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := payloadELFArchs(buf.Bytes()); err == nil || !strings.Contains(err.Error(), "нет члена kgate-arm64") {
		t.Fatalf("тар без kgate-arm64 обязан краснеть штатным текстом: %v", err)
	}
}
