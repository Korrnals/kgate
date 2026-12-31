package deploy

// payload_select_test.go — L6 (волна H, срез v1.19.8): mipsel-payload в
// релизном embed-цикле. Деплойер несёт ДВЕ ветки: Payload (arm64,
// payload.tgz/тег kgate_real_payload) и PayloadMipsel (payload-mipsel.tgz/
// тег kgate_real_payload_mipsel); Files()/staging получают ветку по arch
// цели. Пины:
//   - матрица arch→тгз (payloadForTarget);
//   - mipsel-роутер + mipsel-payload → staging/ upload идёт mipsel-тгзом;
//   - aarch64-роутер в двухветочном бинаре → arm64-тгз (без рассинхрона);
//   - live-ветка под цель отсутствует (mipsel-only бинарь против aarch64) →
//     честный отказ до первой мутации, 0 upload;
//   - тег отсутствовал (PayloadMipsel=nil) → прежний H6-мост (ELF-гейт с
//     INC-1712-текстом/stub-fatal) — пины payload_arch_test не ослаблены;
//     «тег без tgz» — честная ошибка сборки go:embed (задокументирована в
//     deploy_real_mipsel.go: make payload-mipsel перед tagged-сборкой).
// Показательно на фикстурах: обе ветки — разные байты buildArchPayload,
// upload-тело сверяется побайтно.

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"kgate/internal/model"
)

// swapPayloads — замена обеих embed-веток фикстурами с восстановлением.
// Пустой arch-аргумент = ветка не вшита (nil/stub-эквивалент).
func swapPayloads(t *testing.T, kgateArm, sbArm, mipsArch string) (arm, mips []byte) {
	t.Helper()
	oldP, oldM := Payload, PayloadMipsel
	if kgateArm != "" {
		arm = buildArchPayload(t, kgateArm, sbArm)
		Payload = arm
	}
	if mipsArch != "" {
		mips = buildArchPayload(t, mipsArch, mipsArch)
		PayloadMipsel = mips
	}
	t.Cleanup(func() { Payload, PayloadMipsel = oldP, oldM })
	return arm, mips
}

// uploadCapture — обёртка reinstallRouter, запоминающая ТЕЛА upload'ов:
// полный круг reinstall сносит files["payload.tgz"] teardown'ом, а L6-пин
// требует байты на момент g8-staging (какая ветка уехала).
type uploadCapture struct {
	*reinstallRouter
	uploads [][]byte
}

func (u *uploadCapture) upload(data []byte, remoteCmd string) error {
	u.uploads = append(u.uploads, append([]byte(nil), data...))
	return u.reinstallRouter.upload(data, remoteCmd)
}

func TestPayloadForTargetMatrix(t *testing.T) {
	arm, mips := swapPayloads(t, "aarch64", "aarch64", "mipsle")
	cases := []struct {
		name  string
		probe string
		want  string // wanted arch
		sel   []byte // ожидаемая ветка (arm/mips)
	}{
		{"aarch64-цель → arm64-тгз", "arch: aarch64\n", "aarch64", arm},
		{"arm64-uname → arm64-тгз", "arch: arm64\n", "aarch64", arm},
		{"mips-цель → mipsel-тгз", "arch: mips\n", "mipsle", mips},
		{"mipsel-uname → mipsel-тгз", "arch: mipsel\n", "mipsle", mips},
		{"вне матрицы → fallback + want=\"\"", "arch: riscv64\n", "", arm},
		{"arch не читан → fallback + want=\"\"", "Entware NOT mounted\n", "", arm},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sel, want := payloadForTarget(c.probe)
			if want != c.want {
				t.Fatalf("want=%q, ждали %q", want, c.want)
			}
			if !bytes.Equal(sel, c.sel) {
				t.Fatalf("выбрана не та ветка (%d байт vs %d)", len(sel), len(c.sel))
			}
		})
	}
	// mipsel-ветка не вшита (тег kgate_real_payload_mipsel отсутствовал) →
	// fallback на arm64-слот: прежний мост H6 красит ELF-гейт, не селектор
	PayloadMipsel = nil
	sel, want := payloadForTarget("arch: mips\n")
	if want != "mipsle" || !bytes.Equal(sel, arm) {
		t.Fatalf("без mipsel-ветки фолбэк обязан быть на arm64 (мост H6): want=%q sel=%d байт", want, len(sel))
	}
}

// mipsel-роутер в двухветочном бинаре: preflight зелёный (ELF-гейт по
// ВЫБРАННОЙ ветке), Files() грузит ровно mipsel-тгз.
func TestPreflightDual_MipselTargetStagesMipselTgz(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // подписочная ветка Files() не ловит живой ~/.kgate
	_, mips := swapPayloads(t, "aarch64", "aarch64", "mipsle")
	r, tr := preflightRunner(t, "mips")
	out, died := fatalQuiet(t, r.Preflight)
	if died {
		t.Fatalf("mipsel-роутер + встроенная mipsel-ветка обязан проходить: %s", out)
	}
	if !strings.Contains(out, "mipsel-ветка") {
		t.Fatalf("селектор обязан назвать выбранную ветку: %s", out)
	}
	fout, died := fatalQuiet(t, r.Files)
	if died {
		t.Fatalf("Files() на выбранной mipsel-ветке не fatal'ит: %s", fout)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.uploads) == 0 {
		t.Fatal("payload не уехал на роутер")
	}
	if !bytes.Equal(tr.uploads[0], mips) {
		t.Fatalf("в /tmp/payload.tgz уехала НЕ mipsel-ветка (%d байт vs %d)", len(tr.uploads[0]), len(mips))
	}
}

// aarch64-роутер в двухветочном бинаре: arm64-тгз (рассинхрон веток
// исключён — та же ветка уходит в upload и в engine-pin).
func TestPreflightDual_Aarch64TargetStagesArm64Tgz(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	arm, mips := swapPayloads(t, "aarch64", "aarch64", "mipsle")
	r, tr := preflightRunner(t, "aarch64")
	out, died := fatalQuiet(t, r.Preflight)
	if died {
		t.Fatalf("aarch64-роутер + встроенная arm64-ветка обязан проходить: %s", out)
	}
	if strings.Contains(out, "mipsel-ветка") {
		t.Fatalf("aarch64-цель не обязана кричать про mipsel: %s", out)
	}
	if fout, died := fatalQuiet(t, r.Files); died {
		t.Fatalf("Files() на arm64-ветке не fatal'ит: %s", fout)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.uploads) == 0 || !bytes.Equal(tr.uploads[0], arm) {
		t.Fatalf("в /tmp/payload.tgz уехала не arm64-ветка: uploads=%d (mipsel=%d байт)", len(tr.uploads), len(mips))
	}
}

// mipsel-only бинарь (build-mipsel: arm64-слот — коммитная заглушка,
// PayloadMipsel живая) против aarch64-цели: честный отказ до первой
// мутации, НИЛЬ upload'ов (stub под видом «не заглушки» не едет).
func TestPreflightDual_MissingBranchRefusesBeforePush(t *testing.T) {
	if !payloadIsPlaceholder() {
		t.Skip("тест предполагает коммитную заглушку payload.embed.tgz в Payload")
	}
	swapPayloads(t, "", "", "mipsle")
	r, tr := preflightRunner(t, "aarch64")
	out, died := fatalQuiet(t, r.Preflight)
	if !died {
		t.Fatalf("aarch64-цель без arm64-ветки обязана быть отказана: %s", out)
	}
	for _, want := range []string{"live-payload", "make payload", "ОТМЕНЕНА"} {
		if !strings.Contains(out, want) {
			t.Fatalf("отказ обязан несть %q: %s", want, out)
		}
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.uploads) != 0 {
		t.Fatalf("при отказе случился upload: %d", len(tr.uploads))
	}
	if len(tr.scripts) != 1 || !strings.Contains(tr.scripts[0], "uname -m") {
		t.Fatalf("кроме arch-пробы исполнялись скрипты: %q", tr.scripts)
	}
}

// Тот же mipsel-only бинарь против mipsel-цели — проходит и грузит mipsel
// (сценарий make build-mipsel, KN-1810; Known gap H6 закрыт).
func TestPreflightDual_MipselOnlyBinDeploysMipsel(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if !payloadIsPlaceholder() {
		t.Skip("тест предполагает коммитную заглушку payload.embed.tgz в Payload")
	}
	_, mips := swapPayloads(t, "", "", "mipsle")
	r, tr := preflightRunner(t, "mips")
	out, died := fatalQuiet(t, r.Preflight)
	if died {
		t.Fatalf("mipsel-цель + live mipsel-ветка обязаны проходить: %s", out)
	}
	if fout, died := fatalQuiet(t, r.Files); died {
		t.Fatalf("Files() обязан принять выбранную ветку: %s", fout)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.uploads) == 0 || !bytes.Equal(tr.uploads[0], mips) {
		t.Fatalf("mipsel-тгз не уехал на mipsel-роутер: uploads=%d", len(tr.uploads))
	}
}

// Cross-arch без mipsel-ветки (релизный arm64-бинарь против mips-цели) —
// прежний fail-loud без мутаций (мост H6 жив; зеркало
// TestPreflight_RoleMixFailLoudBeforeAnyPush на двухветочном API).
func TestPreflightDual_CrossArchFailLoudNoMutations(t *testing.T) {
	swapPayloads(t, "aarch64", "aarch64", "")
	r, tr := preflightRunner(t, "mips")
	out, died := fatalQuiet(t, r.Preflight)
	if !died {
		t.Fatalf("arm64-only бинарь на mipsel обязан r.fatal: %s", out)
	}
	if !strings.Contains(out, "INC-1712") || !strings.Contains(out, "make build-mipsel") {
		t.Fatalf("текст отказа обязан несть инструкцию легального канала: %s", out)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.uploads) != 0 || len(tr.scripts) != 1 {
		t.Fatalf("мутации при отказе: uploads=%d scripts=%q", len(tr.uploads), tr.scripts)
	}
}

func TestPayloadBranchMissingMsgCases(t *testing.T) {
	arm := buildArchPayload(t, "aarch64", "aarch64")
	mips := buildArchPayload(t, "mipsle", "mipsle")
	oldP, oldM := Payload, PayloadMipsel
	t.Cleanup(func() { Payload, PayloadMipsel = oldP, oldM })

	// live-ветка под цель — отказа нет
	Payload, PayloadMipsel = arm, mips
	if msg := payloadBranchMissingMsg(arm, "aarch64"); msg != "" {
		t.Fatalf("live-ветка под цель — отказа нет: %q", msg)
	}
	// stub-only (обе ветки отсутствуют/заглушка): адрес отказа — прежний
	// stub-fatal Files(), не селектор
	Payload, PayloadMipsel = nil, nil
	if msg := payloadBranchMissingMsg(nil, "aarch64"); msg != "" {
		t.Fatalf("stub-only бинарь отказывает на Files(), не здесь: %q", msg)
	}
	// mipsel-only бинарь: want не читан — зона H6-гейта (fail-loud вслепую)
	Payload, PayloadMipsel = nil, mips
	if msg := payloadBranchMissingMsg(nil, ""); msg != "" {
		t.Fatalf("нечитанный arch — зона H6-гейта: %q", msg)
	}
	// mipsel-only бинарь против aarch64 — честный текст с обеими подсказками
	msg := payloadBranchMissingMsg(nil, "aarch64")
	if !strings.Contains(msg, "make payload") || !strings.Contains(msg, "build-mipsel") || !strings.Contains(msg, "ОТМЕНЕНА") {
		t.Fatalf("текст отказа-подсказки неполный: %q", msg)
	}
}

// reinstall на mipsel-only бинаре (build-mipsel-сценарий): зелёная фаза
// выбирает mipsel-ветку и стейджит ровно её (g8 upload == mipsel-фикстура);
// против aarch64-цели — честный отказ до staging.
func TestReinstallDual_MipselBranchSelectAndStage(t *testing.T) {
	stubReinstallTimers(t)
	stubReinstallPull(t)
	if !payloadIsPlaceholder() {
		t.Skip("тест предполагает коммитную заглушку payload.embed.tgz в Payload")
	}
	_, mips := swapPayloads(t, "", "", "mipsle")
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.unameArch = "mips"
	c := reinstallTestConfig(t, routerCAContent)
	r := newReinstallTestRunner(t, rr, c)
	tr := &uploadCapture{reinstallRouter: rr}
	r.ssh = tr
	out, err := captureStdoutErr(t, func() error { return r.Reinstall(reinstallOptionsFor()) })
	if err != nil {
		t.Fatalf("mipsel-only бинарь на mips-цели обязан проходить: %v\n%s", err, out)
	}
	var staged []byte
	for _, u := range tr.uploads {
		if bytes.Equal(u, mips) {
			staged = u
		}
	}
	if staged == nil {
		t.Fatalf("на staging уехала не mipsel-ветка (uploads: %d шт, размеров %s)", len(tr.uploads), uploadSizes(tr.uploads))
	}
	ui, bi, si := rr.eventIndex("uname-probe"), rr.eventIndex("backup"), rr.eventIndex("staging")
	if !(ui < bi && ui < si) {
		t.Fatalf("порядок g3→g3b→мутации сломан: %v", rr.events)
	}
}

func uploadSizes(us [][]byte) string {
	var b strings.Builder
	for _, u := range us {
		fmt.Fprintf(&b, "%d ", len(u))
	}
	return b.String()
}

func TestReinstallDual_MissingBranchBeforeStaging(t *testing.T) {
	stubReinstallTimers(t)
	stubReinstallPull(t)
	if !payloadIsPlaceholder() {
		t.Skip("тест предполагает коммитную заглушку payload.embed.tgz в Payload")
	}
	swapPayloads(t, "", "", "mipsle")
	rr := newReinstallRouter(t)
	rr.seedReinstallInstalled()
	rr.unameArch = "aarch64" // mipsel-only бинарь против aarch64-цели
	c := reinstallTestConfig(t, routerCAContent)
	r := newReinstallTestRunner(t, rr, c)
	out, err := captureStdoutErr(t, func() error { return r.Reinstall(reinstallOptionsFor()) })
	if err == nil || !strings.Contains(err.Error(), "live-payload") {
		t.Fatalf("отказ «нет live-ветки под цель» обязан прийти до staging:\nerr=%v\n%s", err, out)
	}
	for _, e := range []string{"ca-read", "backup", "staging", "window-arm", "payload-upload"} {
		if rr.saw(e) {
			t.Fatalf("reinstall дошёл до %q при отсутствующей ветке: %v", e, rr.events)
		}
	}
}

// Двухветочный бинарь на reinstall: aarch64-цель стейджит arm64-тгз,
// mipsel-цель — mipsel-тгз (рассинхрон deploy/reinstall исключён пин-парой).
func TestReinstallDual_BothBranchesByArch(t *testing.T) {
	stubReinstallTimers(t)
	stubReinstallPull(t)
	for _, tc := range []struct{ uname, tag string }{{"aarch64", "arm64"}, {"mips", "mipsel"}} {
		arm, mips := swapPayloads(t, "aarch64", "aarch64", "mipsle")
		want := arm
		if tc.tag == "mipsel" {
			want = mips
		}
		rr := newReinstallRouter(t)
		rr.seedReinstallInstalled()
		rr.unameArch = tc.uname
		c := reinstallTestConfig(t, routerCAContent)
		r := newReinstallTestRunner(t, rr, c)
		tr := &uploadCapture{reinstallRouter: rr}
		r.ssh = tr
		out, err := captureStdoutErr(t, func() error { return r.Reinstall(reinstallOptionsFor()) })
		if err != nil {
			t.Fatalf("%s (%s): %v\n%s", tc.tag, tc.uname, err, out)
		}
		found := false
		for _, u := range tr.uploads {
			if bytes.Equal(u, want) {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s-цель застейдила не %s-тгз (uploads: %s)", tc.uname, tc.tag, uploadSizes(tr.uploads))
		}
	}
}

// Совместность с H6-пилами: селектор НЕ глушит ELF-гейт — двухветочный
// бинарь с ПОДМЕНЁННОЙ mipsel-веткой (aarch64-ELF в mipsel-слоте) краснеет
// на mipsel-цели до upload'ов.
func TestPreflightDual_GateStillTrustsELF(t *testing.T) {
	// mipsel-слот набит aarch64-бинарями — «mipsel» только по имени файла
	swapPayloads(t, "aarch64", "aarch64", "aarch64")
	r, tr := preflightRunner(t, "mips")
	out, died := fatalQuiet(t, r.Preflight)
	if !died {
		t.Fatalf("aarch64-ELF в mipsel-слоте на mips-цели обязан краснеть: %s", out)
	}
	if !strings.Contains(out, "INC-1712") {
		t.Fatalf("гейт обязан остаться H6-текстом: %s", out)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.uploads) != 0 {
		t.Fatalf("красный гейт, но upload был: %d", len(tr.uploads))
	}
}

// Dry-конвенция: селектор/гейт не дёргают транспорт.
func TestPreflightDual_DryNoSSH(t *testing.T) {
	swapPayloads(t, "aarch64", "aarch64", "mipsle")
	c := &model.Config{}
	c.Host = "192.0.2.1"
	c.ServerIP = "192.0.2.10"
	r := New(c, true)
	tr := &fakeTransport{}
	r.ssh = tr
	if _, died := fatalQuiet(t, r.Preflight); died {
		t.Fatal("dry не отказывает")
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.scripts) != 0 || r.payloadSel != nil {
		t.Fatalf("dry дёрнул транспорт/селектировал: %q sel=%d", tr.scripts, len(r.payloadSel))
	}
}
