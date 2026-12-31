package update

// mipsel_test.go — H6 (волна H, срез v1.19.8) + корректив архкома 31.12:
// mipsel update-ветка через ipk-канал релиза (KN-1810, отчёт 30.12: «в
// релизе нет артефакта linux/mipsle») и role-mix гейт (на aarch64-роутере
// прежний селектор отдавал ноутбуковый linux_arm64.tar.gz — deployer вместо
// роутерного бинаря). Фикстуры релизного дерева — прецедент TestPickAsset/
// TestWantedSha/download_test (plant-релиз на httptest), sha — формат
// "<hex>  <name>" из checksums-sha256.txt (P32: ipk-строки там УЖЕ есть;
// прецедент читаемости — scripts/tests/ipk-checksums.test.sh).

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// gzipTar пакует entries (порядок значим) в gzip(tar) — формат и ipk, и
// goreleaser-архива.
func gzipTar(t *testing.T, entries [][2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e[0], Mode: 0o644, Size: int64(len(e[1]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(e[1])); err != nil {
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

// buildTestIPK — ipk формата scripts/build-ipk.sh: tar.gz
// {./debian-binary, ./control.tar.gz, ./data.tar.gz}; бинарь —
// data.tar.gz:opt/sbin/kgate. Соседи-ловушки (S99kgate, sing-box, control)
// проверяют, что селектор члена бьёт ровно в kgate-бинарь.
func buildTestIPK(t *testing.T, kgateBody string) []byte {
	t.Helper()
	control := gzipTar(t, [][2]string{{"control", "Package: kgate\nVersion: 1.2.0-mipsel-1\nArchitecture: mipsel-3.4\n"}})
	data := gzipTar(t, [][2]string{
		{"opt/etc/init.d/S99kgate", "#!/bin/sh\n# NOT the binary\n"},
		{"opt/sbin/kgate", kgateBody},
		{"opt/sbin/sing-box", "SING-BOX-MUST-NOT-BE-PICKED"},
	})
	return gzipTar(t, [][2]string{
		{"./debian-binary", "2.0\n"},
		{"./control.tar.gz", string(control)},
		{"./data.tar.gz", string(data)},
	})
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// releasePlant — «plant-релиз»: сервер отдаёт ассеты по пути /<имя>.
func releasePlant(t *testing.T, files map[string][]byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		b, ok := files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeIPK(t *testing.T, dir string, ipk []byte) string {
	t.Helper()
	p := filepath.Join(dir, "release.ipk")
	if err := os.WriteFile(p, ipk, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIpkRouterName(t *testing.T) {
	// имена запинены против ОПУБЛИКОВАННЫХ ассетов v1.19.7 (поле KN-1810,
	// 30.12). ФОРМЫ ВЕРСИИ РАЗНЫЕ по build-ipk.sh: aarch64 «1.19.7-1»,
	// mipsel «1.19.7-mipsel-1» (VER=<ver>-mipsel уходит в Package-Version).
	if got, ok := IpkRouterName("arm64", "1.19.7"); !ok || got != "kgate_1.19.7-1_aarch64-3.10.ipk" {
		t.Fatalf(`IpkRouterName(arm64)=%q ok=%v`, got, ok)
	}
	if got, ok := IpkRouterName("mipsle", "1.19.7"); !ok || got != IpkMipselName("1.19.7") || got != "kgate_1.19.7-mipsel-1_mipsel-3.4.ipk" {
		t.Fatalf(`IpkRouterName(mipsle)=%q ok=%v`, got, ok)
	}
	if got, ok := IpkRouterName("amd64", "1.19.7"); ok || got != "" {
		t.Fatalf("amd64 ipk-леги нет: %q ok=%v", got, ok)
	}
}

// Матрица корретива архкома: GOARCH→имя + role-mix кейсы.
func TestPickArtifact(t *testing.T) {
	rel := &Release{TagName: "v1.2.0", Assets: []Asset{
		{Name: "kgate_1.2.0_linux_amd64.tar.gz"},
		{Name: "kgate_1.2.0_linux_arm64.tar.gz"},
		{Name: "kgate_1.2.0-1_aarch64-3.10.ipk"},
		{Name: "kgate_1.2.0-mipsel-1_mipsel-3.4.ipk"},
		{Name: "checksums-sha256.txt"},
	}}
	cases := []struct {
		goos, goarch string
		routerLeg    bool
		wantName     string // "" = ожидаемый мисс
		wantKind     string
	}{
		//amd64-ноут — прежний tar.gz
		{"linux", "amd64", false, "kgate_1.2.0_linux_amd64.tar.gz", kindTarGZ},
		// arm64-ноут (deployer на ARM-ноутбуке) — tar.gz, НЕ ipk
		{"linux", "arm64", false, "kgate_1.2.0_linux_arm64.tar.gz", kindTarGZ},
		// ROLE-MIX кейс: aarch64-роутер — ТОЛЬКО ipk, ноутбуковый tar.gz запрещён
		{"linux", "arm64", true, "kgate_1.2.0-1_aarch64-3.10.ipk", kindIPK},
		// mipsle (KN-1810) — ipk всегда, и как роутер, и без S99-стата
		{"linux", "mipsle", true, "kgate_1.2.0-mipsel-1_mipsel-3.4.ipk", kindIPK},
		{"linux", "mipsle", false, "kgate_1.2.0-mipsel-1_mipsel-3.4.ipk", kindIPK},
		// mips (иная нога) остаётся на tar.gz-семантике (мисс = честный
		// отказ прежней формы, не тихий ipk)
		{"linux", "mips", true, "", kindTarGZ},
		// не-linux не задевает ipk-ветку
		{"windows", "mipsle", false, "", kindTarGZ},
		{"darwin", "arm64", false, "", kindTarGZ},
	}
	for _, c := range cases {
		a, kind := rel.pickArtifact(c.goos, c.goarch, c.routerLeg)
		if kind != c.wantKind {
			t.Fatalf("%s/%s router=%v: kind=%q, want %q", c.goos, c.goarch, c.routerLeg, kind, c.wantKind)
		}
		if c.wantName == "" {
			if a != nil {
				t.Fatalf("%s/%s router=%v: ожидался мисс, got %+v", c.goos, c.goarch, c.routerLeg, a)
			}
			continue
		}
		if a == nil || a.Name != c.wantName {
			t.Fatalf("%s/%s router=%v: got %+v, want %q", c.goos, c.goarch, c.routerLeg, a, c.wantName)
		}
	}
	// роутер arm64 без aarch64-ipk в релизе — мисс с kind ipk (Run печатает
	// ожидаемое имя; тихого фолбэка на ноутбуковый tar.gz нет по построению)
	rel2 := &Release{TagName: "v1.2.0", Assets: []Asset{{Name: "kgate_1.2.0_linux_arm64.tar.gz"}}}
	if a, kind := rel2.pickArtifact("linux", "arm64", true); a != nil || kind != kindIPK {
		t.Fatalf("роутер arm64 без ipk: got %+v kind=%q, want nil/ipk", a, kind)
	}
}

func TestExtractIPKBinary(t *testing.T) {
	ipk := buildTestIPK(t, "NEW-MIPS-BINARY")
	dir := t.TempDir()
	dst := filepath.Join(dir, "kgate-new")
	if err := extractIPKBinary(writeIPK(t, dir, ipk), dst); err != nil {
		t.Fatalf("extractIPKBinary: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "NEW-MIPS-BINARY" {
		t.Fatalf("извлечён не kgate-бинарь (ловушки S99kgate/sing-box не отработали): %q", got)
	}
	// временный data.tar.gz не оставляем
	if _, err := os.Stat(dst + ".data"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("промежуточный data.tar.gz не удалён")
	}
}

func TestExtractIPKBinaryGarbage(t *testing.T) {
	// ipk без data.tar.gz = честная ошибка распаковки, не тихий пустой файл
	dir := t.TempDir()
	bad := gzipTar(t, [][2]string{{"./debian-binary", "2.0\n"}})
	if err := extractIPKBinary(writeIPK(t, dir, bad), filepath.Join(dir, "x")); err == nil {
		t.Fatal("мусорный ipk обязан давать ошибку")
	}
}

// stubIPKKnobs — подмена обоих сеамов ipk-ноги с общим журналом вызовов
// (реальный opkg/exec в юнитах не дёргается; linux-реальность verify —
// verify_linux_test.go). installFake: nil = эмулировать успех opkg (кладёт
// тело ipk-бинаря в exe); error = падает с текстом.
func stubIPKKnobs(t *testing.T, installErr, verifyErr error) *[]string {
	t.Helper()
	savedVerify, savedInstall := verifyNewBinary, installIPK
	var log []string
	verifyNewBinary = func(path, tag string) error {
		log = append(log, "verify:"+filepath.Base(path)+"|"+tag)
		return verifyErr
	}
	installIPK = func(ipkPath, exe string) error {
		log = append(log, "install:"+filepath.Base(ipkPath))
		if installErr != nil {
			return installErr
		}
		// эффект пакета: живой exe получает тело ipk-бинаря
		return os.WriteFile(exe, []byte("NEW-MIPS-BINARY"), 0o755)
	}
	t.Cleanup(func() { verifyNewBinary, installIPK = savedVerify, savedInstall })
	return &log
}

func ipkReleaseFixture(t *testing.T) (ipk []byte, srv *httptest.Server, rel *Release, asset *Asset) {
	t.Helper()
	ipk = buildTestIPK(t, "NEW-MIPS-BINARY")
	srv = releasePlant(t, map[string][]byte{
		"kgate_1.2.0-mipsel-1_mipsel-3.4.ipk": ipk,
		"checksums-sha256.txt":                []byte(shaHex(ipk) + "  kgate_1.2.0-mipsel-1_mipsel-3.4.ipk\n9d20bed9  kgate_1.2.0-1_aarch64-3.10.ipk\n"),
	})
	rel = &Release{TagName: "v1.2.0", Assets: []Asset{
		{Name: "checksums-sha256.txt", URL: srv.URL + "/checksums-sha256.txt"},
	}}
	asset = &Asset{Name: "kgate_1.2.0-mipsel-1_mipsel-3.4.ipk", URL: srv.URL + "/kgate_1.2.0-mipsel-1_mipsel-3.4.ipk"}
	return ipk, srv, rel, asset
}

// Полный ipk-круг: sha-гейт → распаковка+pre-проверка → opkg install →
// post-update проверка; порядок сеамов запинен (мутация: переставить/убрать
// verify — журнал краснеет).
func TestApplyUpdateIPK(t *testing.T) {
	_, _, rel, asset := ipkReleaseFixture(t)
	dir := t.TempDir()
	exe := filepath.Join(dir, "kgate")
	if err := os.WriteFile(exe, []byte("OLD-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	log := stubIPKKnobs(t, nil, nil)
	if err := applyUpdate(exe, rel, asset, kindIPK, nil); err != nil {
		t.Fatalf("applyUpdate ipk happy: %v", err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "NEW-MIPS-BINARY" {
		t.Fatalf("бинарь не заменён (install не отработал): %q", got)
	}
	want := []string{"verify:.kgate-new.tmp|v1.2.0", "install:.kgate-update.tmp", "verify:kgate|v1.2.0"}
	if strings.Join(*log, ",") != strings.Join(want, ",") {
		t.Fatalf("порядок гейтов ipk-ноги сломан:\n got  %v\n want %v", *log, want)
	}
	for _, name := range []string{".kgate-update.tmp", ".kgate-new.tmp", ".kgate-new.tmp.data"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s не убран после применения", name)
		}
	}
}

func TestApplyUpdateIPKBadSha(t *testing.T) {
	ipk := buildTestIPK(t, "NEW-MIPS-BINARY")
	srv := releasePlant(t, map[string][]byte{
		"kgate_1.2.0-mipsel-1_mipsel-3.4.ipk": ipk,
		// строка с ЧУЖИМ sha — тот же формат, что читает wantedSha
		"checksums-sha256.txt": []byte(strings.Repeat("b", 64) + "  kgate_1.2.0-mipsel-1_mipsel-3.4.ipk\n"),
	})
	dir := t.TempDir()
	exe := filepath.Join(dir, "kgate")
	if err := os.WriteFile(exe, []byte("OLD-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	rel := &Release{TagName: "v1.2.0", Assets: []Asset{
		{Name: "checksums-sha256.txt", URL: srv.URL + "/checksums-sha256.txt"},
	}}
	asset := &Asset{Name: "kgate_1.2.0-mipsel-1_mipsel-3.4.ipk", URL: srv.URL + "/kgate_1.2.0-mipsel-1_mipsel-3.4.ipk"}
	log := stubIPKKnobs(t, nil, nil)
	err := applyUpdate(exe, rel, asset, kindIPK, nil)
	if err == nil || !strings.Contains(err.Error(), "sha256 не совпал") {
		t.Fatalf("кривой sha обязан валить установку: %v", err)
	}
	if len(*log) != 0 {
		t.Fatalf("при провале sha ни распаковка, ни opkg не запускаются: %v", *log)
	}
	if !bytesEquals(t, exe, "OLD-BINARY") {
		t.Fatal("живой бинарь тронут при провале sha")
	}
	if _, err := os.Stat(filepath.Join(dir, ".kgate-update.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("tmp не удалён после sha-провала")
	}
}

// анти-INC-1712 (pre-install): красная проверка распакованного бинаря —
// opkg НЕ запускается, живой бинарь цел (мутация: убрать verify до install →
// журнал покраснеет).
func TestApplyUpdateIPKPreVerifyRefuses(t *testing.T) {
	_, _, rel, asset := ipkReleaseFixture(t)
	dir := t.TempDir()
	exe := filepath.Join(dir, "kgate")
	if err := os.WriteFile(exe, []byte("OLD-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	log := stubIPKKnobs(t, nil, errors.New("новый бинарь не исполняется на этой машине"))
	err := applyUpdate(exe, rel, asset, kindIPK, nil)
	if err == nil || !strings.Contains(err.Error(), "не исполняется") {
		t.Fatalf("отказ pre-проверки обязан валить установку: %v", err)
	}
	if len(*log) != 1 || !strings.HasPrefix((*log)[0], "verify:") {
		t.Fatalf("после красной pre-проверки доinstall ничего не исполняется: %v", *log)
	}
	if !bytesEquals(t, exe, "OLD-BINARY") {
		t.Fatal("бинарь тронут при красной pre-проверке — анти-INC-1712 мёртв")
	}
	for _, name := range []string{".kgate-update.tmp", ".kgate-new.tmp"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s не убран после отказа", name)
		}
	}
}

// install падает — post-проверка не доходит, живой exe цел (fake install
// ничего не пишет).
func TestApplyUpdateIPKInstallFails(t *testing.T) {
	_, _, rel, asset := ipkReleaseFixture(t)
	dir := t.TempDir()
	exe := filepath.Join(dir, "kgate")
	if err := os.WriteFile(exe, []byte("OLD-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	log := stubIPKKnobs(t, errors.New("opkg: FAIL: failed to create directory"), nil)
	err := applyUpdate(exe, rel, asset, kindIPK, nil)
	if err == nil || !strings.Contains(err.Error(), "opkg") {
		t.Fatalf("отказ opkg обязан всплять: %v", err)
	}
	if len(*log) != 2 {
		t.Fatalf("post-проверка не должна доходить при отказе opkg: %v", *log)
	}
	if !bytesEquals(t, exe, "OLD-BINARY") {
		t.Fatal("exe изменён при отказе установки")
	}
}

// post-update проверка (после opkg): пакет положил не ту версию — громкий
// FAIL с подсказкой; это второй verify в журнале.
func TestApplyUpdateIPKPostVerifyFails(t *testing.T) {
	_, _, rel, asset := ipkReleaseFixture(t)
	dir := t.TempDir()
	exe := filepath.Join(dir, "kgate")
	if err := os.WriteFile(exe, []byte("OLD-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	savedVerify, savedInstall := verifyNewBinary, installIPK
	defer func() { verifyNewBinary, installIPK = savedVerify, savedInstall }()
	n := 0
	verifyNewBinary = func(path, tag string) error {
		n++
		if n == 2 {
			return errors.New("новый бинарь рапортует другую версию")
		}
		return nil
	}
	installIPK = func(ipkPath, exePath string) error { return nil }
	err := applyUpdate(exe, rel, asset, kindIPK, nil)
	if err == nil || !strings.Contains(err.Error(), "пост-update проверка после opkg") {
		t.Fatalf("красная post-проверка обязана валить update: %v", err)
	}
	if n != 2 {
		t.Fatalf("ожидались ровно две проверки (pre+post), вызовов: %d", n)
	}
}

func TestApplyUpdateIPKMissingChecksumLine(t *testing.T) {
	ipk := buildTestIPK(t, "X")
	srv := releasePlant(t, map[string][]byte{
		"kgate_1.2.0-mipsel-1_mipsel-3.4.ipk": ipk,
		// сводка БЕЗ ipk-строки (до P32 так и было — приёмка вала sha вручную)
		"checksums-sha256.txt": []byte("aaaa  kgate_1.2.0_linux_arm64.tar.gz\n"),
	})
	dir := t.TempDir()
	exe := filepath.Join(dir, "kgate")
	if err := os.WriteFile(exe, []byte("OLD-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	rel := &Release{TagName: "v1.2.0", Assets: []Asset{
		{Name: "checksums-sha256.txt", URL: srv.URL + "/checksums-sha256.txt"},
	}}
	asset := &Asset{Name: "kgate_1.2.0-mipsel-1_mipsel-3.4.ipk", URL: srv.URL + "/kgate_1.2.0-mipsel-1_mipsel-3.4.ipk"}
	log := stubIPKKnobs(t, nil, nil)
	err := applyUpdate(exe, rel, asset, kindIPK, nil)
	if err == nil || !strings.Contains(err.Error(), "нет строки для") {
		t.Fatalf("ipk без строки в checksums обязан быть отклонён: %v", err)
	}
	if len(*log) != 0 || !bytesEquals(t, exe, "OLD-BINARY") {
		t.Fatal("установка пошла mimo checksum")
	}
}

func bytesEquals(t *testing.T, path, want string) bool {
	t.Helper()
	b, err := os.ReadFile(path)
	return err == nil && string(b) == want
}

// регрессия amd64/arm64 НОУТ-пути: tar.gz-ветка не задевается ipk-механикой —
// распаковка члена kgate, sha-гейт, atomic swap; ни verifyNewBinary, ни
// installIPK не вызываются (pre/post-проверки — собственность ipk-канала).
func TestApplyUpdateTarGZNoRegression(t *testing.T) {
	archive := gzipTar(t, [][2]string{
		{"kgate", "NEW-TARBALL-BINARY"},
		{"kgate.1", "man page"},
	})
	srv := releasePlant(t, map[string][]byte{
		"kgate_1.2.0_linux_arm64.tar.gz": archive,
		"checksums-sha256.txt":           []byte(shaHex(archive) + "  kgate_1.2.0_linux_arm64.tar.gz\n"),
	})
	dir := t.TempDir()
	exe := filepath.Join(dir, "kgate")
	if err := os.WriteFile(exe, []byte("OLD-BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	rel := &Release{TagName: "v1.2.0", Assets: []Asset{
		{Name: "checksums-sha256.txt", URL: srv.URL + "/checksums-sha256.txt"},
	}}
	asset := &Asset{Name: "kgate_1.2.0_linux_arm64.tar.gz", URL: srv.URL + "/kgate_1.2.0_linux_arm64.tar.gz"}
	log := stubIPKKnobs(t, nil, nil)
	if err := applyUpdate(exe, rel, asset, kindTarGZ, nil); err != nil {
		t.Fatalf("tar.gz путь регрессировал: %v", err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "NEW-TARBALL-BINARY" {
		t.Fatalf("бинарь не заменён: %q", got)
	}
	if len(*log) != 0 {
		t.Fatalf("ipk-сеамы вызваны на tar.gz-пути — семантика amd64/arm64 изменена: %v", *log)
	}
}

// wantedSha читает ipk-строки обеих арок (тот же формат "<hex>  <basename>",
// что goreleaser extra_files публикует с P32) — прямое дополнение к
// TestWantedSha; mipsel-hex — цитата реальной строки checksums v1.19.7
// (поле KN-1810 30.12). «Чужое имя — пусто» пинит уже TestWantedSha.
func TestWantedShaIPKLines(t *testing.T) {
	sums := []byte("862b8db3bf082e0da6ae903a981329d40ee36a83e64d6fe9cf9741e049fa4f08  kgate_1.19.7-mipsel-1_mipsel-3.4.ipk\n" +
		"9d20bed9f04f8092c558dce4513a3834454015d83a17ab3c4ccd1c42e2a8d0aa  kgate_1.19.7-1_aarch64-3.10.ipk\n")
	if got := wantedSha(sums, IpkMipselName("1.19.7")); got != "862b8db3bf082e0da6ae903a981329d40ee36a83e64d6fe9cf9741e049fa4f08" {
		t.Fatalf("wantedSha(mipsel ipk)=%q", got)
	}
	aarch, _ := IpkRouterName("arm64", "1.19.7")
	if got := wantedSha(sums, aarch); got != "9d20bed9f04f8092c558dce4513a3834454015d83a17ab3c4ccd1c42e2a8d0aa" {
		t.Fatalf("wantedSha(aarch64 ipk)=%q", got)
	}
	if got := wantedSha(sums, "kgate_1.19.7_linux_arm64.tar.gz"); got != "" {
		t.Fatalf("чужое имя обязан давать пусто, got %q", got)
	}
}

// Прод installIPK без подмены: на машине без opkg (ни в PATH, ни
// /opt/bin/opkg) — честный отказ с ручной инструкцией, не тихий успех и не
// паника. На Entware-машине теста нет — skip.
func TestInstallIPKProdLoudWithoutOpkg(t *testing.T) {
	savedInstall := installIPK
	defer func() { installIPK = savedInstall }()
	if _, err := os.Stat("/opt/bin/opkg"); err == nil {
		t.Skip("на этой машине есть /opt/bin/opkg — prod-отказ не воспроизводится")
	}
	t.Setenv("PATH", t.TempDir())
	err := installIPK("/tmp/whatever.ipk", "/tmp/whatever")
	if err == nil || !strings.Contains(err.Error(), "opkg не найден") {
		t.Fatalf("ожедался громкий отказ без opkg, got: %v", err)
	}
	if !strings.Contains(err.Error(), "opkg install <ipk>") {
		t.Fatalf("отказ обязан нести ручную инструкцию: %v", err)
	}
}
