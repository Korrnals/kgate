package update

import "testing"

// TestWantedShaIpkLines — KGATE/P32 (волна G, нога E): ipk-пакеты добавлены в
// release checksums (goreleaser checksum.extra_files, glob .goreleaser-ipk/
// /*.ipk — см. .goreleaser.yaml). goreleaser пишет для extra_files имя по
// БАЗЕ пути и разделитель из двух пробелов (зафиксировано реальным прогоном
// checksum-шага на фейковых ipk v2.20.7, 2026-12-30:
// "<hex>  kgate_9.9.9-1_aarch64-3.10.ipk"). Тот же consumer-код
// (wantedSha) обязан читать ipk-строки — пин формата против тихого
// рассинхрона сводки и парсера. Имена — фактические шаблоны build-ipk.sh:
// kgate_${VER}-1_${ARCH}.ipk с ARCH ∈ {aarch64-3.10, mipsel-3.4} и
// VER="<ver>-mipsel" для второй архитектуры.
func TestWantedShaIpkLines(t *testing.T) {
	const sums = "1ddcf43bf594ea314e387ad662bac0f4d850134c030f8e201477a6b8168b845e  kgate_9.9.9-1_aarch64-3.10.ipk\n" +
		"abb6a58932b1323eda0e1b9e2ffa21f398fbe20f820135fcd32144176128a0d1  kgate_9.9.9-mipsel-1_mipsel-3.4.ipk\n" +
		"976d2fa2f3b46ec87157094d59e10e7bcf858b5f6ef4b0fe92ecaf7497b655af  kgate_9.9.9_linux_amd64.tar.gz\n"

	cases := []struct {
		name string
		want string
	}{
		{"kgate_9.9.9-1_aarch64-3.10.ipk", "1ddcf43bf594ea314e387ad662bac0f4d850134c030f8e201477a6b8168b845e"},
		{"kgate_9.9.9-mipsel-1_mipsel-3.4.ipk", "abb6a58932b1323eda0e1b9e2ffa21f398fbe20f820135fcd32144176128a0d1"},
		{"kgate_9.9.9_linux_amd64.tar.gz", "976d2fa2f3b46ec87157094d59e10e7bcf858b5f6ef4b0fe92ecaf7497b655af"},
		{"kgate_9.9.9-1_mipsel-3.4.ipk", ""}, // чужое имя — пусто, не «первая попавшаяся строка»
	}
	for _, c := range cases {
		if got := wantedSha([]byte(sums), c.name); got != c.want {
			t.Fatalf("wantedSha(%q)=%q, want %q", c.name, got, c.want)
		}
	}
}
