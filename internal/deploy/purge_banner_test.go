package deploy

// Пины содержимого banner громкого предупреждения confirm-пути purge
// (волна D, фаза P0 контракта ADR-0005 / архком KGATE/P3). Ровно три части:
// (а) три плоскости связи с разным поведением + неприкосновенный путь
// управления; (б) окно обрыва с фактурой; (в) путь возврата с честным
// описанием текущего состояния потока (тар на фазе 5 — ПОСЛЕ стопа стека;
// переупорядочивание — P1, здесь не делается). Liveness-гейт: banner
// информационный — seам чистая функция, ни контакта с роутером, ни
// глобального состояния, ни секретов.

import (
	"strings"
	"testing"
)

func TestPurgeOutageBannerExactlyThreeParts(t *testing.T) {
	lines := PurgeOutageBannerLines()
	if len(lines) < 10 {
		t.Fatalf("banner подозрительно короткий: %d строк", len(lines))
	}
	joined := strings.Join(lines, "\n")
	for _, part := range []string{"ТРИ ПЛОСКОСТИ СВЯЗИ", "ОКНО ОБРЫВА", "ПУТЬ ВОЗВРАТА"} {
		if n := strings.Count(joined, part); n != 1 {
			t.Errorf("часть %q встречается %d раз (ожидается ровно 1 — три части контракта)", part, n)
		}
	}
}

func TestPurgeOutageBannerPlanesAndManagementIntact(t *testing.T) {
	joined := strings.Join(PurgeOutageBannerLines(), "\n")
	for _, want := range []string{"Proxy0", ":2222", ":9443"} {
		if !strings.Contains(joined, want) {
			t.Errorf("banner без плоскости связи %q", want)
		}
	}
	for _, want := range []string{"прошивки :22", "dropbear :222", "НЕ рвётся ни одной", "do-not-touch"} {
		if !strings.Contains(joined, want) {
			t.Errorf("banner без неприкосновенного пути управления %q", want)
		}
	}
}

func TestPurgeOutageBannerOutageWindowAndReturnPath(t *testing.T) {
	joined := strings.Join(PurgeOutageBannerLines(), "\n")
	for _, want := range []string{"около 5 часов", "27.12"} {
		if !strings.Contains(joined, want) {
			t.Errorf("banner без фактуры окна обрыва %q", want)
		}
	}
	for _, want := range []string{
		"/tmp/kgate-purge-backup-", ".tar.gz", "tmpfs",
		"/tmp/kgate-purge-rc-before-",
		"kgate deploy", "kgate setup",
		"после стопа стека", // честное состояние: тар ПОСЛЕ стопа стека (переупорядочивание — P1, не здесь)
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("banner без элемента пути возврата %q", want)
		}
	}
}

func TestPurgeOutageBannerNoSecrets(t *testing.T) {
	lower := strings.ToLower(strings.Join(PurgeOutageBannerLines(), "\n"))
	for _, forbidden := range []string{"password", "пароль", "token", "secret", "private key", "authorization"} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("banner содержит подстроку, подозрительную на секрет: %q", forbidden)
		}
	}
}

func TestPurgeOutageBannerDeterministicAndIndependent(t *testing.T) {
	a := PurgeOutageBannerLines()
	b := PurgeOutageBannerLines()
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatal("сеам banner'а недетерминирован (контакт с роутером / глобальное состояние запрещены)")
	}
	if len(a) > 0 {
		a[0] = "MUTATED"
		if b[0] == "MUTATED" {
			t.Fatal("вызовы сеама разделяют слайс — мутация вызывающего портит banner")
		}
	}
}
