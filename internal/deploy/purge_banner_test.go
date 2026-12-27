package deploy

// Пины содержимого banner громкого предупреждения confirm-пути purge
// (волна D, фаза P0 контракта ADR-0005 / архком KGATE/P3). Ровно три части:
// (а) три плоскости связи с разным поведением + неприкосновенный путь
// управления; (б) окно обрыва с фактурой; (в) путь возврата с честным
// описанием порядка потока — после переупорядочения P1 тар и NVRAM-снапшот
// ДО стопа стека (abort при провале тара — до любых разрушений). Liveness-
// гейт: banner информационный — сеам чистая функция, ни контакта с
// роутером, ни глобального состояния, ни секретов.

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
		"/opt/etc/kgate-backup/kgate-backup-", ".tar.gz", "tmpfs",
		"/tmp/kgate-purge-rc-before-",
		"kgate deploy", "kgate setup",
		"ДО стопа стека", // честное состояние P1: тар и снапшот ДО стопа (abort при провале тара безопасен)
		"ПЕРСИСТЕНТНЫЙ",  // честное состояние P4: тар переживает ребут (не tmpfs)
		"digest",         // честное состояние P4: restore только после digest-чека
		"30 дней",        // честное состояние P4: lifetime задокументирован в banner
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("banner без элемента пути возврата %q", want)
		}
	}
	// P4-пин: устаревшая правда до-P4 («тар в /tmp, tmpfs, scp по :222»)
	// не возвращается — banner не должен врать о месте тара
	for _, stale := range []string{"/tmp/kgate-purge-backup-", "исчезает при ребуте —\n    сразу после purge перенеси его"} {
		if strings.Contains(joined, stale) {
			t.Errorf("banner несёт устаревшее утверждение о таре %q (после P4 тар персистентный)", stale)
		}
	}
	// P1-пин: устаревшая правда P0 («тар после стопа, переупорядочивание —
	// не сейчас») не возвращается — banner не должен врать о порядке фаз
	for _, stale := range []string{"на фазе 5", "после стопа стека", "переупорядочивание"} {
		if strings.Contains(joined, stale) {
			t.Errorf("banner несёт устаревшее утверждение порядка %q (после P1 тар ДО стопа)", stale)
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
