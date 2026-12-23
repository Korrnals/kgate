package subscribe

// converge_test — конвергенция поколения фида (архком 23.12 п.7):
// httptest split-serve (чередует поколения) → ВЕРДИКТ расхождения, тела
// нет; стабильная выдача → тело + fp-пин; переполнение капа 8MiB →
// fail-loud (прежний LimitReader молча усёк бы конверт — неполное
// ПОКОЛЕНИЕ, проходящее парсинг); AccountFps — канон готовой выдачи
// (sha256 после «:», 21965ddc) + auth fp (97c7481b).

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// withFastPair — нулевая пауза + фиксированный интервал проб (тесты не
// спят 15–30с; детерминированный gap в вердикте).
func withFastPair(t *testing.T) {
	t.Helper()
	oldSleep, oldGap := PairSleepFn, PairGapFn
	PairSleepFn = func(time.Duration) {}
	PairGapFn = func() time.Duration { return 20 * time.Second }
	t.Cleanup(func() { PairSleepFn, PairGapFn = oldSleep, oldGap })
}

func TestGenerationFp_Pin(t *testing.T) {
	body := []byte("hysteria2://pass-1@203.0.113.21:443/#A\n")
	fp := GenerationFp(body)
	sum := sha256.Sum256(body)
	want := hex.EncodeToString(sum[:]) + fmt.Sprintf(":%d", len(body))
	if fp != want {
		t.Fatalf("формат fp = sha256hex:len, хочу %s, дал %s", want, fp)
	}
	// та же выдача → тот же fp (детерминизм — основа сравнения проб)
	if GenerationFp(append([]byte{}, body...)) != fp {
		t.Fatal("GenerationFp недетерминирован")
	}
	// смена ЛЮБОГО байта (поколение ротировалось) → другой fp
	if GenerationFp(append(append([]byte{}, body...), '\n')) == fp {
		t.Fatal("fp не различает тела")
	}
}

// split-serve: front отдаёт СТАРОЕ/НОВОЕ поколение попеременно (кейс
// полуротации 23.12 — «лотерея фронтов»). Протокол: НЕ применять.
func TestFetchConverged_SplitServeNeverApplies(t *testing.T) {
	withFastPair(t)
	a := "hysteria2://old-pass@203.0.113.21:443/#A\n"
	b := "hysteria2://new-pass@203.0.113.21:443/#A\n"
	var n int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n%2 == 0 {
			fmt.Fprint(w, a)
		} else {
			fmt.Fprint(w, b)
		}
		n++
	}))
	defer srv.Close()
	body, err := FetchConverged(srv.URL, srv.Client())
	if err == nil {
		t.Fatalf("split-serve обязан вернуть вердикт расхождения, а не тело: %q", body)
	}
	if !IsDiverged(err) {
		t.Fatalf("ошибка обязана быть различима как *FeedDivergedError: %v (%T)", err, err)
	}
	if body != nil {
		t.Fatal("вердикт divergent не передаёт тело — применить окно невозможно по построению")
	}
	if n != 2 {
		t.Fatalf("пара = ровно два GET (retry-until-stable запрещён): %d", n)
	}
	var de *FeedDivergedError
	if !errors.As(err, &de) {
		t.Fatalf("errors.As не различает вердикт: %T", err)
	}
	if de.FPFirst != GenerationFp([]byte(a)) || de.FPSecond != GenerationFp([]byte(b)) {
		t.Fatalf("fp проб обязаны называть оба поколения: %s %s", de.FPFirst, de.FPSecond)
	}
	if de.Gap != 20*time.Second {
		t.Fatalf("интервал проб в вердикте: %v", de.Gap)
	}
	// loud-текст: «не сошлась», «ротацию», «НЕ применено» — читается оператору
	for _, want := range []string{"не сошлась", "ротацию", "НЕ применено"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("текст вердикта обязан нести %q: %v", want, err)
		}
	}
}

func TestFetchConverged_StableAppliesWithFpPin(t *testing.T) {
	withFastPair(t)
	feed := "hysteria2://pass-1@203.0.113.21:443/?sni=node-a.example#NodeA\n"
	var n int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, feed)
		n++
	}))
	defer srv.Close()
	body, err := FetchConverged(srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("стабильная выдача обязана конвергировать: %v", err)
	}
	if !bytes.Equal(body, []byte(feed)) {
		t.Fatalf("тело исказилось: %q", body)
	}
	if n != 2 {
		t.Fatalf("конвергенция = ДВЕ пробы, интервал seam: %d", n)
	}
	// fp-пин регрессии: отпечаток применённого поколения = sha256+len сырого тела
	if got := GenerationFp(body); got != GenerationFp([]byte(feed)) {
		t.Fatalf("feed_fp пин: %s", got)
	}
}

// Локальный файл (оператор поручился) — без пары и без паузы.
func TestFetchConverged_LocalPathSingleRead(t *testing.T) {
	withFastPair(t)
	oldSleep := PairSleepFn
	slept := 0
	PairSleepFn = func(time.Duration) { slept++ }
	t.Cleanup(func() { PairSleepFn = oldSleep })
	dir := t.TempDir()
	f := dir + "/feed.txt"
	if err := writeTestFile(f, "hysteria2://p@203.0.113.9:443/#L\n"); err != nil {
		t.Fatal(err)
	}
	body, err := FetchConverged(f, nil)
	if err != nil {
		t.Fatalf("локальный путь обязан читаться: %v", err)
	}
	if !bytes.Contains(body, []byte("#L")) {
		t.Fatalf("тело: %q", body)
	}
	if slept != 0 {
		t.Fatal("локальный файл спаривать незачем — пауза не допустима")
	}
}

func writeTestFile(p, s string) error { return os.WriteFile(p, []byte(s), 0o600) }

// Fail-loud переполнения (Security 5ead0d7f п.7): прежний LimitReader(8MiB)
// МОЛЧА усёк бы переполненный конверт — байтовый префикс чужого поколения,
// которое проходит парсинг (обрыв после последнего валидного URI) и проходит
// конвергенцию (усечение детерминировано на обоих фронтах). Границы:
// ровно 8MiB — ок; 8MiB+1 — явная ошибка, никакого тела.
func TestFetch_OversizeFailLoud(t *testing.T) {
	cap8 := 8 << 20
	cases := []struct {
		name    string
		size    int
		wantErr bool
	}{
		{"ровно кап", cap8, false},
		{"кап+1", cap8 + 1, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// тело — валидный префикс + мусор: усечение «выглядело бы» ок,
			// fail-loud обязан ловить сам факт переполнения
			payload := make([]byte, tc.size)
			n := copy(payload, []byte("hysteria2://p@203.0.113.9:443/#Big\n"))
			for i := n; i < len(payload); i++ {
				payload[i] = 'x'
			}
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write(payload)
			}))
			defer srv.Close()
			body, err := FetchWithClient(srv.URL, srv.Client())
			if tc.wantErr {
				if err == nil {
					t.Fatalf("кап+1 обязан fail-loud (тихое усечение = неполное поколение), получил тело %d байт", len(body))
				}
				if !strings.Contains(err.Error(), "8 МиБ") || !strings.Contains(err.Error(), "усечение недопустимо") {
					t.Fatalf("текст обязан называть кап и запрет усечения: %v", err)
				}
				if body != nil {
					t.Fatal("при переполнении тело не отдаётся вовсе")
				}
				return
			}
			if err != nil {
				t.Fatalf("ровно кап — валидный конверт: %v", err)
			}
			if len(body) != cap8 {
				t.Fatalf("тело %d байт, хочу %d", len(body), cap8)
			}
		})
	}
}

// AccountFps — пара fp для --expect-fp (ready-верб провайдера):
// bare = sha256(password после «:»)[:12] (канон 21965ddc), auth =
// sha256(userinfo)[:12] (97c7481b). Проверка НЕ копией формулы в проде,
// а независимым расчётом от извлечённых частей.
func TestAccountFps(t *testing.T) {
	fp := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])[:12]
	}
	t.Run("user:pw", func(t *testing.T) {
		bare, auth, err := AccountFps("hysteria2://abyss_ru:s3cr3t-rot@203.0.113.5:443/?insecure=1#ru")
		if err != nil {
			t.Fatal(err)
		}
		if bare != fp("s3cr3t-rot") || auth != fp("abyss_ru:s3cr3t-rot") {
			t.Fatalf("канон: bare=sha256(pw)[:12], auth=sha256(user:pw)[:12]: %s %s", bare, auth)
		}
	})
	t.Run("однотокенный userinfo", func(t *testing.T) {
		bare, auth, err := AccountFps("hysteria2://onlytoken@203.0.113.5:443/#ru")
		if err != nil {
			t.Fatal(err)
		}
		if bare != fp("onlytoken") || auth != bare {
			t.Fatalf("без «:» оба fp = токен (честная деградация): %s %s", bare, auth)
		}
	})
	t.Run("base64-файл учётки", func(t *testing.T) {
		raw := "hysteria2://abyss_ru:s3cr3t-rot@203.0.113.5:443/#ru"
		bare, auth, err := AccountFps(base64.StdEncoding.EncodeToString([]byte(raw)))
		if err != nil {
			t.Fatalf("base64 (тот же формат, что --from принимает) обязан разбираться: %v", err)
		}
		if bare != fp("s3cr3t-rot") || auth != fp("abyss_ru:s3cr3t-rot") {
			t.Fatalf("base64 fp: %s %s", bare, auth)
		}
	})
	t.Run("мусор — ошибка, не нулевой fp", func(t *testing.T) {
		for _, bad := range []string{"", "   ", "не uri совсем", "hysteria2://203.0.113.5:443/#ru"} {
			if _, _, err := AccountFps(bad); err == nil {
				t.Fatalf("пустой/битый вход обязан отказывать (нулевой fp «совпал» бы с пустым ожиданием): %q", bad)
			}
		}
	})
	t.Run("percent-encoded userinfo", func(t *testing.T) {
		// канон провайдера считается по ДЕКОДИРОВАННОму паролю (то, что
		// sing-box реально шлёт на auth)
		bare, auth, err := AccountFps("hysteria2://abyss_ru:p%40ss@203.0.113.5:443/#ru")
		if err != nil {
			t.Fatal(err)
		}
		if bare != fp("p@ss") || auth != fp("abyss_ru:p@ss") {
			t.Fatalf("fp по декодированному userinfo: %s %s", bare, auth)
		}
	})
	// Матрица форматов двоеточия в userinfo (board 25aba655 п.2 / 81a8ce16):
	// %3A-кодированный разделитель — ФОРМАТ, который сам kgate пишет в
	// ru-exit.uri/yaml; до pre-decode-фикса Go резал userinfo по литеральному
	// «:» до unescape, hasPass=false схлопывал пару (bare==auth) и позитивный
	// --expect-fp отвергал валидный материал провайдера.
	t.Run("%3A-двоеточие — та же пара fp, что литеральная", func(t *testing.T) {
		litBare, litAuth, err := AccountFps("hysteria2://abyss_ru:s3cr3t-rot@203.0.113.5:443/#ru")
		if err != nil {
			t.Fatal(err)
		}
		encBare, encAuth, err := AccountFps("hysteria2://abyss_ru%3As3cr3t-rot@203.0.113.5:443/#ru")
		if err != nil {
			t.Fatal(err)
		}
		if encBare != fp("s3cr3t-rot") || encAuth != fp("abyss_ru:s3cr3t-rot") {
			t.Fatalf("bare=sha256(pw), auth=sha256(user:pw) по декодированному userinfo: %s %s", encBare, encAuth)
		}
		if encBare == encAuth {
			t.Fatal("пара не должна схлопываться на %3A-формате (дефект 25aba655)")
		}
		if encBare != litBare || encAuth != litAuth {
			t.Fatalf("формат кодирования не влияет на fp: enc=(%s,%s) lit=(%s,%s)", encBare, encAuth, litBare, litAuth)
		}
	})
	t.Run("base64 + %3A-форма", func(t *testing.T) {
		raw := "hysteria2://abyss_ru%3As3cr3t-rot@203.0.113.5:443/#ru"
		bare, auth, err := AccountFps(base64.StdEncoding.EncodeToString([]byte(raw)))
		if err != nil {
			t.Fatalf("base64 %%3A-формы обязан разбираться: %v", err)
		}
		if bare != fp("s3cr3t-rot") || auth != fp("abyss_ru:s3cr3t-rot") {
			t.Fatalf("base64 %%3A fp: %s %s", bare, auth)
		}
	})
	t.Run("смешанная форма: литеральный «:» приоритетнее %3A", func(t *testing.T) {
		// «u%3Av:pw2» — Go режет по первому ЛИТЕРАЛЬНОМУ «:» (username
		// «u%3Av»→«u:v», пароль «pw2»); совпадает с парсингом sing-box,
		// pre-decode-ветка эту форму не трогает (hasPass=true).
		bare, auth, err := AccountFps("hysteria2://u%3Av:pw2@203.0.113.5:443/#ru")
		if err != nil {
			t.Fatal(err)
		}
		if bare != fp("pw2") || auth != fp("u:v:pw2") {
			t.Fatalf("литеральный разделитель обязан побеждать: %s %s", bare, auth)
		}
	})
	t.Run("%3A внутри пароля при литеральном разделителе", func(t *testing.T) {
		bare, auth, err := AccountFps("hysteria2://abyss_ru:p%3Assw@203.0.113.5:443/#ru")
		if err != nil {
			t.Fatal(err)
		}
		if bare != fp("p:ssw") || auth != fp("abyss_ru:p:ssw") {
			t.Fatalf("%%3A в пароле декодируется, не разрезает: %s %s", bare, auth)
		}
	})
	t.Run("двойное кодирование — один decode, честная деградация", func(t *testing.T) {
		// «%253A» → после одного unescape «%3A» — литерального «:» нет;
		// однотокенная пара (bare==auth) по декодированному один раз значению.
		bare, auth, err := AccountFps("hysteria2://abyss_ru%253Apw@203.0.113.5:443/#ru")
		if err != nil {
			t.Fatal(err)
		}
		if bare != fp("abyss_ru%3Apw") || auth != bare {
			t.Fatalf("один decode — канон; двойное кодирование не разворачивается: %s %s", bare, auth)
		}
	})
}
