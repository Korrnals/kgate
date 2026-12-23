package main

// expect_fp_test — CLI `kgate ru on --from FILE --expect-fp <bare>,<auth>`
// (урок 97c7481b: двухфазная выдача секретов; применяем только материал,
// сошедшийся с ОБОИМИ fp формального ready-верба провайдера). Механика
// проверена до записи: несовпадение = отказ, роутер не тронут.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func fp12(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func TestCheckRUExpectFp(t *testing.T) {
	uri := "hysteria2://abyss_ru:s3cr3t-rot@203.0.113.5:443/#ru"
	good := fp12("s3cr3t-rot") + "," + fp12("abyss_ru:s3cr3t-rot")

	if err := checkRUExpectFp(uri, good); err != nil {
		t.Fatalf("совпавшая пара обязана проходить: %v", err)
	}
	// несовпадение — отказ с fp в тексте (хэши безопасны), без учётки
	err := checkRUExpectFp(uri, fp12("PLACEHOLDER_PW")+","+fp12("abyss_ru:PLACEHOLDER_PW"))
	if err == nil {
		t.Fatal("плейсхолдерный материал (урок 97c7481b) обязан быть отвергнут")
	}
	if strings.Contains(err.Error(), "s3cr3t-rot") {
		t.Fatalf("секрет не печатается: %v", err)
	}
	for _, bad := range []string{"", "только-один", fp12("a") + ",", "x,y,z"} {
		if err := checkRUExpectFp(uri, bad); err == nil || !strings.Contains(err.Error(), "fp через запятую") {
			t.Fatalf("формат <bare>,<auth> обязана проверять до сверки (%q): %v", bad, err)
		}
	}
	// неразбираемая учётка — ошибка, не «совпало с пустым»
	if err := checkRUExpectFp("не uri", good); err == nil {
		t.Fatal("битая учётка не должна проходить сверку")
	}
}

// Позитивный путь на ФОРМАТЕ, который сам kgate пишет в ru-exit.uri/yaml
// («abyss_ru%3Apw@…»): до pre-decode-фикса (board 25aba655 п.2 / 81a8ce16)
// AccountFps давал на нём bare==auth, и сверка с канонической парой
// провайдера (bare≠auth) отвергала ВАЛИДНЫЙ материал как «чужую учётку».
// Теперь оба формата дают одну пару — позитив обязан проходить.
func TestCheckRUExpectFp_EncodedColon(t *testing.T) {
	uri := "hysteria2://abyss_ru%3As3cr3t-rot@203.0.113.5:443/#ru"
	bare, auth := fp12("s3cr3t-rot"), fp12("abyss_ru:s3cr3t-rot")
	if bare == auth {
		t.Fatal("фикстура бессмысленна: пара схлопнута")
	}
	if err := checkRUExpectFp(uri, bare+","+auth); err != nil {
		t.Fatalf("%%3A-форма с канонической парой обязана проходить позитивом: %v", err)
	}
	// тот же вход со СМЕЩЁННЫМ ожиданием (плоская пара bare==auth — подпись
	// старой битости) — отказ, не молчаливое согласие
	if err := checkRUExpectFp(uri, auth+","+auth); err == nil {
		t.Fatal("смещённая пара обязана быть отвергнута")
	}
	// и чужой пароль на %3A-формате — отказ с fp в тексте, без учётки
	err := checkRUExpectFp(uri, fp12("WRONG_PW")+","+fp12("abyss_ru:WRONG_PW"))
	if err == nil {
		t.Fatal("чужой материал обязан быть отвергнут")
	}
	if strings.Contains(err.Error(), "s3cr3t-rot") {
		t.Fatalf("секрет не печатается: %v", err)
	}
}

func TestRUOnExpectFpFlagWired(t *testing.T) {
	root := newRootCmd()
	cmd, _, err := root.Find([]string{"ru", "on"})
	if err != nil || cmd == nil || cmd.RunE == nil {
		t.Fatalf("kgate ru on отсутствует: %v", err)
	}
	if cmd.Flags().Lookup("expect-fp") == nil {
		t.Fatal("нет флага --expect-fp (RU-протокол двух fp, 97c7481b)")
	}
	if !strings.Contains(cmd.Parent().Long+cmd.Flags().Lookup("expect-fp").Usage, "ready-верб") {
		t.Fatal("help обязан объяснять происхождение fp (ready-верб провайдера)")
	}
}

func TestEgressAuthRefused(t *testing.T) {
	if !egressAuthRefused(errors.New("socks5: remote error: authentication required")) {
		t.Fatal("явный auth-верб обязан классифицироваться")
	}
	if egressAuthRefused(errors.New("socks: connection refused")) || egressAuthRefused(nil) {
		t.Fatal("обычные ошибки — НЕ auth-вердикт (консервативный классификатор, board 7219a991)")
	}
}
