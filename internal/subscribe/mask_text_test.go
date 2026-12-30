package subscribe

// mask_text_test.go — KGATE/P36: общий помощник маскирования токена фида
// для stdout-путей. MaskedURL (значение) был единственной точкой — сюда
// добавлены полевая форма (пустое ≠ «неразбираемо») и текстовая (дампы
// вроде config view печатают файл как есть; замена — по буквальному
// вхождению, fail-closed на несовпадении).

import (
	"strings"
	"testing"
)

const mtPlantURL = "https://cdn.plantfeed.example/sub/PLANTtok-773c1f04a?keys=x"

func TestMaskURLInTextTable(t *testing.T) {
	for _, tc := range []struct {
		name       string
		text       string
		url        string
		wantFound  bool
		wantHasMsk bool
	}{
		{"plain", "url: " + mtPlantURL + "\n", mtPlantURL, true, true},
		{"quoted+comment", "# see " + mtPlantURL + "\nurl: \"" + mtPlantURL + "\"\n", mtPlantURL, true, true},
		{"empty url — no-op", "host: x\n", "", true, false},
		{"folded (not literal)", "url: >-\n  https://cdn.plantfeed.example/sub/PLANTtok-\n  773c1f04a\n", mtPlantURL, false, false},
		{"schemeless literal", "url: cdn.plantfeed.example/sub/PLANTtok-773c1f04a\n", "cdn.plantfeed.example/sub/PLANTtok-773c1f04a", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			masked, found := MaskURLInText([]byte(tc.text), tc.url)
			if found != tc.wantFound {
				t.Fatalf("found = %v, want %v", found, tc.wantFound)
			}
			if strings.Contains(string(masked), "PLANTtok-773c1f04a") {
				t.Fatalf("токен остался в тексте: %s", masked)
			}
			if tc.wantHasMsk && !strings.Contains(string(masked), "https://cdn.plantfeed.example/…") {
				t.Fatalf("маскированная форма не вставлена: %s", masked)
			}
			// вне token-строк текст побайтно цел (дамп остаётся дампом)
			if tc.wantFound && strings.Contains(tc.text, "host: x") && !strings.Contains(string(masked), "host: x") {
				t.Fatalf("посторонние строки потеряны: %s", masked)
			}
			if !tc.wantFound {
				// fail-closed сигнал: оригинал возвращается нетронутым —
				// печать такого запрещена вызывающему
				if string(masked) != tc.text {
					t.Fatalf("на found=false текст изменён (нельзя отличить «маскировано» от «не masking»): %s", masked)
				}
			}
		})
	}
	// все вхождения (не только первое)
	multi := mtPlantURL + " ... " + mtPlantURL
	masked, found := MaskURLInText([]byte(multi), mtPlantURL)
	if !found || strings.Count(string(masked), "https://cdn.plantfeed.example/…") != 2 {
		t.Fatalf("не все вхождения замаскированы: %s", masked)
	}
}

func TestMaskedURLFieldTable(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"", "—"},
		{" \t ", "—"},
		{mtPlantURL, "https://cdn.plantfeed.example/…"},
		{"мусор без схемы", "<url не разбирается — не печатаю>"},
	} {
		if got := MaskedURLField(tc.raw); got != tc.want {
			t.Errorf("MaskedURLField(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
	// контрактная инвариант-строка: маска никогда не носит путь/query
	if strings.Contains(MaskedURLField(mtPlantURL), "keys") {
		t.Fatal("маска протекла query")
	}
}
