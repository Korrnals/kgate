package model

// limits_test — capacity-слайс v1.18.8: границы limits.memory_mb, env-рендер
// для спавна движка, статус-поле и roundtrip через model.Load (урок
// ru-exit v1.18.5: сериализация проверяется ТОЛЬКО прогоном через Load —
// голый Unmarshal не ловит класс тег-санитарии).
//
// Host-независимость (шов-правило 433ae78c): только t.TempDir + локальные
// файлы, никаких роутерных поверхностей.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestLimitsValidate_Bounds(t *testing.T) {
	cases := []struct {
		mb   int
		want string // "" = валидно
	}{
		{0, ""},   // off — легаси-дефолт
		{128, ""}, // нижняя граница
		{256, ""}, // штатное значение 1ГБ-коробки
		{512, ""}, // верхняя граница
		{-1, "отрицательный"},
		{127, "ниже минимума"},
		{513, "выше максимума"},
	}
	for _, tc := range cases {
		l := Limits{MemoryMB: tc.mb}
		err := l.Validate()
		if tc.want == "" && err != nil {
			t.Errorf("memory_mb=%d: неожиданный отказ: %v", tc.mb, err)
		}
		if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("memory_mb=%d: хочу отказ %q, получил: %v", tc.mb, tc.want, err)
		}
	}
}

// Валидация обязана ходить через Config.Validate (старт демона и клиентский
// load), а не только через Limits.Validate напрямую.
func TestConfigValidate_WiresLimits(t *testing.T) {
	cfg := &Config{}
	cfg.Limits.MemoryMB = 100 // ниже минимума — Config.Validate обязан отказать
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "ниже минимума") {
		t.Fatalf("Config.Validate пропустил limits.memory_mb=100: %v", err)
	}
	cfg.Limits.MemoryMB = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Config.Validate с off (0) отказал: %v", err)
	}
}

func TestMemoryLimitEnv_OffAndOn(t *testing.T) {
	// nil-получатель: procManager в тестах конструируется без cfg — start()
	// обязан работать как легаси-спавн (suite-контракт TestEnsure_PoisonedPidfile).
	var nilCfg *Config
	if got := nilCfg.MemoryLimitEnv(nil); got != nil {
		t.Fatalf("nil cfg: MemoryLimitEnv вернул %v, want nil", got)
	}
	if nilCfg.MemoryLimitField() != "off" || nilCfg.MemoryLimitBytes() != 0 {
		t.Fatal("nil cfg: читается как off (легаси)")
	}

	// off: env не трогается вовсе (nil → cmd.Env не задан → наследование
	// env демона — легаси-поведение procManager.start байт-в-байт).
	off := &Config{}
	if got := off.MemoryLimitEnv(nil); got != nil {
		t.Fatalf("off: MemoryLimitEnv вернул %v, want nil", got)
	}
	cur := []string{"PATH=/bin", "HOME=/"}
	if got := off.MemoryLimitEnv(cur); len(got) != 2 || got[0] != "PATH=/bin" {
		t.Fatalf("off: cur изменился: %v", got)
	}

	// on: явный GOMEMLIMIT в хвосте — Go dedup env держит ПОСЛЕДНИЙ ключ,
	// значит перебивает и унаследованный от S99 (если демон стартовал с ним).
	on := &Config{}
	on.Limits.MemoryMB = 256
	got := on.MemoryLimitEnv(cur)
	if len(got) != 3 {
		t.Fatalf("on: want 3 элемента (cur + GOMEMLIMIT), получил %v", got)
	}
	if last := got[len(got)-1]; last != "GOMEMLIMIT=256MiB" {
		t.Fatalf("on: последний элемент %q, want GOMEMLIMIT=256MiB (последний ключ выигрывает)", last)
	}
}

func TestMemoryLimitField_OffOrNumber(t *testing.T) {
	off := &Config{}
	if got := off.MemoryLimitField(); got != "off" {
		t.Fatalf("off: поле статуса %q, want off", got)
	}
	on := &Config{}
	on.Limits.MemoryMB = 256
	if got := on.MemoryLimitField(); got != "256MiB" {
		t.Fatalf("on: поле статуса %q, want 256MiB", got)
	}
	if b := on.MemoryLimitBytes(); b != 256*1024*1024 {
		t.Fatalf("MemoryLimitBytes = %d, want %d", b, 256*1024*1024)
	}
}

// Roundtrip через Load: yaml с секцией limits переживает Marshal→Load без
// потери/искажения значения; отсутствие секции = 0 (обратимость).
func TestLimits_RoundtripThroughLoad(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "kgate.yaml")
	src := "host: 192.168.1.1\nlimits:\n  memory_mb: 256\n"
	if err := os.WriteFile(p, []byte(src), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Limits.MemoryMB != 256 {
		t.Fatalf("первый Load: memory_mb = %d, want 256", cfg.Limits.MemoryMB)
	}
	// Marshal→Load: полный цикл рендера на роутер (deploy/helpers.go рендерит
	// тем же yaml.Marshal поверх тегов модели)
	b, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	p2 := filepath.Join(dir, "router.yaml")
	if err := os.WriteFile(p2, b, 0644); err != nil {
		t.Fatal(err)
	}
	cfg2, err := Load(p2)
	if err != nil {
		t.Fatalf("второй Load: %v", err)
	}
	if cfg2.Limits.MemoryMB != 256 {
		t.Fatalf("roundtrip потерял limits.memory_mb: %d, want 256 (рендер: %q)", cfg2.Limits.MemoryMB, b)
	}
	if !strings.Contains(string(b), "memory_mb: 256") {
		t.Fatalf("рендер не содержит limits.memory_mb в ожидаемой форме: %q", b)
	}
}

// Легаси: конфиг вообще без секции limits — Load не создаёт шума и даёт 0.
func TestLimits_AbsentSectionIsOff(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "kgate.yaml")
	if err := os.WriteFile(p, []byte("host: 192.168.1.1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Limits.MemoryMB != 0 {
		t.Fatalf("легаси-конфиг: memory_mb = %d, want 0 (off)", cfg.Limits.MemoryMB)
	}
	if cfg.MemoryLimitField() != "off" {
		t.Fatalf("легаси-конфиг: статус %q, want off", cfg.MemoryLimitField())
	}
}
