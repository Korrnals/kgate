package model

import "fmt"

// limits.go — продуктовая «кнопка памяти» (capacity-слайс v1.18.8).
//
// КОРЕНЬ (диагноз SRE 1427264e, кандидат 8e622964): heaps kgate+sing-box
// растут без предела на 1ГБ-коробке → kswapd-шторм → волны TCP-connect;
// VSZ kgate 1633→2085МБ, рестарт лечит ~10 минут. Кнопка: мягкий лимит
// Go-кучи НА ПРОЦЕСС (GOMEMLIMIT-семантика) на обе кухни стека — kgate
// демон и sing-box.
//
// Точки приложения лимита (все три живут на одном значении limits.memory_mb):
//  1. S99kgate экспортирует GOMEMLIMIT перед spawn демона — рантайм демона
//     читает его на старте; sing-box наследует env демона.
//  2. Демон сам себе ставит debug.SetMemoryLimit (daemon.go Run) — работает
//     при ЛЮБОМ старте `kgate serve` (ручной запуск, Entware-обёртка без
//     экспорта, api-рестарт), env при этом не обязателен.
//  3. Демон рендерит GOMEMLIMIT в cmd.Env sing-box (procManager.start) —
//     детерминированно, независимо от того, как стартовал сам демон
//     (Go dedup env: явный ключ перебивает унаследованный).
//
// SING-BOX: у sing-box нет конфиг-ручки memory-limit (проверено по 1.14:
// memory-управление — уровень Go-рантайма), поэтому env при спавне —
// единственный продуктовый путь; механизм GOMEMLIMIT — рантайм-контракт
// Go 1.19+, sing-box собран им же.
//
// ДЕФОЛТ 0 = НЕ лимитировать (обратимость: легаси-конфиг без секции limits
// живёт байт-в-байт как прежде, поведение по умолчанию не меняется).
// Границы 128–512 MiB — класс 1ГБ-коробок: ниже 128 GC-треддинг против
// живой кучи демона становится постоянным (GOMEMLIMIT ниже live-heap =
// death spiral GC), выше 512 на 1ГБ-коробке защита исчезает — там уже
// честнее держать off и решать вопрос железом. Не 1ГБ-класс — off.
const (
	MemoryLimitMinMB = 128
	MemoryLimitMaxMB = 512
)

// Limits — секция limits.kgate.yaml: ресурсы стека.
type Limits struct {
	// MemoryMB — софт-лимит Go-кучи НА ПРОЦЕСС в MiB (GOMEMLIMIT):
	// применяется к демону kgate И к sing-box (см. шапку файла).
	// 0 = не лимитировать (дефолт, обратимость); отрицательное —
	// ошибка декларации (Validate, fail-loud на старте).
	MemoryMB int `yaml:"memory_mb"`
}

// Validate — границы limits.memory_mb. Вызывается из Config.Validate —
// на старте демона и на клиентских load() — громкий отказ вместо тихого
// no-op (стиль валидации subscription.auto_refresh).
func (l Limits) Validate() error {
	if l.MemoryMB < 0 {
		return fmt.Errorf("limits.memory_mb: %d — отрицательный лимит не имеет смысла (0 = off, %d–%d = лимит в MiB)",
			l.MemoryMB, MemoryLimitMinMB, MemoryLimitMaxMB)
	}
	if l.MemoryMB > 0 && l.MemoryMB < MemoryLimitMinMB {
		return fmt.Errorf("limits.memory_mb: %d — ниже минимума %d MiB (GC против живой кучи стека станет постоянным); 0 = off", l.MemoryMB, MemoryLimitMinMB)
	}
	if l.MemoryMB > MemoryLimitMaxMB {
		return fmt.Errorf("limits.memory_mb: %d — выше максимума %d MiB (класс 1ГБ-коробок: выше защита исчезает); 0 = off", l.MemoryMB, MemoryLimitMaxMB)
	}
	return nil
}

// MemoryLimitBytes — лимит в байтах для debug.SetMemoryLimit (0 = off).
// nil-получатель = off (procManager в тестах конструируется без cfg —
// suite-контракт: start() с nil-cfg обязан работать как легаси-спавн).
func (c *Config) MemoryLimitBytes() int64 {
	if c == nil || c.Limits.MemoryMB <= 0 {
		return 0
	}
	return int64(c.Limits.MemoryMB) * 1024 * 1024
}

// MemoryLimitEnv — env-рендер лимита для СПАВНА движка (cmd.Env sing-box):
// nil-получатель/off = cur без изменений (наследование env как прежде),
// иначе cur с явным GOMEMLIMIT=NMiB в хвосте (Go dedup: последний ключ
// выигрывает — лимит ставится даже если демон сам стартовал с чужим
// GOMEMLIMIT). Формат NMiB — официальный суффикс GOMEMLIMIT (Go 1.19+).
func (c *Config) MemoryLimitEnv(cur []string) []string {
	if c == nil || c.Limits.MemoryMB <= 0 {
		return cur
	}
	return append(cur, fmt.Sprintf("GOMEMLIMIT=%dMiB", c.Limits.MemoryMB))
}

// MemoryLimitField — строка статуса (Status.MemoryLimit): «256MiB» или
// «off» (число или off — продуктовый контракт kgate status).
func (c *Config) MemoryLimitField() string {
	if c == nil || c.Limits.MemoryMB <= 0 {
		return "off"
	}
	return fmt.Sprintf("%dMiB", c.Limits.MemoryMB)
}
