package cli

// load.go — конфиг-загрузка и пути (перенос из main.go, волна F Phase 2,
// ADR-0006 п.3 CLI-экстракция). Единственный владелец глобального флага -c
// (cfgPath): deployer читает его через CfgPath()/Load()/LoadOrSetupPointer().
// Пакет НЕ импортирует internal/deploy — гейт приёмки фазы 2 (go list).

import (
	"fmt"
	"os"
	"path/filepath"

	"kgate/internal/model"
)

// cfgPath — значение глобального флага -c/--config (persistent-флаг корня,
// см. NewRootCmd). Общая точка состояния для всего дерева команд: роутерные
// глаголы читают её напрямую, деплой-семейство — через Load/CfgPath.
var cfgPath string

// setupEntryPointer — ЕДИНЫЙ громкий указатель на setup (спутник ревизии
// ADR-0004; прецедент fatal-строк client.go «— сначала …»): статус/деплой
// без конфига = установка не выполнялась, единственный вход — setup, а не
// Connection refused из глубины клиента.
func setupEntryPointer(cfgFile string) string {
	return fmt.Sprintf("FAIL: конфиг %s не найден — kgate ещё не установлен.\nЗапустите `kgate setup` — первая установка одним глаголом (ADR-0004): ssh-ключ клиента, учётка и канал роутера, стек и конфиг.\n", cfgFile)
}

// loadOrSetupPointer — load() с гвардом входа ревизии: конфига нет →
// единый указатель на setup и rc=1.
func loadOrSetupPointer() *model.Config {
	if _, err := os.Stat(cfgPath); err != nil {
		fmt.Print(setupEntryPointer(cfgPath))
		os.Exit(1)
	}
	return load()
}

// load читает конфиг; битый/отсутствующий конфиг — громкий отказ rc=1
// (прежнее поведение package main, перенесено без изменений).
func load() *model.Config {
	c, err := model.Load(cfgPath)
	if err != nil {
		fmt.Println("FAIL config:", err)
		os.Exit(1)
	}
	return c
}

// Load — экспортированная точка входа для internal/deployer (та же функция,
// что у роутерных глаголов; поведение — единое).
func Load() *model.Config { return load() }

// LoadOrSetupPointer — экспортированная точка входа для internal/deployer
// (гвард входа ADR-0004; см. loadOrSetupPointer).
func LoadOrSetupPointer() *model.Config { return loadOrSetupPointer() }

// CfgPath — текущее значение -c/--config (общий глобальный флаг; см. cfgPath).
func CfgPath() string { return cfgPath }

// defaultCfgPath resolves the default config location: $KGATE_CONFIG, then
// ~/.kgate/kgate.yaml (canonical), falling back to ./kgate.yaml for a
// repo-local checkout that predates the canonical path, and to the
// Entware layout (/opt/etc/kgate/kgate.yaml) when running ON the router
// — там ~/.kgate не существует by construction (root's home пуст), а
// канонический путь рендерится деплоем (v1.10.2: doctor без -c читал
// дефолт-конфиг и рапортовал «panel.password не задан» на живой системе).
func defaultCfgPath() string {
	if p := os.Getenv("KGATE_CONFIG"); p != "" {
		return p
	}
	p := canonicalCfgPath()
	if _, err := os.Stat(p); err != nil {
		if _, err := os.Stat("kgate.yaml"); err == nil {
			return "kgate.yaml"
		}
		if _, err := os.Stat(routerCfgPath); err == nil {
			return routerCfgPath
		}
	}
	return p
}

// routerCfgPath — путь рендера конфига на роутере (S99kgate serve -c).
const routerCfgPath = "/opt/etc/kgate/kgate.yaml"

// routerIptablesPath — гард исполнения rollback (волна 2 P3): без --print
// скрипт идёт в локальный /bin/sh; отсутствие iptables = это не роутер —
// RunE отказывает до исполнения. var — seam теста (подменяют на отсутствующий
// путь).
var routerIptablesPath = "/opt/sbin/iptables"

// canonicalCfgPath is the canonical location WITHOUT the CWD fallback —
// `config create` targets it so a fresh setup never lands in the CWD.
func canonicalCfgPath() string {
	if p := os.Getenv("KGATE_CONFIG"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".kgate", "kgate.yaml")
}
