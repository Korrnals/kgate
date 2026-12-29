// kgate — единая утилита управления VPN-стеком Netcraze Ultra.
//
// Волна F Phase 2 (ADR-0006 п.3, «CLI-экстракция»): каркас корневой команды и
// роутерные глаголы — internal/cli.NewRootCmd; СЕМЕЙСТВО деплой-глаголов
// (deploy/apply, setup, destroy, purge, reinstall, subscribe, rollback,
// certs) — internal/deployer.RegisterCommands, единственная точка склейки
// команд с deploy.Runner. main больше не импортирует internal/deploy напрямую:
// ssh-код приходит в бинарь транзитивно через deployer — удаление глаголов из
// роутер-артефакта (заглушки + разнесение модулей ./deployer) — фаза 3.
package main

import (
	_ "embed"
	"os"

	"kgate/internal/cli"
	"kgate/internal/deployer"

	"github.com/spf13/cobra"
)

// configTemplate is the packaged yaml template with placeholders; `kgate
// config create` copies it to the default path and opens the editor.
//
//go:embed examples/kgate.yaml.example
var configTemplate []byte

//go:embed examples/etc/sing-box/config.json
var subscribeSkeleton []byte

// manPage is the kgate(1) roff source; `kgate man` renders it through man(1)
// when available.
//
//go:embed docs/kgate.1
var manPage []byte

// buildRoot собирает полный реестр команд единого бинаря: роутерная
// поверхность (internal/cli) + деплой-семейство (internal/deployer). Один
// источник сборки для main и поведенческого теста (реестр ДО/ПОСЛЕ
// экстракции обязан совпадать, ADR-0006 Phase 2 гейт).
func buildRoot() *cobra.Command {
	root := cli.NewRootCmd(cli.Assets{
		ConfigTemplate: configTemplate,
		ManPage:        manPage,
	})
	deployer.RegisterCommands(root, deployer.Assets{SubscribeSkeleton: subscribeSkeleton})
	return root
}

func main() {
	if err := buildRoot().Execute(); err != nil {
		os.Exit(1)
	}
}
