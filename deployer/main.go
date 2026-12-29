// kgate-deployer — полный ноутбучный бинарь управления VPN-стеком Netcraze
// Ultra (волна F Phase 3, ADR-0006): каркас корня и роутерная поверхность —
// kgate/internal/cli.NewRootCmd, СЕМЕЙСТВО деплой-глаголов
// (deploy/apply, setup, destroy, purge, reinstall, subscribe, rollback,
// certs) — kgate/deployer/internal/deployer.RegisterCommands; это единая
// точка склейки команд с deploy.Runner и единственная сборка, несущая
// ssh/x/crypto. Роутерный артефакт (root-модуль, mipsel/ipk) строится из
// ./main.go без этого пакета — ssh в него не попадает by construction.
//
// help-реестр golden ×89 (main_test.go) пинит дерево команд 1:1 с единым
// бинарём до сплита (Phase 2 приёмка, перенесена сюда протоколом TL).
package main

import (
	"os"

	"kgate/deployer/internal/deployer"
	kgatedocs "kgate/docs"
	kgateexamples "kgate/examples"
	"kgate/internal/cli"

	"github.com/spf13/cobra"
)

// buildRoot собирает полный реестр команд ноутбучного бинаря: роутерная
// поверхность (internal/cli) + деплой-семейство (deployer). Один источник
// сборки для main и поведенческого golden-теста (ADR-0006 Phase 2/3 гейт).
func buildRoot() *cobra.Command {
	root := cli.NewRootCmd(cli.Assets{
		ConfigTemplate: kgateexamples.ConfigTemplate,
		ManPage:        kgatedocs.ManPage,
	})
	deployer.RegisterCommands(root, deployer.Assets{SubscribeSkeleton: kgateexamples.SubscribeSkeleton})
	return root
}

func main() {
	if err := buildRoot().Execute(); err != nil {
		os.Exit(1)
	}
}
