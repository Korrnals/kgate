// kgate — роутерный бинарь (корневой модуль, волна F Phase 3, ADR-0006):
// serve + роутерная поверхность глаголов (internal/cli.NewRootCmd).
// Деплой-семейство (deploy/setup/destroy/purge/reinstall/subscribe/rollback/
// certs) в этот артефакт НЕ компилируется — ssh/x/crypto не входит в
// build-граф роутера by construction (инвариант F3; импорт-гейт F4 меряет
// `go list -deps .`), а глаголы доступны как заглушки с направлением:
// полный состав — ноутбучный бинарь kgate-deployer (модуль ./deployer,
// goreleaser builds.main). Мипсель-линия (KN-1810) собирается отсюда же на
// замороженном go1.24.13 (Makefile, GOTOOLCHAIN).
package main

import (
	"fmt"
	"os"

	kgatedocs "kgate/docs"
	kgateexamples "kgate/examples"
	"kgate/internal/cli"

	"github.com/spf13/cobra"
)

// deployFamily — имена деплой-семейства, живущие в kgate-deployer
// (алиасы — как в RegisterCommands, чтобы `kgate undeploy` на роутере вёл
// себя как команда-заглушка, а не «unknown command»).
var deployFamily = []struct{ use, aliases, short string }{
	{"deploy", "apply", "деплой стека на роутер (в ноутбучном бинаре)"},
	{"setup", "", "первая установка одним шагом (в ноутбучном бинаре)"},
	{"destroy", "undeploy", "снять стек с роутера (в ноутбучном бинаре)"},
	{"purge", "uninstall", "полная зачистка (в ноутбучном бинаре)"},
	{"reinstall", "", "переустановка поколения на живом шлюзе (в ноутбучном бинаре)"},
	{"subscribe", "", "подписка на фид (в ноутбучном бинаре)"},
	{"rollback", "", "откат конфигурации (в ноутбучном бинаре)"},
	{"certs", "", "управление сертификатами (в ноутбучном бинаре)"},
}

func buildRoot() *cobra.Command {
	root := cli.NewRootCmd(cli.Assets{
		ConfigTemplate: kgateexamples.ConfigTemplate,
		ManPage:        kgatedocs.ManPage,
	})
	for _, v := range deployFamily {
		v := v
		cmd := &cobra.Command{
			Use:     v.use,
			Aliases: splitAliases(v.aliases),
			Short:   v.short,
			Long: fmt.Sprintf(`Заглушка роутерного бинаря: глагол %q вместе с ssh-механикой вынесен
в ноутбучный комплект (модуль ./deployer; волна F Phase 3, ADR-0006). Роутерный артефакт
не линкует деплой-семью — это цель разнесения модулей (mipsel-линия,
импорт-гейт). На ноутбуке установите релизный бинарь kgate (goreleaser
архив kgate_<ver>_linux_{amd64,arm64}) и выполните ту же команду там.`, v.use),
			RunE: func(*cobra.Command, []string) error {
				return fmt.Errorf("%s: в роутерном бинаре недоступен — выполните на ноутбуке релизным бинарем kgate (модуль ./deployer, ADR-0006 Phase 3)", v.use)
			},
		}
		cmd.SilenceUsage = true
		root.AddCommand(cmd)
	}
	return root
}

func splitAliases(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func main() {
	if err := buildRoot().Execute(); err != nil {
		os.Exit(1)
	}
}
