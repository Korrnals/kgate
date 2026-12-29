package cli

// policy.go — верб `kgate policy` (policy-v2) — клиентская поверхность без
// deploy-зависимости (перенос из main.go, волна F Phase 2, ADR-0006 п.3).
// Дрейф-разрешающие bulk-флаги деплоя (driftKeepUser/…) живут в
// internal/deployer — это flags глагола deploy, не policy.

import (
	"fmt"
	"os"

	"kgate/internal/client"

	"github.com/spf13/cobra"
)

func policyCmd() *cobra.Command {
	policy := &cobra.Command{
		Use:   "policy",
		Short: "политики трафика (policy-v2): привязка устройств/сегментов к VPN или напрямую",
		Long: `Политика решает, ЧЕРЕЗ ЧТО ходит устройство: VPN — через туннель (Proxy0),
NO-VPN — напрямую через провайдера (ISP). Устройство БЕЗ привязки идёт напрямую —
это честный дефолт policy-v2: дефолтный маршрут дома = ISP, туннель включается
только явной привязкой (kgate policy set … или all-vpn). Таблица привязок живая
(ndm show ip hotspot); политики VPN/NO-VPN создаёт deploy (ndm-commands.sh v2).

  kgate policy list                                        — устройства + сегменты + политики (live)
  kgate policy drift                                       — дрейф живых привязок vs декларации (read-only, rc=0)
  kgate policy devices                                     — только устройства
  kgate policy segments                                    — только сегменты (и число устройств)
  kgate policy set device <MAC|hostname> <VPN|NO-VPN|none> — none = снять привязку
  kgate policy set segment <Bridge|имя>  <VPN|NO-VPN|none> — на весь сегмент
  kgate policy all-vpn                                     — ВСЕ активные устройства → VPN
  kgate policy all-direct                                  — снять все привязки (всё напрямую)

MAC надёжнее hostname: имена могут повторяться. Привязка сегмента перекрывается
привязкой устройства. Всё через mTLS API демона; изменения сохраняются в ndm (save).`,
		SilenceUsage: true,
	}

	list := &cobra.Command{Use: "list", Short: "таблица: hostname/ip/mac/сегмент/политика + сегменты",
		RunE: func(cmd *cobra.Command, args []string) error { client.PolicyList(load()); return nil }}
	// drift (area-6, Т-1Б): read-only таблица дрейфа — ничего не чинит; rc=0
	// при любом дрейфе, ненулевой только на сломанном транспорте/демоне.
	drift := &cobra.Command{Use: "drift", Short: "дрейф живых привязок vs декларации + baseline (read-only, rc=0)",
		RunE: func(cmd *cobra.Command, args []string) error { return client.PolicyDrift(load()) }}
	devices := &cobra.Command{Use: "devices", Short: "только устройства",
		RunE: func(cmd *cobra.Command, args []string) error { client.PolicyDevices(load()); return nil }}
	segments := &cobra.Command{Use: "segments", Short: "сегменты с их политиками и числом устройств",
		RunE: func(cmd *cobra.Command, args []string) error { client.PolicySegments(load()); return nil }}

	validPol := func(pol string) error {
		switch pol {
		case "VPN", "NO-VPN", "none":
			return nil
		}
		return fmt.Errorf("политика %q не поддерживается — разрешены VPN|NO-VPN|none (none = снять привязку)", pol)
	}
	set := &cobra.Command{Use: "set", Short: "привязать устройство или сегмент к политике"}
	setDev := &cobra.Command{
		Use:   "device <MAC|hostname> <VPN|NO-VPN|none>",
		Args:  cobra.ExactArgs(2),
		Short: "привязать устройство (MAC надёжнее) или снять привязку (none) — OSC-круг: PV + sync-откат",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validPol(args[1]); err != nil {
				return err
			}
			if rc := client.PolicySet(load(), "device", args[0], args[1]); rc != 0 {
				os.Exit(rc) // OSC-4: не-зелёный конверт (ROLLED BACK/keep) = rc≠0
			}
			return nil
		},
	}
	setSeg := &cobra.Command{
		Use:   "segment <Bridge|имя> <VPN|NO-VPN|none>",
		Args:  cobra.ExactArgs(2),
		Short: "привязать весь сегмент (Bridge0/Home) или снять (none) — OSC-круг",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validPol(args[1]); err != nil {
				return err
			}
			if rc := client.PolicySet(load(), "segment", args[0], args[1]); rc != 0 {
				os.Exit(rc)
			}
			return nil
		},
	}
	set.AddCommand(setDev, setSeg)

	allVpn := &cobra.Command{Use: "all-vpn", Short: "ВСЕ активные устройства → VPN (offline не трогаем)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if rc := client.PolicyAllVPN(load()); rc != 0 {
				os.Exit(rc) // OSC-4: не-зелёный конверт фазы-1 (список прежних значений) = rc≠0
			}
			return nil
		}}
	allDirect := &cobra.Command{Use: "all-direct", Short: "снять ВСЕ привязки (дефолт = напрямую)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if rc := client.PolicyAllDirect(load()); rc != 0 {
				os.Exit(rc)
			}
			return nil
		}}

	policy.AddCommand(list, devices, segments, set, allVpn, allDirect, drift)
	return policy
}
