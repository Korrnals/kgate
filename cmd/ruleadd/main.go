// ruleadd — field-диагностика route-engine (kgate-017): добавить/снять одно
// ip-rule через netlink (Entware busybox ip table-семантику не имеет — поле
// 16.12; видимость/пробы правил нужны на каждый шаг верификации M1).
//
// Запуск на роутере: ruleadd add|del <from-cidr|all> <pref> <table>
// Сборка: GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o ruleadd ./cmd/ruleadd
package main

import (
	"fmt"
	"net"
	"os"
	"strconv"

	"github.com/vishvananda/netlink"
)

func main() {
	if len(os.Args) != 5 {
		fmt.Println("usage: ruleadd add|del <from-cidr|all> <pref> <table>")
		os.Exit(2)
	}
	action, from, prefS, tableS := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	pref, err1 := strconv.Atoi(prefS)
	table, err2 := strconv.Atoi(tableS)
	if err1 != nil || err2 != nil {
		fmt.Println("pref и table должны быть числами")
		os.Exit(2)
	}
	nr := netlink.NewRule()
	nr.Priority = pref
	nr.Table = table
	nr.Family = netlink.FAMILY_V4
	if from != "all" {
		_, ipnet, err := net.ParseCIDR(from)
		if err != nil {
			fmt.Printf("%q не CIDR: %v\n", from, err)
			os.Exit(2)
		}
		nr.Src = ipnet
	}
	var err error
	if action == "add" {
		err = netlink.RuleAdd(nr)
	} else if action == "del" {
		err = netlink.RuleDel(nr)
	} else {
		fmt.Println("action: add|del")
		os.Exit(2)
	}
	if err != nil {
		fmt.Printf("%s: ERR %v\n", action, err)
		os.Exit(1)
	}
	fmt.Printf("%s: from %s pref %d table %d — OK\n", action, from, pref, table)
}
