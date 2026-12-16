// routedump — field-диагностика route-engine (kgate-017): живой dump
// owned-таблиц kgate (5401–5404) и main через netlink — Entware busybox ip
// table-семантики не имеет (поле 16.12), а видимость таблиц нужна на каждый
// шаг верификации M1 (проверка apply, G4, rollback rehearsal).
//
// Запуск на роутере: routedump [table ...] (по умолчанию 5401 5402 5403 5404).
// Сборка: GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o routedump ./cmd/routedump
package main

import (
	"fmt"
	"os"
	"strconv"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func dumpRoute(famLabel string, num int) {
	fam := netlink.FAMILY_V4
	if famLabel == "v6" {
		fam = netlink.FAMILY_V6
	}
	rs, err := netlink.RouteListFiltered(fam, &netlink.Route{Table: num}, netlink.RT_FILTER_TABLE)
	if err != nil {
		fmt.Printf("%s table %d: ERR %v\n", famLabel, num, err)
		return
	}
	fmt.Printf("%s table %d: %d routes\n", famLabel, num, len(rs))
	for _, r := range rs {
		dst := "<nil>"
		if r.Dst != nil {
			dst = r.Dst.String()
		}
		gw := "<nil>"
		if r.Gw != nil {
			gw = r.Gw.String()
		}
		fmt.Printf("  dst=%s gw=%s link=%d type=%d proto=%d scope=%d\n",
			dst, gw, r.LinkIndex, r.Type, r.Protocol, r.Scope)
	}
}

func main() {
	tables := []string{"5401", "5402", "5403", "5404"}
	if len(os.Args) > 1 {
		tables = os.Args[1:]
	}
	dumpRoute("v4", unix.RT_TABLE_MAIN)
	for _, t := range tables {
		num, err := strconv.Atoi(t)
		if err != nil || num <= 0 {
			fmt.Printf("table %q: не положительное число\n", t)
			continue
		}
		dumpRoute("v4", num)
		dumpRoute("v6", num)
	}
}
