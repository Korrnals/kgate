package main

// dev tool: parse a panel sing-box feed, filter unsupported protocols,
// merge into the kgate skeleton — exact repo logic (internal/subscribe).
import (
	"fmt"
	"os"

	"kgate/internal/subscribe"
)

func main() {
	feed, err := os.ReadFile("/tmp/subwork/panel-singbox.json")
	if err != nil {
		fmt.Println("feed:", err)
		os.Exit(1)
	}
	nodes, err := subscribe.Parse(feed)
	if err != nil {
		fmt.Println("parse:", err)
		os.Exit(1)
	}
	fmt.Println("parsed nodes:", len(nodes))
	nodes, dropped := subscribe.FilterNodes(nodes, []string{"hysteria2", "tuic"})
	fmt.Println("dropped (no-QUIC):", dropped, "kept:", len(nodes))
	for _, n := range nodes {
		fmt.Println("  node:", n.Type, n.Tag)
	}
	if len(nodes) == 0 {
		fmt.Println("NO NODES LEFT")
		os.Exit(1)
	}
	skel, err := os.ReadFile("/root/kgate/examples/etc/sing-box/config.json")
	if err != nil {
		fmt.Println("skeleton:", err)
		os.Exit(1)
	}
	merged, err := subscribe.Merge(skel, nodes)
	if err != nil {
		fmt.Println("merge:", err)
		os.Exit(1)
	}
	if err := os.WriteFile("/tmp/merged-config.json", merged, 0644); err != nil {
		fmt.Println("write:", err)
		os.Exit(1)
	}
	fmt.Println("merged -> /tmp/merged-config.json", len(merged), "bytes")
}
