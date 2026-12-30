// kgate/deployer — ноутбучный модуль деплой-семьи (ADR-0006, волна F):
// go ≥1.26 и x/crypto живут только здесь; роутерный артефакт (root-модуль)
// остаётся на ≤1.24 и mipsel-тулчейне go1.24.13.
module kgate/deployer

go 1.26.0

require (
	github.com/pkg/sftp v1.13.9
	github.com/spf13/cobra v1.8.1
	github.com/spf13/pflag v1.0.5
	golang.org/x/crypto v0.56.0
	golang.org/x/term v0.45.0
	gopkg.in/yaml.v3 v3.0.1
	kgate v0.0.0
)

require (
	github.com/creack/pty v1.1.24 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/kr/fs v0.1.0 // indirect
	github.com/vishvananda/netlink v1.3.1 // indirect
	github.com/vishvananda/netns v0.0.5 // indirect
	golang.org/x/sys v0.47.0 // indirect
)

replace kgate => ../
