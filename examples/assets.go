// Package assets — импортируемый embed-пакет корневого модуля (волна F
// Phase 3, ADR-0006 п.3/F-8: «embed не пересекает границу модуля»): байты
// шаблона конфига и subscribe-скелета живут здесь, оба main (роутер и
// kgate-deployer) получают их через kgate/examples, а не дублированием
// файлов или embed-пути за пределы своего дерева.
package assets

import _ "embed"

//go:embed kgate.yaml.example
var ConfigTemplate []byte

//go:embed etc/sing-box/config.json
var SubscribeSkeleton []byte
