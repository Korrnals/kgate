// Package assets — man-page ассет корневого модуля (волна F Phase 3,
// ADR-0006 п.3/F-8): kgate.1 импортируется обоими main через kgate/docs.
package assets

import _ "embed"

//go:embed kgate.1
var ManPage []byte
