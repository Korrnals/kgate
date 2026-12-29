//go:build !linux

package deploy

import "errors"

// mkFifo — не-Linux stub: FIFO-харнесы скипаются (харнес не обязан уметь
// строить ловушку там, где её нет у роутерной платформы).
func mkFifo(string) error { return errors.New("mkfifo: не linux") }
