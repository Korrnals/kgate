//go:build linux

package deploy

import "syscall"

// mkFifo — seam FIFO-фикстуры харнесов (wavee_c11_deploy_test.go): на linux
// syscall.Mkfifo; вне linux — stub с ошибкой (харнес скипается честным skip,
// не ложной зеленью).
func mkFifo(path string) error { return syscall.Mkfifo(path, 0o644) }
