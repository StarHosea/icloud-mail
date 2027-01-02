//go:build linux

package store

import (
	"errors"
	"os"
	"syscall"
)

func fdatasyncFile(file *os.File) error {
	rawConn, err := file.SyscallConn()
	if err != nil {
		return file.Sync()
	}
	var syncErr error
	if ctrlErr := rawConn.Control(func(fd uintptr) {
		for {
			syncErr = syscall.Fdatasync(int(fd))
			if !errors.Is(syncErr, syscall.EINTR) {
				return
			}
		}
	}); ctrlErr != nil {
		return ctrlErr
	}
	return syncErr
}
