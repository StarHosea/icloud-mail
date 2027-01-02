//go:build !linux

package store

import "os"

func fdatasyncFile(file *os.File) error {
	return file.Sync()
}
