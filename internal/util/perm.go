package util

import (
	"fmt"
	"os"
)

const (
	DirMode  os.FileMode = 0700
	FileMode os.FileMode = 0600
)

func EnsureDir(path string) error {
	if err := os.MkdirAll(path, DirMode); err != nil {
		return err
	}
	return os.Chmod(path, DirMode)
}

func EnsureFileMode(path string) error {
	return os.Chmod(path, FileMode)
}

func WriteFile0600(path string, data []byte) error {
	if err := os.WriteFile(path, data, FileMode); err != nil {
		return err
	}
	if err := os.Chmod(path, FileMode); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	return nil
}
