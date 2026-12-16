package app

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// The service user may not be able to traverse the private conversion directory.
// Inspect the directory itself before interpreting a missing child as evidence.
func checkStartupLatch(directory string, externalMigrations bool) error {
	info, err := os.Lstat(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect credential conversion directory: %w", err)
	}
	if !info.IsDir() {
		return errors.New("invalid credential conversion directory")
	}
	_, err = os.Lstat(filepath.Join(directory, "conversion.pending"))
	if err == nil {
		return errors.New("credential conversion pending")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("inspect credential conversion marker: %w", err)
	}
	// A crash can leave just the directory. A completed pin-only layout
	// can proceed to runtime validation in external migration mode.
	pin, err := os.Lstat(filepath.Join(directory, "restore.pin"))
	if err != nil {
		return fmt.Errorf("inspect legacy credential restore pin: %w", err)
	}
	if !pin.Mode().IsRegular() {
		return errors.New("invalid credential restore pin")
	}
	if !externalMigrations {
		return errors.New("credential restore pin requires external database migrations")
	}
	return nil
}
