//go:build !linux

package main

import "syscall"

// markControl is a no-op off Linux: SO_MARK only exists there. It lets the
// relay build and its tests run on macOS.
func markControl(int) func(network, address string, c syscall.RawConn) error {
	return nil
}
