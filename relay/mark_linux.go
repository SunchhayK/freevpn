//go:build linux

package main

import "syscall"

// markControl returns a dialer Control hook that sets SO_MARK on the socket,
// so the gateway's `ip rule fwmark 0x100` pins it to tun0 and the
// FREEVPN_OUT kill switch chain applies. A zero mark disables it.
func markControl(mark int) func(network, address string, c syscall.RawConn) error {
	if mark == 0 {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, mark)
		}); err != nil {
			return err
		}
		return serr
	}
}
