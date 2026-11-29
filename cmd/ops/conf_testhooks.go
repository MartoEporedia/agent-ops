//go:build testhooks

package main

import "os"

// Test builds only (-tags testhooks): OPS_CONF is honoured even with SUDO_USER set,
// so tests can emulate the agent user. Release builds never include this file.
func confPath(string) string {
	if p := os.Getenv("OPS_CONF"); p != "" {
		return p
	}
	return "/etc/ops/ops.conf"
}
