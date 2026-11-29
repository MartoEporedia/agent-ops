//go:build !testhooks

package main

import "os"

// confPath: under sudo the path is fixed; root running ops directly may point
// OPS_CONF elsewhere (same rule as the shell version).
func confPath(sudoer string) string {
	if p := os.Getenv("OPS_CONF"); p != "" && sudoer == "" {
		return p
	}
	return "/etc/ops/ops.conf"
}
