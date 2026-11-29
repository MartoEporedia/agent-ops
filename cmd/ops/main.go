// ops: the only command the agent user may run with sudo (/usr/local/sbin/ops).
// See internal/ops for the design. Source: https://github.com/MartoEporedia/agent-ops
package main

import (
	"os"

	"github.com/MartoEporedia/agent-ops/internal/modules"
	"github.com/MartoEporedia/agent-ops/internal/ops"
	"github.com/MartoEporedia/agent-ops/internal/opsconf"
)

func main() {
	os.Setenv("LC_ALL", "C")
	sudoer := os.Getenv("SUDO_USER")
	o := ops.New(opsconf.Load(confPath(sudoer)), sudoer)
	modules.All(o)
	os.Exit(o.Main(os.Args[1:]))
}
