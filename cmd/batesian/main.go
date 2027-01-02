// Batesian is an adversarial red-team CLI for AI agent protocols.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/calbebop/batesian/internal/cli"
	"github.com/calbebop/batesian/internal/report"
)

// Release builds inject version metadata with -ldflags.
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

// resolveVersion falls back to the module version for go install builds, which
// have no -ldflags. Release versions omit the leading "v", so drop it here too.
func resolveVersion(injected string, info *debug.BuildInfo) string {
	if injected != "dev" || info == nil || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return injected
	}
	return strings.TrimPrefix(info.Main.Version, "v")
}

func main() {
	info, _ := debug.ReadBuildInfo()
	cli.SetVersion(resolveVersion(version, info), commit, date)

	// Signals cancel in-flight work so cleanup can run.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := cli.ExecuteContext(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "error: %s\n", report.EscapeTerminal(err.Error()))
		stop()
		os.Exit(1)
	}
}
