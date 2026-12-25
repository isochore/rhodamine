// Command rhodaminectl examines a Rhodamine installation.
package main

import (
	"context"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/isochore/rhodamine/pkg/cli"
)

var version = "devel" // set by the linker

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	root := cli.New(version)
	err := root.ExecuteContext(ctx)
	stop()
	if err == nil {
		return
	}
	// The output of the command already shows the findings.
	if err != cli.ErrFindings { //nolint:errorlint // an error that wraps it has more to say
		root.PrintErrln("error:", strings.ReplaceAll(err.Error(), "\n", "\n  "))
	}
	os.Exit(1)
}
