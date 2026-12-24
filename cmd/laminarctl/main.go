// Command laminarctl examines a Laminar installation.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/isoyuki/laminar/pkg/cli"
)

var version = "devel" // set by the linker

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := cli.New(version).ExecuteContext(ctx)
	stop()
	if err == nil {
		return
	}
	// The output of the command already shows the findings.
	if err != cli.ErrFindings { //nolint:errorlint // an error that wraps it has more to say
		fmt.Fprintln(os.Stderr, "error:", err)
	}
	os.Exit(1)
}
