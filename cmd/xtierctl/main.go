package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/FrankoonG/x-tier/internal/cli"
)

func main() {
	if handled, err := cli.VPNHookCommand(context.Background(), os.Args[1:]); handled {
		if err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) >= 3 && os.Args[1] == "control" && os.Args[2] == "stdio" {
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
		code := cli.RunControlStdio(ctx, os.Args[3:], os.Stdin, os.Stdout, os.Stderr)
		cancel()
		os.Exit(code)
	}
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
