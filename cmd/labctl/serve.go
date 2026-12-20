package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"woobeat/internal/api"
)

func cmdServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	addrFlag := fs.String("addr", api.DefaultAddr.String(), "listen address (host:port)")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	addr, err := api.ParseAddr(*addrFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "labctl: serve: %v\n", err)
		return 2
	}
	ln, err := net.Listen("tcp", addr.String())
	if err != nil {
		fmt.Fprintf(os.Stderr, "labctl: serve: %v\n", err)
		return 1
	}
	srv := api.NewServer(addr)

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	fmt.Printf("labctl: control api listening on http://%s\n", ln.Addr().String())

	select {
	case sig := <-signals:
		fmt.Printf("labctl: %s, shutting down\n", sig)
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "labctl: serve: %v\n", err)
			return 1
		}
		return 0
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "labctl: serve: shutdown: %v\n", err)
		return 1
	}
	return 0
}
