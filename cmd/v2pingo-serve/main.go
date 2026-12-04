// Command v2pingo-serve serves the healthy v2pingo results as a personal
// SOCKS5 proxy: mandatory username/password authentication, rotation over the
// fastest measured nodes, instant failover when a node dies.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"v2pingo/pkg/serve"
)

func main() {
	portFlag := flag.Int("port", 1080, "TCP port of the SOCKS5 listener and the admin panel")
	userFlag := flag.String("user", "", "Initial SOCKS username, used only when -users-file is empty (empty: from -auth-file or generated)")
	passFlag := flag.String("pass", "", "Initial SOCKS password, used only when -users-file is empty (empty: from -auth-file or generated)")
	authFileFlag := flag.String("auth-file", "serve-auth.txt", "File that stores the seed user:pass credentials (created on first start, mode 0600)")
	usersFileFlag := flag.String("users-file", "serve-users.json", "JSON file holding every SOCKS user, password and traffic counter (mode 0600)")
	panelFileFlag := flag.String("panel-file", "panel.json", "JSON file holding the admin panel login and its secret URL path (created on first start, mode 0600)")
	destProbeFlag := flag.Bool("dest-probe", true, "Route every destination through the pool node measured fastest for it (probed on the first visit of each site, cached 10 minutes)")
	resultsDirFlag := flag.String("results-dir", "results", "Directory with the results_*.jsonl files written by v2pingo runs")
	topFlag := flag.Int("top", 10, "How many of the fastest measured nodes stay live in the rotation")
	rotateFlag := flag.Duration("rotate", time.Minute, "How long one node stays active before rotating to the next (0 = stay on the best node until it fails)")
	timeoutFlag := flag.Duration("timeout", 15*time.Second, "Per-attempt timeout for dialing through a node")
	nonUSFlag := flag.Bool("nonus-pool", true, "Serve the second pool next to the default one: only nodes whose measured exit IP is outside the United States (the panel binds each account to a pool)")
	geoFileFlag := flag.String("geo-file", "us-ip-ranges.txt", "File that caches the US address table (DB-IP Lite country data) the non-US pool is checked against (downloaded on first start)")
	deFlag := flag.Bool("de-pool", true, "Serve a third pool next to the others: only nodes whose measured exit IP is in Germany (the panel binds each account to a pool)")
	deFileFlag := flag.String("de-file", "de-ip-ranges.txt", "File that caches the German address table (DB-IP Lite country data) the German pool is checked against (downloaded on first start)")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := serve.Run(ctx, serve.Options{
		Port:        *portFlag,
		AuthFile:    *authFileFlag,
		User:        *userFlag,
		Password:    *passFlag,
		UsersFile:   *usersFileFlag,
		PanelFile:   *panelFileFlag,
		DestProbe:   *destProbeFlag,
		ResultsDir:  *resultsDirFlag,
		Top:         *topFlag,
		Rotate:      *rotateFlag,
		DialTimeout: *timeoutFlag,
		NonUSPool:   *nonUSFlag,
		GeoFile:     *geoFileFlag,
		DEPool:      *deFlag,
		DEFile:      *deFileFlag,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
