package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"mdnsmap/internal/asset"
	"mdnsmap/internal/mdns"
	"mdnsmap/internal/output"
	"mdnsmap/internal/ports"
)

func main() {
	var (
		cidrFlag    = flag.String("cidr", "", "target CIDR used to filter mDNS response IPs, for example 192.168.1.0/24")
		portsFlag   = flag.String("ports", "1-65535", "ports used to filter SRV records, for example 9,445,548,5000-5100")
		timeoutFlag = flag.Duration("timeout", 5*time.Second, "mDNS query/listen timeout")
		formatFlag  = flag.String("format", "text", "output format: text or json")
		ipv6Flag    = flag.Bool("ipv6", false, "query AAAA records for discovered SRV targets")
	)
	flag.Parse()

	if *cidrFlag == "" {
		fmt.Fprintln(os.Stderr, "--cidr is required")
		os.Exit(2)
	}

	portSet, err := ports.Parse(*portsFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --ports: %v\n", err)
		os.Exit(2)
	}

	filter, err := asset.NewFilter(*cidrFlag, portSet)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --cidr: %v\n", err)
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeoutFlag)
	defer cancel()

	observations, err := mdns.Discover(ctx, mdns.Options{
		Timeout: *timeoutFlag,
		IPv6:    *ipv6Flag,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "mDNS discovery failed: %v\n", err)
		os.Exit(1)
	}

	result := asset.Build(observations, filter)
	if err := output.Write(os.Stdout, result, *formatFlag); err != nil {
		fmt.Fprintf(os.Stderr, "output failed: %v\n", err)
		os.Exit(2)
	}
}
