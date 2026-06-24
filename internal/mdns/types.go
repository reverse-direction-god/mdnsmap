package mdns

import (
	"net/netip"
	"time"
)

type Observation struct {
	SourceIP     netip.Addr
	ServiceType  string
	InstanceName string
	TargetHost   string
	Port         int
	Protocol     string
	TTL          uint32
	TXT          []string
	IPv4         []netip.Addr
	IPv6         []netip.Addr
	PTRAnswers   []string
}

type Options struct {
	Timeout time.Duration
	IPv6    bool
}
