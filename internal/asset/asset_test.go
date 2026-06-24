package asset

import (
	"strings"
	"testing"

	"mdnsmap/internal/mdns"
	"mdnsmap/internal/ports"
	"net/netip"
)

func TestBuildFiltersAndBanner(t *testing.T) {
	portSet, err := ports.Parse("9,445,548,5000")
	if err != nil {
		t.Fatal(err)
	}
	filter, err := NewFilter("192.168.1.0/24", portSet)
	if err != nil {
		t.Fatal(err)
	}

	result := Build([]mdns.Observation{
		{
			SourceIP:     netip.MustParseAddr("192.168.1.10"),
			ServiceType:  "_qdiscover._tcp.local.",
			InstanceName: "slw-nas._qdiscover._tcp.local.",
			TargetHost:   "slw-nas.local.",
			Port:         5000,
			Protocol:     "tcp",
			TTL:          10,
			TXT:          []string{"accessType=https", "accessPort=86", "model=TS-X64", "displayModel=TS-464C", "fwVer=5.2.9", "fwBuildNum=20260214"},
			IPv4:         []netip.Addr{netip.MustParseAddr("192.168.1.10")},
			IPv6:         []netip.Addr{netip.MustParseAddr("fe80::265e:beff:fe69:a313")},
			PTRAnswers: []string{
				"_workstation._tcp.local.",
				"_http._tcp.local.",
				"_smb._tcp.local.",
				"_qdiscover._tcp.local.",
				"_device-info._tcp.local.",
				"_afpovertcp._tcp.local.",
			},
		},
	}, filter)

	if len(result.Services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(result.Services))
	}
	svc := result.Services[0]
	for _, want := range []string{
		"Name=slw-nas",
		"IPv4=192.168.1.10",
		"IPv6=fe80::265e:beff:fe69:a313",
		"Hostname=slw-nas.local",
		"TTL=10",
		"model=TS-X64",
		"fwVer=5.2.9",
	} {
		if !strings.Contains(svc.Banner, want) {
			t.Fatalf("banner missing %q:\n%s", want, svc.Banner)
		}
	}
}

func TestBuildKeepsPortlessInfoRecords(t *testing.T) {
	portSet, _ := ports.Parse("5000")
	filter, _ := NewFilter("192.168.1.0/24", portSet)

	result := Build([]mdns.Observation{
		{
			SourceIP:     netip.MustParseAddr("192.168.1.10"),
			ServiceType:  "_device-info._tcp.local.",
			InstanceName: "slw-nas(AFP)._device-info._tcp.local.",
			Protocol:     "tcp",
			TTL:          10,
			TXT:          []string{"model=Xserve"},
			PTRAnswers:   []string{"_device-info._tcp.local."},
		},
	}, filter)

	if len(result.Services) != 1 {
		t.Fatalf("expected portless device-info record to be kept, got %d", len(result.Services))
	}
	if result.Services[0].Port != 0 {
		t.Fatalf("expected empty/zero port, got %d", result.Services[0].Port)
	}
}
