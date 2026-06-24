package mdns

import (
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

func TestParseMessageDeepMDNSRecords(t *testing.T) {
	msg := new(dns.Msg)
	msg.Answer = []dns.RR{
		ptr("_qdiscover._tcp.local.", "slw-nas._qdiscover._tcp.local.", 10),
		srv("slw-nas._qdiscover._tcp.local.", "slw-nas.local.", 5000, 10),
		txt("slw-nas._qdiscover._tcp.local.", []string{"accessType=https", "accessPort=86", "model=TS-X64", "displayModel=TS-464C", "fwVer=5.2.9"}, 10),
		a("slw-nas.local.", "192.168.1.10", 10),
		aaaa("slw-nas.local.", "fe80::265e:beff:fe69:a313", 10),
	}

	obs := ParseMessage(msg, netip.MustParseAddr("192.168.1.10"))
	if len(obs) != 1 {
		t.Fatalf("expected 1 observation, got %d", len(obs))
	}
	got := obs[0]
	if got.ServiceType != "_qdiscover._tcp.local." {
		t.Fatalf("unexpected service type %q", got.ServiceType)
	}
	if got.Port != 5000 {
		t.Fatalf("unexpected port %d", got.Port)
	}
	if got.TargetHost != "slw-nas.local." {
		t.Fatalf("unexpected target %q", got.TargetHost)
	}
	if len(got.IPv4) != 1 || got.IPv4[0].String() != "192.168.1.10" {
		t.Fatalf("unexpected IPv4 values: %#v", got.IPv4)
	}
	if len(got.IPv6) != 1 || got.IPv6[0].String() != "fe80::265e:beff:fe69:a313" {
		t.Fatalf("unexpected IPv6 values: %#v", got.IPv6)
	}
	if got.TTL != 10 {
		t.Fatalf("unexpected TTL %d", got.TTL)
	}
}

func TestDiscoverableServiceTypes(t *testing.T) {
	msg := new(dns.Msg)
	msg.Answer = []dns.RR{
		ptr("_services._dns-sd._udp.local.", "_http._tcp.local.", 10),
		ptr("_services._dns-sd._udp.local.", "_smb._tcp.local.", 10),
	}
	types := DiscoverableServiceTypes(msg)
	if len(types) != 2 {
		t.Fatalf("expected 2 service types, got %#v", types)
	}
}

func ptr(name, target string, ttl uint32) dns.RR {
	return &dns.PTR{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: ttl}, Ptr: target}
}

func srv(name, target string, port uint16, ttl uint32) dns.RR {
	return &dns.SRV{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeSRV, Class: dns.ClassINET, Ttl: ttl}, Port: port, Target: target}
}

func txt(name string, values []string, ttl uint32) dns.RR {
	return &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: ttl}, Txt: values}
}

func a(name, ip string, ttl uint32) dns.RR {
	return &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP(ip)}
}

func aaaa(name, ip string, ttl uint32) dns.RR {
	return &dns.AAAA{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl}, AAAA: net.ParseIP(ip)}
}
