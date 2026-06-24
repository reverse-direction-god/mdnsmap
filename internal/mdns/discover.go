package mdns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"
)

const (
	mdnsIPv4Addr = "224.0.0.251:5353"
	mdnsService  = "_services._dns-sd._udp.local."
)

var defaultServiceTypes = []string{
	"_workstation._tcp.local.",
	"_http._tcp.local.",
	"_smb._tcp.local.",
	"_qdiscover._tcp.local.",
	"_device-info._tcp.local.",
	"_afpovertcp._tcp.local.",
}

func Discover(ctx context.Context, opts Options) ([]Observation, error) {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	conn, err := net.ListenMulticastUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := conn.SetReadBuffer(1 << 20); err != nil {
		return nil, err
	}

	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)

	serviceTypes := append([]string{}, defaultServiceTypes...)
	if err := sendQuery(conn, mdnsService, dns.TypePTR); err != nil {
		return nil, err
	}

	observations := make([]Observation, 0)
	buf := make([]byte, 65535)
	discoveryWindow := time.Now().Add(timeout / 3)
	if discoveryWindow.After(deadline) {
		discoveryWindow = deadline
	}

	for time.Now().Before(discoveryWindow) {
		select {
		case <-ctx.Done():
			return observations, nil
		default:
		}
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			if isTimeout(err) {
				break
			}
			return nil, err
		}
		msg := new(dns.Msg)
		if err := msg.Unpack(buf[:n]); err != nil {
			continue
		}
		source := sourceAddr(src)
		serviceTypes = mergeStrings(serviceTypes, DiscoverableServiceTypes(msg))
		observations = append(observations, ParseMessage(msg, source)...)
	}

	for _, serviceType := range serviceTypes {
		_ = sendQuery(conn, serviceType, dns.TypePTR)
	}

	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return observations, nil
		default:
		}
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			if isTimeout(err) {
				break
			}
			return nil, err
		}
		msg := new(dns.Msg)
		if err := msg.Unpack(buf[:n]); err != nil {
			continue
		}
		observations = append(observations, ParseMessage(msg, sourceAddr(src))...)
		for _, obs := range observations {
			if obs.InstanceName != "" {
				_ = sendQuery(conn, obs.InstanceName, dns.TypeSRV)
				_ = sendQuery(conn, obs.InstanceName, dns.TypeTXT)
			}
			if obs.TargetHost != "" {
				_ = sendQuery(conn, obs.TargetHost, dns.TypeA)
				if opts.IPv6 {
					_ = sendQuery(conn, obs.TargetHost, dns.TypeAAAA)
				}
			}
		}
	}

	return observations, nil
}

func sendQuery(conn *net.UDPConn, name string, qtype uint16) error {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), qtype)
	msg.RecursionDesired = false
	payload, err := msg.Pack()
	if err != nil {
		return err
	}
	_, err = conn.WriteToUDP(payload, &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353})
	return err
}

func sourceAddr(src *net.UDPAddr) netip.Addr {
	if src == nil {
		return netip.Addr{}
	}
	addr, ok := netip.AddrFromSlice(src.IP)
	if !ok {
		return netip.Addr{}
	}
	return addr.Unmap()
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func mergeStrings(dst []string, src []string) []string {
	for _, value := range src {
		dst = appendUnique(dst, value)
	}
	return dst
}
