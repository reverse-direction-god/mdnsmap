package mdns

import (
	"net"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

func ParseMessage(msg *dns.Msg, source netip.Addr) []Observation {
	if msg == nil {
		return nil
	}

	records := append([]dns.RR{}, msg.Answer...)
	records = append(records, msg.Ns...)
	records = append(records, msg.Extra...)

	ptrs := make(map[string][]string)
	txts := make(map[string][]string)
	srvs := make(map[string]*dns.SRV)
	a := make(map[string][]netip.Addr)
	aaaa := make(map[string][]netip.Addr)
	ttls := make(map[string]uint32)
	allPTRs := make([]string, 0)

	for _, rr := range records {
		if rr == nil {
			continue
		}
		name := canonical(rr.Header().Name)
		if rr.Header().Ttl > ttls[name] {
			ttls[name] = rr.Header().Ttl
		}

		switch v := rr.(type) {
		case *dns.PTR:
			ptrs[name] = append(ptrs[name], canonical(v.Ptr))
			allPTRs = appendUnique(allPTRs, canonical(v.Ptr))
		case *dns.SRV:
			srvs[name] = v
		case *dns.TXT:
			txts[name] = append(txts[name], v.Txt...)
		case *dns.A:
			if ip, ok := addrFromIP(v.A); ok {
				a[name] = appendUniqueAddr(a[name], ip)
			}
		case *dns.AAAA:
			if ip, ok := addrFromIP(v.AAAA); ok {
				aaaa[name] = appendUniqueAddr(aaaa[name], ip)
			}
		}
	}

	var out []Observation
	for serviceType, instances := range ptrs {
		if serviceType == "_services._dns-sd._udp.local." {
			continue
		}
		for _, instance := range instances {
			srv := srvs[instance]
			txt := txts[instance]
			obs := Observation{
				SourceIP:     source,
				ServiceType:  serviceType,
				InstanceName: instance,
				Protocol:     "tcp",
				TXT:          txt,
				PTRAnswers:   allPTRs,
			}
			if strings.Contains(serviceType, "._udp.local") {
				obs.Protocol = "udp"
			}
			if srv != nil {
				obs.TargetHost = canonical(srv.Target)
				obs.Port = int(srv.Port)
				obs.TTL = srv.Hdr.Ttl
				obs.IPv4 = a[obs.TargetHost]
				obs.IPv6 = aaaa[obs.TargetHost]
			}
			if obs.TTL == 0 {
				obs.TTL = ttls[instance]
			}
			if obs.TTL == 0 {
				obs.TTL = ttls[serviceType]
			}
			out = append(out, obs)
		}
	}

	for instance, srv := range srvs {
		if hasObservation(out, instance) {
			continue
		}
		target := canonical(srv.Target)
		serviceType := serviceTypeFromInstance(instance)
		obs := Observation{
			SourceIP:     source,
			ServiceType:  serviceType,
			InstanceName: instance,
			TargetHost:   target,
			Port:         int(srv.Port),
			Protocol:     "tcp",
			TTL:          srv.Hdr.Ttl,
			TXT:          txts[instance],
			IPv4:         a[target],
			IPv6:         aaaa[target],
			PTRAnswers:   allPTRs,
		}
		if strings.Contains(serviceType, "._udp.local") {
			obs.Protocol = "udp"
		}
		out = append(out, obs)
	}

	return out
}

func DiscoverableServiceTypes(msg *dns.Msg) []string {
	if msg == nil {
		return nil
	}
	var out []string
	records := append([]dns.RR{}, msg.Answer...)
	records = append(records, msg.Ns...)
	records = append(records, msg.Extra...)
	for _, rr := range records {
		ptr, ok := rr.(*dns.PTR)
		if !ok {
			continue
		}
		if canonical(ptr.Hdr.Name) == "_services._dns-sd._udp.local." {
			out = appendUnique(out, canonical(ptr.Ptr))
		}
	}
	return out
}

func canonical(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, ".") + ".")
}

func serviceTypeFromInstance(instance string) string {
	parts := strings.Split(strings.TrimSuffix(instance, "."), ".")
	for i, part := range parts {
		if strings.HasPrefix(part, "_") && i+2 < len(parts) {
			if parts[i+1] == "_tcp" || parts[i+1] == "_udp" {
				return strings.Join(parts[i:], ".") + "."
			}
		}
	}
	return ""
}

func hasObservation(values []Observation, instance string) bool {
	for _, value := range values {
		if value.InstanceName == instance {
			return true
		}
	}
	return false
}

func addrFromIP(ip net.IP) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func appendUniqueAddr(values []netip.Addr, value netip.Addr) []netip.Addr {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}
