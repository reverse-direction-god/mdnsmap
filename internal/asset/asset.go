package asset

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"mdnsmap/internal/mdns"
	"mdnsmap/internal/ports"
)

type Filter struct {
	Prefix netip.Prefix
	Ports  ports.Set
}

type Result struct {
	Services []Service `json:"services"`
	Answers  Answers   `json:"answers"`
}

type Service struct {
	IP       string   `json:"ip"`
	Port     int      `json:"port,omitempty"`
	Protocol string   `json:"protocol"`
	Service  string   `json:"service"`
	Name     string   `json:"name"`
	Host     string   `json:"host"`
	Hostname string   `json:"hostname"`
	IPv4     []string `json:"ipv4,omitempty"`
	IPv6     []string `json:"ipv6,omitempty"`
	TTL      uint32   `json:"ttl"`
	TXT      []string `json:"txt,omitempty"`
	Banner   string   `json:"banner"`
	Answers  Answers  `json:"answers"`
}

type Answers struct {
	PTR []string `json:"ptr,omitempty"`
}

func NewFilter(cidr string, portSet ports.Set) (Filter, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return Filter{}, err
	}
	return Filter{Prefix: prefix, Ports: portSet}, nil
}

func Build(observations []mdns.Observation, filter Filter) Result {
	byKey := make(map[string]*Service)
	answers := Answers{}

	for _, obs := range observations {
		answers.PTR = appendUnique(answers.PTR, cleanServiceType(obs.ServiceType))
		for _, ptr := range obs.PTRAnswers {
			answers.PTR = appendUnique(answers.PTR, cleanServiceType(ptr))
		}

		if obs.Port > 0 && !filter.Ports.Contains(obs.Port) {
			continue
		}
		if !matchesCIDR(obs, filter.Prefix) {
			continue
		}

		serviceName := mdns.ServiceName(obs.ServiceType)
		name := mdns.InstanceLabel(obs.InstanceName, obs.ServiceType)
		host := strings.TrimSuffix(obs.TargetHost, ".")
		if host == "" {
			host = name
		}

		key := fmt.Sprintf("%s|%s|%d|%s", obs.InstanceName, obs.TargetHost, obs.Port, serviceName)
		current, ok := byKey[key]
		if !ok {
			current = &Service{
				IP:       firstIP(obs),
				Port:     obs.Port,
				Protocol: obs.Protocol,
				Service:  serviceName,
				Name:     name,
				Host:     host,
				Hostname: host,
				TTL:      obs.TTL,
				Answers:  Answers{},
			}
			byKey[key] = current
		}

		current.IPv4 = mergeAddrStrings(current.IPv4, obs.IPv4, false)
		current.IPv6 = mergeAddrStrings(current.IPv6, obs.IPv6, true)
		current.TXT = mergeStrings(current.TXT, obs.TXT)
		current.Answers.PTR = appendUnique(current.Answers.PTR, cleanServiceType(obs.ServiceType))
		for _, ptr := range obs.PTRAnswers {
			current.Answers.PTR = appendUnique(current.Answers.PTR, cleanServiceType(ptr))
		}
		if current.TTL == 0 || (obs.TTL > 0 && obs.TTL < current.TTL) {
			current.TTL = obs.TTL
		}
	}

	services := make([]Service, 0, len(byKey))
	for _, svc := range byKey {
		if svc.IP == "" {
			if len(svc.IPv4) > 0 {
				svc.IP = svc.IPv4[0]
			} else if len(svc.IPv6) > 0 {
				svc.IP = svc.IPv6[0]
			}
		}
		svc.Banner = BuildBanner(*svc)
		services = append(services, *svc)
	}

	sort.Slice(services, func(i, j int) bool {
		if services[i].Port != services[j].Port {
			return services[i].Port < services[j].Port
		}
		if services[i].Service != services[j].Service {
			return services[i].Service < services[j].Service
		}
		return services[i].Host < services[j].Host
	})
	sort.Strings(answers.PTR)
	return Result{Services: services, Answers: answers}
}

func BuildBanner(s Service) string {
	lines := []string{
		"Name=" + s.Name,
	}
	for _, ip := range s.IPv4 {
		lines = append(lines, "IPv4="+ip)
	}
	for _, ip := range s.IPv6 {
		lines = append(lines, "IPv6="+ip)
	}
	if s.Hostname != "" {
		lines = append(lines, "Hostname="+s.Hostname)
	}
	if s.TTL > 0 {
		lines = append(lines, fmt.Sprintf("TTL=%d", s.TTL))
	}
	if len(s.TXT) > 0 {
		lines = append(lines, strings.Join(s.TXT, ","))
	}
	return strings.Join(lines, "\n")
}

func matchesCIDR(obs mdns.Observation, prefix netip.Prefix) bool {
	for _, ip := range obs.IPv4 {
		if prefix.Contains(ip) {
			return true
		}
	}
	for _, ip := range obs.IPv6 {
		if prefix.Contains(ip) {
			return true
		}
	}
	return obs.SourceIP.IsValid() && prefix.Contains(obs.SourceIP)
}

func firstIP(obs mdns.Observation) string {
	if len(obs.IPv4) > 0 {
		return obs.IPv4[0].String()
	}
	if len(obs.IPv6) > 0 {
		return obs.IPv6[0].String()
	}
	if obs.SourceIP.IsValid() {
		return obs.SourceIP.String()
	}
	return ""
}

func mergeAddrStrings(dst []string, src []netip.Addr, wantV6 bool) []string {
	for _, addr := range src {
		if wantV6 != addr.Is6() {
			continue
		}
		dst = appendUnique(dst, addr.String())
	}
	return dst
}

func mergeStrings(dst []string, src []string) []string {
	for _, value := range src {
		dst = appendUnique(dst, value)
	}
	return dst
}

func appendUnique(values []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return values
	}
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func cleanServiceType(value string) string {
	return strings.TrimSuffix(value, ".")
}
