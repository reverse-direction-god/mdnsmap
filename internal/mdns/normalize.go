package mdns

import "strings"

func ServiceName(serviceType string) string {
	name := strings.TrimSuffix(serviceType, ".")
	name = strings.TrimSuffix(name, ".local")
	name = strings.TrimSuffix(name, "._tcp")
	name = strings.TrimSuffix(name, "._udp")
	name = strings.TrimPrefix(name, "_")
	if idx := strings.Index(name, "."); idx >= 0 {
		name = name[:idx]
	}
	return name
}

func InstanceLabel(instance, serviceType string) string {
	instance = strings.TrimSuffix(instance, ".")
	st := strings.TrimSuffix(serviceType, ".")
	if st != "" {
		suffix := "." + st
		instance = strings.TrimSuffix(instance, suffix)
	}
	return instance
}
