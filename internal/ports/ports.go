package ports

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type Set map[int]struct{}

func Parse(input string) (Set, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		return nil, fmt.Errorf("empty port expression")
	}

	set := make(Set)
	for _, raw := range strings.Split(input, ",") {
		part := strings.TrimSpace(raw)
		if part == "" {
			return nil, fmt.Errorf("empty port segment")
		}

		if strings.Contains(part, "-") {
			bounds := strings.Split(part, "-")
			if len(bounds) != 2 {
				return nil, fmt.Errorf("invalid range %q", part)
			}
			start, err := parseOne(bounds[0])
			if err != nil {
				return nil, err
			}
			end, err := parseOne(bounds[1])
			if err != nil {
				return nil, err
			}
			if start > end {
				return nil, fmt.Errorf("range start greater than end in %q", part)
			}
			for p := start; p <= end; p++ {
				set[p] = struct{}{}
			}
			continue
		}

		port, err := parseOne(part)
		if err != nil {
			return nil, err
		}
		set[port] = struct{}{}
	}

	return set, nil
}

func (s Set) Contains(port int) bool {
	_, ok := s[port]
	return ok
}

func (s Set) Values() []int {
	values := make([]int, 0, len(s))
	for port := range s {
		values = append(values, port)
	}
	sort.Ints(values)
	return values
}

func parseOne(input string) (int, error) {
	port, err := strconv.Atoi(strings.TrimSpace(input))
	if err != nil {
		return 0, fmt.Errorf("invalid port %q", input)
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("port out of range %d", port)
	}
	return port, nil
}
