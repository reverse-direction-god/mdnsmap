package ports

import "testing"

func TestParsePorts(t *testing.T) {
	set, err := Parse("9,445,548,5000-5002")
	if err != nil {
		t.Fatalf("Parse returned error: %v", err)
	}
	for _, port := range []int{9, 445, 548, 5000, 5001, 5002} {
		if !set.Contains(port) {
			t.Fatalf("expected port %d to be present", port)
		}
	}
	if set.Contains(5003) {
		t.Fatal("did not expect port 5003")
	}
}

func TestParseInvalidPorts(t *testing.T) {
	for _, input := range []string{"", "0", "65536", "10-9", "abc", "1,,2"} {
		if _, err := Parse(input); err == nil {
			t.Fatalf("expected %q to fail", input)
		}
	}
}
