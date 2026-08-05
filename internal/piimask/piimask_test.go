package piimask

import (
	"strings"
	"testing"
)

func TestMask(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		wantMark string
		changed  bool
	}{
		{"email", `{"text":"contact jane.doe@example.com for details"}`, "[REDACTED_EMAIL]", true},
		{"phone", `{"text":"call 555-123-4567 now"}`, "[REDACTED_PHONE]", true},
		{"ssn", `{"text":"ssn is 123-45-6789"}`, "[REDACTED_SSN]", true},
		{"credit_card", `{"text":"card 4111 1111 1111 1111"}`, "[REDACTED_CC]", true},
		{"clean", `{"text":"AAPL closed at 308.91"}`, "", false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			masked, changed := Mask([]byte(c.in))
			if changed != c.changed {
				t.Fatalf("changed = %v, want %v", changed, c.changed)
			}
			if c.changed && !strings.Contains(string(masked), c.wantMark) {
				t.Fatalf("masked output %q does not contain %q", masked, c.wantMark)
			}
			if !c.changed && string(masked) != c.in {
				t.Fatalf("unchanged input was modified: %q", masked)
			}
		})
	}
}
