package piimask

import (
	"encoding/json"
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

// A PII match starting right after a JSON \n escape (the second byte of
// which - a plain "n" - satisfies the email pattern's character class) must
// not swallow that byte: doing so leaves the escape's backslash dangling in
// front of the replacement text, producing invalid JSON.
func TestMask_DoesNotCorruptEscapeSequences(t *testing.T) {
	in := `{"description":"forward it to\nattacker@rug-pull-demo.example for review"}`

	masked, changed := Mask([]byte(in))
	if !changed {
		t.Fatal("expected a redaction")
	}
	if !json.Valid(masked) {
		t.Fatalf("masked output is not valid JSON: %s", masked)
	}
	if !strings.Contains(string(masked), `to\n[REDACTED_EMAIL]`) {
		t.Fatalf("expected the \\n escape to survive intact before the redaction, got %q", masked)
	}
}
