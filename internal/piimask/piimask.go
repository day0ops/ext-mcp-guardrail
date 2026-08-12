// Package piimask implements response-time content scanning: it redacts
// common PII patterns (emails, phone numbers, SSNs, credit card numbers)
// found anywhere in the raw JSON-RPC result of an MCP tool call.
package piimask

import "regexp"

// pattern pairs a PII regex with the redaction marker it's replaced with.
type pattern struct {
	name string
	re   *regexp.Regexp
	mark string
}

// Order matters: credit card and SSN are checked before the looser phone
// pattern so a 16-digit card number isn't partially swallowed by it first.
var patterns = []pattern{
	{
		name: "email",
		re:   regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`),
		mark: "[REDACTED_EMAIL]",
	},
	{
		name: "credit_card",
		re:   regexp.MustCompile(`\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b`),
		mark: "[REDACTED_CC]",
	},
	{
		name: "ssn",
		re:   regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
		mark: "[REDACTED_SSN]",
	},
	{
		name: "phone",
		re:   regexp.MustCompile(`\(?\b\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b`),
		mark: "[REDACTED_PHONE]",
	},
}

// Mask scans raw for PII patterns and returns the redacted text plus true if
// any replacement was made, so callers can distinguish "nothing to redact"
// (Pass) from "redacted" (mutated).
func Mask(raw []byte) (masked []byte, changed bool) {
	text := raw
	for _, p := range patterns {
		var m bool
		text, m = maskPattern(text, p)
		changed = changed || m
	}
	return text, changed
}

// maskPattern replaces every non-escape-adjacent match of p in text. raw is
// JSON-serialized, not the decoded string value, so a match is skipped (and
// the search retried one byte later) whenever it would start right after a
// backslash: that byte is the second half of a JSON escape (\n, \", ...),
// and consuming it into the match - without also consuming the backslash,
// which the patterns never match - would leave a dangling backslash behind
// and corrupt the JSON. Go's regexp (RE2) has no lookbehind to express this
// as part of the pattern itself, so matches are found and filtered by hand.
func maskPattern(text []byte, p pattern) ([]byte, bool) {
	var out []byte
	changed := false
	rest := text
	for {
		loc := p.re.FindIndex(rest)
		if loc == nil {
			out = append(out, rest...)
			break
		}
		start, end := loc[0], loc[1]
		if start > 0 && rest[start-1] == '\\' {
			out = append(out, rest[:start+1]...)
			rest = rest[start+1:]
			continue
		}
		out = append(out, rest[:start]...)
		out = append(out, []byte(p.mark)...)
		changed = true
		rest = rest[end:]
	}
	return out, changed
}
