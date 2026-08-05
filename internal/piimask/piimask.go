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
		if p.re.Match(text) {
			text = p.re.ReplaceAll(text, []byte(p.mark))
			changed = true
		}
	}
	return text, changed
}
