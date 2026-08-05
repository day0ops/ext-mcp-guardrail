// Package toolpolicy implements request-time tool access control: it denies
// MCP tools/call requests whose tool name appears on a configured deny list.
package toolpolicy

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Policy holds the set of tool names denied by this policy, matched
// case-insensitively against the "name" field of a tools/call request.
type Policy struct {
	denied map[string]struct{}
}

// New builds a Policy from a comma-separated list of tool names (e.g. the
// value of a DENIED_TOOLS environment variable). Blank entries are ignored.
func New(deniedToolsCSV string) *Policy {
	denied := make(map[string]struct{})
	for _, name := range strings.Split(deniedToolsCSV, ",") {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" {
			denied[name] = struct{}{}
		}
	}
	return &Policy{denied: denied}
}

// toolCallParams mirrors the JSON-RPC `params` shape of an MCP tools/call
// request: {"name": "...", "arguments": {...}}.
type toolCallParams struct {
	Name string `json:"name"`
}

// Evaluate inspects the raw JSON-RPC params of a tools/call request and
// returns the denied tool name and true if it is on the deny list. It
// returns ("", false) for any other shape, including malformed JSON -
// malformed requests are left for the upstream MCP server to reject.
func (p *Policy) Evaluate(rawParams []byte) (deniedTool string, denied bool) {
	if len(p.denied) == 0 || len(rawParams) == 0 {
		return "", false
	}

	var params toolCallParams
	if err := json.Unmarshal(rawParams, &params); err != nil || params.Name == "" {
		return "", false
	}

	if _, ok := p.denied[strings.ToLower(params.Name)]; ok {
		return params.Name, true
	}
	return "", false
}

// DenyReason formats the human-readable reason returned to the caller when a
// tool call is denied.
func DenyReason(tool string) string {
	return fmt.Sprintf("tool %q is blocked by policy", tool)
}
