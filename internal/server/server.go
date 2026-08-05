// Package server implements the ExtMcp gRPC service: CheckRequest applies a
// tool deny-list before the call reaches the MCP backend, and CheckResponse
// masks PII in the backend's result before it reaches the client.
package server

import (
	"context"
	"log/slog"

	extmcp "github.com/day0ops/ext-mcp-guardrail/gen/extmcp"
	"github.com/day0ops/ext-mcp-guardrail/internal/piimask"
	"github.com/day0ops/ext-mcp-guardrail/internal/toolpolicy"
)

const toolsCallMethod = "tools/call"

// Server implements extmcp.ExtMcpServer.
type Server struct {
	extmcp.UnimplementedExtMcpServer

	tools *toolpolicy.Policy
	log   *slog.Logger
}

// New builds a Server with the given tool deny-list policy.
func New(tools *toolpolicy.Policy, log *slog.Logger) *Server {
	return &Server{tools: tools, log: log}
}

// CheckRequest denies tools/call requests whose tool name is on the deny
// list; every other method, and every non-denied tool, passes through
// unchanged.
func (s *Server) CheckRequest(_ context.Context, req *extmcp.McpRequest) (*extmcp.McpRequestResult, error) {
	if req.GetMethod() != toolsCallMethod {
		return pass(), nil
	}

	tool, denied := s.tools.Evaluate(req.GetMcpRequest())
	if !denied {
		return pass(), nil
	}

	s.log.Warn("denied tool call", "tool", tool, "services", req.GetServiceNames())
	return &extmcp.McpRequestResult{
		Result: &extmcp.McpRequestResult_Error{
			Error: &extmcp.AuthorizationError{
				Code:   extmcp.AuthorizationError_PERMISSION_DENIED,
				Reason: toolpolicy.DenyReason(tool),
			},
		},
	}, nil
}

// CheckResponse masks PII found anywhere in a tools/call result; every other
// method, and results with no PII, pass through unchanged.
func (s *Server) CheckResponse(_ context.Context, resp *extmcp.McpResponse) (*extmcp.McpResponseResult, error) {
	if resp.GetMethod() != toolsCallMethod {
		return passResponse(), nil
	}

	masked, changed := piimask.Mask(resp.GetMcpResponse())
	if !changed {
		return passResponse(), nil
	}

	s.log.Info("masked PII in tool result", "services", resp.GetServiceNames())
	return &extmcp.McpResponseResult{
		Result: &extmcp.McpResponseResult_Mutated{Mutated: masked},
	}, nil
}

func pass() *extmcp.McpRequestResult {
	return &extmcp.McpRequestResult{Result: &extmcp.McpRequestResult_Pass{Pass: &extmcp.Pass{}}}
}

func passResponse() *extmcp.McpResponseResult {
	return &extmcp.McpResponseResult{Result: &extmcp.McpResponseResult_Pass{Pass: &extmcp.Pass{}}}
}
