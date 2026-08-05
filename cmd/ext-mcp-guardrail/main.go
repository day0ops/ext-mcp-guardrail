// Command ext-mcp-guardrail runs a gRPC server implementing agentgateway's
// ExtMCP protocol, providing tool deny-list gating and PII masking for MCP
// traffic. It serves plaintext gRPC (h2c) - no TLS - matching agentgateway's
// documented Service appProtocol: kubernetes.io/h2c setup for ExtMCP.
package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"google.golang.org/grpc"

	extmcp "github.com/day0ops/ext-mcp-guardrail/gen/extmcp"
	"github.com/day0ops/ext-mcp-guardrail/internal/server"
	"github.com/day0ops/ext-mcp-guardrail/internal/toolpolicy"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	port := getenv("PORT", "4445")
	deniedTools := os.Getenv("DENIED_TOOLS")

	lis, err := net.Listen("tcp", fmt.Sprintf(":%s", port))
	if err != nil {
		log.Error("failed to listen", "error", err)
		os.Exit(1)
	}

	grpcServer := grpc.NewServer()
	extmcp.RegisterExtMcpServer(grpcServer, server.New(toolpolicy.New(deniedTools), log))

	log.Info("ext-mcp-guardrail listening", "port", port, "deniedTools", deniedTools)

	errCh := make(chan error, 1)
	go func() {
		errCh <- grpcServer.Serve(lis)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			log.Error("server stopped unexpectedly", "error", err)
			os.Exit(1)
		}
	case sig := <-sigCh:
		log.Info("shutting down", "signal", sig.String())
		grpcServer.GracefulStop()
	}
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
