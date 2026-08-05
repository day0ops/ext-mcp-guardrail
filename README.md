# ext-mcp-guardrail

Reference [ExtMCP](https://docs.solo.io/agentgateway/2026.7.1/mcp/guardrails/setup/) policy server
for [agentgateway](https://agentgateway.dev): a gRPC service providing tool access control and PII
masking for MCP traffic passing through the gateway.

ExtMCP is agentgateway's external processing protocol for MCP, modeled on Envoy's `ext_authz` but
operating at the MCP JSON-RPC method layer instead of raw HTTP. The wire protocol is vendored at
[`proto/ext_mcp.proto`](proto/ext_mcp.proto) from
[agentgateway/agentgateway](https://github.com/agentgateway/agentgateway/blob/main/crates/protos/proto/ext_mcp.proto).

## What it does

- **`CheckRequest`** - runs before a `tools/call` request reaches the MCP backend. Denies the call
  with a `PERMISSION_DENIED` error if the tool name is on the configured deny list
  ([`internal/toolpolicy`](internal/toolpolicy)).
- **`CheckResponse`** - runs after the backend responds to a `tools/call`. Scans the raw JSON-RPC
  result for emails, phone numbers, SSNs, and credit card numbers, and returns a redacted result if
  any are found ([`internal/piimask`](internal/piimask)).

Every other JSON-RPC method (`initialize`, `tools/list`, ...) passes through unchanged in both
hooks.

## Configuration

| Env var        | Default | Description                                                    |
| -------------- | ------- | -------------------------------------------------------------- |
| `PORT`         | `4445`  | gRPC listen port                                               |
| `DENIED_TOOLS` | (empty) | Comma-separated tool names to deny, matched case-insensitively |

The server speaks plaintext gRPC (h2c, no TLS) - agentgateway's own docs require the backing
Kubernetes `Service` to set `appProtocol: kubernetes.io/h2c` for this reason.

## Wiring it into agentgateway

Point an `EnterpriseAgentgatewayPolicy` at this server:

```yaml
apiVersion: enterpriseagentgateway.solo.io/v1alpha1
kind: EnterpriseAgentgatewayPolicy
metadata:
  name: mcp-guardrails
spec:
  targetRefs:
    - group: enterpriseagentgateway.solo.io
      kind: EnterpriseAgentgatewayBackend
      name: mcp-backend
  backend:
    mcp:
      guardrails:
        processors:
          - remote:
              backendRef:
                name: ext-mcp-guardrail
                port: 4445
              failureMode: FailClosed
            methods:
              tools/call: Full
```

`methods` controls which JSON-RPC methods route through the processor and in which direction:
`Request` (gating only), `Response` (mutation only), `Full` (both), or `Off`.

## Development

```bash
go test ./...              # unit tests, plus a real over-the-wire gRPC test in internal/server
go build ./cmd/ext-mcp-guardrail
```

Regenerating the protobuf bindings after editing `proto/ext_mcp.proto`:

```bash
protoc --go_out=. --go_opt=module=github.com/day0ops/ext-mcp-guardrail \
       --go-grpc_out=. --go-grpc_opt=module=github.com/day0ops/ext-mcp-guardrail \
       proto/ext_mcp.proto
```

## Container image

Published to `australia-southeast1-docker.pkg.dev/field-engineering-apac/kasunt/ext-mcp-guardrail`
by [`.github/workflows/ci.yml`](.github/workflows/ci.yml) on pushes to `main` and on version tags.
That workflow needs two repo configuration variables set before it can push:
`GCP_WORKLOAD_IDENTITY_PROVIDER` and `GCP_SERVICE_ACCOUNT` (a service account with Artifact
Registry Writer on that registry).

To build and push manually instead:

```bash
gcloud builds submit --tag australia-southeast1-docker.pkg.dev/field-engineering-apac/kasunt/ext-mcp-guardrail:<tag>
```
