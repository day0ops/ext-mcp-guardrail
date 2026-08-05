FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" \
    -o /out/ext-mcp-guardrail ./cmd/ext-mcp-guardrail

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ext-mcp-guardrail /usr/local/bin/ext-mcp-guardrail
USER nonroot:nonroot
EXPOSE 4445
ENTRYPOINT ["/usr/local/bin/ext-mcp-guardrail"]
