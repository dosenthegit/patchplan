FROM golang:1.27.5-bookworm AS compile
WORKDIR /src
COPY signer/go.mod signer/go.sum ./
RUN go mod download
COPY signer/*.go ./
RUN go test ./... && CGO_ENABLED=0 go build -buildvcs=false -trimpath -o /signer .
FROM node:24-bookworm-slim
WORKDIR /app
COPY --from=compile /signer /usr/local/bin/patchplan-signer
COPY package.json *.mjs ./
COPY scripts/release-api.mjs scripts/release-evidence.mjs scripts/sign-release.mjs scripts/
COPY deployment/signing/sign-hsm.sh deployment/signing/
COPY agents/go/patchplan-agent-go* agents/go/
COPY agents/linux/ agents/linux/
COPY agents/windows/*.ps1 agents/windows/
USER node
ENTRYPOINT ["/usr/local/bin/patchplan-signer"]
CMD ["-config","/etc/patchplan-signer/config.json"]
