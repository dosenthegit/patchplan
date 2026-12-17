FROM node:26-bookworm-slim AS build
WORKDIR /app
COPY package*.json ./
COPY public/ public/
COPY worker/ worker/
COPY scripts/build.mjs scripts/build.mjs
RUN printf '%s\n' \
    'Required for new installations and upgrades: set PATCHPLAN_TIMEZONE at container runtime.' \
    'Use an IANA time zone. Set Europe/Stockholm to preserve schedules from versions that used Stockholm time.' \
    && node scripts/build.mjs

FROM golang:1.27.5-bookworm AS go-agent
WORKDIR /src
COPY package.json ./package.json
COPY agents/go/go.mod ./go.mod
COPY agents/go/main.go ./main.go
COPY agents/go/*_test.go ./
COPY agents/windows/go/ ./windows/
RUN patchplan_version="$(sed -n 's/.*"agentVersion"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' package.json)" \
    && test -n "$patchplan_version" \
    && mkdir -p /out \
    && go test ./... \
    && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w -X main.version=$patchplan_version" -o /out/patchplan-agent-linux-amd64 . \
    && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags="-s -w -X main.version=$patchplan_version" -o /out/patchplan-agent-linux-arm64 . \
    && cd windows \
    && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags="-s -w" -o /out/patchplan-windows-inventory.exe .

FROM ghcr.io/aquasecurity/trivy:0.77.0 AS trivy

FROM node:26-bookworm-slim
WORKDIR /app
ENV NODE_ENV=production
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY LICENSE /app/LICENSE
COPY licenses/trivy/ /app/licenses/trivy/
COPY --from=trivy /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/patchplan-trivy-ca.pem
ENV SSL_CERT_FILE=/etc/ssl/certs/patchplan-trivy-ca.pem
COPY package*.json ./
COPY --from=build /app/dist/server/index.js dist/server/index.js
COPY --from=go-agent /out/ /app/agents/go/build/
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY integrations/sbom.mjs ./integrations/sbom.mjs
COPY healthcheck.mjs tuf-repository.mjs release-waves.mjs release-control.mjs signing.mjs signing-boundary.mjs integration-export.mjs operations.mjs backup.mjs timezone.mjs server-lock.mjs server.mjs schedule.mjs vulnerabilities.mjs trivy-central.mjs windows-central.mjs inventory.mjs patch-management.mjs package-inventory.mjs reports.mjs report-pdf.mjs demo.mjs security.mjs agent-download.mjs ./
COPY agents/ agents/
COPY scripts/official-release.mjs scripts/export-server-policy.mjs scripts/
COPY --from=build /app/public/model.js public/model.js
COPY drizzle/*.sql drizzle/
RUN install -d -o node -g node -m 0750 /data && install -o node -g node -m 0640 /dev/null /data/.keep
RUN install -d -o node -g node /exports /feedback
RUN touch /app/.locked-image && chmod -R a-w /app
USER 1000:1000
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["node", "healthcheck.mjs"]
CMD ["node", "server.mjs"]
