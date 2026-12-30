# Multi-stage Sovereign Zero-Trust Gateway (Go High-Speed Data Plane + Node.js Control Plane)
FROM golang:1.26-alpine AS go-builder
WORKDIR /build
COPY go-dataplane/go.mod go-dataplane/go.sum ./
RUN go mod download
COPY go-dataplane/ ./
RUN go build -o /sovereign-dataplane .

FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY src/ ./src/
COPY bin/ ./bin/
COPY docs/ ./docs/
COPY --from=go-builder /sovereign-dataplane /usr/local/bin/sovereign-dataplane

ENV ZT_HOST=0.0.0.0
ENV ZT_PORT=8443
ENV ZT_DB_PATH=/var/lib/sovereign-zt/sovereign.db
ENV ZT_AUDIT_LOG=/var/log/sovereign-zt/audit.jsonl

RUN mkdir -p /var/lib/sovereign-zt /var/log/sovereign-zt
EXPOSE 8443 8444 9443 2222
CMD ["node", "src/cluster.js"]
