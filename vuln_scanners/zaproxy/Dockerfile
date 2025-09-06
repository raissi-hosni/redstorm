FROM ghcr.io/zaproxy/zaproxy:stable AS base

FROM golang:1.24.4-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY zaproxy.go .
RUN CGO_ENABLED=0 go build -a -installsuffix cgo -o zap-scan .

FROM base
WORKDIR /app
COPY --from=builder /src/zap-scan /usr/local/bin/zap-scan
USER 1000:1000
ENTRYPOINT ["zap-scan"]