FROM docker.io/projectdiscovery/nuclei:latest AS base

FROM golang:1.24.4-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY nuclei.go .
RUN CGO_ENABLED=0 go build -a -installsuffix cgo -o nuclei-scan .

FROM base
WORKDIR /app
COPY --from=builder /src/nuclei-scan /usr/local/bin/nuclei-scan
ENTRYPOINT ["nuclei-scan"]