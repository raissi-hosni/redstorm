#!/usr/bin/env bash
# build.sh - Build script for the MITM proxy tool
# Usage: ./build.sh

set -euo pipefail
IFS=$'\n\t'

trap 'echo "❌ Build failed on line $LINENO"; exit 2' ERR

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$script_dir"

echo "🏗️  Building MITM Proxy Tool..."

if ! command -v go >/dev/null 2>&1; then
    echo "❌ Go toolchain not found. Please install Go (https://golang.org/dl/)."
    exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
    echo "⚠️  openssl not found. If you don't provide mitm-ca.crt and mitm-ca.key, MITM will use goproxy internal CA."
fi

SRC_FILE="mitm-proxy-https.go"
CA_CERT="mitm-ca.crt"
CA_KEY="mitm-ca.key"

if [ ! -f "$SRC_FILE" ]; then
    echo "❌ ${SRC_FILE} not found in current directory"
    exit 1
fi

# Generate CA if missing and openssl available
if [ ! -f "$CA_CERT" ] || [ ! -f "$CA_KEY" ]; then
    if command -v openssl >/dev/null 2>&1; then
        echo "🔐 Generating test CA: $CA_CERT + $CA_KEY (valid 10 years)"
        openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
          -keyout "$CA_KEY" -out "$CA_CERT" \
          -subj "/CN=MITMProxy-Test-CA"
        echo "✅ Generated CA files: $CA_CERT, $CA_KEY"
    else
        echo "⚠️  No CA found and openssl missing — continuing but goproxy will use internal CA"
    fi
else
    echo "🔐 Found existing CA files: $CA_CERT, $CA_KEY"
fi

# Initialize go module if missing
if [ ! -f "go.mod" ]; then
    echo "📦 Initializing Go module..."
    if ! go mod init mitm-proxy-https; then
        echo "⚠️ go mod init failed — create a go.mod manually or run 'go mod init <module-path>'"
    fi
fi

rm -f mitm-proxy-https mitm-proxy-https-* 2>/dev/null || true

echo "🔨 Building for current platform..."
go build -o mitm-proxy-https "$SRC_FILE"

if [ -f "mitm-proxy-https" ]; then
    echo "✅ Current platform build: mitm-proxy-https"
    chmod +x mitm-proxy-https || true
else
    echo "❌ Failed to build for current platform"
    exit 1
fi

echo "🔁 Building cross-platform binaries (CGO disabled)..."
export CGO_ENABLED=0

# Windows (amd64)
GOOS=windows GOARCH=amd64 go build -o mitm-proxy-https-windows.exe "$SRC_FILE" || echo "❌ Windows build failed"
[ -f "mitm-proxy-https-windows.exe" ] && echo "✅ Windows build: mitm-proxy-https-windows.exe"

# macOS (amd64)
GOOS=darwin GOARCH=amd64 go build -o mitm-proxy-https-macos-amd64 "$SRC_FILE" || echo "❌ macOS amd64 build failed"
[ -f "mitm-proxy-https-macos-amd64" ] && { chmod +x mitm-proxy-https-macos-amd64 || true; echo "✅ macOS amd64 build: mitm-proxy-https-macos-amd64"; }

# macOS (arm64)
GOOS=darwin GOARCH=arm64 go build -o mitm-proxy-https-macos-arm64 "$SRC_FILE" || echo "❌ macOS arm64 build failed"
[ -f "mitm-proxy-https-macos-arm64" ] && { chmod +x mitm-proxy-https-macos-arm64 || true; echo "✅ macOS arm64 build: mitm-proxy-https-macos-arm64"; }

# Linux (amd64)
GOOS=linux GOARCH=amd64 go build -o mitm-proxy-https-linux "$SRC_FILE" || echo "❌ Linux build failed"
[ -f "mitm-proxy-https-linux" ] && { chmod +x mitm-proxy-https-linux || true; echo "✅ Linux build: mitm-proxy-https-linux"; }

echo ""
echo "🎉 Build complete! Available executables:"
ls -la mitm-proxy-https* || true
echo ""

if ! command -v certutil >/dev/null 2>&1; then
    echo "⚠️  'certutil' (NSS tools) not found. The automatic Firefox profile CA import will not work without it."
    echo "On Debian/Ubuntu: sudo apt install libnss3-tools"
fi

echo ""
echo "📋 Quick run example (will attempt to auto-launch Firefox and import CA if certutil is installed):"
echo ""
echo "  ./mitm-proxy-https -u https://httpbin.org/get --launch --ca-cert mitm-ca.crt --ca-key mitm-ca.key -p 8081"
echo ""

