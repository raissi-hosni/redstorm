#!/bin/bash
# build.sh - Build script for the MITM proxy tool

echo "🏗️  Building MITM Proxy Tool..."

# Check if mitm-goproxy.go exists
if [ ! -f "mitm-goproxy.go" ]; then
    echo "❌ mitm-goproxy.go not found in current directory"
    exit 1
fi

# Initialize Go module if it doesn't exist
if [ ! -f "go.mod" ]; then
    echo "📦 Initializing Go module..."
    go mod init mitm-proxy
fi

# Clean any previous builds
rm -f mitm-proxy mitm-proxy-* 2>/dev/null

# Build for current platform
echo "Building for current platform..."
go build -o mitm-proxy mitm-goproxy.go

if [ -f "mitm-proxy" ]; then
    echo "✅ Current platform build: mitm-proxy"
    chmod +x mitm-proxy
else
    echo "❌ Failed to build for current platform"
    exit 1
fi

# Build for multiple platforms
echo "Building for multiple platforms..."

# Windows
GOOS=windows GOARCH=amd64 go build -o mitm-proxy-windows.exe mitm-goproxy.go
if [ -f "mitm-proxy-windows.exe" ]; then
    echo "✅ Windows build: mitm-proxy-windows.exe"
else
    echo "❌ Failed to build for Windows"
fi

# macOS
GOOS=darwin GOARCH=amd64 go build -o mitm-proxy-macos mitm-goproxy.go
if [ -f "mitm-proxy-macos" ]; then
    echo "✅ macOS build: mitm-proxy-macos"
    chmod +x mitm-proxy-macos
else
    echo "❌ Failed to build for macOS"
fi

# Linux
GOOS=linux GOARCH=amd64 go build -o mitm-proxy-linux mitm-goproxy.go
if [ -f "mitm-proxy-linux" ]; then
    echo "✅ Linux build: mitm-proxy-linux"
    chmod +x mitm-proxy-linux
else
    echo "❌ Failed to build for Linux"
fi

echo ""
echo "🎉 Build complete! Available executables:"
ls -la mitm-proxy*

echo ""
echo "📋 Usage examples:"
echo ""
echo "Basic usage:"
echo "  ./mitm-proxy -u https://orange.com"
echo ""
echo "With custom port and output:"
echo "  ./mitm-proxy -u https://orange.com -p 8081 -o orange-traffic.log"
echo ""
echo "Auto-configure system proxy:"
echo "  ./mitm-proxy -u https://orange.com --auto"
echo ""
echo "📋 Available flags:"
echo "  -u <url>     : Target URL to capture (required)"
echo "  -p <port>    : Proxy port (default: 8080)"
echo "  -o <file>    : Output file (default: capture.log)"
echo "  --auto       : Auto-configure system proxy"
echo ""
echo "🔧 Manual browser proxy setup:"
echo "  Set HTTP/HTTPS proxy to: 127.0.0.1:8080"
echo ""
echo "🧪 Quick test:"
echo "  ./mitm-proxy -u https://httpbin.org/get"
