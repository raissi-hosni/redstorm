package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/elazarl/goproxy"
)

type ProxyCapture struct {
	targetURL   *url.URL
	proxyPort   string
	outputDir   string
	captureAll  bool
	proxy       *goproxy.ProxyHttpServer
	caCertPath  string
	caKeyPath   string
	// File handles for different content types
	mainLog     *os.File
	cssFile     *os.File
	jsFile      *os.File
	htmlFile    *os.File
	cookiesFile *os.File
	headersFile *os.File
	jsonFile    *os.File
	xmlFile     *os.File
	imageFile   *os.File
	otherFile   *os.File
}

func main() {
	var targetURL = flag.String("u", "", "Target URL to capture (required)")
	var port = flag.String("p", "8080", "Proxy port (default: 8080)")
	var outputDir = flag.String("o", "capture_output", "Output directory for captured data")
	var autoConfig = flag.Bool("auto", false, "Automatically configure system proxy settings")
	var autoLaunch = flag.Bool("launch", false, "Automatically launch Firefox with proxy and navigate to target URL")
	var captureAll = flag.Bool("all", false, "Capture all traffic, not just target domain")
	var verbose = flag.Bool("v", false, "Enable verbose logging")
	var caCert = flag.String("ca-cert", "mitm-ca.crt", "Path to CA cert (PEM)")
	var caKey = flag.String("ca-key", "mitm-ca.key", "Path to CA key (PEM)")

	flag.Parse()

	if *targetURL == "" {
		fmt.Println("Usage: ./mitm-proxy-https -u <target-url> [-p port] [-o output-dir] [--auto] [--launch] [--all] [-v] [--ca-cert] [--ca-key]")
		fmt.Println("Example: ./mitm-proxy-https -u https://httpbin.org/get --launch --ca-cert mitm-ca.crt --ca-key mitm-ca.key")
		os.Exit(1)
	}

	// === IMPORTANT: Prevent proxy->self loop ===
	for _, v := range []string{"http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"} {
		_ = os.Unsetenv(v)
	}
	noProxyVal := "127.0.0.1,localhost,::1"
	_ = os.Setenv("no_proxy", noProxyVal)
	_ = os.Setenv("NO_PROXY", noProxyVal)
	if tr, ok := http.DefaultTransport.(*http.Transport); ok {
		tr.Proxy = nil
	}
	fmt.Printf("🔒 Process proxy env cleared (avoiding proxy-loop). NO_PROXY set to: %s\n", noProxyVal)

	parsedURL, err := url.Parse(*targetURL)
	if err != nil {
		log.Fatal("Invalid URL:", err)
	}

	// Create output directory
	if err := os.MkdirAll(*outputDir, 0755); err != nil {
		log.Fatal("Error creating output directory:", err)
	}

	capture := &ProxyCapture{
		targetURL:  parsedURL,
		proxyPort:  *port,
		outputDir:  *outputDir,
		captureAll: *captureAll,
		caCertPath: *caCert,
		caKeyPath:  *caKey,
	}

	// Initialize all output files
	if err := capture.initOutputFiles(); err != nil {
		log.Fatal("Error initializing output files:", err)
	}
	defer capture.closeAllFiles()

	capture.logToFile("=== MITM Proxy Started (goproxy + custom CA) ===")
	capture.logToFile(fmt.Sprintf("Target: %s", *targetURL))
	capture.logToFile(fmt.Sprintf("Port: %s", *port))
	capture.logToFile(fmt.Sprintf("Capture All: %t", *captureAll))
	capture.logToFile(fmt.Sprintf("Output Directory: %s", *outputDir))
	capture.logToFile("===============================")

	if err := capture.setupProxy(*verbose); err != nil {
		log.Fatalf("Failed to setup proxy: %v\n", err)
	}

	if *autoConfig {
		capture.configureSystemProxy()
		defer capture.resetSystemProxy()
	}

	if *autoLaunch {
		fmt.Printf("🚀 Auto-launching Firefox with proxy...\n")
		go func() {
			time.Sleep(2 * time.Second)
			capture.launchFirefoxWithProxy(*targetURL)
		}()
	}

	fmt.Printf("🚀 MITM Proxy (goproxy) started on port %s\n", *port)
	fmt.Printf("🎯 Filtering traffic for target: %s\n", *targetURL)
	if *captureAll {
		fmt.Printf("🌐 Capturing ALL traffic\n")
	}
	fmt.Printf("📁 Output directory: %s\n", *outputDir)
	fmt.Printf("📝 Files created:\n")
	fmt.Printf("   - main.log (general logs)\n")
	fmt.Printf("   - css_content.txt (CSS files)\n")
	fmt.Printf("   - js_content.txt (JavaScript files)\n")
	fmt.Printf("   - html_content.txt (HTML pages)\n")
	fmt.Printf("   - cookies.txt (Cookie data)\n")
	fmt.Printf("   - headers.txt (HTTP headers)\n")
	fmt.Printf("   - json_content.txt (JSON responses)\n")
	fmt.Printf("   - xml_content.txt (XML responses)\n")
	fmt.Printf("   - images.txt (Image metadata)\n")
	fmt.Printf("   - other_content.txt (Other content types)\n")

	if *autoConfig {
		fmt.Printf("🔧 System proxy configured automatically\n")
	}

	if *autoLaunch {
		fmt.Printf("🌐 Firefox will launch with proxy in 2 seconds...\n")
		fmt.Printf("📊 Monitor traffic: tail -f %s/main.log\n", *outputDir)
	} else if *autoConfig {
		fmt.Printf("🌐 Opening browser to target URL...\n")
		capture.openBrowser(*targetURL)
	} else {
		fmt.Printf("🔧 Manual setup required:\n")
		fmt.Printf("   - Set browser proxy to: 127.0.0.1:%s\n", *port)
		fmt.Printf("   - Navigate to: %s\n", *targetURL)
	}

	fmt.Printf("⏹️  Press Ctrl+C to stop\n\n")

	log.Fatal(http.ListenAndServe(":"+*port, capture.proxy))
}

func (p *ProxyCapture) initOutputFiles() error {
	var err error
	
	// Main log file
	p.mainLog, err = os.Create(filepath.Join(p.outputDir, "main.log"))
	if err != nil {
		return fmt.Errorf("creating main.log: %w", err)
	}

	// CSS content file
	p.cssFile, err = os.Create(filepath.Join(p.outputDir, "css_content.txt"))
	if err != nil {
		return fmt.Errorf("creating css_content.txt: %w", err)
	}

	// JavaScript content file
	p.jsFile, err = os.Create(filepath.Join(p.outputDir, "js_content.txt"))
	if err != nil {
		return fmt.Errorf("creating js_content.txt: %w", err)
	}

	// HTML content file
	p.htmlFile, err = os.Create(filepath.Join(p.outputDir, "html_content.txt"))
	if err != nil {
		return fmt.Errorf("creating html_content.txt: %w", err)
	}

	// Cookies file
	p.cookiesFile, err = os.Create(filepath.Join(p.outputDir, "cookies.txt"))
	if err != nil {
		return fmt.Errorf("creating cookies.txt: %w", err)
	}

	// Headers file
	p.headersFile, err = os.Create(filepath.Join(p.outputDir, "headers.txt"))
	if err != nil {
		return fmt.Errorf("creating headers.txt: %w", err)
	}

	// JSON content file
	p.jsonFile, err = os.Create(filepath.Join(p.outputDir, "json_content.txt"))
	if err != nil {
		return fmt.Errorf("creating json_content.txt: %w", err)
	}

	// XML content file
	p.xmlFile, err = os.Create(filepath.Join(p.outputDir, "xml_content.txt"))
	if err != nil {
		return fmt.Errorf("creating xml_content.txt: %w", err)
	}

	// Images metadata file
	p.imageFile, err = os.Create(filepath.Join(p.outputDir, "images.txt"))
	if err != nil {
		return fmt.Errorf("creating images.txt: %w", err)
	}

	// Other content file
	p.otherFile, err = os.Create(filepath.Join(p.outputDir, "other_content.txt"))
	if err != nil {
		return fmt.Errorf("creating other_content.txt: %w", err)
	}

	return nil
}

func (p *ProxyCapture) closeAllFiles() {
	files := []*os.File{p.mainLog, p.cssFile, p.jsFile, p.htmlFile, p.cookiesFile, 
		p.headersFile, p.jsonFile, p.xmlFile, p.imageFile, p.otherFile}
	
	for _, file := range files {
		if file != nil {
			file.Close()
		}
	}
}

func (p *ProxyCapture) setupProxy(verbose bool) error {
	p.proxy = goproxy.NewProxyHttpServer()
	p.proxy.Verbose = verbose

	if fileExists(p.caCertPath) && fileExists(p.caKeyPath) {
		if err := setGoproxyCA(p.caCertPath, p.caKeyPath); err != nil {
			fmt.Fprintf(os.Stderr, "⚠️  Warning: could not set custom CA: %v\n", err)
		} else {
			fmt.Printf("🔐 Loaded CA: %s + %s\n", p.caCertPath, p.caKeyPath)
		}
	} else {
		fmt.Printf("⚠️  CA files not found (%s/%s). goproxy will use its internal CA.\n", p.caCertPath, p.caKeyPath)
	}

	// MITM all CONNECT requests
	p.proxy.OnRequest().HandleConnect(goproxy.AlwaysMitm)

	// Request handler
	p.proxy.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		shouldCapture := p.isTargetDomain(req.Host)
		if shouldCapture {
			fmt.Printf("🔍 Intercepting request: %s %s\n", req.Method, req.URL.String())
			p.logToFile(fmt.Sprintf("🔍 Intercepting request: %s %s %s", req.Method, req.Host, req.URL.Path))
			p.captureRequest(req)
		} else {
			p.logToFile(fmt.Sprintf("Request (not captured): %s %s %s", req.Method, req.Host, req.URL.Path))
		}
		return req, nil
	})

	// Response handler
	p.proxy.OnResponse().DoFunc(func(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
		if resp == nil || ctx == nil || ctx.Req == nil {
			return resp
		}
		shouldCapture := p.isTargetDomain(ctx.Req.Host)
		if shouldCapture {
			fmt.Printf("🔍 Intercepting response: %s %d %s\n", ctx.Req.Method, resp.StatusCode, ctx.Req.URL.String())
			p.logToFile(fmt.Sprintf("🔍 Intercepting response: %s %d %s", ctx.Req.Method, resp.StatusCode, ctx.Req.Host))
			p.captureResponse(resp, ctx.Req)
		}
		return resp
	})

	return nil
}

func (p *ProxyCapture) getContentType(resp *http.Response, url string) string {
	contentType := resp.Header.Get("Content-Type")
	if contentType == "" {
		// Guess from URL extension
		if strings.HasSuffix(url, ".css") {
			return "text/css"
		} else if strings.HasSuffix(url, ".js") {
			return "application/javascript"
		} else if strings.HasSuffix(url, ".html") || strings.HasSuffix(url, ".htm") {
			return "text/html"
		}
	}
	return strings.ToLower(strings.Split(contentType, ";")[0])
}

func (p *ProxyCapture) writeToSpecificFile(file *os.File, timestamp, url, content string) {
	file.WriteString(fmt.Sprintf("\n" + strings.Repeat("=", 80) + "\n"))
	file.WriteString(fmt.Sprintf("TIMESTAMP: %s\n", timestamp))
	file.WriteString(fmt.Sprintf("URL: %s\n", url))
	file.WriteString(strings.Repeat("-", 80) + "\n")
	file.WriteString(content)
	file.WriteString("\n" + strings.Repeat("=", 80) + "\n\n")
	file.Sync()
}

func (p *ProxyCapture) captureHeaders(req *http.Request, resp *http.Response) {
	timestamp := time.Now().Format("2006-01-02 15:04:05.000")
	
	headerContent := fmt.Sprintf("REQUEST HEADERS:\n")
	for name, values := range req.Header {
		for _, value := range values {
			headerContent += fmt.Sprintf("%s: %s\n", name, value)
		}
	}
	
	if resp != nil {
		headerContent += fmt.Sprintf("\nRESPONSE HEADERS:\n")
		for name, values := range resp.Header {
			for _, value := range values {
				headerContent += fmt.Sprintf("%s: %s\n", name, value)
			}
		}
	}
	
	p.writeToSpecificFile(p.headersFile, timestamp, req.URL.String(), headerContent)
}

func (p *ProxyCapture) captureCookies(req *http.Request, resp *http.Response) {
	timestamp := time.Now().Format("2006-01-02 15:04:05.000")
	cookieContent := ""
	
	// Request cookies
	if len(req.Cookies()) > 0 {
		cookieContent += "REQUEST COOKIES:\n"
		for _, cookie := range req.Cookies() {
			cookieContent += fmt.Sprintf("Name: %s, Value: %s\n", cookie.Name, cookie.Value)
		}
	}
	
	// Response cookies
	if resp != nil && len(resp.Cookies()) > 0 {
		if cookieContent != "" {
			cookieContent += "\n"
		}
		cookieContent += "RESPONSE COOKIES (Set-Cookie):\n"
		for _, cookie := range resp.Cookies() {
			cookieContent += fmt.Sprintf("Name: %s, Value: %s, Domain: %s, Path: %s, Expires: %s, Secure: %t, HttpOnly: %t\n",
				cookie.Name, cookie.Value, cookie.Domain, cookie.Path, cookie.Expires.Format(time.RFC3339), cookie.Secure, cookie.HttpOnly)
		}
	}
	
	if cookieContent != "" {
		p.writeToSpecificFile(p.cookiesFile, timestamp, req.URL.String(), cookieContent)
	}
}

// setGoproxyCA loads PEM cert+key and configures goproxy to use them for MITM
func setGoproxyCA(certPath, keyPath string) error {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	if len(tlsCert.Certificate) > 0 {
		if leaf, err := x509.ParseCertificate(tlsCert.Certificate[0]); err == nil {
			tlsCert.Leaf = leaf
		}
	}
	goproxy.GoproxyCa = tlsCert
	cfg := goproxy.TLSConfigFromCA(&goproxy.GoproxyCa)
	goproxy.OkConnect = &goproxy.ConnectAction{Action: goproxy.ConnectAccept, TLSConfig: cfg}
	goproxy.MitmConnect = &goproxy.ConnectAction{Action: goproxy.ConnectMitm, TLSConfig: cfg}
	goproxy.HTTPMitmConnect = &goproxy.ConnectAction{Action: goproxy.ConnectHTTPMitm, TLSConfig: cfg}
	goproxy.RejectConnect = &goproxy.ConnectAction{Action: goproxy.ConnectReject, TLSConfig: cfg}
	return nil
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}

func (p *ProxyCapture) isTargetDomain(host string) bool {
	if p.captureAll {
		return true
	}
	if strings.Contains(host, ":") {
		host = strings.Split(host, ":")[0]
	}
	targetHost := p.targetURL.Hostname()
	if targetHost == "" {
		targetStr := strings.TrimPrefix(p.targetURL.String(), "https://")
		targetStr = strings.TrimPrefix(targetStr, "http://")
		targetHost = strings.Split(targetStr, "/")[0]
		if strings.Contains(targetHost, ":") {
			targetHost = strings.Split(targetHost, ":")[0]
		}
	}
	cleanHost := strings.TrimPrefix(host, "www.")
	cleanTarget := strings.TrimPrefix(targetHost, "www.")
	matches := []bool{
		host == targetHost,
		cleanHost == cleanTarget,
		strings.HasSuffix(host, "."+targetHost),
		strings.HasSuffix(targetHost, "."+host),
		strings.HasSuffix(cleanHost, "."+cleanTarget),
		strings.HasSuffix(cleanTarget, "."+cleanHost),
	}
	for _, match := range matches {
		if match {
			return true
		}
	}
	return false
}

func (p *ProxyCapture) captureRequest(req *http.Request) {
	timestamp := time.Now().Format("2006-01-02 15:04:05.000")
	
	// Log to main file
	p.mainLog.WriteString(fmt.Sprintf("\n" + strings.Repeat("=", 100) + "\n"))
	p.mainLog.WriteString(fmt.Sprintf("🔴 HTTP REQUEST [%s]\n", timestamp))
	p.mainLog.WriteString(fmt.Sprintf("Target: %s\n", req.Host))
	p.mainLog.WriteString(fmt.Sprintf("URL: %s\n", req.URL.String()))
	p.mainLog.WriteString(strings.Repeat("=", 100) + "\n")
	
	dump, err := httputil.DumpRequest(req, true)
	if err == nil {
		p.mainLog.WriteString(string(dump))
	} else {
		p.mainLog.WriteString(fmt.Sprintf("%s %s %s\n", req.Method, req.URL.RequestURI(), req.Proto))
		for name, values := range req.Header {
			for _, value := range values {
				p.mainLog.WriteString(fmt.Sprintf("%s: %s\n", name, value))
			}
		}
		if req.Body != nil {
			bodyBytes, bodyErr := io.ReadAll(req.Body)
			if bodyErr == nil && len(bodyBytes) > 0 {
				p.mainLog.WriteString("\n")
				p.mainLog.WriteString(string(bodyBytes))
				req.Body = io.NopCloser(strings.NewReader(string(bodyBytes)))
			}
		}
	}
	p.mainLog.WriteString("\n" + strings.Repeat("=", 100) + "\n")
	p.mainLog.Sync()
	
	// Capture headers and cookies from request
	p.captureHeaders(req, nil)
	p.captureCookies(req, nil)
}

func (p *ProxyCapture) captureResponse(resp *http.Response, req *http.Request) {
	timestamp := time.Now().Format("2006-01-02 15:04:05.000")
	
	// Log to main file
	p.mainLog.WriteString(fmt.Sprintf("\n🔵 HTTP RESPONSE [%s]\n", timestamp))
	p.mainLog.WriteString(fmt.Sprintf("For: %s %s\n", req.Method, req.URL.String()))
	p.mainLog.WriteString(fmt.Sprintf("Status: %s\n", resp.Status))
	p.mainLog.WriteString(strings.Repeat("-", 100) + "\n")
	
	// Capture headers and cookies
	p.captureHeaders(req, resp)
	p.captureCookies(req, resp)
	
	// Read response body
	var bodyBytes []byte
	if resp.Body != nil {
		var err error
		bodyBytes, err = io.ReadAll(resp.Body)
		if err == nil {
			resp.Body = io.NopCloser(strings.NewReader(string(bodyBytes)))
		}
	}
	
	// Determine content type and save to appropriate file
	contentType := p.getContentType(resp, req.URL.String())
	
	if len(bodyBytes) > 0 {
		bodyStr := string(bodyBytes)
		
		switch {
		case strings.Contains(contentType, "text/css") || strings.HasSuffix(req.URL.Path, ".css"):
			p.writeToSpecificFile(p.cssFile, timestamp, req.URL.String(), bodyStr)
			
		case strings.Contains(contentType, "javascript") || strings.Contains(contentType, "application/json") && strings.Contains(req.URL.Path, ".js"):
			if strings.Contains(contentType, "application/json") && !strings.Contains(req.URL.Path, ".js") {
				p.writeToSpecificFile(p.jsonFile, timestamp, req.URL.String(), bodyStr)
			} else {
				p.writeToSpecificFile(p.jsFile, timestamp, req.URL.String(), bodyStr)
			}
			
		case strings.Contains(contentType, "text/html"):
			p.writeToSpecificFile(p.htmlFile, timestamp, req.URL.String(), bodyStr)
			
		case strings.Contains(contentType, "application/json"):
			p.writeToSpecificFile(p.jsonFile, timestamp, req.URL.String(), bodyStr)
			
		case strings.Contains(contentType, "xml") || strings.Contains(contentType, "application/xml") || strings.Contains(contentType, "text/xml"):
			p.writeToSpecificFile(p.xmlFile, timestamp, req.URL.String(), bodyStr)
			
		case strings.Contains(contentType, "image/"):
			imageInfo := fmt.Sprintf("Content-Type: %s\nContent-Length: %d bytes\nImage URL: %s\n", 
				contentType, len(bodyBytes), req.URL.String())
			p.writeToSpecificFile(p.imageFile, timestamp, req.URL.String(), imageInfo)
			
		default:
			if strings.Contains(contentType, "text/") {
				p.writeToSpecificFile(p.otherFile, timestamp, req.URL.String(), 
					fmt.Sprintf("Content-Type: %s\n\n%s", contentType, bodyStr))
			} else {
				p.writeToSpecificFile(p.otherFile, timestamp, req.URL.String(), 
					fmt.Sprintf("Content-Type: %s\nContent-Length: %d bytes\n[Binary content not displayed]", 
					contentType, len(bodyBytes)))
			}
		}
	}
	
	// Log summary to main file
	dump, err := httputil.DumpResponse(resp, true)
	if err == nil {
		if len(bodyBytes) > 1000 {
			// Truncate large responses in main log
			dumpStr := string(dump)
			if idx := strings.Index(dumpStr, "\r\n\r\n"); idx != -1 {
				headers := dumpStr[:idx+4]
				p.mainLog.WriteString(headers + fmt.Sprintf("[BODY: %d bytes - Content saved to specific file based on type: %s]\n", len(bodyBytes), contentType))
			} else {
				p.mainLog.WriteString(string(dump))
			}
		} else {
			p.mainLog.WriteString(string(dump))
		}
	} else {
		p.mainLog.WriteString(fmt.Sprintf("%s %s\n", resp.Proto, resp.Status))
		for name, values := range resp.Header {
			for _, value := range values {
				p.mainLog.WriteString(fmt.Sprintf("%s: %s\n", name, value))
			}
		}
		if len(bodyBytes) > 0 {
			p.mainLog.WriteString(fmt.Sprintf("\n[BODY: %d bytes - Content-Type: %s - Saved to specific file]\n", len(bodyBytes), contentType))
		}
	}
	p.mainLog.WriteString("\n" + strings.Repeat("=", 100) + "\n")
	p.mainLog.Sync()
}

func (p *ProxyCapture) logToFile(message string) {
	timestamp := time.Now().Format("2006-01-02 15:04:05.000")
	logLine := fmt.Sprintf("[%s] %s\n", timestamp, message)
	p.mainLog.WriteString(logLine)
	p.mainLog.Sync()
}

func (p *ProxyCapture) configureSystemProxy() {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("reg", "add", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
			"/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f").Run()
		_ = exec.Command("reg", "add", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
			"/v", "ProxyServer", "/t", "REG_SZ", "/d", fmt.Sprintf("127.0.0.1:%s", p.proxyPort), "/f").Run()
	case "darwin":
		_ = exec.Command("networksetup", "-setwebproxy", "Wi-Fi", "127.0.0.1", p.proxyPort).Run()
		_ = exec.Command("networksetup", "-setsecurewebproxy", "Wi-Fi", "127.0.0.1", p.proxyPort).Run()
	case "linux":
		fmt.Printf("💡 For Linux, please configure your browser to use the proxy at 127.0.0.1:%s\n", p.proxyPort)
		fmt.Printf("   Example (Firefox): Preferences -> Settings -> Network Settings -> Manual proxy configuration\n")
		fmt.Printf("   Or export in a separate shell (don't export in the shell that runs this proxy):\n")
		fmt.Printf("     export http_proxy=http://127.0.0.1:%s\n", p.proxyPort)
		fmt.Printf("     export https_proxy=http://127.0.0.1:%s\n", p.proxyPort)
		fmt.Printf("   NOTE: Do NOT set these in the same shell that runs this proxy — that will create a proxy loop.\n")
	}
}

func (p *ProxyCapture) resetSystemProxy() {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("reg", "add", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
			"/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f").Run()
	case "darwin":
		_ = exec.Command("networksetup", "-setwebproxystate", "Wi-Fi", "off").Run()
		_ = exec.Command("networksetup", "-setsecurewebproxystate", "Wi-Fi", "off").Run()
	case "linux":
		// nothing to undo in-process
	}
}

func (p *ProxyCapture) openBrowser(targetURL string) {
	var cmd string
	var args []string
	switch runtime.GOOS {
	case "windows":
		cmd = "cmd"
		args = []string{"/c", "start", targetURL}
	case "darwin":
		cmd = "open"
		args = []string{targetURL}
	default:
		cmd = "xdg-open"
		args = []string{targetURL}
	}
	_ = exec.Command(cmd, args...).Start()
}

func (p *ProxyCapture) launchFirefoxWithProxy(targetURL string) {
	profileDir, err := os.MkdirTemp("", "firefox-profile-")
	if err != nil {
		fmt.Printf("⚠️  Could not create temp profile dir: %v\n", err)
		return
	}
	profileDir = filepath.Clean(profileDir)

	userJsContent := fmt.Sprintf(`user_pref("network.proxy.type", 1);
user_pref("network.proxy.http", "127.0.0.1");
user_pref("network.proxy.http_port", %s);
user_pref("network.proxy.ssl", "127.0.0.1");
user_pref("network.proxy.ssl_port", %s);
user_pref("network.proxy.share_proxy_settings", true);
user_pref("network.proxy.no_proxies_on", "");
`, p.proxyPort, p.proxyPort)
	_ = os.WriteFile(filepath.Join(profileDir, "user.js"), []byte(userJsContent), 0644)

	certPath := p.caCertPath
	if fileExists(certPath) {
		if certutilPath, err := exec.LookPath("certutil"); err == nil {
			for _, f := range []string{"cert9.db", "cert8.db", "key4.db", "secmod.db"} {
				_ = os.Remove(filepath.Join(profileDir, f))
			}
			initCmd := exec.Command(certutilPath, "-N", "-d", "sql:"+profileDir, "--empty-password")
			if out, err := initCmd.CombinedOutput(); err != nil {
				fmt.Printf("⚠️  certutil -N failed: %v\n%s\n", err, string(out))
			} else {
				fmt.Printf("✅ Initialized NSS DB in profile (no password)\n")
				importCmd := exec.Command(certutilPath, "-A", "-n", "MITMProxyCA", "-t", "TC,,", "-d", "sql:"+profileDir, "-i", certPath)
				if out, err := importCmd.CombinedOutput(); err != nil {
					fmt.Printf("⚠️  certutil -A failed: %v\n%s\n", err, string(out))
				} else {
					fmt.Printf("✅ Imported CA into Firefox profile via certutil\n")
				}
			}
		} else {
			dest := filepath.Join(profileDir, filepath.Base(certPath))
			_ = copyFile(certPath, dest)
			fmt.Printf("⚠️  certutil not found. Copied %s into profile (%s). Please import it manually in Firefox (Preferences → Privacy & Security → View Certificates → Authorities → Import).\n", certPath, dest)
		}
	} else {
		fmt.Printf("⚠️  CA file %s not found — Firefox will warn about untrusted certificates.\n", certPath)
	}

	cmd := exec.Command("firefox", "-profile", profileDir, "-new-instance", "-no-remote", targetURL)
	fmt.Printf("🔧 Launching Firefox with profile: %s\n", profileDir)
	if err := cmd.Start(); err != nil {
		fmt.Printf("⚠️  Could not launch Firefox: %v\n", err)
		fmt.Printf("💡 Manual setup: configure proxy 127.0.0.1:%s and import %s into Authorities.\n", p.proxyPort, certPath)
	} else {
		fmt.Printf("✅ Firefox launched with custom profile (profile dir: %s)\n", profileDir)
		go func() {
			time.Sleep(300 * time.Second)
			_ = os.RemoveAll(profileDir)
		}()
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err = io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}
