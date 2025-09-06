package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

type ProxyCapture struct {
	targetURL  *url.URL
	proxyPort  string
	outputFile *os.File
	captureAll bool
}

func main() {
	var targetURL = flag.String("u", "", "Target URL to capture (required)")
	var port = flag.String("p", "8080", "Proxy port (default: 8080)")
	var output = flag.String("o", "capture.log", "Output file for captured data")
	var autoConfig = flag.Bool("auto", false, "Automatically configure browser proxy settings")
	var autoLaunch = flag.Bool("launch", false, "Automatically launch Firefox with proxy and navigate to target URL")
	var captureAll = flag.Bool("all", false, "Capture all traffic, not just target domain")
	//var debug = flag.Bool("debug", false, "Enable debug output for domain matching")

	flag.Parse()

	if *targetURL == "" {
		fmt.Println("Usage: ./mitm-proxy -u <target-url> [-p port] [-o output-file] [--auto] [--launch] [--all]")
		fmt.Println("Example: ./mitm-proxy -u https://orange.com  -p 8080 -o capture.log --launch")
		fmt.Println("\nFlags:")
		fmt.Println("  -u <url>     : Target URL to capture (required)")
		fmt.Println("  -p <port>    : Proxy port (default: 8080)")
		fmt.Println("  -o <file>    : Output file (default: capture.log)")
		fmt.Println("  --auto       : Auto-configure system proxy settings")
		fmt.Println("  --launch     : Auto-launch Firefox with proxy and navigate to URL")
		fmt.Println("  --all        : Capture all traffic, not just target domain")
		os.Exit(1)
	}

	parsedURL, err := url.Parse(*targetURL)
	if err != nil {
		log.Fatal("Invalid URL:", err)
	}

	// Create output file
	file, err := os.Create(*output)
	if err != nil {
		log.Fatal("Error creating output file:", err)
	}
	defer file.Close()

	proxy := &ProxyCapture{
		targetURL:  parsedURL,
		proxyPort:  *port,
		outputFile: file,
		captureAll: *captureAll,
	}

	// Write initial log entry
	proxy.logToFile("=== MITM Proxy Started ===")
	proxy.logToFile(fmt.Sprintf("Target: %s", *targetURL))
	proxy.logToFile(fmt.Sprintf("Port: %s", *port))
	proxy.logToFile(fmt.Sprintf("Capture All: %t", *captureAll))
	proxy.logToFile("===============================")

	// Start proxy server
	go proxy.startProxy()

	if *autoConfig {
		proxy.configureSystemProxy()
		defer proxy.resetSystemProxy()
	}

	if *autoLaunch {
		fmt.Printf("🚀 Auto-launching Firefox with proxy...\n")
		go func() {
			time.Sleep(2 * time.Second) // Wait for proxy to start
			proxy.launchFirefoxWithProxy(*targetURL)
		}()
	}

	fmt.Printf("🚀 MITM Proxy started on port %s\n", *port)
	fmt.Printf("🎯 Filtering traffic for target: %s\n", *targetURL)
	if *captureAll {
		fmt.Printf("🌐 Capturing ALL traffic\n")
	}
	fmt.Printf("📝 Output file: %s\n", *output)
	
	if *autoConfig {
		fmt.Printf("🔧 System proxy configured automatically\n")
	}
	
	if *autoLaunch {
		fmt.Printf("🌐 Firefox will launch with proxy in 2 seconds...\n")
		fmt.Printf("📊 Monitor traffic: tail -f %s\n", *output)
	} else if *autoConfig {
		fmt.Printf("🌐 Opening browser to target URL...\n")
		proxy.openBrowser(*targetURL)
	} else {
		fmt.Printf("🔧 Manual setup required:\n")
		fmt.Printf("   - Set browser proxy to: 127.0.0.1:%s\n", *port)
		fmt.Printf("   - Navigate to: %s\n", *targetURL)
	}
	
	fmt.Printf("⏹️  Press Ctrl+C to stop\n\n")

	// Keep running
	select {}
}

func (p *ProxyCapture) startProxy() {
	server := &http.Server{
		Addr:         ":" + p.proxyPort,
		Handler:      http.HandlerFunc(p.handleRequest),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	log.Fatal(server.ListenAndServe())
}

func (p *ProxyCapture) handleRequest(w http.ResponseWriter, r *http.Request) {
	// Log all requests for debugging
	fmt.Printf("📥 Request: %s %s %s\n", r.Method, r.Host, r.URL.Path)
	
	// Always log to file for visibility
	p.logToFile(fmt.Sprintf("REQUEST: %s %s %s", r.Method, r.Host, r.URL.Path))
	
	// Handle CONNECT method for HTTPS
	if r.Method == http.MethodConnect {
		p.handleHTTPS(w, r)
		return
	}

	// Handle HTTP requests
	p.handleHTTP(w, r)
}

// Check if the request is for the target domain
func (p *ProxyCapture) isTargetDomain(host string) bool {
	if p.captureAll {
		return true
	}

	// Remove port if present
	if strings.Contains(host, ":") {
		host = strings.Split(host, ":")[0]
	}
	
	// Clean target host - remove www and protocol
	targetHost := p.targetURL.Hostname()
	if targetHost == "" {
		// Fallback parsing if hostname() failed
		targetStr := strings.TrimPrefix(p.targetURL.String(), "https://")
		targetStr = strings.TrimPrefix(targetStr, "http://")
		targetHost = strings.Split(targetStr, "/")[0]
		if strings.Contains(targetHost, ":") {
			targetHost = strings.Split(targetHost, ":")[0]
		}
	}
	
	// Remove www. from both for comparison
	cleanHost := strings.TrimPrefix(host, "www.")
	cleanTarget := strings.TrimPrefix(targetHost, "www.")
	
	// Debug output
	fmt.Printf("Comparing: '%s' vs '%s' (clean: '%s' vs '%s')\n", host, targetHost, cleanHost, cleanTarget)
	
	// Check various matching scenarios
	matches := []bool{
		host == targetHost,                           // Exact match
		cleanHost == cleanTarget,                     // Match without www
		strings.HasSuffix(host, "."+targetHost),      // Subdomain of target
		strings.HasSuffix(targetHost, "."+host),      // Target is subdomain
		strings.HasSuffix(cleanHost, "."+cleanTarget), // Subdomain without www
		strings.HasSuffix(cleanTarget, "."+cleanHost), // Reverse subdomain without www
	}
	
	for i, match := range matches {
		if match {
			fmt.Printf("Match found (case %d) for %s\n", i+1, host)
			return true
		}
	}
	
	fmt.Printf("No match for %s\n", host)
	return false
}

func (p *ProxyCapture) handleHTTPS(w http.ResponseWriter, r *http.Request) {
	// Extract host and port
	host := r.Host
	connectHost := host
	if !strings.Contains(host, ":") {
		host += ":443"
	}

	// Check if we should capture this traffic
	shouldCapture := p.isTargetDomain(connectHost)
	
	if shouldCapture {
		fmt.Printf("🔍 HTTPS CONNECT to target: %s\n", connectHost)
		p.logToFile(fmt.Sprintf("🔍 HTTPS CONNECT to target: %s", connectHost))
	} else {
		p.logToFile(fmt.Sprintf("HTTPS CONNECT (not captured): %s", connectHost))
	}

	// Connect to target server
	targetConn, err := net.DialTimeout("tcp", host, 10*time.Second)
	if err != nil {
		fmt.Printf("❌ Cannot connect to %s: %v\n", host, err)
		p.logToFile(fmt.Sprintf("ERROR: Cannot connect to %s: %v", host, err))
		http.Error(w, "Cannot connect to target server", http.StatusInternalServerError)
		return
	}
	defer targetConn.Close()

	// Send 200 Connection Established
	w.WriteHeader(http.StatusOK)

	// Get the underlying connection
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, "Cannot hijack connection", http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	// Start tunneling with conditional traffic capture
	if shouldCapture {
		fmt.Printf("✅ Tunneling HTTPS traffic for: %s\n", connectHost)
		p.logToFile(fmt.Sprintf("✅ Tunneling HTTPS traffic for: %s", connectHost))
		
		// For HTTPS, we can try to capture the initial handshake and any readable data
		go p.copyAndCapture(targetConn, clientConn, "CLIENT->SERVER", connectHost, true)
		p.copyAndCapture(clientConn, targetConn, "SERVER->CLIENT", connectHost, true)
	} else {
		// Just tunnel without capture
		go io.Copy(targetConn, clientConn)
		io.Copy(clientConn, targetConn)
	}
}

func (p *ProxyCapture) handleHTTP(w http.ResponseWriter, r *http.Request) {
	// Check if this request is for the target domain
	shouldCapture := p.isTargetDomain(r.Host)
	
	if shouldCapture {
		// Capture request only for target domain
		p.captureHTTPRequest(r)
		fmt.Printf("🔍 HTTP request to target: %s %s\n", r.Method, r.Host)
		p.logToFile(fmt.Sprintf("🔍 HTTP request to target: %s %s %s", r.Method, r.Host, r.URL.Path))
	} else {
		p.logToFile(fmt.Sprintf("HTTP request (not captured): %s %s %s", r.Method, r.Host, r.URL.Path))
	}

	// Create a new request to the target
	targetURL := *r.URL
	if targetURL.Scheme == "" {
		if r.TLS != nil {
			targetURL.Scheme = "https"
		} else {
			targetURL.Scheme = "http"
		}
	}
	if targetURL.Host == "" {
		targetURL.Host = r.Host
	}

	// Create HTTP client with custom transport
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
		Timeout: 30 * time.Second,
	}

	// Create new request
	proxyReq, err := http.NewRequest(r.Method, targetURL.String(), r.Body)
	if err != nil {
		fmt.Printf("❌ Error creating proxy request: %v\n", err)
		p.logToFile(fmt.Sprintf("ERROR: Creating proxy request: %v", err))
		http.Error(w, "Error creating proxy request", http.StatusInternalServerError)
		return
	}

	// Copy headers
	for key, values := range r.Header {
		for _, value := range values {
			proxyReq.Header.Add(key, value)
		}
	}

	// Send request
	resp, err := client.Do(proxyReq)
	if err != nil {
		fmt.Printf("❌ Error sending proxy request: %v\n", err)
		p.logToFile(fmt.Sprintf("ERROR: Sending proxy request: %v", err))
		http.Error(w, "Error sending proxy request", http.StatusInternalServerError)
		return
	}
	defer resp.Body.Close()

	if shouldCapture {
		// Capture response only for target domain
		p.captureHTTPResponse(resp, r.Host)
		fmt.Printf("🔍 HTTP response from target: %s %d\n", r.Host, resp.StatusCode)
		p.logToFile(fmt.Sprintf("🔍 HTTP response from target: %s %d", r.Host, resp.StatusCode))
	}

	// Copy response headers
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}

	// Copy status code
	w.WriteHeader(resp.StatusCode)

	// Copy response body
	io.Copy(w, resp.Body)
}

func (p *ProxyCapture) copyAndCapture(dst io.Writer, src io.Reader, direction, host string, shouldCapture bool) {
	buffer := make([]byte, 32768) // Increased buffer size
	
	// For HTTPS connections, try to detect if this looks like HTTP data
	reader := bufio.NewReader(src)
	
	for {
		// Set read timeout
		if conn, ok := src.(net.Conn); ok {
			conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		}
		
		n, err := reader.Read(buffer)
		if err != nil {
			if err != io.EOF && !strings.Contains(err.Error(), "use of closed network connection") {
				fmt.Printf("⚠️ Error reading %s: %v\n", direction, err)
				if shouldCapture {
					p.logToFile(fmt.Sprintf("ERROR reading %s: %v", direction, err))
				}
			}
			break
		}

		// Write to destination
		if _, writeErr := dst.Write(buffer[:n]); writeErr != nil {
			fmt.Printf("⚠️ Error writing %s: %v\n", direction, writeErr)
			if shouldCapture {
				p.logToFile(fmt.Sprintf("ERROR writing %s: %v", direction, writeErr))
			}
			break
		}

		// Capture data if needed and if it looks like HTTP
		if shouldCapture {
			p.captureRawData(buffer[:n], direction, host)
		}
		
		// Update src to read from buffer reader for next iteration
		src = reader
	}
}

func (p *ProxyCapture) captureHTTPRequest(r *http.Request) {
	timestamp := time.Now().Format("2006-01-02 15:04:05.000")
	
	p.outputFile.WriteString(fmt.Sprintf("\n" + strings.Repeat("=", 80) + "\n"))
	p.outputFile.WriteString(fmt.Sprintf("HTTP REQUEST [%s]\n", timestamp))
	p.outputFile.WriteString(fmt.Sprintf("Target: %s\n", r.Host))
	p.outputFile.WriteString(strings.Repeat("=", 80) + "\n")

	// Complete request dump for maximum detail
	dump, err := httputil.DumpRequest(r, true)
	if err == nil {
		p.outputFile.WriteString(string(dump))
	} else {
		// Fallback to manual construction
		// Request line with proper protocol detection
		protocol := r.Proto
		if protocol == "" {
			protocol = "HTTP/1.1"
		}
		
		p.outputFile.WriteString(fmt.Sprintf("%s %s %s\n", r.Method, r.URL.RequestURI(), protocol))
		
		// All headers in the exact format browsers send
		headerOrder := []string{
			"Host", "Cookie", "Sec-Ch-Ua-Platform", "Accept-Language", 
			"Sec-Ch-Ua", "User-Agent", "Sec-Ch-Ua-Mobile", "Accept",
			"Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", 
			"Referer", "Accept-Encoding", "Priority", "Authorization",
			"Content-Type", "Content-Length", "Origin", "Connection",
		}
		
		// Print headers in order (common ones first)
		printed := make(map[string]bool)
		for _, headerName := range headerOrder {
			if values, exists := r.Header[headerName]; exists {
				for _, value := range values {
					p.outputFile.WriteString(fmt.Sprintf("%s: %s\n", headerName, value))
				}
				printed[headerName] = true
			}
		}
		
		// Print remaining headers
		for key, values := range r.Header {
			if !printed[key] {
				for _, value := range values {
					p.outputFile.WriteString(fmt.Sprintf("%s: %s\n", key, value))
				}
			}
		}
		
		// Body if present
		if r.Body != nil && r.ContentLength > 0 {
			bodyBytes, bodyErr := io.ReadAll(r.Body)
			if bodyErr == nil {
				p.outputFile.WriteString("\n")
				p.outputFile.WriteString(string(bodyBytes))
				// Restore body for forwarding
				r.Body = io.NopCloser(strings.NewReader(string(bodyBytes)))
			}
		}
	}

	p.outputFile.WriteString("\n" + strings.Repeat("=", 80) + "\n")
	p.outputFile.Sync()
}

func (p *ProxyCapture) captureHTTPResponse(resp *http.Response, host string) {
	timestamp := time.Now().Format("2006-01-02 15:04:05.000")
	
	p.outputFile.WriteString(fmt.Sprintf("\nHTTP RESPONSE [%s]\n", timestamp))
	p.outputFile.WriteString(fmt.Sprintf("Host: %s\n", host))
	p.outputFile.WriteString(strings.Repeat("-", 80) + "\n")

	// Try to get complete response dump first
	dump, err := httputil.DumpResponse(resp, true)
	if err == nil {
		p.outputFile.WriteString(string(dump))
	} else {
		// Fallback to manual construction
		// Status line
		p.outputFile.WriteString(fmt.Sprintf("%s %s\n", resp.Proto, resp.Status))

		// Response headers in typical order
		headerOrder := []string{
			"Date", "Content-Type", "Content-Length", "Connection", 
			"Server", "Cache-Control", "Expires", "Last-Modified",
			"ETag", "Set-Cookie", "Location", "Content-Encoding",
			"Transfer-Encoding", "Vary", "X-Frame-Options", 
			"X-Content-Type-Options", "Strict-Transport-Security",
		}
		
		printed := make(map[string]bool)
		for _, headerName := range headerOrder {
			if values, exists := resp.Header[headerName]; exists {
				for _, value := range values {
					p.outputFile.WriteString(fmt.Sprintf("%s: %s\n", headerName, value))
				}
				printed[headerName] = true
			}
		}
		
		// Print remaining headers
		for key, values := range resp.Header {
			if !printed[key] {
				for _, value := range values {
					p.outputFile.WriteString(fmt.Sprintf("%s: %s\n", key, value))
				}
			}
		}

		// Body handling
		if resp.Body != nil {
			bodyBytes, bodyErr := io.ReadAll(resp.Body)
			if bodyErr == nil {
				bodySize := len(bodyBytes)
				
				// Show body based on content type and size
				contentType := resp.Header.Get("Content-Type")
				
				p.outputFile.WriteString("\n")
				
				if strings.Contains(contentType, "text/") || 
				   strings.Contains(contentType, "application/json") || 
				   strings.Contains(contentType, "application/xml") ||
				   strings.Contains(contentType, "application/javascript") {
					// Text content - show it
					if bodySize > 10000 {
						p.outputFile.WriteString(fmt.Sprintf("[BODY: %d bytes - showing first 10000]\n", bodySize))
						p.outputFile.WriteString(string(bodyBytes[:10000]))
						p.outputFile.WriteString("\n...[truncated]\n")
					} else {
						p.outputFile.WriteString(string(bodyBytes))
					}
				} else {
					// Binary content - just show info
					p.outputFile.WriteString(fmt.Sprintf("[BINARY BODY: %d bytes, Content-Type: %s]\n", bodySize, contentType))
				}
				
				// Restore body for forwarding
				resp.Body = io.NopCloser(strings.NewReader(string(bodyBytes)))
			}
		}
	}

	p.outputFile.WriteString("\n" + strings.Repeat("=", 80) + "\n")
	p.outputFile.Sync()
}

func (p *ProxyCapture) captureRawData(data []byte, direction, host string) {
	timestamp := time.Now().Format("15:04:05.000")
	dataStr := string(data)
	
	// Check if this looks like HTTP traffic
	isHTTPLike := strings.Contains(dataStr, "HTTP/") || 
				 strings.Contains(dataStr, "GET ") || 
				 strings.Contains(dataStr, "POST ") || 
				 strings.Contains(dataStr, "PUT ") || 
				 strings.Contains(dataStr, "DELETE ") || 
				 strings.Contains(dataStr, "Content-") ||
				 strings.Contains(dataStr, "Host:") || 
				 strings.Contains(dataStr, "User-Agent:") ||
				 strings.Contains(dataStr, "Accept:") ||
				 strings.Contains(dataStr, "Cookie:") ||
				 strings.Contains(dataStr, "Set-Cookie:")
	
	// Always log some info, but only show full data for HTTP-like content
	if isHTTPLike {
		p.outputFile.WriteString(fmt.Sprintf("\n🔄 RAW %s [%s] %s (%d bytes)\n", direction, timestamp, host, len(data)))
		p.outputFile.WriteString(strings.Repeat("-", 60) + "\n")
		
		// Show printable characters for readability
		printableData := make([]rune, 0, len(dataStr))
		for _, r := range dataStr {
			if r >= 32 && r <= 126 || r == '\n' || r == '\r' || r == '\t' {
				printableData = append(printableData, r)
			} else {
				printableData = append(printableData, '.')
			}
		}
		
		// Limit output size
		outputStr := string(printableData)
		if len(outputStr) > 2000 {
			outputStr = outputStr[:2000] + "\n...[truncated]"
		}
		
		p.outputFile.WriteString(outputStr)
		p.outputFile.WriteString("\n" + strings.Repeat("-", 60) + "\n")
	} else {
		// Just log that we saw encrypted/binary data
		p.outputFile.WriteString(fmt.Sprintf("🔒 ENCRYPTED/BINARY %s [%s] %s (%d bytes)\n", direction, timestamp, host, len(data)))
	}
	
	p.outputFile.Sync()
}

func (p *ProxyCapture) logToFile(message string) {
	timestamp := time.Now().Format("2006-01-02 15:04:05.000")
	logLine := fmt.Sprintf("[%s] %s\n", timestamp, message)
	p.outputFile.WriteString(logLine)
	p.outputFile.Sync()
}

func (p *ProxyCapture) configureSystemProxy() {
	switch runtime.GOOS {
	case "windows":
		// Windows registry modification
		exec.Command("reg", "add", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", 
			"/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f").Run()
		exec.Command("reg", "add", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", 
			"/v", "ProxyServer", "/t", "REG_SZ", "/d", fmt.Sprintf("127.0.0.1:%s", p.proxyPort), "/f").Run()
	case "darwin":
		// macOS networksetup
		exec.Command("networksetup", "-setwebproxy", "Wi-Fi", "127.0.0.1", p.proxyPort).Run()
		exec.Command("networksetup", "-setsecurewebproxy", "Wi-Fi", "127.0.0.1", p.proxyPort).Run()
	case "linux":
		// Linux environment variables
		os.Setenv("http_proxy", fmt.Sprintf("http://127.0.0.1:%s ", p.proxyPort))
		os.Setenv("https_proxy", fmt.Sprintf("http://127.0.0.1:%s ", p.proxyPort))
		fmt.Printf("💡 For Linux, manually set proxy in browser or export:\n")
		fmt.Printf("   export http_proxy=http://127.0.0.1:%s \n", p.proxyPort)
		fmt.Printf("   export https_proxy=http://127.0.0.1:%s \n", p.proxyPort)
	}
}

func (p *ProxyCapture) resetSystemProxy() {
	switch runtime.GOOS {
	case "windows":
		exec.Command("reg", "add", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", 
			"/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f").Run()
	case "darwin":
		exec.Command("networksetup", "-setwebproxystate", "Wi-Fi", "off").Run()
		exec.Command("networksetup", "-setsecurewebproxystate", "Wi-Fi", "off").Run()
	case "linux":
		os.Unsetenv("http_proxy")
		os.Unsetenv("https_proxy")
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
	default: // linux
		cmd = "xdg-open"
		args = []string{targetURL}
	}

	exec.Command(cmd, args...).Start()
}

func (p *ProxyCapture) launchFirefoxWithProxy(targetURL string) {
	// Create a temporary Firefox profile with proxy settings
	profileDir := "/tmp/firefox-proxy-profile"
	
	// Create profile directory
	os.MkdirAll(profileDir, 0755)
	
	// Create user.js with proxy configuration
	userJsContent := fmt.Sprintf(`// Proxy configuration for MITM capture
user_pref("network.proxy.type", 1);
user_pref("network.proxy.http", "127.0.0.1");
user_pref("network.proxy.http_port", %s);
user_pref("network.proxy.ssl", "127.0.0.1");
user_pref("network.proxy.ssl_port", %s);
user_pref("network.proxy.share_proxy_settings", true);
user_pref("network.proxy.no_proxies_on", "");
user_pref("security.tls.insecure_fallback_hosts", "");
user_pref("security.tls.unrestricted_rc4_fallback", false);
user_pref("network.stricttransportsecurity.preloadlist", false);
user_pref("security.mixed_content.block_active_content", false);
user_pref("security.mixed_content.block_display_content", false);
user_pref("network.http.spdy.enabled", false);
user_pref("network.http.spdy.enabled.v3-1", false);
user_pref("network.http.http2.enabled", false);
`, p.proxyPort, p.proxyPort)

	userJsPath := profileDir + "/user.js"
	err := os.WriteFile(userJsPath, []byte(userJsContent), 0644)
	if err != nil {
		fmt.Printf("⚠️  Could not create Firefox profile: %v\n", err)
	}

	// Launch Firefox with custom profile
	cmd := exec.Command("firefox", 
		"-profile", profileDir,
		"-new-instance",
		"-no-remote",
		targetURL)
	
	fmt.Printf("🔧 Launching Firefox with proxy profile...\n")
	fmt.Printf("🌐 Profile: %s\n", profileDir)
	fmt.Printf("🎯 URL: %s\n", targetURL)
	
	err = cmd.Start()
	if err != nil {
		fmt.Printf("⚠️  Could not launch Firefox: %v\n", err)
		fmt.Printf("💡 Manual setup:\n")
		fmt.Printf("   1. Open Firefox\n")
		fmt.Printf("   2. Go to Settings > Network Settings\n")
		fmt.Printf("   3. Configure proxy: 127.0.0.1:%s\n", p.proxyPort)
		fmt.Printf("   4. Navigate to: %s\n", targetURL)
	} else {
		fmt.Printf("✅ Firefox launched with proxy configuration!\n")
		fmt.Printf("💡 The browser should now route traffic through the proxy\n")
		
		// Clean up profile after some time
		go func() {
			time.Sleep(300 * time.Second) // 5 minutes
			os.RemoveAll(profileDir)
		}()
	}
}
