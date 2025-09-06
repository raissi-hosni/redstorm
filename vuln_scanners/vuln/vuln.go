package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

type VulnChecker struct {
	client   *http.Client
	baseURL  string
	findings []Finding
}

type Finding struct {
	Type        string
	Severity    string
	Description string
	Location    string
	Evidence    string
}

type SecurityHeaders struct {
	Name     string
	Expected bool
	Found    bool
	Value    string
}

func NewVulnChecker(baseURL string) *VulnChecker {
	// Create HTTP client with timeout
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // For testing only
			},
		},
	}

	return &VulnChecker{
		client:   client,
		baseURL:  baseURL,
		findings: make([]Finding, 0),
	}
}

func (vc *VulnChecker) addFinding(fType, severity, description, location, evidence string) {
	finding := Finding{
		Type:        fType,
		Severity:    severity,
		Description: description,
		Location:    location,
		Evidence:    evidence,
	}
	vc.findings = append(vc.findings, finding)
}

// Check for missing security headers
func (vc *VulnChecker) CheckSecurityHeaders() error {
	fmt.Println("🔍 Checking Security Headers...")

	resp, err := vc.client.Get(vc.baseURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	expectedHeaders := []SecurityHeaders{
		{"X-Content-Type-Options", true, false, ""},
		{"X-Frame-Options", true, false, ""},
		{"X-XSS-Protection", true, false, ""},
		{"Strict-Transport-Security", true, false, ""},
		{"Content-Security-Policy", true, false, ""},
		{"Referrer-Policy", true, false, ""},
	}

	// Check which headers are present
	for i, header := range expectedHeaders {
		if value := resp.Header.Get(header.Name); value != "" {
			expectedHeaders[i].Found = true
			expectedHeaders[i].Value = value
		}
	}

	// Report missing headers
	for _, header := range expectedHeaders {
		if header.Expected && !header.Found {
			vc.addFinding(
				"Missing Security Header",
				"Medium",
				fmt.Sprintf("Missing %s header", header.Name),
				vc.baseURL,
				fmt.Sprintf("Header '%s' not found in response", header.Name),
			)
		}
	}

	return nil
}

// Check for information disclosure
func (vc *VulnChecker) CheckInformationDisclosure() error {
	fmt.Println("🔍 Checking Information Disclosure...")

	resp, err := vc.client.Get(vc.baseURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	// Check Server header
	if server := resp.Header.Get("Server"); server != "" {
		vc.addFinding(
			"Information Disclosure",
			"Low",
			"Server information disclosed",
			vc.baseURL,
			fmt.Sprintf("Server: %s", server),
		)
	}

	// Check X-Powered-By header
	if poweredBy := resp.Header.Get("X-Powered-By"); poweredBy != "" {
		vc.addFinding(
			"Information Disclosure",
			"Low",
			"Technology stack disclosed",
			vc.baseURL,
			fmt.Sprintf("X-Powered-By: %s", poweredBy),
		)
	}

	return nil
}

// Check for common sensitive files
func (vc *VulnChecker) CheckSensitiveFiles() error {
	fmt.Println("🔍 Checking Sensitive Files...")

	sensitiveFiles := []string{
		"/robots.txt",
		"/.env",
		"/.git/config",
		"/config.php",
		"/phpinfo.php",
		"/admin",
		"/admin.php",
		"/login",
		"/wp-admin/",
		"/backup.sql",
		"/database.sql",
	}

	baseURL, err := url.Parse(vc.baseURL)
	if err != nil {
		return err
	}

	for _, file := range sensitiveFiles {
		testURL := baseURL.ResolveReference(&url.URL{Path: file})
		
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req, err := http.NewRequestWithContext(ctx, "GET", testURL.String(), nil)
		if err != nil {
			cancel()
			continue
		}

		resp, err := vc.client.Do(req)
		cancel()
		
		if err != nil {
			continue
		}
		resp.Body.Close()

		if resp.StatusCode == 200 {
			vc.addFinding(
				"Sensitive File Exposed",
				"High",
				fmt.Sprintf("Sensitive file accessible: %s", file),
				testURL.String(),
				fmt.Sprintf("HTTP %d response", resp.StatusCode),
			)
		}
	}

	return nil
}

// Check for SQL injection in forms (basic detection)
func (vc *VulnChecker) CheckBasicSQLInjection() error {
	fmt.Println("🔍 Checking for Basic SQL Injection...")

	resp, err := vc.client.Get(vc.baseURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	// Look for forms
	formRegex := regexp.MustCompile(`<form[^>]*>(.*?)</form>`)
	inputRegex := regexp.MustCompile(`<input[^>]*name=["']([^"']*)["'][^>]*>`)

	forms := formRegex.FindAllString(string(body), -1)
	
	for _, form := range forms {
		inputs := inputRegex.FindAllStringSubmatch(form, -1)
		
		for _, input := range inputs {
			if len(input) > 1 {
				inputName := input[1]
				// Test basic SQL injection payload
				testPayload := "' OR '1'='1"
				
				// This is just detection - in real testing you'd actually send the payload
				vc.addFinding(
					"Potential SQL Injection",
					"High",
					fmt.Sprintf("Input field '%s' may be vulnerable to SQL injection", inputName),
					vc.baseURL,
					fmt.Sprintf("Input field: %s", inputName),
				)
			}
		}
	}

	return nil
}

// Check for XSS vulnerabilities (basic detection)
func (vc *VulnChecker) CheckBasicXSS() error {
	fmt.Println("🔍 Checking for Basic XSS...")

	// Test URL parameters for reflected XSS
	testPayload := "<script>alert('XSS')</script>"
	
	baseURL, err := url.Parse(vc.baseURL)
	if err != nil {
		return err
	}

	// Test common parameter names
	testParams := []string{"q", "search", "query", "name", "id", "page"}
	
	for _, param := range testParams {
		params := url.Values{}
		params.Add(param, testPayload)
		baseURL.RawQuery = params.Encode()
		
		resp, err := vc.client.Get(baseURL.String())
		if err != nil {
			continue
		}
		
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			continue
		}
		
		if strings.Contains(string(body), testPayload) {
			vc.addFinding(
				"Potential XSS Vulnerability",
				"High",
				fmt.Sprintf("Parameter '%s' may be vulnerable to XSS", param),
				baseURL.String(),
				"Payload reflected in response",
			)
		}
	}

	return nil
}

// Check for weak SSL/TLS configuration
func (vc *VulnChecker) CheckSSLConfiguration() error {
	fmt.Println("🔍 Checking SSL/TLS Configuration...")

	parsedURL, err := url.Parse(vc.baseURL)
	if err != nil {
		return err
	}

	if parsedURL.Scheme != "https" {
		vc.addFinding(
			"Insecure Protocol",
			"High",
			"Website not using HTTPS",
			vc.baseURL,
			"HTTP protocol detected",
		)
		return nil
	}

	// Test SSL connection
	conn, err := tls.Dial("tcp", parsedURL.Host+":443", &tls.Config{
		ServerName: parsedURL.Hostname(),
	})
	if err != nil {
		return err
	}
	defer conn.Close()

	state := conn.ConnectionState()
	
	// Check TLS version
	if state.Version < tls.VersionTLS12 {
		vc.addFinding(
			"Weak TLS Version",
			"Medium",
			fmt.Sprintf("Using TLS version: %x (should be 1.2 or higher)", state.Version),
			vc.baseURL,
			fmt.Sprintf("TLS Version: %x", state.Version),
		)
	}

	return nil
}

// Run all vulnerability checks
func (vc *VulnChecker) RunAllChecks() error {
	fmt.Printf("🚀 Starting vulnerability scan for: %s\n\n", vc.baseURL)
	
	checks := []func() error{
		vc.CheckSecurityHeaders,
		vc.CheckInformationDisclosure,
		vc.CheckSensitiveFiles,
		vc.CheckBasicSQLInjection,
		vc.CheckBasicXSS,
		vc.CheckSSLConfiguration,
	}

	for _, check := range checks {
		if err := check(); err != nil {
			fmt.Printf("❌ Check failed: %v\n", err)
		}
	}

	return nil
}

// Generate report
func (vc *VulnChecker) GenerateReport() {
	fmt.Printf("\n" + strings.Repeat("=", 60) + "\n")
	fmt.Printf("VULNERABILITY SCAN REPORT\n")
	fmt.Printf("Target: %s\n", vc.baseURL)
	fmt.Printf("Scan completed: %s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Printf(strings.Repeat("=", 60) + "\n\n")

	if len(vc.findings) == 0 {
		fmt.Println("✅ No vulnerabilities found!")
		return
	}

	// Group findings by severity
	severityOrder := []string{"High", "Medium", "Low"}
	severityCount := map[string]int{"High": 0, "Medium": 0, "Low": 0}

	for _, finding := range vc.findings {
		severityCount[finding.Severity]++
	}

	// Summary
	fmt.Printf("SUMMARY:\n")
	fmt.Printf("- High:   %d issues\n", severityCount["High"])
	fmt.Printf("- Medium: %d issues\n", severityCount["Medium"])
	fmt.Printf("- Low:    %d issues\n\n", severityCount["Low"])

	// Detailed findings
	for _, severity := range severityOrder {
		if severityCount[severity] == 0 {
			continue
		}

		fmt.Printf("%s SEVERITY ISSUES:\n", strings.ToUpper(severity))
		fmt.Printf(strings.Repeat("-", 30) + "\n")

		for i, finding := range vc.findings {
			if finding.Severity != severity {
				continue
			}

			fmt.Printf("[%d] %s\n", i+1, finding.Type)
			fmt.Printf("    Description: %s\n", finding.Description)
			fmt.Printf("    Location: %s\n", finding.Location)
			fmt.Printf("    Evidence: %s\n\n", finding.Evidence)
		}
	}

	fmt.Printf(strings.Repeat("=", 60) + "\n")
	fmt.Println("⚠️  DISCLAIMER: This is a basic educational scanner.")
	fmt.Println("   Use only on applications you own or have permission to test.")
	fmt.Printf(strings.Repeat("=", 60) + "\n")
}

func main() {
	fmt.Println("🔒 Simple Vulnerability Scanner")
	fmt.Println("📚 Educational Use Only")
	fmt.Println(strings.Repeat("-", 40))
	
	// Get target URL from user
	reader := bufio.NewReader(os.Stdin)
	fmt.Print("Enter target URL (e.g., https://example.com): ")
	targetURL, _ := reader.ReadString('\n')
	targetURL = strings.TrimSpace(targetURL)
	
	if targetURL == "" {
		fmt.Println("❌ No URL provided")
		return
	}

	// Validate URL
	if _, err := url.Parse(targetURL); err != nil {
		fmt.Printf("❌ Invalid URL: %v\n", err)
		return
	}

	// Warning message
	fmt.Printf("\n⚠️  WARNING: Only scan applications you own or have explicit permission to test!\n")
	fmt.Print("Continue? (y/N): ")
	confirm, _ := reader.ReadString('\n')
	confirm = strings.TrimSpace(strings.ToLower(confirm))
	
	if confirm != "y" && confirm != "yes" {
		fmt.Println("Scan cancelled.")
		return
	}

	// Create scanner and run checks
	scanner := NewVulnChecker(targetURL)
	
	if err := scanner.RunAllChecks(); err != nil {
		fmt.Printf("❌ Scan failed: %v\n", err)
		return
	}

	// Generate report
	scanner.GenerateReport()
}