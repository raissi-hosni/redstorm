package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Config holds configuration for the ZAP scanner
type Config struct {
	ZAPHost         string
	ZAPPort         int
	ZAPBinary       string
	MaxTimeout      time.Duration
	PollInterval    time.Duration
	MaxRetries      int
	ReportsDir      string
	DisableAPIKey   bool
	Verbose         bool
}

// DefaultConfig returns a default configuration
func DefaultConfig() *Config {
	return &Config{
		ZAPHost:         "localhost",
		ZAPPort:         8090,
		ZAPBinary:       "zap.sh",
		MaxTimeout:      30 * time.Minute,
		PollInterval:    2 * time.Second,
		MaxRetries:      3,
		ReportsDir:      "./reports",
		DisableAPIKey:   true,
		Verbose:         false,
	}
}

// ZAPScanner manages ZAP scanning operations
type ZAPScanner struct {
	config  *Config
	baseURL string
	cmd     *exec.Cmd
	client  *http.Client
}

// NewZAPScanner creates a new ZAP scanner instance
func NewZAPScanner(config *Config) *ZAPScanner {
	return &ZAPScanner{
		config:  config,
		baseURL: fmt.Sprintf("http://%s:%d", config.ZAPHost, config.ZAPPort),
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// ZAPResponse represents a generic ZAP API response
type ZAPResponse struct {
	Result string `json:"Result,omitempty"`
	Status string `json:"status,omitempty"`
	Scan   string `json:"scan,omitempty"`
}

// SpiderStatus represents spider status response
type SpiderStatus struct {
	Status string `json:"status"`
}

// ScanStatus represents active scan status response
type ScanStatus struct {
	Status string `json:"status"`
}

func main() {
	if len(os.Args) < 2 {
		log.Fatalf("Usage: %s <https://target.com> [options]", os.Args[0])
	}

	target := strings.TrimSpace(os.Args[1])
	if !isValidURL(target) {
		log.Fatalf("Invalid URL: %s", target)
	}

	config := DefaultConfig()
	
	// Parse additional command line options
	for i := 2; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "-v", "--verbose":
			config.Verbose = true
		case "-p", "--port":
			if i+1 < len(os.Args) {
				if port, err := strconv.Atoi(os.Args[i+1]); err == nil {
					config.ZAPPort = port
					i++
				}
			}
		case "-t", "--timeout":
			if i+1 < len(os.Args) {
				if timeout, err := time.ParseDuration(os.Args[i+1]); err == nil {
					config.MaxTimeout = timeout
					i++
				}
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), config.MaxTimeout)
	defer cancel()

	// Setup graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		log.Println("\n🛑 Received interrupt signal, shutting down...")
		cancel()
	}()

	scanner := NewZAPScanner(config)
	
	if err := scanner.Run(ctx, target); err != nil {
		log.Fatalf("Scanner failed: %v", err)
	}
}

// Run executes the complete ZAP scanning process
func (z *ZAPScanner) Run(ctx context.Context, target string) error {
	z.logVerbose("Starting ZAP scan for target: %s", target)
	
	// Create reports directory
	if err := os.MkdirAll(z.config.ReportsDir, 0755); err != nil {
		return fmt.Errorf("failed to create reports directory: %w", err)
	}

	// Generate report filename
	reportFile := filepath.Join(z.config.ReportsDir,
		fmt.Sprintf("zap_report_%s_%s.html",
			sanitizeURL(target),
			time.Now().Format("2006-01-02_15-04-05")))

	// Start ZAP daemon
	if err := z.startZAP(ctx); err != nil {
		return fmt.Errorf("failed to start ZAP: %w", err)
	}
	defer z.stopZAP()

	// Wait for ZAP to be ready
	if err := z.waitForZAP(ctx); err != nil {
		return fmt.Errorf("ZAP failed to start: %w", err)
	}

	// Import target
	if err := z.importTarget(ctx, target); err != nil {
		return fmt.Errorf("failed to import target: %w", err)
	}

	// Run spider
	if err := z.runSpider(ctx, target); err != nil {
		return fmt.Errorf("spider failed: %w", err)
	}

	// Run active scan
	if err := z.runActiveScan(ctx, target); err != nil {
		return fmt.Errorf("active scan failed: %w", err)
	}

	// Allow time for alerts to populate
	z.logVerbose("Waiting for alerts to populate...")
	select {
	case <-time.After(5 * time.Second):
	case <-ctx.Done():
		return ctx.Err()
	}

	// Generate and download report
	if err := z.downloadReport(ctx, reportFile); err != nil {
		return fmt.Errorf("failed to download report: %w", err)
	}

	fmt.Printf("✅ ZAP HTML report saved to %s\n", reportFile)
	return nil
}

// startZAP launches the ZAP daemon
func (z *ZAPScanner) startZAP(ctx context.Context) error {
	z.logVerbose("Starting ZAP daemon on %s:%d", z.config.ZAPHost, z.config.ZAPPort)
	
	args := []string{
		"-daemon",
		"-host", z.config.ZAPHost,
		"-port", strconv.Itoa(z.config.ZAPPort),
	}
	
	if z.config.DisableAPIKey {
		args = append(args, "-config", "api.disablekey=true")
	}

	z.cmd = exec.CommandContext(ctx, z.config.ZAPBinary, args...)
	
	if z.config.Verbose {
		z.cmd.Stdout = os.Stdout
		z.cmd.Stderr = os.Stderr
	}

	return z.cmd.Start()
}

// stopZAP terminates the ZAP process
func (z *ZAPScanner) stopZAP() {
	if z.cmd != nil && z.cmd.Process != nil {
		z.logVerbose("Stopping ZAP daemon...")
		_ = z.cmd.Process.Kill()
		_ = z.cmd.Wait()
	}
}

// waitForZAP waits for ZAP to become available with exponential backoff
func (z *ZAPScanner) waitForZAP(ctx context.Context) error {
	z.logVerbose("Waiting for ZAP API to become ready...")
	
	backoff := time.Second
	maxBackoff := 30 * time.Second
	
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		resp, err := z.client.Get(z.baseURL + "/JSON/core/view/version")
		if err == nil && resp.StatusCode == 200 {
			resp.Body.Close()
			log.Println("✅ ZAP API ready")
			return nil
		}
		if resp != nil {
			resp.Body.Close()
		}

		z.logVerbose("ZAP not ready, waiting %v...", backoff)
		
		select {
		case <-time.After(backoff):
			if backoff < maxBackoff {
				backoff *= 2
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// importTarget imports the target URL into ZAP
func (z *ZAPScanner) importTarget(ctx context.Context, target string) error {
	z.logVerbose("Importing target: %s", target)
	
	return z.retryOperation(ctx, func() error {
		resp, err := z.client.PostForm(z.baseURL+"/JSON/core/action/accessUrl", url.Values{
			"url":             {target},
			"followRedirects": {"true"},
		})
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		
		if resp.StatusCode != 200 {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return nil
	})
}

// runSpider executes the spider scan
func (z *ZAPScanner) runSpider(ctx context.Context, target string) error {
	z.logVerbose("Starting spider scan...")
	
	// Start spider
	err := z.retryOperation(ctx, func() error {
		resp, err := z.client.PostForm(z.baseURL+"/JSON/spider/action/scan", url.Values{
			"url": {target},
		})
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to start spider: %w", err)
	}

	// Wait for spider completion
	return z.waitForSpider(ctx)
}

// waitForSpider waits for spider completion with progress updates
func (z *ZAPScanner) waitForSpider(ctx context.Context) error {
	ticker := time.NewTicker(z.config.PollInterval)
	defer ticker.Stop()
	
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			status, err := z.getSpiderStatus(ctx)
			if err != nil {
				z.logVerbose("Error checking spider status: %v", err)
				continue
			}
			
			if status.Status == "0" {
				log.Println("✅ Spider scan completed")
				return nil
			}
			
			z.logVerbose("Spider in progress (status: %s)...", status.Status)
		}
	}
}

// getSpiderStatus retrieves current spider status
func (z *ZAPScanner) getSpiderStatus(ctx context.Context) (*SpiderStatus, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", z.baseURL+"/JSON/spider/view/status", nil)
	if err != nil {
		return nil, err
	}
	
	resp, err := z.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	
	var status SpiderStatus
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		return nil, err
	}
	
	return &status, nil
}

// runActiveScan executes the active security scan
func (z *ZAPScanner) runActiveScan(ctx context.Context, target string) error {
	z.logVerbose("Starting active scan...")
	
	// Start active scan
	scanID, err := z.startActiveScan(ctx, target)
	if err != nil {
		return fmt.Errorf("failed to start active scan: %w", err)
	}
	
	z.logVerbose("Active scan started with ID: %d", scanID)
	
	// Wait for completion
	return z.waitForActiveScan(ctx, scanID)
}

// startActiveScan starts an active scan and returns the scan ID
func (z *ZAPScanner) startActiveScan(ctx context.Context, target string) (int, error) {
	var scanID int
	
	err := z.retryOperation(ctx, func() error {
		resp, err := z.client.PostForm(z.baseURL+"/JSON/ascan/action/scan", url.Values{
			"url": {target},
		})
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		
		var result ZAPResponse
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			return err
		}
		
		scanID, err = strconv.Atoi(result.Scan)
		return err
	})
	
	return scanID, err
}

// waitForActiveScan waits for active scan completion
func (z *ZAPScanner) waitForActiveScan(ctx context.Context, scanID int) error {
	ticker := time.NewTicker(z.config.PollInterval * 2) // Active scans take longer
	defer ticker.Stop()
	
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			status, err := z.getActiveScanStatus(ctx, scanID)
			if err != nil {
				z.logVerbose("Error checking active scan status: %v", err)
				continue
			}
			
			if status.Status == "0" {
				log.Println("✅ Active scan completed")
				return nil
			}
			
			z.logVerbose("Active scan in progress (status: %s)...", status.Status)
		}
	}
}

// getActiveScanStatus retrieves active scan status
func (z *ZAPScanner) getActiveScanStatus(ctx context.Context, scanID int) (*ScanStatus, error) {
	url := fmt.Sprintf("%s/JSON/ascan/view/status?scanId=%d", z.baseURL, scanID)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	
	resp, err := z.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	
	var status ScanStatus
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		return nil, err
	}
	
	return &status, nil
}

// downloadReport downloads the HTML report
func (z *ZAPScanner) downloadReport(ctx context.Context, filePath string) error {
	z.logVerbose("Downloading HTML report...")
	
	reportURL := z.baseURL + "/HTML/core/other/htmlreport"
	req, err := http.NewRequestWithContext(ctx, "GET", reportURL, nil)
	if err != nil {
		return err
	}
	
	resp, err := z.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	
	if resp.StatusCode != 200 {
		return fmt.Errorf("failed to download report: HTTP %d", resp.StatusCode)
	}
	
	file, err := os.Create(filePath)
	if err != nil {
		return err
	}
	defer file.Close()
	
	_, err = io.Copy(file, resp.Body)
	return err
}

// retryOperation executes an operation with retry logic
func (z *ZAPScanner) retryOperation(ctx context.Context, operation func() error) error {
	var lastErr error
	
	for attempt := 0; attempt < z.config.MaxRetries; attempt++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		
		if err := operation(); err != nil {
			lastErr = err
			z.logVerbose("Operation failed (attempt %d/%d): %v", attempt+1, z.config.MaxRetries, err)
			
			if attempt < z.config.MaxRetries-1 {
				backoff := time.Duration(attempt+1) * time.Second
				select {
				case <-time.After(backoff):
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			continue
		}
		return nil
	}
	
	return fmt.Errorf("operation failed after %d attempts: %w", z.config.MaxRetries, lastErr)
}

// logVerbose logs messages only if verbose mode is enabled
func (z *ZAPScanner) logVerbose(format string, args ...interface{}) {
	if z.config.Verbose {
		log.Printf("🔍 "+format, args...)
	}
}

// Utility functions

// isValidURL performs basic URL validation
func isValidURL(target string) bool {
	return strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://")
}

// sanitizeURL removes protocol and sanitizes URL for filename
func sanitizeURL(target string) string {
	// Remove protocol
	target = strings.TrimPrefix(target, "https://")
	target = strings.TrimPrefix(target, "http://")
	
	// Replace invalid filename characters
	invalid := []string{"/", "\\", ":", "*", "?", "\"", "<", ">", "|", " "}
	for _, char := range invalid {
		target = strings.ReplaceAll(target, char, "_")
	}
	
	// Limit length
	if len(target) > 50 {
		target = target[:50]
	}
	
	return target
}