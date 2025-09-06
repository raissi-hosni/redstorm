package main

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/fatih/color"
	"redstorm/core/utils"
	"redstorm/core/utils/db"

	"go.mongodb.org/mongo-driver/bson"
)

func main() {
	var (
		timeoutSecs  int
		domain       string
		wordlistFile string
		depth        int
	)

	flag.StringVar(&domain, "u", "", "Target domain (e.g., example.com)")
	flag.StringVar(&wordlistFile, "w", "../../../core/data/wordlists/common.txt", "Path to wordlist file")
	flag.IntVar(&timeoutSecs, "t", 30, "Timeout seconds (per-request)")
	flag.IntVar(&depth, "d", 3, "Crawling depth (default 3)")
	flag.Parse()

	if domain == "" {
		fmt.Println("Usage: ./GhostFind -u example.com [-w wordlist.txt] [-d depth]")
		return
	}

	// Load wordlist
	wordlist, err := utils.ReadWordlist(wordlistFile)
	if err != nil {
		color.Red("✗ Error loading wordlist: %v", err)
		return
	}

	// ------------------------
	// Start Tor
	// ------------------------
	ctx := context.Background()
	tm, err := utils.StartTorIfNotRunning(ctx, "", 60*time.Second)
	if err != nil {
		color.Red("✗ Tor failed to start: %v", err)
		return
	}

	// Wait until Tor is bootstrapped
	timeout := time.After(60 * time.Second)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	bootstrapped := false
	for !bootstrapped {
		select {
		case <-timeout:
			color.Red("✗ Timeout waiting for Tor bootstrap")
			return
		case <-ticker.C:
			if tm.IsBootstrapped() {
				bootstrapped = true
			}
		}
	}
	color.Green("✓ Tor is running and bootstrapped")

	// ------------------------
	// Connect to MongoDB
	// ------------------------
	db.Connect()
	filesColl := db.GetCollection("files_links")
	sensitiveColl := db.GetCollection("sensitive_files")

	// Clear existing documents
	_, err = filesColl.DeleteMany(context.Background(), bson.M{})
	if err != nil {
		color.Red("✗ Failed to clear collection: %v", err)
	} else {
		color.Yellow("• Cleared existing documents from 'files_links' collection")
	}

	// (optional) clear sensitive_files too if you want fresh results
	// _, _ = sensitiveColl.DeleteMany(context.Background(), bson.M{})

	// ------------------------
	// Configure StealthClient
	// ------------------------
	cfg := utils.StealthConfig{
		Socks5Addr:        tm.SocksAddr(),
		Timeout:           time.Duration(timeoutSecs) * time.Second,
		DialTimeout:       7 * time.Second,
		TLSHandshake:      7 * time.Second,
		RespHeaderTimeout: 12 * time.Second,
		IdleConnTimeout:   45 * time.Second,
		MaxConnsPerHost:   16,
		SkipTLSVerify:     false,
		EnableCookieJar:   true,
		MaxRetries:        2,
		BackoffMin:        200 * time.Millisecond,
		BackoffMax:        1 * time.Second,
		RotateUserAgents: []string{
			"Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
			"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
			"Mozilla/5.0 (X11; Linux x86_64)",
		},
		RetryOnHTTPStatus:   []int{429, 500, 502, 503},
		RetryOnNetworkError: true,
	}

	sc, err := utils.NewStealthClient(ctx, cfg)
	if err != nil {
		color.Red("✗ Failed to create stealth client: %v", err)
		return
	}
	defer sc.Close()
	httpClient := sc.Client()

	// ------------------------
	// Start scanning
	// ------------------------
	threads := utils.EstimateIdealThreads()
	color.Cyan("• Starting scan with %d workers | Depth %d | Timeout %ds", threads, depth, timeoutSecs)

	start := time.Now()
	found, err := GoBruteForce(domain, wordlist, httpClient)
	if err != nil {
		color.Red("✗ Error during brute force: %v", err)
		return
	}
	duration := time.Since(start).Round(time.Second)

	// Save results to MongoDB
	var wpIncludesURL string
	for _, r := range found {
		fileType := ""
		if r.IsPHP {
			fileType = "PHP"
		}

		doc := bson.M{
			"domain":    domain,
			"url":       r.File,
			"status":    r.Status,
			"length":    r.BodyLength,
			"type":      fileType,
			"timestamp": time.Now(),
		}
		_, err := filesColl.InsertOne(context.Background(), doc)
		if err != nil {
			color.Red("✗ Failed to insert document: %v", err)
		}

		if r.Status == 200 && strings.Contains(r.File, "wp-includes") {
			// seed deep extraction with the first wp-includes URL we find
			wpIncludesURL = r.File
		}
	}

	color.Green("\n✓ Scan completed in %s", duration)
	color.Green("✓ Found %d resources (saved to MongoDB 'files_links' collection)", len(found))

	// ------------------------
	// Deep extraction if wp-includes detected
	// ------------------------
	if wpIncludesURL != "" {
		color.Yellow("\n• Detected /wp-includes/ (200) — starting deep file extraction...")

		// Call the sensitive extractor and save each hit into 'sensitive_files'
		// ExtractSensitiveWP(baseURL string, maxDepth, concurrency int, saveFunc func(FileInfo) error)
		files, err := ExtractSensitiveWP(wpIncludesURL, depth, threads, func(fi FileInfo) error {
			fileType := ""
			if fi.IsPHP {
				fileType = "PHP"
				if isPotentiallyVulnerablePHP(fi.URL) {
					fileType = "CRITICAL_PHP"
				}
			}
			doc := bson.M{
				"domain":    domain,
				"url":       fi.URL,
				"status":    fi.Status,
				"length":    fi.Length,
				"type":      fileType,
				"timestamp": time.Now(),
			}
			_, err := sensitiveColl.InsertOne(context.Background(), doc)
			return err
		})

		if err != nil {
			// ExtractSensitiveWP prints non-fatal errors itself; we log and continue
			color.Red("✗ Error during sensitive extraction: %v", err)
		}
		color.Green("✓ Sensitive extractor completed — saved %d findings to 'sensitive_files' collection", len(files))
	}
}

