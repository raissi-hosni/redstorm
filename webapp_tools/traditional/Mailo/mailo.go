package main

import (
	"context"
	"flag"
	"log"
	"strings"
	"time"

	"github.com/fatih/color"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"

	"redstorm/core/utils"
	"redstorm/core/utils/db"
)

func main() {
	var timeoutSecs int
	flag.IntVar(&timeoutSecs, "t", 30, "Timeout seconds")
	flag.Parse()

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
	mailsColl := db.GetCollection("mails")
	urlsColl := db.GetCollection("urls")

	// Clear previous results in mails
	_, err = mailsColl.DeleteMany(ctx, bson.M{})
	if err != nil {
		color.Red("✗ Failed to clear collection: %v", err)
	} else {
		color.Yellow("• Cleared existing documents from 'mails'")
	}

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
	// Fetch URLs and subdomains from DB
	// ------------------------
	cursor, err := urlsColl.Find(ctx, bson.M{}, options.Find())
	if err != nil {
		color.Red("✗ Failed to fetch URLs from DB: %v", err)
		return
	}
	defer cursor.Close(ctx)

	var urls []string
	for cursor.Next(ctx) {
		var doc struct {
			URL       string `bson:"url"`
			Subdomain string `bson:"subdomain"`
		}
		if err := cursor.Decode(&doc); err != nil {
			log.Printf("Failed to decode URL doc: %v", err)
			continue
		}
		if doc.URL != "" {
			urls = append(urls, doc.URL)
		}
		if doc.Subdomain != "" {
			urls = append(urls, doc.Subdomain)
		}
	}

	if len(urls) == 0 {
		color.Yellow("• No URLs found in 'urls' collection")
		return
	}
	color.Cyan("• Loaded %d URLs/subdomains from 'urls' collection", len(urls))

	// ------------------------
	// Process entries and save to mails collection
	// ------------------------
	for _, u := range urls {
		resp, err := httpClient.Get(u)
		if err != nil {
			color.Red("✗ Request failed: %v", err)
			continue
		}
		resp.Body.Close()

		doc := bson.M{
			"address":   u,
			"status":    resp.StatusCode,
			"type":      detectType(u),
			"timestamp": time.Now(),
		}
		_, err = mailsColl.InsertOne(ctx, doc)
		if err != nil {
			color.Red("✗ Failed to insert into DB: %v", err)
		} else {
			color.Cyan("• Saved %s (%d)", u, resp.StatusCode)
		}
	}

	color.Green("✓ Completed — all entries saved to MongoDB 'mails'")
}

// detectType categorizes input
func detectType(input string) string {
	if strings.Contains(input, "@") {
		return "EMAIL"
	}
	if strings.HasSuffix(input, ".php") {
		return "PHP"
	}
	return "OTHER"
}

