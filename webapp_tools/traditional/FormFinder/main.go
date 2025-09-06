// main.go
package main

import (
	"context"
	"flag"
	"os"
	"time"

	"github.com/fatih/color"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo/options"

	"redstorm/core/utils"
	"redstorm/core/utils/db"
)

func main() {
	var timeoutSecs int
	flag.IntVar(&timeoutSecs, "t", 300, "Timeout seconds")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSecs)*time.Second)
	defer cancel()

	// ------------------------
	// 1.  DB connect & clean
	// ------------------------
	color.Cyan("[1/3] Connecting to DB & clearing forms collection...")
	db.Connect()
	//defer db.Disconnect()

	formsColl := db.GetCollection("forms")
	if _, err := formsColl.DeleteMany(ctx, bson.M{}); err != nil {
		color.Red("✗ Failed to clear forms collection: %v", err)
		os.Exit(1)
	}
	color.Green("✓ forms collection cleared")

	// ------------------------
	// 2.  Pull all URLs from urls collection
	// ------------------------
	color.Cyan("[2/3] Loading URLs from MongoDB...")
	urlsColl := db.GetCollection("urls")
	cur, err := urlsColl.Find(ctx, bson.M{}, options.Find().SetProjection(bson.M{"url": 1, "_id": 0}))
	if err != nil {
		color.Red("✗ Failed to query urls collection: %v", err)
		os.Exit(1)
	}
	defer cur.Close(ctx)

	var urls []string
	for cur.Next(ctx) {
		var doc struct {
			URL string `bson:"url"`
		}
		if err := cur.Decode(&doc); err != nil {
			continue
		}
		if doc.URL != "" {
			urls = append(urls, doc.URL)
		}
	}
	if err := cur.Err(); err != nil {
		color.Red("✗ Cursor error: %v", err)
		os.Exit(1)
	}
	color.Green("✓ Loaded %d URLs from MongoDB", len(urls))

	// ------------------------
	// 3.  Start Tor & StealthClient
	// ------------------------
	color.Cyan("[3/3] Starting Tor & StealthClient...")
	tm, err := utils.StartTorIfNotRunning(ctx, "", 60*time.Second)
	if err != nil {
		color.Red("✗ Tor failed to start: %v", err)
		os.Exit(1)
	}
	timeout := time.After(60 * time.Second)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-timeout:
			color.Red("✗ Timeout waiting for Tor bootstrap")
			os.Exit(1)
		case <-ticker.C:
			if tm.IsBootstrapped() {
				goto torReady
			}
		}
	}
torReady:
	color.Green("✓ Tor bootstrapped")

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
		os.Exit(1)
	}
	defer sc.Close()
	httpClient := sc.Client()

	// ------------------------
	// 4.  Extract forms & save to DB
	// ------------------------
	color.Cyan("Extracting forms...")
	formURLs := PrintFormElements(urls, httpClient)

	var docs []interface{}
	for _, fu := range formURLs {
		docs = append(docs, bson.M{"url": fu, "timestamp": time.Now()})
	}

	if len(docs) > 0 {
	    insertCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	    defer cancel()
	    if _, err := formsColl.InsertMany(insertCtx, docs); err != nil {
		color.Red("✗ Failed to insert forms: %v", err)
		os.Exit(1)
	    }
}
	color.Green("✓ Saved %d forms to MongoDB forms collection", len(docs))
}
