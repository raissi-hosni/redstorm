package main

import (
	"context"
	"flag"
	"fmt"
	neturl "net/url"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
	"redstorm/core/utils"
	"redstorm/core/utils/db"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
)

var (
	maxSubdomainsConcurrent = 5
	workerCount             = utils.EstimateIdealThreads() - 1
	maxPerHostWorkers       = 5
	maxPerHostQPS           = 5
	batchSize               = 50
)

type hostWorkerPool struct {
	ticker  *time.Ticker
	workers chan struct{}
}

var (
	hostPoolsMu sync.Mutex
	hostPools   = make(map[string]*hostWorkerPool)
)

func getHostPool(host string) *hostWorkerPool {
	hostPoolsMu.Lock()
	defer hostPoolsMu.Unlock()
	if p, ok := hostPools[host]; ok {
		return p
	}
	interval := time.Second / time.Duration(maxPerHostQPS)
	p := &hostWorkerPool{
		ticker:  time.NewTicker(interval),
		workers: make(chan struct{}, maxPerHostWorkers),
	}
	hostPools[host] = p
	return p
}

func stopAllPools() {
	hostPoolsMu.Lock()
	defer hostPoolsMu.Unlock()
	for _, p := range hostPools {
		if p != nil && p.ticker != nil {
			p.ticker.Stop()
		}
	}
}

func sanitizeHost(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	ls := strings.ToLower(s)
	if strings.HasPrefix(ls, "https://") {
		s = s[len("https://"):]
	} else if strings.HasPrefix(ls, "http://") {
		s = s[len("http://"):]
	}
	s = strings.TrimRight(s, "/")
	if idx := strings.Index(s, "/"); idx != -1 {
		s = s[:idx]
	}
	if strings.HasSuffix(s, ":80") {
		s = strings.TrimSuffix(s, ":80")
	}
	if strings.HasSuffix(s, ":443") {
		s = strings.TrimSuffix(s, ":443")
	}
	return strings.ToLower(s)
}

func canonicalizeForDB(u string) string {
	u = strings.TrimSpace(u)
	if u == "" {
		return ""
	}
	parsed, err := neturl.Parse(u)
	if err != nil || (parsed.Scheme == "" && parsed.Host == "") {
		parsed, err = neturl.Parse("https://" + u)
		if err != nil {
			return ""
		}
	}
	parsed.Fragment = ""
	host := strings.ToLower(parsed.Host)
	if (parsed.Scheme == "http" && strings.HasSuffix(host, ":80")) ||
		(parsed.Scheme == "https" && strings.HasSuffix(host, ":443")) {
		if idx := strings.LastIndex(host, ":"); idx != -1 {
			host = host[:idx]
		}
	}
	parsed.Host = host
	if parsed.Path == "/" {
		parsed.Path = ""
	} else if parsed.Path != "" && strings.HasSuffix(parsed.Path, "/") {
		parsed.Path = strings.TrimRight(parsed.Path, "/")
	}
	return parsed.String()
}

func insertBatch(ctx context.Context, coll *mongo.Collection, batch []interface{}) error {
    if len(batch) == 0 {
        return nil
    }
    // Allow each batch up to 30 s regardless of global ctx
    c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
    defer cancel()

    _, err := coll.InsertMany(c, batch)
    return err
}

func main() {
	var domain, wordlist1, wordlist2 string
	var timeoutSecs int

	flag.StringVar(&domain, "u", "", "Target domain (required)")
	flag.StringVar(&wordlist1, "w1", "../../../core/data/wordlists/gobuster.txt", "Gobuster wordlist")
	flag.StringVar(&wordlist2, "w2", "../../../core/data/wordlists/dns2.txt", "DNS wordlist")
	flag.IntVar(&timeoutSecs, "t", 300, "Overall run timeout seconds")
	flag.Parse()

	if domain == "" {
		fmt.Println("Usage: SubRecon -u example.com [-w1 bruteforce] [-w2 dns] [-t timeout]")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSecs)*time.Second)
	defer cancel()

	start := time.Now()

	// ------------------------
	// Connect DB & clear
	// ------------------------
	color.Cyan("[1/5] Connecting to DB...")
	db.Connect()
	urlsColl := db.GetCollection("urls")
	if _, err := urlsColl.DeleteMany(ctx, bson.M{}); err != nil {
		color.Red("✗ Failed to clear urls collection: %v", err)
		return
	}
	color.Green("✓ DB connected and URLs table cleared")

	// ------------------------
	// Load wordlists
	// ------------------------
	color.Cyan("[2/5] Loading wordlists...")
	dnsWordlist, err := utils.ReadWordlist(wordlist2)
	if err != nil {
		color.Red("✗ Failed to read DNS wordlist: %v", err)
		return
	}
	bruteWordlist, err := utils.ReadWordlist(wordlist1)
	if err != nil {
		color.Red("✗ Failed to read brute wordlist: %v", err)
		return
	}
	color.Green("✓ Wordlists loaded")

	// ------------------------
	// Tor + HTTP client
	// ------------------------
	color.Cyan("[3/5] Tor setup...")
	tm, err := utils.StartTorIfNotRunning(ctx, "", 60*time.Second)
	if err != nil {
		color.Red("✗ Tor failed: %v", err)
		return
	}
	cfg := utils.StealthConfig{
		Socks5Addr:        tm.SocksAddr(),
		Timeout:           60 * time.Second,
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
	color.Green("✓ Tor ready")

	// ------------------------
	// Phase 1: DNS + Passive
	// ------------------------
	color.Cyan("[4/5] Collecting DNS + Passive URLs...")
	var dnsSubs, passiveSubs []string
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		subs, err := discoverDns(domain, dnsWordlist)
		if err == nil {
			for _, s := range subs {
				dnsSubs = append(dnsSubs, sanitizeHost(s))
			}
			dnsSubs = append(dnsSubs, sanitizeHost(domain))
		}
	}()

	go func() {
		defer wg.Done()
		passiveSubs = PassiveSearch(domain, httpClient)
		if len(passiveSubs) == 0 {
			time.Sleep(2 * time.Second)
			passiveSubs = PassiveSearch(domain, httpClient)
		}
	}()

	wg.Wait()
	color.Green("✓ Phase 1 done: %d DNS + %d Passive", len(dnsSubs), len(passiveSubs))

	// Combine subdomains
	allSubsSet := make(map[string]struct{})
	for _, s := range dnsSubs {
		allSubsSet[sanitizeHost(s)] = struct{}{}
	}
	for _, u := range passiveSubs {
		if parsed, err := neturl.Parse(u); err == nil && parsed.Host != "" {
			allSubsSet[sanitizeHost(parsed.Host)] = struct{}{}
		}
	}

	// ------------------------
	// Phase 2: Robots + Brute-force
	// ------------------------
	color.Cyan("[5/5] Robots + Brute-force...")
	var discoveredURLs []string
	var mu sync.Mutex
	sem := make(chan struct{}, maxSubdomainsConcurrent)
	var wg2 sync.WaitGroup // Use separate WaitGroup for Phase 2

	for sub := range allSubsSet {
		wg2.Add(1)
		go func(sub string) {
			defer wg2.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			local := make(map[string]struct{})
			root := fmt.Sprintf("https://%s", sub)
			local[canonicalizeForDB(root)] = struct{}{}

			// robots.txt
			paths, err := FetchRobotsTxt(sub, httpClient)
			if err == nil {
				for _, p := range paths {
					if p != "" {
						local[canonicalizeForDB(fmt.Sprintf("https://%s%s", sub, p))] = struct{}{}
					}
				}
			}

			// brute force
			brute, err := GoBruteForce(sub, bruteWordlist, httpClient)
			if err == nil {
				for _, p := range brute {
					if p != "" {
						local[canonicalizeForDB(p)] = struct{}{}
					}
				}
			}

			mu.Lock()
			for u := range local {
				discoveredURLs = append(discoveredURLs, u)
			}
			mu.Unlock()
		}(sub)
	}
	wg2.Wait()
	color.Green("✓ Phase 2 done: %d URLs discovered", len(discoveredURLs))

	// ------------------------
	// Collect and dedupe all found URLs for link extraction
	// (DNS roots, passive URLs, brute force and robots URLs)
	// ------------------------
	inputSet := make(map[string]struct{})
	for _, sub := range dnsSubs {
		root := fmt.Sprintf("https://%s", sanitizeHost(sub))
		if k := canonicalizeForDB(root); k != "" {
			inputSet[k] = struct{}{}
		}
	}
	for _, u := range passiveSubs {
		if k := canonicalizeForDB(u); k != "" {
			inputSet[k] = struct{}{}
		}
	}
	for _, u := range discoveredURLs {
		if u != "" {
			inputSet[u] = struct{}{}
		}
	}
	var allInputURLs []string
	for u := range inputSet {
		allInputURLs = append(allInputURLs, u)
	}
	color.Yellow("Prepared %d unique URLs for link extraction", len(allInputURLs))

	// ------------------------
	// Phase 3: Extract links from all URLs
	// ------------------------
	color.Cyan("Extracting links...")
	var extracted []string
	var mu2 sync.Mutex
	jobs := make(chan string, len(allInputURLs))
	var wg3 sync.WaitGroup

	for i := 0; i < workerCount; i++ {
		wg3.Add(1)
		go func() {
			defer wg3.Done()
			for urlStr := range jobs {
				parsed, err := neturl.Parse(urlStr)
				if err != nil || parsed.Host == "" {
					continue
				}
				pool := getHostPool(parsed.Host)
				select {
				case <-pool.ticker.C:
				case <-ctx.Done():
					return
				}
				pool.workers <- struct{}{}
				func() {
					defer func() { <-pool.workers }()
					links, err := ExtractLinks(urlStr, httpClient)
					if err != nil {
						color.Yellow("⚠️ ExtractLinks(%s) error: %v", urlStr, err)
						return
					}
					mu2.Lock()
					extracted = append(extracted, links...)
					mu2.Unlock()
				}()
			}
		}()
	}

	for _, u := range allInputURLs {
		select {
		case jobs <- u:
		case <-ctx.Done():
			break
		}
	}
	close(jobs)
	wg3.Wait()
	color.Green("✓ Phase 3 complete: %d links extracted", len(extracted))

	// ------------------------
	// Deduplicate all URLs
	// ------------------------
	allURLs := make(map[string]struct{})
	for _, u := range dnsSubs {
		if k := canonicalizeForDB(u); k != "" {
			allURLs[k] = struct{}{}
		}
	}
	for _, u := range passiveSubs {
		if k := canonicalizeForDB(u); k != "" {
			allURLs[k] = struct{}{}
		}
	}
	for _, u := range discoveredURLs {
		if k := canonicalizeForDB(u); k != "" {
			allURLs[k] = struct{}{}
		}
	}
	for _, u := range extracted {
		if k := canonicalizeForDB(u); k != "" {
			allURLs[k] = struct{}{}
		}
	}

	// ------------------------
	// Save to MongoDB
	// ------------------------
	color.Cyan("Saving %d unique URLs to DB...", len(allURLs))
	var batch []interface{}
	saved := 0
	for url := range allURLs {
		batch = append(batch, bson.M{"domain": domain, "url": url, "timestamp": time.Now()})
		if len(batch) >= batchSize {
			if err := insertBatch(ctx, urlsColl, batch); err != nil {
				color.Yellow("⚠️ InsertMany error: %v", err)
			} else {
				saved += len(batch)
			}
			batch = batch[:0]
		}
	}
	if len(batch) > 0 {
		if err := insertBatch(ctx, urlsColl, batch); err != nil {
			color.Yellow("⚠️ InsertMany error: %v", err)
		} else {
			saved += len(batch)
		}
	}
	color.Green("✓ Saved %d URLs", saved)

	// ------------------------
	// Summary
	// ------------------------
	color.Cyan("\n=== SUMMARY ===")
	color.White("Target: %s", domain)
	color.White("Runtime: %s", time.Since(start))
	color.White("DNS subs: %d", len(dnsSubs))
	color.White("Passive URLs: %d", len(passiveSubs))
	color.White("Discovered URLs: %d", len(discoveredURLs))
	color.White("Extracted links: %d", len(extracted))
	color.White("Final saved: %d", saved)

	stopAllPools()
}
