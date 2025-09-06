// robots.go
package main

import (
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"strings"
	"sync"

	"github.com/fatih/color"
)

// Result holds the result of a single robots.txt fetch attempt
type Result struct {
	Scheme string
	Paths  []string
	Error  error
	Found  bool
	Empty  bool
}

// FetchRobotsTxt fetches robots.txt using both HTTP and HTTPS in parallel
// It cleans the domain first, then tries both protocols simultaneously
// Returns path-only strings (each begins with '/') and any error.
func FetchRobotsTxt(domain string, client *http.Client) ([]string, error) {
	// Clean the domain - remove http:// or https:// if present
	cleanDomain := cleanDomain(domain)
	fmt.Printf("Checking: %s\n", cleanDomain)

	// Set up channels and wait group for parallel execution
	results := make(chan Result, 2)
	var wg sync.WaitGroup

	// Test HTTPS
	wg.Add(1)
	go func() {
		defer wg.Done()
		scheme, paths, err, found, empty := fetchSingleScheme("https", cleanDomain, client)
		results <- Result{
			Scheme: scheme,
			Paths:  paths,
			Error:  err,
			Found:  found,
			Empty:  empty,
		}
	}()

	// Test HTTP
	wg.Add(1)
	go func() {
		defer wg.Done()
		scheme, paths, err, found, empty := fetchSingleScheme("http", cleanDomain, client)
		results <- Result{
			Scheme: scheme,
			Paths:  paths,
			Error:  err,
			Found:  found,
			Empty:  empty,
		}
	}()

	// Close results channel when all goroutines complete
	go func() {
		wg.Wait()
		close(results)
	}()

	// Collect results
	var httpsResult, httpResult Result
	for result := range results {
		if result.Scheme == "https" {
			httpsResult = result
		} else {
			httpResult = result
		}
	}

	// Process results - prefer HTTPS if both work
	return processResults(cleanDomain, httpsResult, httpResult)
}

// cleanDomain removes http:// or https:// prefix from domain
func cleanDomain(domain string) string {
	domain = strings.TrimSpace(domain)
	if strings.HasPrefix(strings.ToLower(domain), "https://") {
		return domain[8:]
	}
	if strings.HasPrefix(strings.ToLower(domain), "http://") {
		return domain[7:]
	}
	return domain
}

// fetchSingleScheme attempts to fetch robots.txt for a single scheme
// Returns (scheme, paths, error, found, empty)
func fetchSingleScheme(scheme, domain string, client *http.Client) (string, []string, error, bool, bool) {
	url := fmt.Sprintf("%s://%s/robots.txt", scheme, domain)

	resp, err := client.Get(url)
	if err != nil {
		return scheme, nil, err, false, false
	}
	defer resp.Body.Close()

	bodyBytes, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		return scheme, nil, readErr, false, false
	}

	// Handle different status codes
	switch resp.StatusCode {
	case http.StatusNotFound:
		return scheme, nil, nil, false, false
	case http.StatusOK, http.StatusForbidden, http.StatusUnauthorized:
		rawPaths := parseRobotsPaths(string(bodyBytes))

		// Normalize paths: if a directive contains an absolute URL (http(s)://...)
		// strip the scheme+host and keep the path (+ query if present).
		var paths []string
		for _, v := range rawPaths {
			if v == "" {
				continue
			}

			trimmed := strings.TrimSpace(v)

			// If it's an absolute URL, parse and extract path+query
			if strings.HasPrefix(strings.ToLower(trimmed), "http://") ||
				strings.HasPrefix(strings.ToLower(trimmed), "https://") {
				parsed, perr := neturl.Parse(trimmed)
				if perr == nil {
					p := parsed.Path
					if parsed.RawQuery != "" {
						p = p + "?" + parsed.RawQuery
					}
					trimmed = p
				} else {
					// fallback: try to strip scheme prefix manually
					if idx := strings.Index(trimmed, "://"); idx != -1 {
						trimmed = trimmed[idx+3:]
						// remove host if present (keep everything after first '/')
						if i := strings.Index(trimmed, "/"); i != -1 {
							trimmed = trimmed[i:]
						} else {
							trimmed = "/"
						}
					}
				}
			}

			// If the value is like "example.com/admin" (no scheme), try to remove host part
			if !strings.HasPrefix(trimmed, "/") {
				// if it contains a slash and the prefix looks like a host, strip it
				if idx := strings.Index(trimmed, "/"); idx != -1 && strings.Contains(trimmed[:idx], ".") {
					trimmed = trimmed[idx:]
				} else {
					// ensure it starts with a slash
					trimmed = "/" + trimmed
				}
			}

			paths = append(paths, trimmed)
		}

		found := true
		empty := len(paths) == 0
		return scheme, paths, nil, found, empty
	default:
		return scheme, nil, fmt.Errorf("status %d", resp.StatusCode), false, false
	}
}

// parseRobotsPaths extracts Disallow and Allow paths from robots.txt content
func parseRobotsPaths(content string) []string {
	lines := strings.Split(content, "\n")
	var paths []string

	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}

		lower := strings.ToLower(trim)
		if strings.HasPrefix(lower, "disallow:") || strings.HasPrefix(lower, "allow:") {
			parts := strings.SplitN(trim, ":", 2)
			if len(parts) > 1 {
				val := strings.TrimSpace(parts[1])
				// Keep empty values (Disallow: ) as empty string - caller will interpret
				paths = append(paths, val)
			}
		}
	}

	return paths
}

// processResults analyzes the parallel fetch results and returns the best outcome
func processResults(domain string, httpsResult, httpResult Result) ([]string, error) {
	// Check if HTTPS worked
	if httpsResult.Found && httpsResult.Error == nil {
		if len(httpsResult.Paths) > 0 {
			color.Green("[Robots] %s (https) contains %d path(s):", domain, len(httpsResult.Paths))
			for _, path := range httpsResult.Paths {
				fmt.Printf("  - %s\n", path)
			}
			return httpsResult.Paths, nil
		} else {
			color.Yellow("[Robots] %s (https) exists but contains no Disallow/Allow directives", domain)
			return nil, nil
		}
	}

	// Check if HTTP worked
	if httpResult.Found && httpResult.Error == nil {
		if len(httpResult.Paths) > 0 {
			color.Green("[Robots] %s (http) contains %d path(s):", domain, len(httpResult.Paths))
			for _, path := range httpResult.Paths {
				fmt.Printf("  - %s\n", path)
			}
			return httpResult.Paths, nil
		} else {
			color.Yellow("[Robots] %s (http) exists but contains no Disallow/Allow directives", domain)
			return nil, nil
		}
	}

	// Neither found robots.txt
	if !httpsResult.Found && !httpResult.Found && httpsResult.Error == nil && httpResult.Error == nil {
		color.Red("[Robots] %s: robots.txt not found (404 on both https and http)", domain)
		return nil, nil
	}

	// Handle errors
	if httpsResult.Error != nil && httpResult.Error != nil {
		color.Red("[Robots] %s: error fetching robots.txt on both protocols: https=%v, http=%v",
			domain, httpsResult.Error, httpResult.Error)
		return nil, httpsResult.Error
	}

	if httpsResult.Error != nil {
		color.Yellow("[Robots] %s: https failed (%v), http result: found=%t, paths=%d",
			domain, httpsResult.Error, httpResult.Found, len(httpResult.Paths))
		if httpResult.Found {
			return httpResult.Paths, nil
		}
		return nil, httpsResult.Error
	}

	if httpResult.Error != nil {
		color.Yellow("[Robots] %s: http failed (%v), https result: found=%t, paths=%d",
			domain, httpResult.Error, httpsResult.Found, len(httpsResult.Paths))
		if httpsResult.Found {
			return httpsResult.Paths, nil
		}
		return nil, httpResult.Error
	}

	// Fallback
	color.Red("[Robots] %s: robots.txt not found or unreadable", domain)
	return nil, nil
}

