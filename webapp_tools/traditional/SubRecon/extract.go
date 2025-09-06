package main

import (
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/html"
	"github.com/fatih/color"
)

// ExtractLinks crawls <a> tags on a page with retries and filtering
func ExtractLinks(pageURL string, client *http.Client) ([]string, error) {
	// Avoid links with wildcards or query globs
	if strings.Contains(pageURL, "*") || strings.Contains(pageURL, "?*") {
		return nil, nil
	}

	// Add jitter to reduce rate-limiting
	time.Sleep(time.Duration(rand.Intn(1000)) * time.Millisecond)

	var resp *http.Response
	var err error

	// Retry logic (3 tries)
	for i := 0; i < 3; i++ {
		resp, err = client.Get(pageURL)
		if err == nil {
			break
		}
		time.Sleep(time.Second * time.Duration(i+1))
	}
	if err != nil {
		return nil, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}

	doc, err := html.Parse(resp.Body)
	if err != nil {
		return nil, nil
	}

	baseURL, err := url.Parse(pageURL)
	if err != nil {
		return nil, nil
	}

	var links []string
	var f func(*html.Node)
	f = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "a" {
			for _, attr := range n.Attr {
				if attr.Key == "href" {
					if u, err := url.Parse(attr.Val); err == nil {
						link := baseURL.ResolveReference(u).String()
						if strings.HasPrefix(link, "http") {
							links = append(links, link)
						}
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			f(c)
		}
	}
	f(doc)

	if len(links) > 0 {
		color.Cyan("\n[Links] Found %d links in %s", len(links), pageURL)
	} else {
		color.Yellow("\n[Links] No links found in %s", pageURL)
	}

	return links, nil
}

