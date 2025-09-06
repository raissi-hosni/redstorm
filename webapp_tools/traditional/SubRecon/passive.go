package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)


func PassiveSearch(domain string, client *http.Client) []string {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return nil
	}

	results := make(chan string, 512)
	var wg sync.WaitGroup

	sources := []func(string, *http.Client) ([]string, error){
		searchCrtsh,
		searchThreatCrowd,
		searchWayback,
		searchRapidDNS,
	}

	// start sources
	for _, src := range sources {
		wg.Add(1)
		go func(f func(string, *http.Client) ([]string, error)) {
			defer wg.Done()
			urls, err := f(domain, client)
			if err != nil {
				// silent on errors per your request
				return
			}
			for _, u := range urls {
				// BLOCKING send — safe because the collector reads concurrently.
				results <- u
			}
		}(src)
	}

	// close results when all sources finished
	go func() {
		wg.Wait()
		close(results)
	}()

	// collect, normalize, filter and deduplicate — print immediately on first-seen
	seen := make(map[string]struct{})
	filtered := make([]string, 0, 256)
	for raw := range results {
		u := normalizeToHTTPS(raw)
		if u == "" {
			continue
		}
		if !strings.Contains(strings.ToLower(u), domain) {
			continue
		}
		if !isAllowedURL(u) {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		fmt.Printf("\n\x1b[32m[passive] %s \x1b[0m\n", u) // green output
		filtered = append(filtered, u)
	}
	return filtered
}

// ---------------- Source implementations ----------------

// crt.sh JSON: https://crt.sh/?q=%25example.com&output=json
func searchCrtsh(domain string, client *http.Client) ([]string, error) {
	q := url.QueryEscape("%25" + domain)
	u := "https://crt.sh/?q=" + q + "&output=json"
	resp, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// don't treat as an error to print — return empty slice silently
		return []string{}, nil
	}
	body, _ := io.ReadAll(resp.Body)

	var arr []map[string]interface{}
	if err := json.Unmarshal(body, &arr); err != nil {
		// silent parse error -> return empty
		return []string{}, nil
	}
	out := make([]string, 0, len(arr)*2)
	for _, obj := range arr {
		if v, ok := obj["name_value"].(string); ok {
			for _, part := range strings.Split(v, "\n") {
				part = strings.TrimSpace(part)
				if part == "" {
					continue
				}
				part = strings.TrimPrefix(part, "*.")
				out = append(out, part)
			}
		}
	}
	return out, nil
}

// ThreatCrowd API: https://www.threatcrowd.org/searchApi/v2/domain/report/?domain=example.com
func searchThreatCrowd(domain string, client *http.Client) ([]string, error) {
	u := "https://www.threatcrowd.org/searchApi/v2/domain/report/?domain=" + url.QueryEscape(domain)
	resp, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return []string{}, nil
	}
	body, _ := io.ReadAll(resp.Body)
	var parsed struct {
		Subdomains []string `json:"subdomains"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return []string{}, nil
	}
	out := make([]string, 0, len(parsed.Subdomains))
	for _, s := range parsed.Subdomains {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out, nil
}

// Wayback CDX API
func searchWayback(domain string, client *http.Client) ([]string, error) {
	u := "http://web.archive.org/cdx/search/cdx?url=*." + url.QueryEscape(domain) + "&output=json&filter=statuscode:200&collapse=urlkey&limit=1000"
	resp, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return []string{}, nil
	}
	body, _ := io.ReadAll(resp.Body)
	var arr [][]string
	if err := json.Unmarshal(body, &arr); err != nil {
		return []string{}, nil
	}
	out := make([]string, 0, len(arr))
	for _, row := range arr {
		if len(row) >= 3 {
			orig := strings.TrimSpace(row[2])
			if orig != "" {
				out = append(out, orig)
			}
		}
	}
	return out, nil
}

// RapidDNS HTML scrape (best-effort)
func searchRapidDNS(domain string, client *http.Client) ([]string, error) {
	u := "https://rapiddns.io/search?query=" + url.QueryEscape(domain)
	resp, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return []string{}, nil
	}
	body, _ := io.ReadAll(resp.Body)
	html := string(body)
	re := regexp.MustCompile(`href=(?:"([^"]+)"|'([^']+)')`)
	matches := re.FindAllStringSubmatch(html, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		h := m[1]
		if h == "" {
			h = m[2]
		}
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if strings.HasPrefix(h, "/") {
			h = "https://rapiddns.io" + h
		}
		if strings.Contains(strings.ToLower(h), domain) {
			out = append(out, h)
		}
	}
	return out, nil
}

// ---------------- Helpers ----------------

func normalizeToHTTPS(candidate string) string {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return ""
	}
	if !strings.HasPrefix(candidate, "http://") && !strings.HasPrefix(candidate, "https://") {
		if strings.ContainsAny(candidate, " \t\r\n") {
			return ""
		}
		candidate = "https://" + candidate
	}
	u, err := url.Parse(candidate)
	if err != nil || u.Host == "" {
		return ""
	}
	u.Scheme = "https"
	clean := u.Scheme + "://" + u.Host
	if u.Path != "" && u.Path != "/" {
		clean += u.Path
	}
	return clean
}

func isAllowedURL(u string) bool {
	u = strings.TrimSpace(strings.ToLower(u))
	if u == "" {
		return false
	}
	if strings.HasPrefix(u, "javascript:") || strings.HasPrefix(u, "mailto:") || strings.HasPrefix(u, "ftp:") || strings.HasPrefix(u, "file:") || strings.HasPrefix(u, "data:") {
		return false
	}
	u2 := u
	if idx := strings.IndexAny(u2, "?#"); idx != -1 {
		u2 = u2[:idx]
	}
	exts := []string{
		".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".bmp", ".ico",
		".css", ".js",
		".pdf", ".zip", ".tar", ".gz", ".rar", ".7z", ".exe", ".dll", ".iso",
		".mp3", ".wav", ".mp4", ".mkv", ".avi", ".mov", ".flv", ".mpeg",
		".apk", ".deb", ".rpm", ".psd", ".ppt", ".pptx", ".doc", ".docx", ".xls", ".xlsx",
	}
	for _, e := range exts {
		if strings.HasSuffix(u2, e) {
			return false
		}
	}
	return true
}

