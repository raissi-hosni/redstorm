package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
	"redstorm/core/utils"
)

const (
	defaultTimeout       = 15 * time.Second
	defaultMaxDepth      = 2
	defaultReadLimitPage = int64(256 * 1024) // 256 KB
	requestDelay         = 200 * time.Millisecond
)



// ExtractSensitiveWP extracts sensitive PHP files and .js files from WordPress directories.
func ExtractSensitiveWP(baseURL string, maxDepth, concurrency int, saveFunc func(FileInfo) error) ([]FileInfo, error) {
	if concurrency <= 0 {
		concurrency = utils.EstimateIdealThreads()
	}
	if concurrency < 1 {
		concurrency = 1
	}
	if maxDepth <= 0 {
		maxDepth = defaultMaxDepth
	}

	normalized, err := normalizeDirURL(baseURL)
	if err != nil {
		return nil, fmt.Errorf("invalid base url: %w", err)
	}
	parsedBase, _ := url.Parse(normalized)
	allowedHost := parsedBase.Hostname()

	type dirJob struct{ url string; depth int }
	dirCh := make(chan dirJob, concurrency*4)
	resultsCh := make(chan FileInfo, 256)
	errCh := make(chan error, 256)

	var workersWg sync.WaitGroup
	var jobsWg sync.WaitGroup
	var visitedDirs sync.Map
	var visitedFiles sync.Map

	enqueueDir := func(u string, depth int) {
		pu, err := url.Parse(u)
		if err != nil {
			return
		}
		if pu.Scheme == "" {
			pu.Scheme = parsedBase.Scheme
		}
		if pu.Host == "" {
			pu.Host = parsedBase.Host
		}
		pu.Path = path.Clean(pu.Path) + "/"
		final := pu.String()
		if !hostAllowed(pu.Hostname(), allowedHost) {
			return
		}
		if _, loaded := visitedDirs.LoadOrStore(final, true); loaded {
			return
		}
		jobsWg.Add(1)
		dirCh <- dirJob{url: final, depth: depth}
	}

	worker := func() {
		defer workersWg.Done()
		for job := range dirCh {
			processDirAndCollect(job.url, job.depth, maxDepth, allowedHost, &visitedDirs, &visitedFiles, enqueueDir, resultsCh, errCh)
			jobsWg.Done()
		}
	}

	for i := 0; i < concurrency; i++ {
		workersWg.Add(1)
		go worker()
	}

	go func() {
		for e := range errCh {
			fmt.Printf("[wp_sensitive_extractor][err] %v\n", e)
		}
	}()

	enqueueDir(normalized, 0)
	wpInc := strings.TrimSuffix(normalized, "/") + "/wp-includes/"
	enqueueDir(wpInc, 0)

	go func() {
		jobsWg.Wait()
		close(dirCh)
	}()

	go func() {
		workersWg.Wait()
		close(resultsCh)
		close(errCh)
	}()

	var results []FileInfo
	for fi := range resultsCh {
		results = append(results, fi)
		if saveFunc != nil {
			if err := saveFunc(fi); err != nil {
				fmt.Printf("[wp_sensitive_extractor][warn] saveFunc error: %v (url=%s)\n", err, fi.URL)
			}
		}
	}
	return results, nil
}

func processDirAndCollect(dirURL string, depth, maxDepth int, allowedHost string, visitedDirs, visitedFiles *sync.Map, enqueueDir func(string, int), resultsCh chan<- FileInfo, errCh chan<- error) {
	time.Sleep(requestDelay)

	ctx, cancel := context.WithTimeout(context.Background(), defaultTimeout)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, "GET", dirURL, nil)
	req.Header.Set("User-Agent", "SubRecon/1.0")
	client := &http.Client{Timeout: defaultTimeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		sendError(errCh, fmt.Errorf("GET %s: %w", dirURL, err))
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		sendError(errCh, fmt.Errorf("non-200 for %s: %d", dirURL, resp.StatusCode))
		if strings.Contains(strings.ToLower(dirURL), "/wp-includes/") {
			runFallbackProbes(dirURL, allowedHost, visitedFiles, resultsCh, errCh)
		}
		return
	}

	limitedReader := io.LimitReader(resp.Body, defaultReadLimitPage)
	doc, err := goquery.NewDocumentFromReader(limitedReader)
	if err != nil {
		sendError(errCh, fmt.Errorf("parse %s: %w", dirURL, err))
		if strings.Contains(strings.ToLower(dirURL), "/wp-includes/") {
			runFallbackProbes(dirURL, allowedHost, visitedFiles, resultsCh, errCh)
		}
		return
	}

	base, _ := url.Parse(dirURL)
	foundAny := false
	doc.Find("a").Each(func(_ int, s *goquery.Selection) {
		href, ok := s.Attr("href")
		if !ok {
			return
		}
		href = strings.TrimSpace(href)
		if href == "" || href == "../" || strings.HasPrefix(href, "#") || strings.HasPrefix(strings.ToLower(href), "javascript:") {
			return
		}

		ref, err := url.Parse(href)
		if err != nil {
			return
		}
		abs := base.ResolveReference(ref)
		abs.Path = path.Clean(abs.Path)
		if strings.HasSuffix(ref.Path, "/") && !strings.HasSuffix(abs.Path, "/") {
			abs.Path = abs.Path + "/"
		}
		absUrl := abs.Scheme + "://" + abs.Host + abs.Path
		if abs.RawQuery != "" {
			absUrl += "?" + abs.RawQuery
		}
		if !hostAllowed(abs.Hostname(), allowedHost) {
			return
		}
		foundAny = true

		if strings.HasSuffix(abs.Path, "/") && depth < maxDepth {
			enqueueDir(absUrl, depth+1)
			return
		}

		if !isSensitivePath(abs.Path) && !strings.HasSuffix(strings.ToLower(abs.Path), ".js") {
			return
		}

		if _, loaded := visitedFiles.LoadOrStore(absUrl, true); loaded {
			return
		}

		fi, err := headFile(absUrl)
		if err != nil {
			sendError(errCh, fmt.Errorf("head %s: %w", absUrl, err))
			return
		}
		resultsCh <- fi
		fmt.Printf("%s (%d) (%d)\n", fi.URL, fi.Status, fi.Length)
	})

	if !foundAny && strings.Contains(strings.ToLower(dirURL), "/wp-includes/") {
		runFallbackProbes(dirURL, allowedHost, visitedFiles, resultsCh, errCh)
	}
}

// --- Helpers ---

func isSensitivePath(p string) bool {
	l := strings.ToLower(p)
	if !strings.Contains(l, "/wp-includes/") {
		if strings.HasSuffix(l, "/wp-config.php") || strings.Contains(l, "/wp-admin/") {
			return false
		}
		return false
	}

	filename := path.Base(l)
	if filename == "version.php" || strings.HasSuffix(filename, "wp-db.php") || filename == "wp-db.php" {
		return true
	}
	if strings.HasPrefix(filename, "class-") && strings.HasSuffix(filename, ".php") {
		return true
	}

	susp := []string{"db", "config", "dump", "backup", "install", "upgrade", "secret", "credential", "credentials", "sql"}
	for _, s := range susp {
		if strings.Contains(filename, s) {
			return true
		}
	}

	exts := []string{".bak", ".old", ".sql", ".zip", ".save", ".dist", ".tar", ".gz"}
	for _, e := range exts {
		if strings.HasSuffix(filename, e) {
			return true
		}
	}

	return false
}

var wpIncludesFallback = []string{
	"version.php",
	"wp-db.php", "wp-db-backup.php", "db.php", "wp-db-backup.sql",
	"class-wpdb.php", "class-wp.php", "class-wpdb.php", "class-wp-xmlrpc-server.php",
	"class-IXR.php", "class-IXR-base64.php",
	"phpass-class.php", "class-phpass.php", "class-phpmailer.php",
	"SimplePie/Cache/DB.php", "SimplePie/Cache/MySQL.php",
	"backup.zip", "backup.sql", "backup.bak", "db.sql", "core.sql",
}

func runFallbackProbes(baseDir string, allowedHost string, visitedFiles *sync.Map, resultsCh chan<- FileInfo, errCh chan<- error) {
	if !strings.HasSuffix(baseDir, "/") {
		baseDir = baseDir + "/"
	}
	for _, fname := range wpIncludesFallback {
		candidate := baseDir + fname
		u, err := url.Parse(candidate)
		if err != nil {
			continue
		}
		if !hostAllowed(u.Hostname(), allowedHost) {
			continue
		}
		absStr := u.String()
		if _, loaded := visitedFiles.LoadOrStore(absStr, true); loaded {
			continue
		}
		fi, err := headFile(absStr)
		if err != nil {
			sendError(errCh, fmt.Errorf("fallback head %s: %w", absStr, err))
			continue
		}
		if fi.Status == 200 || fi.Status == 403 || fi.Status == 500 {
			resultsCh <- fi
			fmt.Printf("%s (%d) (%d) [fallback]\n", fi.URL, fi.Status, fi.Length)
		}
		time.Sleep(requestDelay)
	}
}

func headFile(target string) (FileInfo, error) {
	time.Sleep(requestDelay)
	ctx, cancel := context.WithTimeout(context.Background(), defaultTimeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "HEAD", target, nil)
	req.Header.Set("User-Agent", "SubRecon/1.0")
	client := &http.Client{Timeout: defaultTimeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		return FileInfo{}, err
	}
	defer resp.Body.Close()
	length := resp.ContentLength
	if length < 0 {
		length = 0
	}
	return FileInfo{
		URL:         target,
		Length:      length,
		Status:      resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		IsPHP:       strings.HasSuffix(strings.ToLower(target), ".php"),
		IsJS:        strings.HasSuffix(strings.ToLower(target), ".js"),
	}, nil
}

func hostAllowed(host, allowedHost string) bool {
	if host == "" || allowedHost == "" {
		return false
	}
	if strings.EqualFold(host, allowedHost) {
		return true
	}
	if strings.HasSuffix(strings.ToLower(host), "."+strings.ToLower(allowedHost)) {
		return true
	}
	return false
}

func normalizeDirURL(raw string) (string, error) {
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Scheme == "" {
		u.Scheme = "https"
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	u.Path = path.Clean(u.Path) + "/"
	return u.String(), nil
}

func sendError(errCh chan<- error, err error) {
	select {
	case errCh <- err:
	default:
	}
}

