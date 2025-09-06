package main

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"redstorm/core/utils"
)

var filter = []string{
	"Aucun résultat",
	"introuvable",
	"NOT_FOUND",
	"404",
	"DEPLOYMENT_NOT_FOUND",
}

var wantedStatuses = map[int]bool{
	200: true,
	204: true,
	301: true,
	302: true,
	401: true,
	403: true,
	405: true,
	500: true,
}



func GoBruteForce(domain string, wordlist []string, client *http.Client) ([]string, error) {
	var (
		threads    = utils.EstimateIdealThreads() - 3
		index      = 0
		counter    = 0
		indexMu    sync.Mutex
		resultMu   sync.Mutex
		printMu    sync.Mutex
		wg         sync.WaitGroup
		result     []string
		seen       = make(map[string]bool)
		listLength = len(wordlist)
	)

	// Safety: ensure at least 1 thread and cap
	if threads < 1 {
		threads = 1
	}
	if threads > 50 {
		threads = 50
	}

	// Thread-safe get next word
	getWord := func() (string, bool) {
		indexMu.Lock()
		defer indexMu.Unlock()
		if index >= listLength {
			return "", false
		}
		w := wordlist[index]
		index++
		return w, true
	}

	worker := func() {
		defer wg.Done()
		for {
			word, ok := getWord()
			if !ok {
				return
			}
			word = strings.TrimSpace(word)
			if word == "" {
				// skip empty lines
				indexMu.Lock()
				counter++
				indexMu.Unlock()
				continue
			}

			// Build URL safely
			escaped := url.PathEscape(strings.TrimLeft(word, "/"))
			u := &url.URL{
				Scheme: "https",
				Host:   domain,
				Path:   path.Join("/", escaped),
			}
			fullURL := u.String()

			req, err := http.NewRequest("GET", fullURL, nil)
			if err != nil {
				continue
			}
			req.Header.Set("User-Agent", "SubRecon/1.0")

			// Do request
			resp, err := client.Do(req)
			if err != nil {
				// you may want to log or count errors
				indexMu.Lock()
				counter++
				indexMu.Unlock()
				continue
			}

			status := resp.StatusCode

			// Only read body for statuses we care about; limit how much we read
			if wantedStatuses[status] {
				// limit body read to avoid huge allocations
				limitReader := io.LimitReader(resp.Body, 64*1024) // 64KB
				bodyBytes, err := io.ReadAll(limitReader)
				resp.Body.Close()
				if err == nil {
					body := string(bodyBytes)
					skip := false
					for _, sentence := range filter {
						if strings.Contains(strings.ToLower(body), strings.ToLower(sentence)) {
							skip = true
							break
						}
					}
					if !skip {
						printMu.Lock()
						fmt.Printf("\n\033[33m[bruteForce] %s (%d)\033[0m\n", fullURL, status)
						printMu.Unlock()

						resultMu.Lock()
						if !seen[fullURL] {
							result = append(result, fullURL)
							seen[fullURL] = true
						}
						resultMu.Unlock()
					}
				}
			} else {
				// Not wanted -> close body to release connection
				resp.Body.Close()
			}

			// Progress output (synchronized)
			printMu.Lock()
			indexMu.Lock()
			counter++
			fmt.Printf("\rProgress: %d/%d words processed", counter, listLength)
			indexMu.Unlock()
			printMu.Unlock()
		}
	}

	// Start workers
	for i := 0; i < threads; i++ {
		wg.Add(1)
		go worker()
	}

	wg.Wait()
	fmt.Println()
	return result, nil
}



