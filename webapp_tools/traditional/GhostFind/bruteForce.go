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

// GoBruteForce brute forces paths using concurrent requests
func GoBruteForce(domain string, wordlist []string, client *http.Client) ([]BruteResult, error) {
	threads := utils.EstimateIdealThreads()
	if threads < 1 {
		threads = 1
	}

	var (
		index      = 0
		counter    = 0
		indexMu    sync.Mutex
		resultMu   sync.Mutex
		printMu    sync.Mutex
		wg         sync.WaitGroup
		results    []BruteResult
		seen       = make(map[string]bool)
		listLength = len(wordlist)
	)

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
				indexMu.Lock()
				counter++
				indexMu.Unlock()
				continue
			}

			escaped := url.PathEscape(strings.TrimLeft(word, "/"))
			u := &url.URL{
				Scheme: "https",
				Host:   domain,
				Path:   path.Join("/", escaped),
			}
			fullURL := u.String()
			isPHP := strings.HasSuffix(strings.ToLower(fullURL), ".php")

			req, err := http.NewRequest("GET", fullURL, nil)
			if err != nil {
				continue
			}
			req.Header.Set("User-Agent", "SubRecon/1.0")

			resp, err := client.Do(req)
			if err != nil {
				continue
			}

			bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			resp.Body.Close()
			bodyLen := len(bodyBytes)
			status := resp.StatusCode

			// Check for vulnerability indicators in PHP files
			if isPHP && status == 200 {
				body := string(bodyBytes)
				if strings.Contains(body, "DB_PASSWORD") || 
				   strings.Contains(body, "Fatal error") || 
				   strings.Contains(body, "mysql_connect") {
					printMu.Lock()
					fmt.Printf("\n\033[31m[VULN] %s (%d) (%d)\033[0m\n", fullURL, status, bodyLen)
					printMu.Unlock()
				}
			}

			if status == 200 || status == 403 || status == 401 {
				printMu.Lock()
				colorCode := "\033[33m" // Yellow for normal
				if isPHP {
					colorCode = "\033[35m" // Purple for PHP files
				}
				fmt.Printf("\n%s[bruteForce] %s (%d) (%d)\033[0m\n", colorCode, fullURL, status, bodyLen)
				printMu.Unlock()

				resultMu.Lock()
				if !seen[fullURL] {
					results = append(results, BruteResult{
						File:       fullURL,
						Status:     status,
						BodyLength: bodyLen,
						IsPHP:      isPHP,
					})
					seen[fullURL] = true
				}
				resultMu.Unlock()
			}

			printMu.Lock()
			indexMu.Lock()
			counter++
			fmt.Printf("\rProgress: %d/%d words processed", counter, listLength)
			indexMu.Unlock()
			printMu.Unlock()
		}
	}

	for i := 0; i < threads; i++ {
		wg.Add(1)
		go worker()
	}

	wg.Wait()
	fmt.Println()
	return results, nil
}
