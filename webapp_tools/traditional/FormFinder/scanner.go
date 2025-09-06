package main

import (
	"io"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"redstorm/core/utils"
)

// PrintFormElements scans the given URLs and returns a list of URLs that contain forms.
// Note: Function name changed to start with uppercase for export.
func PrintFormElements(urls []string, client *http.Client) []string {
	var workerCount int = utils.EstimateIdealThreads()
	var wg sync.WaitGroup
	urlChan := make(chan string, len(urls))
	resultChan := make(chan string, len(urls))
	var results []string

	worker := func() {
		defer wg.Done()
		for u := range urlChan {
			resp, err := client.Get(u)
			if err != nil {
				continue
			}

			body, err := io.ReadAll(resp.Body)
			if err != nil {
				resp.Body.Close()
				continue
			}
			resp.Body.Close()

			html := string(body)
			lowerHTML := strings.ToLower(html)

			if strings.Contains(lowerHTML, "<input") || strings.Contains(lowerHTML, "<textarea") {
				resultChan <- u
				fmt.Printf("Found form at: %s\n", u) // Progress indicator
			}
		}
	}

	wg.Add(workerCount)
	for i := 0; i < workerCount; i++ {
		go worker()
	}

	go func() {
		for u := range resultChan {
			results = append(results, u)
		}
	}()

	for _, u := range urls {
		urlChan <- u
	}
	close(urlChan)

	wg.Wait()
	close(resultChan)

	return results
}

