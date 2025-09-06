package main

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"strings"
	"net/http"
	"sync"

	"github.com/fatih/color"
	"redstorm/core/utils"
)

// Improved email regex: case-insensitive, standard structure
var emailRegex = regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}`)

// Check if an email is likely real (filter out assets and hashes)
func isLikelyRealEmail(email string) bool {
	lower := strings.ToLower(email)

	// Ignore common image/static file formats
	imageExts := []string{".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp"}
	for _, ext := range imageExts {
		if strings.HasSuffix(lower, ext) {
			return false
		}
	}

	// Ignore very long hex-like hashes before @
	parts := strings.SplitN(email, "@", 2)
	if len(parts) > 0 && len(parts[0]) > 25 && regexp.MustCompile(`^[a-f0-9]+$`).MatchString(parts[0]) {
		return false
	}

	return true
}

func processURLs(urls []string,client *http.Client) {

	jobs := make(chan string, len(urls))
	var emails sync.Map
	var wg sync.WaitGroup

	workerCount := utils.EstimateIdealThreads()
	wg.Add(workerCount)

	// Start workers
	for i := 0; i < workerCount; i++ {
		go func(id int) {
			defer wg.Done()
			for url := range jobs {
				fmt.Printf("[Worker %d] Fetching: %s\n", id, url)
				resp, err := client.Get(url)
				if err != nil {
					//fmt.Printf("[Worker %d] Error fetching %s: %v\n", id, url, err)
					continue
				}

				scanner := bufio.NewScanner(resp.Body)
				for scanner.Scan() {
					line := scanner.Text()
					found := emailRegex.FindAllString(line, -1)
					for _, email := range found {
						if isLikelyRealEmail(email) {
							emails.Store(email, struct{}{})
						}
					}
				}
				resp.Body.Close()
			}
		}(i + 1)
	}

	// Feed jobs
	for _, url := range urls {
		jobs <- url
	}
	close(jobs)

	// Wait for workers to finish
	wg.Wait()

	// Save results to file
	outputFile := "../../../core/results/emails.txt"
	file, err := os.Create(outputFile)
	if err != nil {
		color.Red("Failed to create output file: %v", err)
		return
	}
	defer file.Close()

	fmt.Println("\n=== Emails found ===")
	emails.Range(func(key, _ interface{}) bool {
		email := key.(string)
		fmt.Println(email)
		file.WriteString(email + "\n")
		return true
	})

	color.Green("\nEmails saved to %s", outputFile)
}



