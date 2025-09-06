package main

import (
	"fmt"
	"net"
	"sync"
	"redstorm/core/utils"
)

func discoverDns(domain string, wordlist []string) ([]string, error) {
	var (
		threads    = utils.EstimateIdealThreads()
		index      = 0
		mu         sync.Mutex
		result     []string
		wg         sync.WaitGroup
		listLength = len(wordlist)
	)

	if threads > 50 {
		threads = 50
	}
	fmt.Printf("threads : %d\n", threads)

	// Thread-safe function to get the next word
	getWord := func() (string, bool, int) {
		mu.Lock()
		defer mu.Unlock()

		if index >= listLength {
			return "", false, index
		}
		word := wordlist[index]
		index++
		// Return current index for progress
		return word, true, index
	}

	// Worker function — each thread does this
	worker := func() {
		defer wg.Done()
		for {
			word, ok, currentIndex := getWord()
			if !ok {
				return // no more words
			}

			// Print progress on the same line
			fmt.Printf("\rProgress: %d/%d words processed", currentIndex, listLength)

			url := word + "." + domain
			exists, err := DNSRecordExists(url)
			if err != nil {
				continue // skip if error (e.g. timeout)
			}

			if exists {
				fmt.Printf("\n\033[34m[dns] %s (FOUND)\033[0m\n", url)
				mu.Lock()
				result = append(result, url)
				mu.Unlock()
			}
		}
	}

	// Start workers
	for i := 0; i < threads; i++ {
		wg.Add(1)
		go worker()
	}

	wg.Wait()
	// After done, print a new line to clear the progress line
	fmt.Println()

	return result, nil
}

func DNSRecordExists(hostname string) (bool, error) {
	_, err := net.LookupHost(hostname)
	if err != nil {
		if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
