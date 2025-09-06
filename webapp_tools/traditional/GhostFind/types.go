package main

// FileInfo is your project's structure to hold discovered file metadata.
type FileInfo struct {
	URL         string
	Length      int64
	Status      int
	ContentType string
	IsPHP       bool
	IsJS        bool
}

// BruteResult represents a discovered path from brute-forcing
type BruteResult struct {
	File       string
	Status     int
	BodyLength int
	IsPHP      bool
}
