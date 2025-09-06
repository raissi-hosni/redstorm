package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s <domain>\n", os.Args[0])
		os.Exit(1)
	}

	target := os.Args[1] // first argument after program name
	outDir := "./reports/nmap"
	if err := os.MkdirAll(outDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir: %v\n", err)
		os.Exit(1)
	}

	filename := fmt.Sprintf("%s_%s.xml",
		time.Now().Format("2006-01-02_15-04-05"),
		target)
	outPath := filepath.Join(outDir, filename)

	cmd := exec.Command("nmap", "-sV", "-oX", "-", target)
	outFile, err := os.Create(outPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "create file: %v\n", err)
		os.Exit(1)
	}
	defer outFile.Close()

	// Tee output to file and terminal
	cmd.Stdout = io.MultiWriter(outFile, os.Stdout)
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "nmap failed: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("\n✅  nmap XML saved to %s\n", outPath)
}