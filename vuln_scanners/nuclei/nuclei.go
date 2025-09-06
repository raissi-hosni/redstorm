package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatalf("Usage: %s <domain>", os.Args[0])
	}
	domain := os.Args[1]

	outDir := "./reports"
	if err := os.MkdirAll(outDir, 0755); err != nil {
		log.Fatalf("mkdir: %v", err)
	}

	fileName := fmt.Sprintf("%s_%s.jsonl", domain, time.Now().Format("2006-01-02_15-04-05"))
	outPath := filepath.Join(outDir, fileName)

	/*// ensure templates exist
	if _, err := os.Stat("templates/.git"); os.IsNotExist(err) {
		log.Println("📦 Cloning nuclei-templates …")
		exec.Command("git", "clone", "--depth", "1",
			"https://github.com/projectdiscovery/nuclei-templates.git", "templates").Run()
	}*/

	cmd := exec.Command(
		"nuclei",
		"-u", domain,
		"-t", "templates/",
		"-jsonl",
		"-o", outPath,
	)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	log.Printf("🚀 Scanning %s …", domain)
	if err := cmd.Run(); err != nil {
		log.Fatalf("nuclei failed: %v", err)
	}

	fmt.Printf("✅ Nuclei JSON saved to %s\n", outPath)
}