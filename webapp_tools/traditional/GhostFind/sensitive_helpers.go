package main

import (
	"net/url"
	"path/filepath"
	"strings"
)

// isPotentiallyVulnerablePHP returns true for filenames/paths that are high-value
// for WordPress triage (config/db/backups/class-*.php/version, etc.)
func isPotentiallyVulnerablePHP(raw string) bool {
	// try to parse as URL — if it fails, treat raw as a path
	var p string
	if u, err := url.Parse(raw); err == nil {
		p = u.Path
	} else {
		p = raw
	}

	filename := strings.ToLower(filepath.Base(p))

	// exact high-value filenames
	high := []string{
		"wp-config.php",
		"wp-config-sample.php",
		"db.php",
		"wp-db.php",
		"install.php",
		"upgrade.php",
		"update.php",
		"backup.php",
		"dump.sql",
		"version.php",
	}

	for _, h := range high {
		if filename == h {
			return true
		}
	}

	// class-*.php files in WP are often interesting
	if strings.HasPrefix(filename, "class-") && strings.HasSuffix(filename, ".php") {
		return true
	}

	// suspicious keywords inside filename
	keywords := []string{
		"db", "config", "dump", "backup", "credential", "credentials",
		"secret", "passwd", "password", "sql", "credential", "auth",
	}
	for _, k := range keywords {
		if strings.Contains(filename, k) {
			return true
		}
	}

	// backup/archive file extensions
	backupExts := []string{".bak", ".old", ".sql", ".zip", ".tar", ".gz", ".save", ".dist"}
	for _, e := range backupExts {
		if strings.HasSuffix(filename, e) {
			return true
		}
	}

	// also treat any file under wp-includes named version.php or class-* as high-value
	lowerPath := strings.ToLower(p)
	if strings.Contains(lowerPath, "/wp-includes/") {
		if filename == "version.php" {
			return true
		}
		if strings.HasPrefix(filename, "class-") && strings.HasSuffix(filename, ".php") {
			return true
		}
	}

	return false
}

