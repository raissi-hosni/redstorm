package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

type CertInfo struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Serial    string    `json:"serial"`
	Algorithm string    `json:"algorithm"`
}

type ReconData struct {
	Domain        string               `json:"domain"`
	IPs           []string             `json:"ips"`
	ReverseDNS    map[string][]string  `json:"reverse_dns"`
	MX            []string             `json:"mx"`
	NS            []string             `json:"ns"`
	TXT           []string             `json:"txt"`
	HTTPSCerts    []CertInfo           `json:"https_certs"`
	FaviconSHA256 string               `json:"favicon_sha256"`
	FetchedURL    string               `json:"fetched_url"`
	BodyLen       int                  `json:"body_len"`
	Technologies  []string             `json:"technologies"`
	Languages     []string             `json:"languages"`
	PHPVersion    string               `json:"php_version"`
}

func main() {
	urlPtr := flag.String("u", "", "Target domain (e.g., example.com)")
	flag.Parse()

	if *urlPtr == "" {
		fmt.Println("Usage: ./recontool -u <domain>")
		os.Exit(1)
	}

	domain := *urlPtr
	data := ReconData{
		Domain:     domain,
		ReverseDNS: make(map[string][]string),
	}

	var mu sync.Mutex
	var wg sync.WaitGroup

	// IPs & Reverse DNS
	wg.Add(1)
	go func() {
		defer wg.Done()
		ips, err := net.LookupIP(domain)
		if err != nil {
			return
		}
		mu.Lock()
		for _, ip := range ips {
			data.IPs = append(data.IPs, ip.String())
		}
		mu.Unlock()

		var rWg sync.WaitGroup
		for _, ip := range ips {
			rWg.Add(1)
			go func(ipStr string) {
				defer rWg.Done()
				ptrs, err := net.LookupAddr(ipStr)
				if err == nil && len(ptrs) > 0 {
					mu.Lock()
					data.ReverseDNS[ipStr] = ptrs
					mu.Unlock()
				}
			}(ip.String())
		}
		rWg.Wait()
	}()

	// MX records
	wg.Add(1)
	go func() {
		defer wg.Done()
		mxRecords, err := net.LookupMX(domain)
		if err != nil {
			return
		}
		mu.Lock()
		for _, mx := range mxRecords {
			data.MX = append(data.MX, fmt.Sprintf("%s (pref %d)", mx.Host, mx.Pref))
		}
		mu.Unlock()
	}()

	// NS records
	wg.Add(1)
	go func() {
		defer wg.Done()
		nsRecords, err := net.LookupNS(domain)
		if err != nil {
			return
		}
		mu.Lock()
		for _, ns := range nsRecords {
			data.NS = append(data.NS, ns.Host)
		}
		mu.Unlock()
	}()

	// TXT records
	wg.Add(1)
	go func() {
		defer wg.Done()
		txtRecords, err := net.LookupTXT(domain)
		if err != nil {
			return
		}
		mu.Lock()
		data.TXT = append(data.TXT, txtRecords...)
		mu.Unlock()
	}()

	// HTTPS certs
	wg.Add(1)
	go func() {
		defer wg.Done()
		getHTTPSCerts(domain, &data, &mu)
	}()

	// Favicon + body length + tech detection + PHP version
	wg.Add(1)
	go func() {
		defer wg.Done()
		fetchSiteData(domain, &data, &mu)
	}()

	wg.Wait()

	// --- MongoDB insertion ---
	client, err := mongo.Connect(context.Background(), options.Client().ApplyURI("mongodb://127.0.0.1:27017"))
	if err != nil {
		fmt.Println("[!] MongoDB connection failed:", err)
		return
	}
	defer client.Disconnect(context.Background())
	fmt.Println("[+] Connected to MongoDB successfully")

	coll := client.Database("recondb").Collection("tech")
	// clear previous data
	_, _ = coll.DeleteMany(context.Background(), bson.M{})
	fmt.Println("[+] Cleared previous recon data")

	_, err = coll.InsertOne(context.Background(), data)
	if err != nil {
		fmt.Println("[!] Failed to insert recon data:", err)
		return
	}
	fmt.Println("[+] Recon data inserted successfully!")

	jsonOutput, _ := json.MarshalIndent(data, "", "  ")
	fmt.Println(string(jsonOutput))
}

// --- HTTPS certs ---
func getHTTPSCerts(domain string, data *ReconData, mu *sync.Mutex) {
	conn, err := tls.Dial("tcp", domain+":443", &tls.Config{})
	if err != nil {
		return
	}
	defer conn.Close()

	var certs []CertInfo
	for _, cert := range conn.ConnectionState().PeerCertificates {
		certs = append(certs, CertInfo{
			Subject:   cert.Subject.String(),
			Issuer:    cert.Issuer.String(),
			NotBefore: cert.NotBefore,
			NotAfter:  cert.NotAfter,
			Serial:    cert.SerialNumber.String(),
			Algorithm: cert.SignatureAlgorithm.String(),
		})
	}

	mu.Lock()
	data.HTTPSCerts = certs
	mu.Unlock()
}

// --- Site data fetch ---
func fetchSiteData(domain string, data *ReconData, mu *sync.Mutex) {
	url := "https://" + domain
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return
	}

	var faviconHash string
	var favWg sync.WaitGroup
	favWg.Add(1)
	go func() {
		defer favWg.Done()
		favResp, err := http.Get(url + "/favicon.ico")
		if err != nil {
			return
		}
		defer favResp.Body.Close()
		favData, _ := io.ReadAll(favResp.Body)
		hash := sha256.Sum256(favData)
		faviconHash = hex.EncodeToString(hash[:])
	}()

	wapp, _ := wappalyzer.New()
	techsMap := wapp.Fingerprint(resp.Header, body)
	var techs []string
	for tech := range techsMap {
		techs = append(techs, tech)
	}

	langs := detectLanguages(resp.Header, string(body), techs)
	phpVersion := detectPHPVersion(string(body), techs, resp.Header)

	favWg.Wait()
	mu.Lock()
	data.BodyLen = len(body)
	data.FetchedURL = url
	data.FaviconSHA256 = faviconHash
	data.Technologies = techs
	data.Languages = langs
	data.PHPVersion = phpVersion
	mu.Unlock()
}

// --- Language detection ---
func detectLanguages(headers http.Header, body string, techs []string) []string {
	langSet := make(map[string]bool)
	bodyLower := strings.ToLower(body)

	if strings.Contains(bodyLower, "wordpress") || strings.Contains(bodyLower, "wp-") {
		langSet["PHP"] = true
	}

	if strings.Contains(bodyLower, "react") || strings.Contains(bodyLower, "vue") ||
		strings.Contains(bodyLower, "angular") {
		langSet["JavaScript"] = true
	}

	return mapKeys(langSet)
}

func mapKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// --- PHP version detection ---
func detectPHPVersion(html string, detectedTechs []string, headers http.Header) string {
	// headers first
	xPowered := headers.Get("X-Powered-By")
	if xPowered != "" {
		re := regexp.MustCompile(`PHP/?([0-9.]+)?`)
		if match := re.FindStringSubmatch(xPowered); len(match) > 1 {
			return match[1]
		}
	}

	// meta generator tag
	metaRe := regexp.MustCompile(`<meta\s+name=["']?generator["']?\s+content=["']([^"']+)["']`)
	if match := metaRe.FindStringSubmatch(html); len(match) > 1 {
		content := match[1]
		if strings.Contains(strings.ToLower(content), "wordpress") {
			re := regexp.MustCompile(`WordPress\s*([0-9.]+)`)
			if wpMatch := re.FindStringSubmatch(content); len(wpMatch) > 1 {
				return guessPHPFromWordPressVersion(wpMatch[1])
			}
		}
	}

	// tech detection mapping
	for _, tech := range detectedTechs {
		if strings.HasPrefix(strings.ToLower(tech), "woocommerce:") {
			version := strings.TrimPrefix(strings.ToLower(tech), "woocommerce:")
			return guessPHPFromWooCommerceVersion(version)
		}
	}

	return ""
}

func guessPHPFromWordPressVersion(version string) string {
	verMap := map[string]string{
		"5.9": "7.4", "5.8": "7.4", "5.7": "7.4",
		"5.6": "7.3", "5.5": "7.3", "5.4": "7.2",
		"5.3": "7.2", "5.2": "7.1", "5.1": "7.0",
		"5.0": "5.6",
	}
	for wpVer, phpVer := range verMap {
		if strings.HasPrefix(version, wpVer) {
			return phpVer
		}
	}
	return ""
}

func guessPHPFromWooCommerceVersion(version string) string {
	verMap := map[string]string{
		"7.5": "7.4", "7.4": "7.4", "7.3": "7.4",
		"6.9": "7.3", "6.8": "7.3", "6.7": "7.2",
	}
	for wcVer, phpVer := range verMap {
		if strings.HasPrefix(version, wcVer) {
			return phpVer
		}
	}
	return ""
}

