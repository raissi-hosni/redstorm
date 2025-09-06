module recontool

go 1.24.4

require (
	github.com/projectdiscovery/wappalyzergo v0.2.40
	go.mongodb.org/mongo-driver v1.17.4
	redstorm/core/utils/db v0.0.0-00010101000000-000000000000
)

require (
	github.com/golang/snappy v1.0.0 // indirect
	github.com/klauspost/compress v1.16.7 // indirect
	github.com/montanaflynn/stats v0.7.1 // indirect
	github.com/xdg-go/pbkdf2 v1.0.0 // indirect
	github.com/xdg-go/scram v1.1.2 // indirect
	github.com/xdg-go/stringprep v1.0.4 // indirect
	github.com/youmark/pkcs8 v0.0.0-20240726163527-a2c0da244d78 // indirect
	golang.org/x/crypto v0.40.0 // indirect
	golang.org/x/net v0.42.0 // indirect
	golang.org/x/sync v0.16.0 // indirect
	golang.org/x/text v0.27.0 // indirect
)

replace github.com/likexian/whois => github.com/likexian/whois v1.15.6

replace github.com/likexian/whois-parser-go => github.com/likexian/whois-parser v1.24.20

replace redstorm/core/utils/db => ../../../core/utils/db
