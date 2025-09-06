module api

go 1.24.4

replace redstorm/core/utils => ../../core/utils

replace redstorm/core/utils/db => ../../core/utils/db

require github.com/elazarl/goproxy v1.7.2

require (
	golang.org/x/net v0.35.0 // indirect
	golang.org/x/text v0.22.0 // indirect
)
