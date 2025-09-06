package utils

import "strings"

// URLHasSuffix checks if a URL's path ends with the given suffix
func URLHasSuffix(u string, suffix string) bool {
    return strings.HasSuffix(u, suffix)
}

