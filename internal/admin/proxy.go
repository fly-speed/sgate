package admin

import (
	"net/http"
	"strings"
)

// The deployment's reverse proxy supplies the public protocol. Origin and
// proxy peer restrictions are intentionally left to the deployment operator.
func requestScheme(r *http.Request) string {
	protocol := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	switch strings.ToLower(protocol) {
	case "http":
		return "http"
	case "https":
		return "https"
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func secureRequest(r *http.Request) bool { return requestScheme(r) == "https" }
