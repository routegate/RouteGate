package httpx

import (
	"net"
	"net/http"
)

// RequestUsesHTTPS accepts TLS or HTTPS established by the loopback proxy.
func RequestUsesHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	// The opt-in Manager listens on loopback, behind the installed proxy
	// which replaces this header with the scheme of the original request.
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	values := r.Header.Values("X-Forwarded-Proto")
	return err == nil && net.ParseIP(host).IsLoopback() && len(values) == 1 && values[0] == "https"
}
