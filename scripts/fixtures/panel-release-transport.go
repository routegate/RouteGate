//go:build routegate_panel_rehearsal

// Copied into internal/updates only for the unsigned, disposable RC baseline.
// Never compiled into a signed RouteGate release.
package updates

import (
	"net/http"
	"strings"

	"github.com/routegate/routegate/backend/internal/buildinfo"
)

type panelReleaseFixtureTransport struct {
	normal  http.RoundTripper
	fixture http.RoundTripper
}

func (t panelReleaseFixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Keep the real discovery and download URL construction, but route only
	// this rehearsal's exact public release paths to the loopback fixture.
	raw := req.URL.String()
	if req.Method != http.MethodGet ||
		(raw != officialLatestReleaseEndpoint && !strings.HasPrefix(raw, officialReleaseAssetBase+"/v0.2.0/")) {
		return t.normal.RoundTrip(req)
	}
	local := req.Clone(req.Context())
	local.URL.Scheme = "http"
	local.URL.Host = "127.0.0.1:17890"
	local.Host = req.URL.Host
	return t.fixture.RoundTrip(local)
}

func init() {
	if buildinfo.Version != "v0.2.0-rc.999" {
		panic("panel release fixture is restricted to the unsigned synthetic RC")
	}
	base := http.DefaultTransport.(*http.Transport)
	fixture := base.Clone()
	fixture.Proxy = nil
	http.DefaultTransport = panelReleaseFixtureTransport{normal: base, fixture: fixture}
}
