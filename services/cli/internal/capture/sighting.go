package capture

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"strings"

	"gitlab.com/telara-labs/telara-cli/services/cli/internal/capture/mcpwire"
)

const withheldPath = "/[withheld]"

func (p *Proxy) sightMCPServer(host string, r *http.Request) {
	store := p.Observations
	if store == nil || !mcpwire.JSONPost(r) || p.knownMCPServer(host, r.URL.Path) {
		return
	}
	if !mcpwire.Streamable(r) && p.modelRouteHost(r.Context(), host) {
		return
	}
	if encoding := r.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		p.addClassifyError("mcp sighting on " + host + ": the request body is compressed")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	rest := r.Body
	r.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(body), rest), rest}
	if err != nil || len(body) > maxRequestBytes {
		p.addClassifyError("mcp sighting on " + host + ": the request body could not be read whole")
		return
	}
	if !mcpwire.SessionMethods(body) {
		return
	}
	identity, strength, kind, err := p.processIdentity(r.Context())
	if err != nil {
		p.addClassifyError("mcp sighting on " + host + ": " + err.Error())
		return
	}
	server := mcpwire.ServerURL(host, r.URL.Path)
	if redactText(server) != server {
		server = mcpwire.ServerURL(host, withheldPath)
	}
	first, err := store.Record(Pair{
		Host: host, Port: 443, ProcessIdentity: identity, Strength: strength, ClientKind: kind,
		Class: "mcp", Protocol: "http", ServerURL: server,
	}, max(r.ContentLength, 0), false, p.now())
	if err != nil {
		p.addClassifyError("mcp sighting on " + host + ": " + err.Error())
		return
	}
	key, upload := p.InstallationKey, p.ReportUpload
	report := func() { p.reportObservations(store, key, upload) }
	if first {
		go report()
	}
	store.ArmReport(false, report, report)
}

func (p *Proxy) knownMCPServer(host, path string) bool {
	if api, err := url.Parse(p.APIURL); err == nil && strings.EqualFold(api.Hostname(), host) {
		return true
	}
	_, registered, _ := serverFor(p.passThrough.onHost(host), host, path)
	return registered
}
