// Package render turns a desired Route into the text of its nginx vhost file.
//
// Two shapes are produced, selected by certRef:
//
//   - platform subdomains (certRef "wildcard:<root>"): a single HTTPS server on
//     the internal 127.0.0.1:8443 tier using the wildcard certificate material
//     configured for that root domain.
//   - custom domains (certRef equal to the configured Let's Encrypt ref): a
//     per-domain Let's Encrypt cert. Because
//     the LE cert does not exist until certbot runs, rendering is two-phase — a
//     challenge-only :80 vhost (webroot reachable, site proxied over HTTP) until
//     the cert lands, then the full :80-redirect + :8443-HTTPS vhost.
//
// The websocket-aware proxy directives are a single shared snippet (proxyCommon)
// inlined into every location so each FQDN remains exactly one self-contained file
// — nothing outside /etc/nginx/pickle.d/<fqdn>.conf is written.
package render

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/template"

	"github.com/pnuops/pickle-proxy-agent/internal/model"
	"github.com/pnuops/pickle-proxy-agent/internal/sourcepolicy"
)

// CertPair is one certificate/key pair on disk.
type CertPair struct {
	Cert string
	Key  string
}

// Params carries the deploy-time settings render needs that are not part of a Route.
type Params struct {
	HTTPSListen string // 127.0.0.1:8443
	// TargetNetwork is the only permitted guest target network; zero keeps the legacy default.
	TargetNetwork netip.Prefix
	// HTTPProxyListen accepts PROXY protocol separately from the ordinary HTTP socket.
	HTTPProxyListen       string
	HTTPProxyTrustedPeers []netip.Addr
	// HTTPMetadataListen is a plain peer-only Host/ACME listener, separate from PROXY traffic.
	HTTPMetadataListen       string
	HTTPMetadataTrustedPeers []netip.Addr
	// IngressMarker is optional; an absent configured file closes site backends.
	IngressMarker string
	// LECertRef is the one certRef that means "per-domain Let's Encrypt". It is
	// matched exactly rather than treated as a catch-all: a ref this agent does
	// not recognise is far more likely to come from a pickle-api on the other
	// side of a contract change than to be a custom domain, and treating it as
	// one would drive a public certificate issuance for a platform subdomain.
	LECertRef string
	// WildcardCerts is the certificate material per platform root domain. A route
	// naming a root that is absent here is refused: rendering it with whatever
	// other pair happened to be configured would serve a certificate that does
	// not cover the name, which fails in the browser rather than here.
	WildcardCerts map[string]CertPair
	Webroot       string
	// SiteLimits emits the default per-site request and connection limits into
	// every rendered HTTPS vhost. Nothing filters this traffic ahead of the
	// origin, so those limits are all that stands between a published site and a
	// flood. It is a flag rather than an unconditional block because the limits
	// name zones defined outside anything this agent writes: see siteLimits.
	SiteLimits bool
}

// proxyCommon is the shared, websocket-upgrade-aware proxy block. `$connection_upgrade`
// comes from the `map $http_upgrade $connection_upgrade` defined once in the base
// nginx http{} context by the deploy (see scripts/nginx/pickle-base.conf).
//
// X-Real-IP carries $remote_addr because the vhost has already restored the peer
// from the PROXY header the TLS tier prepends (`set_real_ip_from 127.0.0.1;
// real_ip_header proxy_protocol`, emitted by both HTTPS templates below), so
// $remote_addr is the true client for every request. Nothing terminates traffic
// ahead of this host, so no request header carries a client address worth
// believing: forwarding one instead would let anyone able to reach the origin
// choose the address the site and the audit trail record.
const proxyCommon = `        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
`

// siteLimits is the default per-site bound, emitted into the location block of both
// HTTPS templates when Params.SiteLimits is set. The burst allows a page and its
// assets to load in one go; the connection cap is per client address, which is the
// PROXY-restored peer rather than anything the request can claim.
//
// The two zones are declared once in the base http{} context, which the agent does
// not write. They need only exist by the end of the parse, so where they are declared
// relative to a rendered vhost does not matter. Existing at all does: a vhost naming a
// zone declared nowhere fails `nginx -t` for the entire configuration rather than for
// the one file. That is why this is a flag, so an agent on a host whose base config
// does not carry the zones yet runs with it off until they land.
const siteLimits = `        limit_req zone=pickle_site burst=60 nodelay;
        limit_conn pickle_site_perip 50;
`

type vhostData struct {
	FQDN                  string
	FQDNPattern           string
	Generation            int64
	Kind                  string
	Target                string
	HTTPSListen           string
	CertPath              string
	KeyPath               string
	Webroot               string
	ProxyCommon           string
	Limits                string
	SourcePolicy          string
	HTTPProxyListen       string
	HTTPProxyTrustedPeers []netip.Addr
	HasSourcePolicy       bool
	HTTPMetadataListen    string
	MetadataPeerPattern   string
	IngressMarker         string
}

// metadataTmpl never proxies to a VM. Host presence is available before certbot
// completes; the site's actual HTTPS source policy stays on the separate vhost.
const metadataTmpl = `{{if .HTTPMetadataListen}}
server {
    listen {{.HTTPMetadataListen}};
    server_name {{.FQDN}};

    if ($realip_remote_addr !~ "^({{.MetadataPeerPattern}})$") { return 403; }
    if ($http_host !~* "^{{.FQDNPattern}}(:80)?$") { return 421; }
    if ($args != "") { return 404; }

    location = /__pickle_vm_host {
        if ($request_method != HEAD) { return 405; }
        return 204;
    }
    location ^~ /.well-known/acme-challenge/ {
        if ($request_method !~ "^(GET|HEAD)$") { return 405; }
        if ($request_uri !~ "^/\.well-known/acme-challenge/[A-Za-z0-9_-]{1,128}$") { return 404; }
        root {{.Webroot}};
        default_type text/plain;
        try_files $uri =404;
    }
    location / { return 404; }
}
{{end}}`

// A metadata relay owns public HTTP. Its origin serves metadata and any
// explicitly configured PROXY listener.
const customHTTPListen = `{{if not .HTTPMetadataListen}}    listen 80;
{{end}}{{if .HTTPProxyListen}}    listen {{.HTTPProxyListen}} proxy_protocol;
{{range .HTTPProxyTrustedPeers}}    set_real_ip_from {{.}};
{{end}}    real_ip_header proxy_protocol;
{{else if .HasSourcePolicy}}    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;
{{end}}`

var platformTmpl = template.Must(template.New("platform").Parse(
	`# Managed by pickle-proxy-agent — do not edit by hand.
# fqdn={{.FQDN}} generation={{.Generation}} kind={{.Kind}}
` + metadataTmpl + `
server {
    listen {{.HTTPSListen}} ssl proxy_protocol;
    http2 on;
    server_name {{.FQDN}};

    if ($ssl_server_name !~* "^{{.FQDNPattern}}$") { return 421; }
    if ($http_host !~* "^{{.FQDNPattern}}(:443)?$") { return 421; }
{{if .IngressMarker}}    if (!-f {{.IngressMarker}}) { return 503; }
{{end}}

    ssl_certificate     {{.CertPath}};
    ssl_certificate_key {{.KeyPath}};

    # This socket's only peer is the TLS-terminating stream tier, which prepends a
    # PROXY header carrying the true public peer; restore it into $remote_addr,
    # which is what the proxy block below forwards as X-Real-IP. The listen line
    # has to declare proxy_protocol for the same reason the hand-written vhosts
    # on this socket do: nginx takes the socket's protocol options from one
    # server block, so a vhost that omits it disagrees with its neighbours and
    # nginx warns on every reload.
    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;

    location / {
{{.SourcePolicy}}{{.Limits}}        proxy_pass http://{{.Target}};
{{.ProxyCommon}}    }
}
`))

var customHTTPSTmpl = template.Must(template.New("customHTTPS").Parse(
	`# Managed by pickle-proxy-agent — do not edit by hand.
# fqdn={{.FQDN}} generation={{.Generation}} kind={{.Kind}}
` + metadataTmpl + `
{{if or (not .HTTPMetadataListen) .HTTPProxyListen}}
server {
` + customHTTPListen + `    server_name {{.FQDN}};

    location /.well-known/acme-challenge/ {
        root {{.Webroot}};
    }
    location / {
        return 301 https://$host$request_uri;
    }
}
{{end}}
server {
    listen {{.HTTPSListen}} ssl proxy_protocol;
    http2 on;
    server_name {{.FQDN}};

    if ($ssl_server_name !~* "^{{.FQDNPattern}}$") { return 421; }
    if ($http_host !~* "^{{.FQDNPattern}}(:443)?$") { return 421; }
{{if .IngressMarker}}    if (!-f {{.IngressMarker}}) { return 503; }
{{end}}

    ssl_certificate     {{.CertPath}};
    ssl_certificate_key {{.KeyPath}};

    # This socket's only peer is the TLS-terminating stream tier, which prepends a
    # PROXY header carrying the true public peer; restore it into $remote_addr,
    # which is what the proxy block below forwards as X-Real-IP. The listen line
    # has to declare proxy_protocol for the same reason the hand-written vhosts
    # on this socket do: nginx takes the socket's protocol options from one
    # server block, so a vhost that omits it disagrees with its neighbours and
    # nginx warns on every reload.
    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;

    location / {
{{.SourcePolicy}}{{.Limits}}        proxy_pass http://{{.Target}};
{{.ProxyCommon}}    }
}
`))

var customChallengeTmpl = template.Must(template.New("customChallenge").Parse(
	`# Managed by pickle-proxy-agent — do not edit by hand.
# fqdn={{.FQDN}} generation={{.Generation}} kind={{.Kind}} (cert pending)
` + metadataTmpl + `
{{if or (not .HTTPMetadataListen) .HTTPProxyListen}}
server {
` + customHTTPListen + `    server_name {{.FQDN}};

    location /.well-known/acme-challenge/ {
        root {{.Webroot}};
    }
    location / {
{{if .IngressMarker}}        if (!-f {{.IngressMarker}}) { return 503; }
{{end}}{{.SourcePolicy}}        proxy_pass http://{{.Target}};
{{.ProxyCommon}}    }
}
{{end}}`))

// FileName is the on-disk name for an FQDN's vhost, relative to the include dir.
func FileName(fqdn string) string { return fqdn + ".conf" }

// IsPlatform reports whether a certRef selects the platform wildcard template.
func IsPlatform(certRef string) bool {
	_, ok := model.WildcardRoot(certRef)
	return ok
}

// CertPaths resolves the certificate/key paths for a route given its certRef.
// For a wildcard ref it returns the pair configured for that root; for a custom
// domain the Let's Encrypt live paths derived from the FQDN.
//
// Neither branch has a fallback. An unconfigured root is an error because the
// agent is the only place that knows which certificate covers which root, and a
// ref that matches neither shape is an error because the alternative — treating
// it as a custom domain, as this used to — turns a version skew between the two
// sides into a public certificate issued for a platform subdomain. Both produce a
// config `nginx -t` would happily accept.
func CertPaths(r model.Route, p Params, leDir string) (cert, key string, err error) {
	if root, ok := model.WildcardRoot(r.CertRef); ok {
		pair, configured := p.WildcardCerts[root]
		if !configured {
			return "", "", fmt.Errorf("no wildcard certificate configured for root domain %q", root)
		}
		return pair.Cert, pair.Key, nil
	}
	if r.CertRef != p.LECertRef {
		return "", "", fmt.Errorf("unrecognised certRef %q (expected %s<root> or %q) — "+
			"refusing rather than treating it as a custom domain",
			r.CertRef, model.CertRefWildcardPrefix, p.LECertRef)
	}
	base := strings.TrimRight(leDir, "/") + "/" + r.FQDN
	return base + "/fullchain.pem", base + "/privkey.pem", nil
}

// Render produces the vhost file content for a PRESENT route.
//
// certReady must reflect whether the LE cert already exists on disk for a custom
// domain; when false a custom domain renders the challenge-only vhost so certbot
// can complete HTTP-01 before the HTTPS server (which would fail `nginx -t` on a
// missing cert) is introduced. It is ignored for platform routes.
func Render(r model.Route, p Params, certPath, keyPath string, certReady bool) (string, error) {
	return renderWithSourcePolicy(r, p, certPath, keyPath, certReady, r.SourcePolicy.Value())
}

func renderWithSourcePolicy(r model.Route, p Params, certPath, keyPath string, certReady bool, policy *sourcepolicy.Policy) (string, error) {
	if err := ValidateWithNetwork(r, p.TargetNetwork); err != nil {
		return "", err
	}
	metadataPattern, err := validateMetadata(p)
	if err != nil {
		return "", err
	}
	if err := ValidateIngressMarker(p.IngressMarker); err != nil {
		return "", err
	}
	d := vhostData{
		FQDN:                  r.FQDN,
		FQDNPattern:           regexp.QuoteMeta(strings.ToLower(r.FQDN)),
		Generation:            r.Generation,
		Target:                net.JoinHostPort(r.TargetIP, strconv.Itoa(r.TargetPort)),
		HTTPSListen:           p.HTTPSListen,
		CertPath:              certPath,
		KeyPath:               keyPath,
		Webroot:               p.Webroot,
		ProxyCommon:           proxyCommon,
		SourcePolicy:          sourcePolicyDirectives(policy),
		HTTPProxyListen:       p.HTTPProxyListen,
		HTTPProxyTrustedPeers: p.HTTPProxyTrustedPeers,
		HasSourcePolicy:       policy != nil,
		HTTPMetadataListen:    p.HTTPMetadataListen,
		MetadataPeerPattern:   metadataPattern,
		IngressMarker:         p.IngressMarker,
	}
	if policy != nil || p.HTTPProxyListen != "" {
		// A policy-aware backend receives only the verified peer, not a caller's
		// forwarding chain. Preserve the legacy header shape when neither is enabled.
		d.ProxyCommon = strings.Replace(proxyCommon, "$proxy_add_x_forwarded_for", "$remote_addr", 1) +
			"        proxy_set_header Forwarded \"\";\n"
	}
	if p.SiteLimits {
		d.Limits = siteLimits
	}
	var tmpl *template.Template
	switch {
	case IsPlatform(r.CertRef):
		d.Kind = "platform"
		tmpl = platformTmpl
	case certReady:
		d.Kind = "custom"
		tmpl = customHTTPSTmpl
	default:
		d.Kind = "custom"
		tmpl = customChallengeTmpl
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, d); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// ValidateIngressMarker prevents a configured path from injecting nginx syntax.
func ValidateIngressMarker(path string) error {
	if path == "" {
		return nil
	}
	valid, _ := regexp.MatchString(`^/[A-Za-z0-9_./-]+$`, path)
	if !valid || filepath.Clean(path) != path || path == "/" {
		return fmt.Errorf("ingress marker must be one clean absolute file path")
	}
	return nil
}

func validateMetadata(p Params) (string, error) {
	if p.HTTPMetadataListen == "" && len(p.HTTPMetadataTrustedPeers) == 0 {
		return "", nil
	}
	listen, err := netip.ParseAddrPort(p.HTTPMetadataListen)
	if err != nil || listen.String() != p.HTTPMetadataListen || listen.Port() < 1024 ||
		listen.Addr().IsUnspecified() || listen.Addr().IsMulticast() || listen.Addr().Is4In6() || listen.Addr().Zone() != "" ||
		p.HTTPMetadataListen == p.HTTPSListen || p.HTTPMetadataListen == p.HTTPProxyListen ||
		len(p.HTTPMetadataTrustedPeers) == 0 || len(p.HTTPMetadataTrustedPeers) > 16 {
		return "", fmt.Errorf("HTTP metadata requires a distinct explicit listener and trusted peers")
	}
	seen := map[netip.Addr]bool{}
	var patterns []string
	for _, peer := range p.HTTPMetadataTrustedPeers {
		if !peer.IsValid() || peer.IsUnspecified() || peer.IsMulticast() || peer.Is4In6() || peer.Zone() != "" || seen[peer] {
			return "", fmt.Errorf("HTTP metadata trusted peer is invalid or duplicated")
		}
		seen[peer] = true
		patterns = append(patterns, regexp.QuoteMeta(peer.String()))
	}
	return strings.Join(patterns, "|"), nil
}

// targetNet is the user-VM network. Every proxy target must live inside it: the
// only thing a route may point at is a user's VM. Keeping the check here means a
// route that somehow asks for a loopback, link-local, gateway or internal-service
// address is refused before it is ever written to disk, so a compromised caller
// (or a stolen agent token) cannot turn the reverse proxy into a probe of the
// internal networks. Defence in depth: the API validates the target too.
var targetNet = netip.MustParsePrefix("172.29.0.0/16")

// Validate checks a route has a sane target: a well-formed FQDN, a port in range,
// and an IP inside the user-VM network. The API is the first line of defence for
// the target IP; this is the agent's own guard, so a malformed or hostile request
// never produces a config that only fails at `nginx -t` — or worse, one that passes.
//
// The state check is deliberately "anything that is not ABSENT gets the target
// rules", mirroring the manager, which renders a vhost for every state it does not
// recognise as ABSENT. Gating on "== PRESENT" instead would let an unrecognised
// state (a lowercase spelling, an empty string) render a vhost with the target
// checks skipped entirely. Unknown states are refused outright so the two layers
// cannot drift apart again.
func Validate(r model.Route) error {
	return ValidateWithNetwork(r, targetNet)
}

// ValidateWithNetwork checks a route against the configured guest target network.
func ValidateWithNetwork(r model.Route, network netip.Prefix) error {
	if !network.IsValid() {
		network = targetNet
	}
	if strings.TrimSpace(r.FQDN) == "" {
		return fmt.Errorf("fqdn is empty")
	}
	if !validFQDN(r.FQDN) {
		return fmt.Errorf("fqdn %q is not a valid hostname", r.FQDN)
	}
	switch r.DesiredState {
	case model.Absent:
		return nil
	case model.Present:
	default:
		return fmt.Errorf("desiredState %q is not recognised", r.DesiredState)
	}
	ip, err := netip.ParseAddr(r.TargetIP)
	if err != nil {
		return fmt.Errorf("targetIp %q is not a valid IP", r.TargetIP)
	}
	if !network.Contains(ip.Unmap()) {
		return fmt.Errorf("targetIp %q is outside the user VM network %s", r.TargetIP, network)
	}
	if r.TargetPort < 1 || r.TargetPort > 65535 {
		return fmt.Errorf("targetPort %d out of range", r.TargetPort)
	}
	return nil
}

// validFQDN accepts RFC-1123 dotted hostnames; rejects anything that could break
// out of the server_name / file path (slashes, spaces, config metacharacters).
func validFQDN(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for i, c := range label {
			switch {
			case c >= 'a' && c <= 'z':
			case c >= 'A' && c <= 'Z':
			case c >= '0' && c <= '9':
			case c == '-' && i != 0 && i != len(label)-1:
			default:
				return false
			}
		}
	}
	return true
}
