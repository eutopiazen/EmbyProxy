// Package uhdweb implements the optional dedicated reverse proxy for the
// UHDNow web frontend (www.uhdnow.com) and its playback-line domains.
//
// The UHDNow web player is a SPA served from the root of www.uhdnow.com that
// resolves a playback domain (for example https://rfc.uhdnow.com) through its
// own /api/v1 JSON API, then fetches media with HTTP Range requests from that
// domain. To make the whole session go through this server, the proxy:
//
//   - forwards regular requests to the configured web upstream;
//   - rewrites "domain" fields returned by the playback domain APIs so they
//     point at this proxy under /__line/<base64url(origin)>/...;
//   - forwards /__line/<token>/... requests to the matching playback origin,
//     restricted to https and an allowlist of line host suffixes.
package uhdweb

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"embyproxy/internal/config"
	"embyproxy/internal/logging"
)

const (
	linePrefix          = "/__line/"
	healthPath          = "/__uhdproxy/health"
	maxJSONRewriteBytes = 8 << 20
	defaultReadTimeout  = 30 * time.Second
	defaultIdleTimeout  = 120 * time.Second

	gateCookieName   = "uhd_gate"
	gateCookieMaxAge = 90 * 24 * 60 * 60
	entryCookieName  = "uhd_entry"
	entryCookieAge   = 60
	gateHeaderName   = "X-UHD-Token"
	gateRedirectPath = "/stream"
	loginPath        = "/__uhdproxy/login"
	loginDefaultNext = "/stream"
)

var (
	tokenQueryPattern = regexp.MustCompile(`(?i)([?&]token=)[^&]*`)
	accessTokenRE     = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
)

type routeKey struct{}

type routeInfo struct {
	target         *url.URL
	upstreamOrigin string
	publicBase     string
	lineToken      string
}

type handler struct {
	cfg              config.UHDProxyConfig
	log              *logging.Logger
	hosts            map[string]struct{}
	suffixes         []string
	upstream         *url.URL
	upstreamOrigin   string
	accessToken      string
	authUser         string
	authPass         string
	gateCookieValue  string
	entryCookieValue string
	proxy            *httputil.ReverseProxy
}

// Server is the standalone HTTP(S) server hosting the UHDNow web proxy.
type Server struct {
	cfg     config.UHDProxyConfig
	log     *logging.Logger
	handler http.Handler
	server  *http.Server
}

// New validates cfg and builds a proxy server. It does not bind any port
// until ListenAndServe is called.
func New(cfg config.UHDProxyConfig, log *logging.Logger) (*Server, error) {
	h, err := newHandler(cfg, log, newTransport())
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:     cfg,
		log:     log,
		handler: h,
		server: &http.Server{
			Addr:              cfg.Addr,
			Handler:           h,
			ReadHeaderTimeout: defaultReadTimeout,
			IdleTimeout:       defaultIdleTimeout,
		},
	}, nil
}

// Handler returns the HTTP handler, mainly for tests.
func (s *Server) Handler() http.Handler { return s.handler }

// ListenAndServe binds cfg.Addr and serves until the server is shut down.
func (s *Server) ListenAndServe() error {
	if strings.TrimSpace(s.cfg.Addr) == "" {
		return errors.New("UHD_PROXY_ADDR is required for a standalone listener")
	}
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return err
	}
	if s.cfg.TLSCert != "" {
		s.server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		return s.server.ServeTLS(ln, s.cfg.TLSCert, s.cfg.TLSKey)
	}
	return s.server.Serve(ln)
}

// Serve serves on an existing listener, mainly for tests.
func (s *Server) Serve(ln net.Listener) error { return s.server.Serve(ln) }

// Shutdown gracefully stops the server.
func (s *Server) Shutdown(ctx context.Context) error { return s.server.Shutdown(ctx) }

func newTransport() http.RoundTripper {
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true,
	}
}

func newHandler(cfg config.UHDProxyConfig, log *logging.Logger, transport http.RoundTripper) (*handler, error) {
	if strings.TrimSpace(cfg.Upstream) == "" {
		cfg.Upstream = "https://www.uhdnow.com"
	}
	upstream, err := url.Parse(strings.TrimRight(strings.TrimSpace(cfg.Upstream), "/"))
	if err != nil || (upstream.Scheme != "http" && upstream.Scheme != "https") || upstream.Host == "" {
		return nil, fmt.Errorf("invalid UHD_PROXY_UPSTREAM %q", cfg.Upstream)
	}
	hosts := make(map[string]struct{}, len(cfg.Hosts))
	for _, host := range cfg.Hosts {
		normalized := normalizeHost(host)
		if normalized == "" {
			continue
		}
		hosts[normalized] = struct{}{}
	}
	if len(hosts) == 0 {
		return nil, errors.New("UHD_PROXY_HOSTS must contain at least one host when UHD proxy is enabled")
	}
	suffixes := make([]string, 0, len(cfg.AllowedLineSuffixes))
	for _, suffix := range cfg.AllowedLineSuffixes {
		normalized := normalizeSuffix(suffix)
		if normalized == "" {
			continue
		}
		suffixes = append(suffixes, normalized)
	}
	if len(suffixes) == 0 {
		return nil, errors.New("UHD_PROXY_ALLOWED_LINE_SUFFIXES must contain at least one suffix")
	}

	accessToken := strings.TrimSpace(cfg.AccessToken)
	authUser := strings.TrimSpace(cfg.AuthUser)
	authPass := strings.TrimSpace(cfg.AuthPass)
	if (authUser == "") != (authPass == "") {
		return nil, errors.New("UHD_PROXY_AUTH_USER and UHD_PROXY_AUTH_PASS must both be set or both be empty")
	}
	if authUser != "" && accessToken != "" {
		return nil, errors.New("UHD_PROXY_ACCESS_TOKEN cannot be combined with UHD_PROXY_AUTH_USER/UHD_PROXY_AUTH_PASS")
	}
	gateCookieValue := ""
	entryCookieValue := ""
	switch {
	case authUser != "":
		if strings.ContainsAny(authUser, ":") || len(authUser) > 128 || len(authPass) > 256 {
			return nil, errors.New("invalid UHD_PROXY_AUTH_USER or UHD_PROXY_AUTH_PASS")
		}
		gateCookieValue = deriveCookieValue(authUser+"\x00"+authPass, "uhd-basic-gate-v1")
	case accessToken != "":
		if !accessTokenRE.MatchString(accessToken) {
			return nil, errors.New("UHD_PROXY_ACCESS_TOKEN must be 16-128 characters of [A-Za-z0-9_-]")
		}
		gateCookieValue = deriveCookieValue(accessToken, "uhd-gate-v1")
		entryCookieValue = deriveCookieValue(accessToken, "uhd-entry-v1")
	}

	h := &handler{
		cfg:              cfg,
		log:              log,
		hosts:            hosts,
		suffixes:         suffixes,
		upstream:         upstream,
		upstreamOrigin:   upstream.Scheme + "://" + strings.ToLower(upstream.Host),
		accessToken:      accessToken,
		authUser:         authUser,
		authPass:         authPass,
		gateCookieValue:  gateCookieValue,
		entryCookieValue: entryCookieValue,
	}
	h.proxy = &httputil.ReverseProxy{
		Rewrite:        h.rewrite,
		ModifyResponse: h.modifyResponse,
		ErrorHandler:   h.handleProxyError,
		FlushInterval:  -1,
		Transport:      transport,
	}
	return h, nil
}

func normalizeHost(raw string) string {
	host := strings.TrimSpace(strings.ToLower(raw))
	if host == "" {
		return ""
	}
	if hostOnly, _, err := net.SplitHostPort(host); err == nil {
		host = hostOnly
	}
	return strings.TrimSuffix(host, ".")
}

func normalizeSuffix(raw string) string {
	suffix := strings.TrimSpace(strings.ToLower(raw))
	suffix = strings.TrimPrefix(suffix, "*.")
	suffix = strings.TrimPrefix(suffix, ".")
	suffix = strings.TrimSuffix(suffix, ".")
	return suffix
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	if _, ok := h.hosts[normalizeHost(r.Host)]; !ok {
		writeJSONError(w, http.StatusMisdirectedRequest, "misdirected")
		return
	}
	if h.authUser != "" {
		if h.handleBasicAuth(w, r) {
			return
		}
	} else if h.accessToken != "" {
		// A token-prefixed path is always the entry link: set the gate cookie
		// and strip the token prefix by redirecting to the remaining path.
		if rest, ok := h.gatePath(r.URL.Path); ok {
			h.setGateCookie(w, r)
			h.setEntryCookie(w, r)
			target := rest
			if target == "" || target == "/" {
				target = gateRedirectPath
			}
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		if !h.authorized(r) {
			writeJSONError(w, http.StatusForbidden, "forbidden")
			return
		}
		// Cookie holders may still use assets, API and media requests, but a
		// top-level navigation typed/bookmarked without the token path is
		// rejected even when the browser already has a valid gate cookie. The
		// one navigation caused by the token entry redirect is allowed through
		// a short-lived, single-use entry cookie.
		if isNavigationRequest(r) && isDirectNavigation(r) && !h.consumeEntryPass(w, r) {
			writeJSONError(w, http.StatusForbidden, "use token entry url")
			return
		}
	}
	if r.URL.Path == healthPath {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(`{"ok":true}`))
		return
	}

	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	info := &routeInfo{publicBase: scheme + "://" + r.Host}

	if strings.HasPrefix(r.URL.Path, linePrefix) {
		rest := strings.TrimPrefix(r.URL.Path, linePrefix)
		token := rest
		after := "/"
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			token = rest[:idx]
			after = rest[idx:]
		}
		lineOrigin, err := h.decodeLineToken(token)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "bad line token")
			return
		}
		info.lineToken = token
		info.upstreamOrigin = lineOrigin
		info.target = &url.URL{Scheme: "https", Host: strings.TrimPrefix(lineOrigin, "https://"), Path: after, RawQuery: r.URL.RawQuery}
	} else {
		info.upstreamOrigin = h.upstreamOrigin
		info.target = h.joinUpstream(r.URL.Path, r.URL.RawPath, r.URL.RawQuery)
	}

	outReq := r.Clone(context.WithValue(r.Context(), routeKey{}, info))
	rec := &responseRecorder{ResponseWriter: w}
	h.proxy.ServeHTTP(rec, outReq)

	if h.log != nil && h.log.AccessEnabled() {
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		h.log.Info("access", "request finished", map[string]any{
			"event":   "requestFinished",
			"mode":    "uhdweb",
			"method":  r.Method,
			"uri":     h.redactURI(r.URL.RequestURI()),
			"status":  status,
			"bytes":   rec.bytes,
			"totalMs": time.Since(started).Milliseconds(),
			"ip":      remoteIP(r.RemoteAddr),
		})
	}
}

func deriveCookieValue(token, label string) string {
	mac := hmac.New(sha256.New, []byte(token))
	_, _ = mac.Write([]byte(label))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// handleBasicAuth returns true when it already wrote a response (login page,
// redirect or 401), and false when the request is authenticated and may be
// proxied. Browser page navigations without credentials go to the built-in
// login page so browsers/webviews that suppress HTTP Basic dialogs still work;
// scripts can keep using a Basic Authorization header.
func (h *handler) handleBasicAuth(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path == loginPath {
		h.handleLogin(w, r)
		return true
	}
	if h.gateCookieValid(r) {
		return false
	}
	if user, pass, ok := r.BasicAuth(); ok && h.credentialsValid(user, pass) {
		h.setGateCookie(w, r)
		return false
	}
	if isNavigationRequest(r) {
		next := safeNextPath(r.URL.RequestURI())
		target := loginPath + "?next=" + url.QueryEscape(next)
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, target, http.StatusFound)
		return true
	}
	writeJSONError(w, http.StatusUnauthorized, "authentication required")
	return true
}

func (h *handler) gateCookieValid(r *http.Request) bool {
	cookie, err := r.Cookie(gateCookieName)
	return err == nil && subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(h.gateCookieValue)) == 1
}

func (h *handler) credentialsValid(user, pass string) bool {
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(h.authUser)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(h.authPass)) == 1
	return userOK && passOK
}

func (h *handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		if h.gateCookieValid(r) {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, safeNextPath(r.URL.Query().Get("next")), http.StatusFound)
			return
		}
		h.serveLoginPage(w, r, r.URL.Query().Get("next"), http.StatusOK, "")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, HEAD, POST")
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := r.ParseForm(); err != nil {
		h.serveLoginPage(w, r, "", http.StatusBadRequest, "请求格式不正确")
		return
	}
	next := safeNextPath(r.PostForm.Get("next"))
	if !h.credentialsValid(r.PostForm.Get("username"), r.PostForm.Get("password")) {
		h.serveLoginPage(w, r, next, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	h.setGateCookie(w, r)
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (h *handler) serveLoginPage(w http.ResponseWriter, r *http.Request, next string, status int, errMsg string) {
	next = safeNextPath(next)
	errHTML := ""
	if errMsg != "" {
		errHTML = `<p class="err">` + html.EscapeString(errMsg) + `</p>`
	}
	page := `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>UHDNow 访问验证</title>
<style>
:root{color-scheme:dark light}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0c0d0f;color:#f3f4f6;font:15px/1.5 system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
main{width:min(360px,calc(100vw - 32px));padding:28px 24px;border:1px solid #2a2d33;border-radius:16px;background:#15171b;box-shadow:0 12px 40px rgba(0,0,0,.35)}
h1{margin:0 0 4px;font-size:20px;font-weight:650}
p.sub{margin:0 0 18px;color:#9ca3af;font-size:13px}
label{display:block;margin:12px 0;font-size:13px;color:#c7cbd1}
input{width:100%;margin-top:6px;padding:10px 12px;border:1px solid #333842;border-radius:10px;background:#0f1114;color:#f3f4f6;font-size:15px;outline:none}
input:focus{border-color:#6366f1}
button{width:100%;margin-top:14px;padding:11px;border:0;border-radius:10px;background:#6366f1;color:#fff;font-size:15px;font-weight:600;cursor:pointer}
button:hover{background:#5558e8}
.err{margin:0 0 8px;padding:8px 10px;border-radius:8px;background:rgba(239,68,68,.14);color:#fca5a5;font-size:13px}
</style></head>
<body><main>
<h1>UHDNow</h1>
<p class="sub">请输入访问账号和密码</p>
` + errHTML + `<form method="post" action="` + loginPath + `">
<input type="hidden" name="next" value="` + html.EscapeString(next) + `">
<label>用户名<input name="username" type="text" autocomplete="username" autocapitalize="off" spellcheck="false" required autofocus></label>
<label>密码<input name="password" type="password" autocomplete="current-password" required></label>
<button type="submit">进入</button>
</form>
</main></body></html>
`
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, page)
	}
}

func safeNextPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, "\r\n\\") {
		return loginDefaultNext
	}
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Host != "" {
		return loginDefaultNext
	}
	if u.Path == loginPath || strings.HasPrefix(u.Path, "/__uhdproxy/") {
		return loginDefaultNext
	}
	return raw
}

func (h *handler) authorized(r *http.Request) bool {
	if cookie, err := r.Cookie(gateCookieName); err == nil {
		if subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(h.gateCookieValue)) == 1 {
			return true
		}
	}
	if token := r.Header.Get(gateHeaderName); token != "" {
		if subtle.ConstantTimeCompare([]byte(token), []byte(h.accessToken)) == 1 {
			return true
		}
	}
	return false
}

func (h *handler) gatePath(path string) (string, bool) {
	prefix := "/" + h.accessToken
	if path == prefix {
		return "", true
	}
	if strings.HasPrefix(path, prefix+"/") {
		return path[len(prefix):], true
	}
	return "", false
}

func (h *handler) setGateCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     gateCookieName,
		Value:    h.gateCookieValue,
		Path:     "/",
		MaxAge:   gateCookieMaxAge,
		HttpOnly: true,
		Secure:   h.gateCookieSecure(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *handler) gateCookieSecure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	return strings.EqualFold(proto, "https")
}

func (h *handler) setEntryCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     entryCookieName,
		Value:    h.entryCookieValue,
		Path:     "/",
		MaxAge:   entryCookieAge,
		HttpOnly: true,
		Secure:   h.gateCookieSecure(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *handler) consumeEntryPass(w http.ResponseWriter, r *http.Request) bool {
	cookie, err := r.Cookie(entryCookieName)
	if err != nil || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(h.entryCookieValue)) != 1 {
		return false
	}
	http.SetCookie(w, &http.Cookie{
		Name:     entryCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.gateCookieSecure(r),
		SameSite: http.SameSiteLaxMode,
	})
	return true
}

func (h *handler) redactURI(uri string) string {
	uri = redactURI(uri)
	if h.accessToken == "" {
		return uri
	}
	prefix := "/" + h.accessToken
	switch {
	case uri == prefix:
		return "/<gate>"
	case strings.HasPrefix(uri, prefix+"/"), strings.HasPrefix(uri, prefix+"?"):
		return "/<gate>" + uri[len(prefix):]
	default:
		return uri
	}
}

func isNavigationRequest(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")))
	if mode == "navigate" {
		return true
	}
	if mode != "" {
		return false
	}
	dest := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")))
	if dest == "document" {
		return true
	}
	if dest != "" {
		return false
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
}

func isDirectNavigation(r *http.Request) bool {
	site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if site == "" {
		// Non-browser clients and older browsers do not send Fetch Metadata;
		// they still need a valid cookie, so keep them allowed.
		return false
	}
	return site != "same-origin"
}

func (h *handler) joinUpstream(path, rawPath, rawQuery string) *url.URL {
	target := *h.upstream
	basePath := strings.TrimRight(target.Path, "/")
	if path == "" {
		path = "/"
	}
	target.Path = basePath + path
	if basePath == "" {
		target.RawPath = rawPath
	} else {
		target.RawPath = ""
	}
	target.RawQuery = rawQuery
	target.Fragment = ""
	return &target
}

func (h *handler) decodeLineToken(token string) (string, error) {
	if token == "" {
		return "", errors.New("empty token")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(string(decoded))
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("invalid line origin")
	}
	if u.Path != "" && u.Path != "/" {
		return "", errors.New("invalid line origin path")
	}
	if !h.allowedLineOrigin(u) {
		return "", errors.New("line origin not allowed")
	}
	return "https://" + strings.ToLower(u.Host), nil
}

func (h *handler) allowedLineOrigin(u *url.URL) bool {
	if u == nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return false
	}
	host := normalizeHost(u.Hostname())
	if host == "" {
		return false
	}
	for _, suffix := range h.suffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func (h *handler) rewrite(pr *httputil.ProxyRequest) {
	info, _ := pr.In.Context().Value(routeKey{}).(*routeInfo)
	if info == nil || info.target == nil {
		return
	}
	target := info.target
	pr.Out.URL.Scheme = target.Scheme
	pr.Out.URL.Host = target.Host
	pr.Out.URL.Path = target.Path
	pr.Out.URL.RawPath = target.RawPath
	pr.Out.URL.RawQuery = target.RawQuery
	pr.Out.URL.ForceQuery = target.ForceQuery
	pr.Out.URL.Fragment = ""
	pr.Out.Host = target.Host
	if pr.In.Header.Get("Origin") != "" {
		pr.Out.Header.Set("Origin", info.upstreamOrigin)
	}
	if pr.In.Header.Get("Referer") != "" {
		pr.Out.Header.Set("Referer", info.upstreamOrigin+"/")
	}
	// The access-gate HTTP Basic header is for this proxy only. Upstream must
	// not see it; the SPA's own application Authorization token is preserved.
	if h.authUser != "" {
		if authz := strings.TrimSpace(pr.Out.Header.Get("Authorization")); len(authz) >= 6 && strings.EqualFold(authz[:6], "basic ") {
			pr.Out.Header.Del("Authorization")
		}
	}
	// Ask upstream for an uncompressed body so JSON rewrites and Range
	// passthrough never need to deal with content encodings.
	pr.Out.Header.Set("Accept-Encoding", "identity")
}

func (h *handler) modifyResponse(resp *http.Response) error {
	info, _ := resp.Request.Context().Value(routeKey{}).(*routeInfo)
	if info == nil {
		return nil
	}
	h.rewriteLocation(resp, info)
	stripCookieDomains(resp.Header)
	if resp.StatusCode != http.StatusOK || !isJSONRewritePath(resp.Request.URL.Path) {
		return nil
	}
	if ct := strings.ToLower(resp.Header.Get("Content-Type")); !strings.Contains(ct, "json") {
		return nil
	}
	original := resp.Body
	body, err := io.ReadAll(io.LimitReader(original, maxJSONRewriteBytes+1))
	if err != nil {
		resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), original))
		return nil
	}
	if len(body) > maxJSONRewriteBytes {
		resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), original))
		return nil
	}
	_ = original.Close()
	rewritten, changed := h.rewriteJSON(resp.Request.URL.Path, body, info.publicBase)
	if !changed {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return nil
	}
	resp.Body = io.NopCloser(bytes.NewReader(rewritten))
	resp.ContentLength = int64(len(rewritten))
	resp.Header.Set("Content-Length", strconv.Itoa(len(rewritten)))
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("ETag")
	return nil
}

func (h *handler) rewriteLocation(resp *http.Response, info *routeInfo) {
	loc := resp.Header.Get("Location")
	if loc == "" {
		return
	}
	parsed, err := url.Parse(loc)
	if err != nil || !parsed.IsAbs() {
		return
	}
	origin := strings.ToLower(parsed.Scheme + "://" + parsed.Host)
	if origin != strings.ToLower(info.upstreamOrigin) {
		return
	}
	requestURI := parsed.EscapedPath()
	if requestURI == "" {
		requestURI = "/"
	}
	if parsed.RawQuery != "" {
		requestURI += "?" + parsed.RawQuery
	}
	if info.lineToken != "" {
		resp.Header.Set("Location", info.publicBase+linePrefix+info.lineToken+requestURI)
		return
	}
	resp.Header.Set("Location", info.publicBase+requestURI)
}

func stripCookieDomains(header http.Header) {
	cookies := header.Values("Set-Cookie")
	if len(cookies) == 0 {
		return
	}
	out := make([]string, 0, len(cookies))
	for _, cookie := range cookies {
		parts := strings.Split(cookie, ";")
		kept := parts[:1]
		for _, part := range parts[1:] {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(part)), "domain=") {
				continue
			}
			kept = append(kept, part)
		}
		out = append(out, strings.Join(kept, ";"))
	}
	header["Set-Cookie"] = out
}

func isJSONRewritePath(path string) bool {
	if path == "/api/v1/stream/playback/domains" || path == "/api/v1/subscriptions/domains" {
		return true
	}
	return strings.HasPrefix(path, "/api/v1/") && strings.Contains(path, "/domains/") && strings.HasSuffix(path, "/resolve")
}

func (h *handler) rewriteJSON(path string, body []byte, publicBase string) ([]byte, bool) {
	var root map[string]any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&root); err != nil {
		return body, false
	}
	changed := false
	if path == "/api/v1/stream/playback/domains" || path == "/api/v1/subscriptions/domains" {
		if items, ok := root["data"].([]any); ok {
			for _, item := range items {
				entry, ok := item.(map[string]any)
				if !ok {
					continue
				}
				domain, ok := entry["domain"].(string)
				if !ok {
					continue
				}
				if rewritten, ok := h.lineURL(domain, publicBase); ok {
					entry["domain"] = rewritten
					changed = true
				}
			}
		}
	} else if data, ok := root["data"].(map[string]any); ok {
		if domain, ok := data["domain"].(string); ok {
			if rewritten, ok := h.lineURL(domain, publicBase); ok {
				data["domain"] = rewritten
				changed = true
			}
		}
	}
	if !changed {
		return body, false
	}
	rewritten, err := json.Marshal(root)
	if err != nil {
		return body, false
	}
	return rewritten, true
}

func (h *handler) lineURL(domain, publicBase string) (string, bool) {
	parsed, err := url.Parse(strings.TrimSpace(domain))
	if err != nil || !h.allowedLineOrigin(parsed) {
		return "", false
	}
	token := base64.RawURLEncoding.EncodeToString([]byte("https://" + strings.ToLower(parsed.Host)))
	return publicBase + linePrefix + token, true
}

func (h *handler) handleProxyError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	if h.log != nil {
		h.log.Warn("uhdweb", "upstream request failed", map[string]any{
			"event":  "uhdWebUpstreamFailed",
			"method": r.Method,
			"uri":    h.redactURI(r.URL.RequestURI()),
			"error":  err.Error(),
		})
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadGateway)
	_, _ = w.Write([]byte(`{"error":"upstream unreachable"}`))
}

// NewHandler builds the UHD proxy HTTP handler for embedding in another server.
func NewHandler(cfg config.UHDProxyConfig, log *logging.Logger) (http.Handler, error) {
	return newHandler(cfg, log, newTransport())
}

// WrapHosts returns a handler that sends requests whose Host matches
// cfg.Hosts to the UHD proxy and everything else to next. It lets the UHD
// frontend share the main server's HTTP(S) listener and port.
func WrapHosts(cfg config.UHDProxyConfig, log *logging.Logger, next http.Handler) (http.Handler, error) {
	h, err := newHandler(cfg, log, newTransport())
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := h.hosts[normalizeHost(r.Host)]; ok {
			h.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	}), nil
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"error":%q}`, message)
}

type responseRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (r *responseRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *responseRecorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(p)
	r.bytes += int64(n)
	return n, err
}

func (r *responseRecorder) Flush() {
	if flusher, ok := r.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (r *responseRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (r *responseRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func redactURI(uri string) string {
	return tokenQueryPattern.ReplaceAllString(uri, "${1}***")
}

func remoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}
