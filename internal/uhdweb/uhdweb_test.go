package uhdweb

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"

	"embyproxy/internal/config"
	"embyproxy/internal/logging"
)

func testTransport() http.RoundTripper {
	return &http.Transport{
		DisableCompression: true,
		TLSClientConfig:    &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test servers use self-signed certs
	}
}

func newTestHandler(t *testing.T, upstream string, hosts, suffixes []string, transport http.RoundTripper) *handler {
	t.Helper()
	cfg := config.UHDProxyConfig{
		Enabled:             true,
		Addr:                ":0",
		Hosts:               hosts,
		Upstream:            upstream,
		AllowedLineSuffixes: suffixes,
	}
	h, err := newHandler(cfg, logging.New("silent", false), transport)
	if err != nil {
		t.Fatalf("newHandler() error = %v", err)
	}
	return h
}

func lineToken(t *testing.T, origin string) string {
	t.Helper()
	return base64.RawURLEncoding.EncodeToString([]byte(origin))
}

func TestHostNotAllowedReturns421(t *testing.T) {
	var upstreamHits int
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
	}))
	defer upstream.Close()

	h := newTestHandler(t, upstream.URL, []string{"uhd.test"}, []string{"uhdnow.com"}, testTransport())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://other.test/stream", nil))

	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusMisdirectedRequest)
	}
	if upstreamHits != 0 {
		t.Fatalf("upstream hits = %d, want 0", upstreamHits)
	}
}

func TestHealthEndpoint(t *testing.T) {
	h := newTestHandler(t, "https://www.uhdnow.com", []string{"uhd.test"}, []string{"uhdnow.com"}, testTransport())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://uhd.test"+healthPath, nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := strings.TrimSpace(rec.Body.String()); got != `{"ok":true}` {
		t.Fatalf("body = %q, want ok JSON", got)
	}
}

func TestDomainsResponseRewritten(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/stream/playback/domains" {
			t.Errorf("upstream path = %q", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, `{"ok":true,"data":[{"id":"d1","name":"UHD-RFCHOST","domain":"https://rfc.uhdnow.com"},{"id":"d2","domain":"https://other.example.net"}]}`)
	}))
	defer upstream.Close()

	h := newTestHandler(t, upstream.URL, []string{"uhd.test"}, []string{"uhdnow.com"}, testTransport())
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://uhd.test/api/v1/stream/playback/domains", nil)
	req.Header.Set("Authorization", "secret-token")
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		OK   bool `json:"ok"`
		Data []struct {
			ID     string `json:"id"`
			Domain string `json:"domain"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v; body=%s", err, rec.Body.String())
	}
	wantFirst := "https://uhd.test/__line/" + lineToken(t, "https://rfc.uhdnow.com")
	if got.Data[0].Domain != wantFirst {
		t.Fatalf("data[0].domain = %q, want %q", got.Data[0].Domain, wantFirst)
	}
	if got.Data[1].Domain != "https://other.example.net" {
		t.Fatalf("disallowed data[1].domain = %q, want unchanged", got.Data[1].Domain)
	}
	if cl := rec.Header().Get("Content-Length"); cl != "" && cl != strconv.Itoa(rec.Body.Len()) {
		t.Fatalf("Content-Length = %q, want %d", cl, rec.Body.Len())
	}
}

func TestResolveResponseRewrittenAndLineRequestForwarded(t *testing.T) {
	var (
		mu         sync.Mutex
		seenPath   string
		seenQuery  string
		seenAuth   string
		seenOrigin string
	)
	var lineOrigin string
	lineServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenPath = r.URL.Path
		seenQuery = r.URL.RawQuery
		seenAuth = r.Header.Get("Authorization")
		seenOrigin = r.Header.Get("Origin")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"data":{"domain":"https://rfc.uhdnow.com"}}`)
	}))
	defer lineServer.Close()
	lineOrigin = lineServer.URL

	h := newTestHandler(t, "https://www.uhdnow.com", []string{"uhd.test"}, []string{"uhdnow.com", "127.0.0.1"}, testTransport())
	token := lineToken(t, lineOrigin)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://uhd.test/__line/"+token+"/api/v1/stream/playback/domains/d1/resolve?x=1", nil)
	req.Header.Set("Authorization", "Bearer abc")
	req.Header.Set("Origin", "https://uhd.test")
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		Data struct {
			Domain string `json:"domain"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	want := "https://uhd.test/__line/" + lineToken(t, "https://rfc.uhdnow.com")
	if got.Data.Domain != want {
		t.Fatalf("data.domain = %q, want %q", got.Data.Domain, want)
	}
	mu.Lock()
	defer mu.Unlock()
	if seenPath != "/api/v1/stream/playback/domains/d1/resolve" || seenQuery != "x=1" {
		t.Fatalf("upstream saw path=%q query=%q", seenPath, seenQuery)
	}
	if seenAuth != "Bearer abc" {
		t.Fatalf("upstream Authorization = %q, want forwarded", seenAuth)
	}
	if seenOrigin != lineOrigin {
		t.Fatalf("upstream Origin = %q, want %q", seenOrigin, lineOrigin)
	}
}

func TestLineTokenRejectsDisallowedOrigins(t *testing.T) {
	var upstreamHits int
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
	}))
	defer upstream.Close()

	h := newTestHandler(t, upstream.URL, []string{"uhd.test"}, []string{"uhdnow.com"}, testTransport())
	for name, origin := range map[string]string{
		"wrong suffix": "https://evil.example",
		"http scheme":  "http://rfc.uhdnow.com",
		"with path":    "https://rfc.uhdnow.com/foo",
		"with query":   "https://rfc.uhdnow.com/?a=1",
		"userinfo":     "https://user:pass@rfc.uhdnow.com",
	} {
		t.Run(name, func(t *testing.T) {
			token := lineToken(t, origin)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://uhd.test/__line/"+token+"/x", nil))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
		})
	}
	if upstreamHits != 0 {
		t.Fatalf("upstream hits = %d, want 0", upstreamHits)
	}
}

func TestMediaRangePassthrough(t *testing.T) {
	payload := strings.Repeat("x", 1024)
	var (
		seenPath   string
		seenQuery  string
		seenRange  string
		seenAE     string
		seenAccept string
	)
	lineServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPath = r.URL.Path
		seenQuery = r.URL.RawQuery
		seenRange = r.Header.Get("Range")
		seenAE = r.Header.Get("Accept-Encoding")
		seenAccept = r.Header.Get("Accept")
		w.Header().Set("Content-Type", "video/x-matroska")
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("Content-Range", "bytes 0-1023/1415222937")
		w.Header().Set("Content-Length", "1024")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = io.WriteString(w, payload)
	}))
	defer lineServer.Close()

	h := newTestHandler(t, "https://www.uhdnow.com", []string{"uhd.test"}, []string{"127.0.0.1"}, testTransport())
	token := lineToken(t, lineServer.URL)
	req := httptest.NewRequest(http.MethodGet, "https://uhd.test/__line/"+token+"/play/video/ASSET01?token=SECRET", nil)
	req.Header.Set("Range", "bytes=0-1023")
	req.Header.Set("Accept", "video/x-matroska")
	req.Header.Set("Accept-Encoding", "gzip, br")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusPartialContent {
		t.Fatalf("status = %d, want 206; body=%s", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != payload {
		t.Fatalf("body length = %d, want 1024", rec.Body.Len())
	}
	if rec.Header().Get("Content-Range") != "bytes 0-1023/1415222937" {
		t.Fatalf("Content-Range = %q", rec.Header().Get("Content-Range"))
	}
	if rec.Header().Get("Content-Type") != "video/x-matroska" {
		t.Fatalf("Content-Type = %q", rec.Header().Get("Content-Type"))
	}
	if seenPath != "/play/video/ASSET01" || seenQuery != "token=SECRET" {
		t.Fatalf("upstream saw path=%q query=%q", seenPath, seenQuery)
	}
	if seenRange != "bytes=0-1023" {
		t.Fatalf("upstream Range = %q", seenRange)
	}
	if seenAE != "identity" {
		t.Fatalf("upstream Accept-Encoding = %q, want identity", seenAE)
	}
	if seenAccept != "video/x-matroska" {
		t.Fatalf("upstream Accept = %q", seenAccept)
	}
}

func TestRedirectAndCookieHeadersRewritten(t *testing.T) {
	var upstreamOrigin string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "1", Domain: ".uhdnow.com", Path: "/"})
		http.Redirect(w, r, upstreamOrigin+"/login?next=%2Fstream", http.StatusFound)
	}))
	defer upstream.Close()
	upstreamOrigin = upstream.URL

	h := newTestHandler(t, upstream.URL, []string{"uhd.test"}, []string{"uhdnow.com"}, testTransport())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://uhd.test/stream", nil))

	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	if got, want := rec.Header().Get("Location"), "https://uhd.test/login?next=%2Fstream"; got != want {
		t.Fatalf("Location = %q, want %q", got, want)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("cookies = %v, want 1", cookies)
	}
	if cookies[0].Domain != "" {
		t.Fatalf("cookie Domain = %q, want stripped", cookies[0].Domain)
	}
}

func TestUpstreamUnreachableReturns502(t *testing.T) {
	h := newTestHandler(t, "https://127.0.0.1:1", []string{"uhd.test"}, []string{"uhdnow.com"}, testTransport())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://uhd.test/stream", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

func TestAccessTokenGate(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef"
	var upstreamHits int
	var lastPath string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		lastPath = r.URL.Path
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	cfg := config.UHDProxyConfig{
		Enabled:             true,
		Hosts:               []string{"uhd.test"},
		Upstream:            upstream.URL,
		AllowedLineSuffixes: []string{"uhdnow.com"},
		AccessToken:         token,
	}
	h, err := newHandler(cfg, logging.New("silent", false), testTransport())
	if err != nil {
		t.Fatalf("newHandler() error = %v", err)
	}

	// 1. no token/cookie -> 403
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://uhd.test/stream", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("without token status = %d, want 403", rec.Code)
	}
	if upstreamHits != 0 {
		t.Fatalf("upstream hits = %d, want 0", upstreamHits)
	}

	// 2. token-prefixed path sets cookie and redirects to the rest path
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://uhd.test/"+token+"/stream?x=1", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("gate visit status = %d, want 302", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/stream?x=1" {
		t.Fatalf("gate redirect Location = %q, want /stream?x=1", loc)
	}
	allCookies := rec.Result().Cookies()
	if len(allCookies) != 2 {
		t.Fatalf("gate cookies = %v, want gate + entry", allCookies)
	}
	var gateCookie, entryCookie *http.Cookie
	for _, c := range allCookies {
		switch c.Name {
		case gateCookieName:
			gateCookie = c
		case entryCookieName:
			entryCookie = c
		}
	}
	if gateCookie == nil || gateCookie.Value == "" || entryCookie == nil || entryCookie.Value == "" {
		t.Fatalf("gate cookies = %v", allCookies)
	}
	if !gateCookie.HttpOnly || !gateCookie.Secure || gateCookie.Path != "/" || gateCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("gate cookie attrs = %+v", gateCookie)
	}
	if entryCookie.MaxAge != entryCookieAge {
		t.Fatalf("entry cookie MaxAge = %d, want %d", entryCookie.MaxAge, entryCookieAge)
	}
	if upstreamHits != 0 {
		t.Fatalf("gate redirect should not hit upstream, hits = %d", upstreamHits)
	}

	// 3. cookie allows normal root-absolute requests
	req := httptest.NewRequest(http.MethodGet, "https://uhd.test/stream", nil)
	req.AddCookie(gateCookie)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "upstream-ok" || lastPath != "/stream" {
		t.Fatalf("with cookie status=%d body=%q path=%q", rec.Code, rec.Body.String(), lastPath)
	}

	// 4. wrong cookie -> 403
	req = httptest.NewRequest(http.MethodGet, "https://uhd.test/stream", nil)
	req.AddCookie(&http.Cookie{Name: gateCookieName, Value: "bad"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad cookie status = %d, want 403", rec.Code)
	}

	// 5. header token works for non-browser clients; wrong header rejected
	req = httptest.NewRequest(http.MethodGet, "https://uhd.test/api/v1/ping", nil)
	req.Header.Set(gateHeaderName, token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("header token status = %d, want 200", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "https://uhd.test/api/v1/ping", nil)
	req.Header.Set(gateHeaderName, token+"x")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("bad header token status = %d, want 403", rec.Code)
	}

	// 6. bare token path redirects to the web entry
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://uhd.test/"+token, nil))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != gateRedirectPath {
		t.Fatalf("bare token status=%d location=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 7. token prefix must be a full path segment
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://uhd.test/"+token+"x/stream", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("token prefix extension status = %d, want 403", rec.Code)
	}

	// 8. token path with an existing cookie still redirects (never proxies the token path)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "https://uhd.test/"+token+"/stream", nil)
	req.AddCookie(gateCookie)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/stream" {
		t.Fatalf("authorized token path status=%d location=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 9. direct address-bar navigation to / is rejected even with a valid cookie;
	// same-origin reloads/navigation remain allowed.
	navReq := func(site string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "https://uhd.test/", nil)
		req.AddCookie(gateCookie)
		req.Header.Set("Accept", "text/html")
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		req.Header.Set("Sec-Fetch-Dest", "document")
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := navReq("none"); rec.Code != http.StatusForbidden {
		t.Fatalf("direct navigation with cookie status = %d, want 403", rec.Code)
	}
	if rec := navReq("cross-site"); rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site navigation with cookie status = %d, want 403", rec.Code)
	}
	if rec := navReq("same-origin"); rec.Code != http.StatusOK {
		t.Fatalf("same-origin navigation with cookie status = %d, want 200", rec.Code)
	}
	if rec := navReq(""); rec.Code != http.StatusOK {
		t.Fatalf("old browser navigation with cookie status = %d, want 200", rec.Code)
	}

	// 10. the redirect right after token entry is allowed once via the
	// single-use entry cookie and clears it; the next direct navigation fails.
	req = httptest.NewRequest(http.MethodGet, "https://uhd.test/stream", nil)
	req.AddCookie(gateCookie)
	req.AddCookie(entryCookie)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Site", "none")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("post-entry navigation status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	cleared := false
	for _, c := range rec.Result().Cookies() {
		if c.Name == entryCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("post-entry navigation did not clear entry cookie: %v", rec.Result().Cookies())
	}
	req = httptest.NewRequest(http.MethodGet, "https://uhd.test/", nil)
	req.AddCookie(gateCookie)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Site", "none")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("navigation after entry pass consumed status = %d, want 403", rec.Code)
	}
}

func TestBasicAuthGate(t *testing.T) {
	const (
		user = "uhd"
		pass = "test-pass-123456"
	)
	var upstreamHits int
	var lastAuth string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits++
		lastAuth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	cfg := config.UHDProxyConfig{
		Enabled:             true,
		Hosts:               []string{"uhd.test"},
		Upstream:            upstream.URL,
		AllowedLineSuffixes: []string{"uhdnow.com"},
		AuthUser:            user,
		AuthPass:            pass,
	}
	h, err := newHandler(cfg, logging.New("silent", false), testTransport())
	if err != nil {
		t.Fatalf("newHandler() error = %v", err)
	}

	// 1. no credentials, non-navigation request -> 401 JSON, upstream untouched
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://uhd.test/stream", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no auth status = %d, want 401", rec.Code)
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != "" {
		t.Fatalf("WWW-Authenticate = %q, want empty (custom login page instead of native dialog)", got)
	}
	if upstreamHits != 0 {
		t.Fatalf("upstream hits = %d, want 0", upstreamHits)
	}

	// 2. wrong password -> 401
	req := httptest.NewRequest(http.MethodGet, "https://uhd.test/stream", nil)
	req.SetBasicAuth(user, "wrong")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong pass status = %d, want 401", rec.Code)
	}

	// 3. correct credentials -> 200 and a persistent gate cookie
	req = httptest.NewRequest(http.MethodGet, "https://uhd.test/stream", nil)
	req.SetBasicAuth(user, pass)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("basic auth status=%d body=%q", rec.Code, rec.Body.String())
	}
	var gate *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == gateCookieName {
			gate = c
		}
	}
	if gate == nil || gate.Value == "" || !gate.HttpOnly || !gate.Secure || gate.MaxAge != gateCookieMaxAge {
		t.Fatalf("gate cookie = %+v", gate)
	}
	if lastAuth != "" {
		t.Fatalf("upstream saw Basic gate Authorization = %q, want stripped", lastAuth)
	}

	// 4. cookie alone works, even when the SPA overrides Authorization with its own token
	req = httptest.NewRequest(http.MethodGet, "https://uhd.test/api/v1/stream/me", nil)
	req.AddCookie(gate)
	req.Header.Set("Authorization", "app-session-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("cookie + app Authorization status = %d, want 200", rec.Code)
	}
	if lastAuth != "app-session-token" {
		t.Fatalf("upstream app Authorization = %q, want preserved", lastAuth)
	}

	// 5. after login there is no navigation restriction (root works with cookie)
	req = httptest.NewRequest(http.MethodGet, "https://uhd.test/", nil)
	req.AddCookie(gate)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Site", "none")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("root navigation with cookie status = %d, want 200", rec.Code)
	}

	// 6. health is protected too
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://uhd.test"+healthPath, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("health without auth status = %d, want 401", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "https://uhd.test"+healthPath, nil)
	req.AddCookie(gate)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("health with cookie status = %d, want 200", rec.Code)
	}

	// 7. invalid cookie without Basic -> 401
	req = httptest.NewRequest(http.MethodGet, "https://uhd.test/stream", nil)
	req.AddCookie(&http.Cookie{Name: gateCookieName, Value: "stale"})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad cookie status = %d, want 401", rec.Code)
	}
}

func TestLoginPageFlow(t *testing.T) {
	const (
		user = "uhd"
		pass = "test-pass-123456"
	)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "app")
	}))
	defer upstream.Close()
	cfg := config.UHDProxyConfig{
		Enabled:             true,
		Hosts:               []string{"uhd.test"},
		Upstream:            upstream.URL,
		AllowedLineSuffixes: []string{"uhdnow.com"},
		AuthUser:            user,
		AuthPass:            pass,
	}
	h, err := newHandler(cfg, logging.New("silent", false), testTransport())
	if err != nil {
		t.Fatalf("newHandler() error = %v", err)
	}

	navigation := func(target string) *http.Request {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Accept", "text/html")
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		req.Header.Set("Sec-Fetch-Dest", "document")
		req.Header.Set("Sec-Fetch-Site", "none")
		return req
	}

	// browser navigation without cookie -> built-in login page redirect
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, navigation("https://uhd.test/stream?x=1"))
	if rec.Code != http.StatusFound {
		t.Fatalf("nav redirect status = %d, want 302", rec.Code)
	}
	wantLoc := loginPath + "?next=" + url.QueryEscape("/stream?x=1")
	if got := rec.Header().Get("Location"); got != wantLoc {
		t.Fatalf("login redirect = %q, want %q", got, wantLoc)
	}

	// login page itself is served without auth
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://uhd.test"+wantLoc, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("login page status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{`name="username"`, `name="password"`, `name="next"`, `action="` + loginPath + `"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("login page missing %q", want)
		}
	}
	if strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src") {
		t.Fatalf("unexpected script-src in CSP")
	}

	// wrong password -> 401 page with error, no gate cookie
	form := url.Values{"username": {user}, "password": {"wrong"}, "next": {"/stream?x=1"}}
	req := httptest.NewRequest(http.MethodPost, "https://uhd.test"+loginPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "用户名或密码错误") {
		t.Fatalf("wrong login status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == gateCookieName {
			t.Fatalf("wrong login set gate cookie")
		}
	}

	// correct login -> 303 to next with gate cookie
	form.Set("password", pass)
	req = httptest.NewRequest(http.MethodPost, "https://uhd.test"+loginPath, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/stream?x=1" {
		t.Fatalf("login status=%d location=%q", rec.Code, rec.Header().Get("Location"))
	}
	var gate *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == gateCookieName {
			gate = c
		}
	}
	if gate == nil || gate.Value == "" {
		t.Fatalf("login did not set gate cookie")
	}

	// now the original navigation works
	req = navigation("https://uhd.test/stream?x=1")
	req.AddCookie(gate)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Body.String() != "app" {
		t.Fatalf("post-login nav status=%d body=%q", rec.Code, rec.Body.String())
	}

	// open redirect attempts fall back to /stream; logged-in login page redirects too
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "https://uhd.test"+loginPath+"?next="+url.QueryEscape("//evil.example/x"), nil)
	req.AddCookie(gate)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != loginDefaultNext {
		t.Fatalf("open redirect guard status=%d location=%q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestRedactGateTokenInURI(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef"
	cfg := config.UHDProxyConfig{
		Enabled:             true,
		Hosts:               []string{"uhd.test"},
		Upstream:            "https://www.uhdnow.com",
		AllowedLineSuffixes: []string{"uhdnow.com"},
		AccessToken:         token,
	}
	h, err := newHandler(cfg, logging.New("silent", false), testTransport())
	if err != nil {
		t.Fatalf("newHandler() error = %v", err)
	}
	if got, want := h.redactURI("/"+token+"/stream?token=abc"), "/<gate>/stream?token=***"; got != want {
		t.Fatalf("redactURI = %q, want %q", got, want)
	}
	if got, want := h.redactURI("/"+token), "/<gate>"; got != want {
		t.Fatalf("redactURI bare = %q, want %q", got, want)
	}
}

func TestWrapHostsDispatchesByHost(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "uhd")
	}))
	defer upstream.Close()

	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "main")
	})
	cfg := config.UHDProxyConfig{
		Enabled:             true,
		Hosts:               []string{"uhd.test"},
		Upstream:            upstream.URL,
		AllowedLineSuffixes: []string{"uhdnow.com"},
	}
	wrapped, err := WrapHosts(cfg, logging.New("silent", false), next)
	if err != nil {
		t.Fatalf("WrapHosts() error = %v", err)
	}

	rec := httptest.NewRecorder()
	wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://uhd.test/stream", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "uhd" {
		t.Fatalf("uhd host response = %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	wrapped.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://panel.eutopiazen.de:9090/admin", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "main" {
		t.Fatalf("main host response = %d %q", rec.Code, rec.Body.String())
	}
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	log := logging.New("silent", false)
	cases := map[string]config.UHDProxyConfig{
		"bad upstream": {Hosts: []string{"uhd.test"}, Upstream: "ftp://example.com", AllowedLineSuffixes: []string{"uhdnow.com"}},
		"no hosts":     {Upstream: "https://www.uhdnow.com", AllowedLineSuffixes: []string{"uhdnow.com"}},
		"no suffixes":  {Hosts: []string{"uhd.test"}, Upstream: "https://www.uhdnow.com"},
		"short token":  {Hosts: []string{"uhd.test"}, Upstream: "https://www.uhdnow.com", AllowedLineSuffixes: []string{"uhdnow.com"}, AccessToken: "short"},
		"user no pass": {Hosts: []string{"uhd.test"}, Upstream: "https://www.uhdnow.com", AllowedLineSuffixes: []string{"uhdnow.com"}, AuthUser: "uhd"},
		"both modes":   {Hosts: []string{"uhd.test"}, Upstream: "https://www.uhdnow.com", AllowedLineSuffixes: []string{"uhdnow.com"}, AccessToken: "0123456789abcdef0123456789abcdef", AuthUser: "uhd", AuthPass: "pass"},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := New(cfg, log); err == nil {
				t.Fatalf("New() succeeded, want error")
			}
		})
	}
}

func TestRedactURI(t *testing.T) {
	got := redactURI("/__line/abc/play/video/X?token=secret&foo=1")
	want := "/__line/abc/play/video/X?token=***&foo=1"
	if got != want {
		t.Fatalf("redactURI() = %q, want %q", got, want)
	}
}
