package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"embyproxy/internal/storage"
)

func TestProxyTransportUsesPerRequestEgressProxy(t *testing.T) {
	var mu sync.Mutex
	var seenHost, seenPath string
	egress := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenHost = r.Host
		seenPath = r.URL.Path
		mu.Unlock()
		_, _ = io.WriteString(w, "via-egress")
	}))
	defer egress.Close()
	proxyURL, err := url.Parse(egress.URL)
	if err != nil {
		t.Fatal(err)
	}

	client := &http.Client{Transport: newProxyTransport(false)}
	req, err := http.NewRequestWithContext(withEgressProxy(context.Background(), proxyURL), http.MethodGet, "http://upstream.invalid/hello?x=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("request via egress proxy: %v", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if string(body) != "via-egress" {
		t.Fatalf("body = %q, want via-egress", body)
	}
	mu.Lock()
	defer mu.Unlock()
	if seenHost != "upstream.invalid" || seenPath != "/hello" {
		t.Fatalf("egress proxy saw host=%q path=%q", seenHost, seenPath)
	}
}

func TestNodeEgressProxyToggle(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "direct-upstream")
	}))
	defer upstream.Close()

	var mu sync.Mutex
	egressHits := 0
	egress := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		egressHits++
		mu.Unlock()
		_, _ = io.WriteString(w, "via-egress")
	}))
	defer egress.Close()

	serve := func(t *testing.T, useEgress bool) string {
		t.Helper()
		node := storage.Node{
			Name:        "paul",
			Secret:      "secret",
			Target:      upstream.URL,
			EgressProxy: useEgress,
		}
		h := newProxyTestHandler(t, node)
		cfg := storage.DefaultSystemConfig()
		cfg.EgressProxyURL = egress.URL
		if err := h.store.SaveSystemConfig(context.Background(), cfg); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://proxy.local/paul/secret/hello", nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}

	if got := serve(t, true); got != "via-egress" {
		t.Fatalf("egress-enabled node body = %q, want via-egress", got)
	}
	mu.Lock()
	hits := egressHits
	mu.Unlock()
	if hits != 1 {
		t.Fatalf("egress proxy hits = %d, want 1", hits)
	}
	if got := serve(t, false); got != "direct-upstream" {
		t.Fatalf("egress-disabled node body = %q, want direct-upstream", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if egressHits != hits {
		t.Fatalf("egress proxy used for disabled node: hits = %d, want %d", egressHits, hits)
	}
}

func TestEgressProxyURLConfigValidation(t *testing.T) {
	h := newProxyTestHandler(t, storage.Node{Name: "node", Secret: "secret", Target: "https://upstream.example"})
	ctx := context.Background()
	cfg := storage.DefaultSystemConfig()
	cfg.EgressProxyURL = "http://user:pass@proxy.example:8080"
	if err := h.store.SaveSystemConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	got := h.egressProxyURL(ctx)
	if got == nil || got.String() != "http://user:pass@proxy.example:8080" {
		t.Fatalf("egressProxyURL() = %v", got)
	}
	cfg.EgressProxyURL = "socks5://proxy.example:1080"
	if err := h.store.SaveSystemConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if got := h.egressProxyURL(ctx); got != nil {
		t.Fatalf("egressProxyURL() for unsupported scheme = %v, want nil", got)
	}
}

func TestDialWebSocketConnViaEgressProxy(t *testing.T) {
	// Raw TCP echo target.
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Minimal CONNECT proxy requiring Basic auth.
	var mu sync.Mutex
	var seenAuth string
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				mu.Lock()
				seenAuth = req.Header.Get("Proxy-Authorization")
				mu.Unlock()
				up, err := net.DialTimeout("tcp", req.Host, 5*time.Second)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()

	proxyURL, err := url.Parse("http://egress-user:egress-pass@" + proxyLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx := withEgressProxy(context.Background(), proxyURL)
	target := &url.URL{Scheme: "ws", Host: targetLn.Addr().String(), Path: "/ws"}
	conn, err := dialWebSocketConn(ctx, target)
	if err != nil {
		t.Fatalf("dialWebSocketConn via proxy: %v", err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo through tunnel: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want ping", buf)
	}
	mu.Lock()
	auth := seenAuth
	mu.Unlock()
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("egress-user:egress-pass"))
	if auth != wantAuth {
		t.Fatalf("proxy auth header = %q, want %q", auth, wantAuth)
	}
}

func TestEgressContextIsolation(t *testing.T) {
	proxyURL, _ := url.Parse("http://proxy.example:8080")
	ctx := withEgressProxy(context.Background(), proxyURL)
	if got := egressProxyFromContext(ctx); got == nil || got.String() != proxyURL.String() {
		t.Fatalf("egressProxyFromContext() = %v", got)
	}
	if got := egressProxyFromContext(context.Background()); got != nil {
		t.Fatalf("egressProxyFromContext(background) = %v, want nil", got)
	}
	if strings.TrimSpace(egressProxyFromContext(ctx).Host) != "proxy.example:8080" {
		t.Fatalf("unexpected proxy host")
	}
}
