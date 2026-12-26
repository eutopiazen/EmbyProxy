package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// egressProxyContextKey carries the outbound proxy URL selected for a node
// request. The HTTP transports read it through proxyForRequest so a single
// shared client set can route individual nodes through the configured egress
// proxy without rebuilding transports per request.
type egressProxyContextKey struct{}

func withEgressProxy(ctx context.Context, proxyURL *url.URL) context.Context {
	if proxyURL == nil {
		return ctx
	}
	return context.WithValue(ctx, egressProxyContextKey{}, proxyURL)
}

func egressProxyFromContext(ctx context.Context) *url.URL {
	if ctx == nil {
		return nil
	}
	proxyURL, _ := ctx.Value(egressProxyContextKey{}).(*url.URL)
	return proxyURL
}

func proxyForRequest(req *http.Request) (*url.URL, error) {
	if req == nil {
		return nil, nil
	}
	if proxyURL := egressProxyFromContext(req.Context()); proxyURL != nil {
		return proxyURL, nil
	}
	return http.ProxyFromEnvironment(req)
}

func egressOnlyProxyFromRequest(req *http.Request) (*url.URL, error) {
	if req == nil {
		return nil, nil
	}
	return egressProxyFromContext(req.Context()), nil
}

// egressProxyURL returns the configured global egress proxy, or nil when the
// system setting is empty or invalid.
func (h *Handler) egressProxyURL(ctx context.Context) *url.URL {
	raw := strings.TrimSpace(h.systemConfig(ctx).EgressProxyURL)
	if raw == "" {
		return nil
	}
	proxyURL, err := url.Parse(raw)
	if err != nil || proxyURL.Host == "" || (proxyURL.Scheme != "http" && proxyURL.Scheme != "https") {
		if h.log != nil {
			h.log.Warn("proxy", "egress proxy config invalid", map[string]any{
				"event": "egressProxyConfigInvalid",
			})
		}
		return nil
	}
	return proxyURL
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.reader != nil && c.reader.Buffered() > 0 {
		return c.reader.Read(p)
	}
	return c.Conn.Read(p)
}

// dialWebSocketViaProxy establishes a WebSocket-capable tunnel (CONNECT) to
// target through an HTTP(S) egress proxy, optionally authenticating with the
// credentials embedded in the proxy URL.
func dialWebSocketViaProxy(ctx context.Context, target, proxyURL *url.URL) (net.Conn, error) {
	proxyAddr := proxyURL.Host
	if !strings.Contains(proxyAddr, ":") {
		if strings.EqualFold(proxyURL.Scheme, "https") {
			proxyAddr += ":443"
		} else {
			proxyAddr += ":80"
		}
	}
	dialer := &net.Dialer{Timeout: webSocketDialTimeout, KeepAlive: 30 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial egress proxy: %w", err)
	}
	if err := conn.SetDeadline(webSocketHandshakeDeadline(ctx)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if strings.EqualFold(proxyURL.Scheme, "https") {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: proxyURL.Hostname()})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("egress proxy TLS handshake: %w", err)
		}
		conn = tlsConn
	}

	targetAddr := target.Host
	if !strings.Contains(targetAddr, ":") {
		targetAddr += ":" + defaultWebSocketPort(target.Scheme)
	}
	var connect strings.Builder
	fmt.Fprintf(&connect, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n", targetAddr, targetAddr)
	if proxyURL.User != nil {
		password, _ := proxyURL.User.Password()
		credentials := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.Username() + ":" + password))
		fmt.Fprintf(&connect, "Proxy-Authorization: Basic %s\r\n", credentials)
	}
	connect.WriteString("\r\n")
	if _, err := io.WriteString(conn, connect.String()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write egress proxy CONNECT: %w", err)
	}

	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read egress proxy CONNECT response: %w", err)
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("egress proxy CONNECT rejected: %s", resp.Status)
	}
	tunnelConn := net.Conn(conn)
	if reader.Buffered() > 0 {
		tunnelConn = &bufferedConn{Conn: conn, reader: reader}
	}
	switch strings.ToLower(target.Scheme) {
	case "https", "wss":
		tlsConn := tls.Client(tunnelConn, &tls.Config{ServerName: target.Hostname()})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		tunnelConn = tlsConn
	case "http", "ws":
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("unsupported websocket target scheme: %s", target.Scheme)
	}
	if err := tunnelConn.SetDeadline(time.Time{}); err != nil {
		_ = tunnelConn.Close()
		return nil, err
	}
	return tunnelConn, nil
}
