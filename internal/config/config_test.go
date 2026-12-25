package config

import (
	"os"
	"testing"
)

func TestLoadServerName(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, tt := range []struct {
		name, value, want string
	}{
		{name: "explicit name", value: " hk1 ", want: "hk1"},
		{name: "unset", value: "", want: ""},
		{name: "blank", value: "  ", want: ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SERVER_NAME", tt.value)
			cfg, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.ServerName != tt.want {
				t.Fatalf("ServerName = %q, want %q", cfg.ServerName, tt.want)
			}
		})
	}
}

func TestEnvBoolParsesAdmin2FADisabledValues(t *testing.T) {
	for _, tt := range []struct {
		value string
		want  bool
	}{
		{value: "true", want: true},
		{value: "1", want: true},
		{value: "on", want: true},
		{value: "false", want: false},
		{value: "0", want: false},
		{value: "", want: false},
	} {
		t.Run(tt.value, func(t *testing.T) {
			t.Setenv("ADMIN_2FA_DISABLED", tt.value)
			if got := envBool("ADMIN_2FA_DISABLED", false); got != tt.want {
				t.Fatalf("envBool() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestUHDProxyConfigDefaults(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("UHD_PROXY_ENABLED", "true")
	t.Setenv("UHD_PROXY_HOSTS", "uhd.example.com, UHD2.example.com")
	t.Setenv("UHD_PROXY_ADDR", "")
	t.Setenv("UHD_PROXY_UPSTREAM", "")
	t.Setenv("UHD_PROXY_ALLOWED_LINE_SUFFIXES", "")
	t.Setenv("UHD_PROXY_TLS_CERT", "")
	t.Setenv("UHD_PROXY_TLS_KEY", "")

	// Empty values explicitly unset-like for envString but envList treats
	// an empty environment variable as an empty list, so only check the
	// defaults that are driven by envString.
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.UHDProxy.Enabled {
		t.Fatalf("UHDProxy.Enabled = false, want true")
	}
	if cfg.UHDProxy.Addr != "" {
		t.Fatalf("UHDProxy.Addr = %q, want empty (shared main listener)", cfg.UHDProxy.Addr)
	}
	if cfg.UHDProxy.Upstream != "https://www.uhdnow.com" {
		t.Fatalf("UHDProxy.Upstream = %q", cfg.UHDProxy.Upstream)
	}
	if len(cfg.UHDProxy.Hosts) != 2 || cfg.UHDProxy.Hosts[1] != "UHD2.example.com" {
		t.Fatalf("UHDProxy.Hosts = %#v", cfg.UHDProxy.Hosts)
	}
}

func TestUHDProxyConfigDefaultsWhenUnset(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("UHD_PROXY_ENABLED", "false")
	for _, key := range []string{"UHD_PROXY_ADDR", "UHD_PROXY_UPSTREAM", "UHD_PROXY_ALLOWED_LINE_SUFFIXES", "UHD_PROXY_HOSTS", "UHD_PROXY_TLS_CERT", "UHD_PROXY_TLS_KEY", "UHD_PROXY_ACCESS_TOKEN", "UHD_PROXY_AUTH_USER", "UHD_PROXY_AUTH_PASS"} {
		t.Setenv(key, "")
		// t.Setenv cannot unset, so remove explicitly and restore after test.
		unsetEnvForTest(t, key)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UHDProxy.Enabled {
		t.Fatalf("UHDProxy.Enabled = true, want false")
	}
	if cfg.UHDProxy.Addr != "" || cfg.UHDProxy.Upstream != "https://www.uhdnow.com" {
		t.Fatalf("unexpected defaults: %+v", cfg.UHDProxy)
	}
	if len(cfg.UHDProxy.AllowedLineSuffixes) != 1 || cfg.UHDProxy.AllowedLineSuffixes[0] != ".uhdnow.com" {
		t.Fatalf("AllowedLineSuffixes = %#v", cfg.UHDProxy.AllowedLineSuffixes)
	}
}

func TestUHDProxyConfigValidation(t *testing.T) {
	t.Run("enabled without hosts", func(t *testing.T) {
		t.Chdir(t.TempDir())
		t.Setenv("UHD_PROXY_ENABLED", "true")
		unsetEnvForTest(t, "UHD_PROXY_HOSTS")
		if _, err := Load(); err == nil {
			t.Fatalf("Load() succeeded, want error")
		}
	})
	t.Run("cert without key", func(t *testing.T) {
		t.Chdir(t.TempDir())
		t.Setenv("UHD_PROXY_ENABLED", "true")
		t.Setenv("UHD_PROXY_HOSTS", "uhd.example.com")
		t.Setenv("UHD_PROXY_TLS_CERT", "/tmp/cert.pem")
		unsetEnvForTest(t, "UHD_PROXY_TLS_KEY")
		if _, err := Load(); err == nil {
			t.Fatalf("Load() succeeded, want error")
		}
	})
}

func unsetEnvForTest(t *testing.T, key string) {
	t.Helper()
	value, ok := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("Unsetenv(%q): %v", key, err)
	}
	t.Cleanup(func() {
		if ok {
			_ = os.Setenv(key, value)
			return
		}
		_ = os.Unsetenv(key)
	})
}

func TestMainTLSConfig(t *testing.T) {
	t.Run("both set", func(t *testing.T) {
		t.Chdir(t.TempDir())
		t.Setenv("TLS_CERT_FILE", "/tmp/fullchain.pem")
		t.Setenv("TLS_KEY_FILE", "/tmp/privkey.pem")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.TLSCertFile != "/tmp/fullchain.pem" || cfg.TLSKeyFile != "/tmp/privkey.pem" {
			t.Fatalf("tls paths = %q, %q", cfg.TLSCertFile, cfg.TLSKeyFile)
		}
	})
	t.Run("cert without key", func(t *testing.T) {
		t.Chdir(t.TempDir())
		t.Setenv("TLS_CERT_FILE", "/tmp/fullchain.pem")
		unsetEnvForTest(t, "TLS_KEY_FILE")
		if _, err := Load(); err == nil {
			t.Fatalf("Load() succeeded, want error")
		}
	})
	t.Run("key without cert", func(t *testing.T) {
		t.Chdir(t.TempDir())
		unsetEnvForTest(t, "TLS_CERT_FILE")
		t.Setenv("TLS_KEY_FILE", "/tmp/privkey.pem")
		if _, err := Load(); err == nil {
			t.Fatalf("Load() succeeded, want error")
		}
	})
}

func TestUHDProxyAccessTokenParsed(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("UHD_PROXY_ENABLED", "true")
	t.Setenv("UHD_PROXY_HOSTS", "uhd.example.com")
	t.Setenv("UHD_PROXY_ACCESS_TOKEN", "  token_0123456789abcdef  ")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UHDProxy.AccessToken != "token_0123456789abcdef" {
		t.Fatalf("AccessToken = %q", cfg.UHDProxy.AccessToken)
	}
}

func TestUHDProxyBasicAuthConfig(t *testing.T) {
	t.Run("user and pass", func(t *testing.T) {
		t.Chdir(t.TempDir())
		t.Setenv("UHD_PROXY_ENABLED", "true")
		t.Setenv("UHD_PROXY_HOSTS", "uhd.example.com")
		t.Setenv("UHD_PROXY_AUTH_USER", " uhd ")
		t.Setenv("UHD_PROXY_AUTH_PASS", " secret-pass ")
		unsetEnvForTest(t, "UHD_PROXY_ACCESS_TOKEN")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.UHDProxy.AuthUser != "uhd" || cfg.UHDProxy.AuthPass != "secret-pass" {
			t.Fatalf("auth = %q / %q", cfg.UHDProxy.AuthUser, cfg.UHDProxy.AuthPass)
		}
	})
	t.Run("user without pass", func(t *testing.T) {
		t.Chdir(t.TempDir())
		t.Setenv("UHD_PROXY_ENABLED", "true")
		t.Setenv("UHD_PROXY_HOSTS", "uhd.example.com")
		t.Setenv("UHD_PROXY_AUTH_USER", "uhd")
		unsetEnvForTest(t, "UHD_PROXY_AUTH_PASS")
		if _, err := Load(); err == nil {
			t.Fatalf("Load() succeeded, want error")
		}
	})
	t.Run("token and basic together", func(t *testing.T) {
		t.Chdir(t.TempDir())
		t.Setenv("UHD_PROXY_ENABLED", "true")
		t.Setenv("UHD_PROXY_HOSTS", "uhd.example.com")
		t.Setenv("UHD_PROXY_AUTH_USER", "uhd")
		t.Setenv("UHD_PROXY_AUTH_PASS", "secret-pass")
		t.Setenv("UHD_PROXY_ACCESS_TOKEN", "0123456789abcdef0123456789abcdef")
		if _, err := Load(); err == nil {
			t.Fatalf("Load() succeeded, want error")
		}
	})
}
