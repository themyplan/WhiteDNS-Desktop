package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validConfig() config {
	cfg := defaults()
	cfg.Zone = "t.example.com"
	cfg.PublicKey = strings.Repeat("ab", 32) // 64 hex digits
	return cfg
}

func TestValidConfigPasses(t *testing.T) {
	if err := validConfig().validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPublicKeyMustBe64HexDigits(t *testing.T) {
	for _, key := range []string{
		"",
		strings.Repeat("ab", 31), // 62 digits: too short
		strings.Repeat("ab", 33), // 66 digits: too long
		strings.Repeat("zz", 32), // not hex
		strings.Repeat("AB", 32), // uppercase hex is accepted by hex.DecodeString; length is what matters here
	} {
		cfg := validConfig()
		cfg.PublicKey = key
		err := cfg.validate()
		if key == strings.Repeat("AB", 32) {
			if err != nil {
				t.Fatalf("uppercase hex key rejected: %v", err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("public key %q accepted", key)
		}
	}
}

func TestDomainMustBeLowercaseASCIIWithDotAndMax45Chars(t *testing.T) {
	for _, zone := range []string{
		"T.example.com",                    // uppercase
		"example",                          // no dot
		"bad_domain.example.com",           // underscore
		"-bad.example.com",                 // leading hyphen label
		"bad-.example.com",                 // trailing hyphen label
		"a..example.com",                   // empty label
		strings.Repeat("a", 42) + ".com",   // 46 chars: too long
	} {
		cfg := validConfig()
		cfg.Zone = zone
		if err := cfg.validate(); err == nil {
			t.Fatalf("domain %q accepted", zone)
		}
	}
	cfg := validConfig()
	cfg.Zone = strings.Repeat("a", 41) + ".com" // exactly 45 chars
	if err := cfg.validate(); err != nil {
		t.Fatalf("45-char domain rejected: %v", err)
	}
}

func TestListenMustBeLoopback(t *testing.T) {
	for _, listen := range []string{"0.0.0.0:10887", "192.0.2.1:10887", "127.0.0.1:0", "127.0.0.1", "[::1]:10887"} {
		cfg := validConfig()
		cfg.Listen = listen
		// IPv6 loopback is loopback, but the desktop only ever uses 127.0.0.1;
		// this wrapper accepts any loopback address, so [::1] must pass.
		if err := cfg.validate(); err != nil && listen == "[::1]:10887" {
			t.Fatalf("IPv6 loopback rejected: %v", err)
		}
		if err := cfg.validate(); err == nil && listen != "[::1]:10887" {
			t.Fatalf("listen %q accepted", listen)
		}
	}
}

func TestBackendTypesAreRestricted(t *testing.T) {
	for _, backendType := range []string{"", "shadowsocks", "custom", "vaydns", "slipstream", "masterdns", "direct"} {
		cfg := validConfig()
		cfg.Backend.Type = backendType
		if err := cfg.validate(); err == nil {
			t.Fatalf("backend %q accepted", backendType)
		}
	}
	for _, backendType := range []string{"socks", "ssh"} {
		cfg := validConfig()
		cfg.Backend.Type = backendType
		if backendType == "ssh" {
			cfg.Backend.User = "user"
			cfg.Backend.Password = "pass"
		}
		if err := cfg.validate(); err != nil {
			t.Fatalf("backend %q rejected: %v", backendType, err)
		}
	}
}

func TestBackendCredentialsAreBothOrNeither(t *testing.T) {
	cfg := validConfig()
	cfg.Backend.User = "user"
	if err := cfg.validate(); err == nil {
		t.Fatal("SOCKS backend username without password accepted")
	}
	cfg.Backend.Password = "pass"
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}

	cfg = validConfig()
	cfg.Backend.Type = "ssh"
	if err := cfg.validate(); err == nil {
		t.Fatal("SSH backend without a username accepted")
	}
	cfg.Backend.User = "user"
	if err := cfg.validate(); err == nil {
		t.Fatal("SSH backend without password or key accepted")
	}
	cfg.Backend.Password = "pass"
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Backend.Password = ""
	cfg.Backend.PK = "not-base64!!!"
	if err := cfg.validate(); err == nil {
		t.Fatal("SSH backend with an invalid private key accepted")
	}
}

func TestSOCKSAuthIsBothOrNeither(t *testing.T) {
	cfg := validConfig()
	cfg.Username = "user"
	if err := cfg.validate(); err == nil {
		t.Fatal("SOCKS username without password accepted")
	}
}

func TestDialTimeoutBounds(t *testing.T) {
	cfg := validConfig()
	cfg.DialTimeoutSeconds = 4
	if err := cfg.validate(); err == nil {
		t.Fatal("dial timeout below 5s accepted")
	}
	cfg.DialTimeoutSeconds = 121
	if err := cfg.validate(); err == nil {
		t.Fatal("dial timeout above 120s accepted")
	}
}

func TestResolversAreNormalizedAndDeduplicated(t *testing.T) {
	file := filepath.Join(t.TempDir(), "resolvers")
	_ = os.WriteFile(file, []byte("# test\n1.1.1.1\n1.1.1.1:53\n[::1]:5353\n"), 0600)
	list, err := loadResolvers(file)
	if err != nil || len(list) != 2 || list[0] != "1.1.1.1:53" {
		t.Fatalf("%v %v", list, err)
	}
	_ = os.WriteFile(file, []byte("example.com;id"), 0600)
	if _, err := loadResolvers(file); err == nil {
		t.Fatal("invalid resolver accepted")
	}
}

func TestEffectiveResolversFallBackToPublicResolvers(t *testing.T) {
	cfg := validConfig()
	cfg.Resolvers = nil
	cfg.SystemResolvers = nil
	resolvers := cfg.effectiveResolvers()
	if len(resolvers) != 2 || resolvers[0] != "8.8.8.8:53" || resolvers[1] != "1.1.1.1:53" {
		t.Fatalf("fallback resolvers wrong: %v", resolvers)
	}
	cfg.Resolvers = []string{"9.9.9.9"}
	cfg.SystemResolvers = []string{"9.9.9.9", "1.1.1.1"}
	resolvers = cfg.effectiveResolvers()
	if len(resolvers) != 3 || resolvers[0] != "9.9.9.9:53" {
		t.Fatalf("profile resolvers must come first and deduplicate: %v", resolvers)
	}
}
