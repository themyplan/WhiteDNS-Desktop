package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestTransportAcceptedAndRejected(t *testing.T) {
	for _, transport := range []string{"", "dnstt", "vaydns", "slipstream"} {
		cfg := validConfig()
		cfg.Transport = transport
		if transport == "slipstream" {
			// SlipStream has no server public key.
			cfg.PublicKey = ""
		}
		if err := cfg.validate(); err != nil {
			t.Fatalf("transport %q rejected: %v", transport, err)
		}
	}
	for _, transport := range []string{"masterdns", "vaydns-native", "DNSTT", "VayDNS"} {
		cfg := validConfig()
		cfg.Transport = transport
		if err := cfg.validate(); err == nil {
			t.Fatalf("transport %q accepted", transport)
		}
	}
}

// A Stage 1 config has no transport or wire fields at all: it must resolve
// to the exact DNSTT-compat preset (the Stage 1 fixed values).
func TestStage1ConfigDefaultsToCompatPreset(t *testing.T) {
	raw := `{"zone":"t.example.com","pubkey":"` + strings.Repeat("ab", 32) + `","backend":{"type":"socks"},"listen":"127.0.0.1:10887","dial_timeout_seconds":90}`
	cfg := defaults()
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.effectiveTransport() != "dnstt" || !cfg.effectiveCompat() {
		t.Fatalf("Stage 1 config is not DNSTT-compat: transport=%q compat=%v", cfg.effectiveTransport(), cfg.effectiveCompat())
	}
	if cfg.effectiveRecordType() != "txt" || cfg.effectiveClientIDSize() != 8 || cfg.effectiveMaxQnameLen() != 253 {
		t.Fatalf("Stage 1 wire preset wrong: record=%q clientid=%d qname=%d", cfg.effectiveRecordType(), cfg.effectiveClientIDSize(), cfg.effectiveMaxQnameLen())
	}
	if cfg.effectiveIdleTimeout() != 2*time.Minute || cfg.effectiveKeepAlive() != 10*time.Second {
		t.Fatalf("Stage 1 timeout preset wrong: idle=%v keepalive=%v", cfg.effectiveIdleTimeout(), cfg.effectiveKeepAlive())
	}
}

func TestVaydnsNativeDefaults(t *testing.T) {
	cfg := validConfig()
	cfg.Transport = "vaydns"
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.effectiveCompat() {
		t.Fatal("vaydns transport must not be compat by default")
	}
	if cfg.effectiveRecordType() != "txt" || cfg.effectiveClientIDSize() != 2 || cfg.effectiveMaxQnameLen() != 101 {
		t.Fatalf("native defaults wrong: record=%q clientid=%d qname=%d", cfg.effectiveRecordType(), cfg.effectiveClientIDSize(), cfg.effectiveMaxQnameLen())
	}
	if cfg.effectiveIdleTimeout() != 10*time.Second || cfg.effectiveKeepAlive() != 2*time.Second {
		t.Fatalf("native timeout defaults wrong: idle=%v keepalive=%v", cfg.effectiveIdleTimeout(), cfg.effectiveKeepAlive())
	}
}

func TestRecordTypeBoundsPerMode(t *testing.T) {
	for _, recordType := range []string{"txt", "cname", "a", "aaaa", "mx", "ns", "srv"} {
		cfg := validConfig()
		cfg.Transport = "vaydns"
		cfg.RecordType = recordType
		if err := cfg.validate(); err != nil {
			t.Fatalf("vaydns record type %q rejected: %v", recordType, err)
		}
	}
	for _, recordType := range []string{"null", "caa", "TXT", "CNAME", "ptr"} {
		cfg := validConfig()
		cfg.Transport = "vaydns"
		cfg.RecordType = recordType
		if err := cfg.validate(); err == nil {
			t.Fatalf("vaydns record type %q accepted", recordType)
		}
	}
	// DNSTT-compat mode is txt only.
	cfg := validConfig()
	cfg.RecordType = "txt"
	if err := cfg.validate(); err != nil {
		t.Fatalf("dnstt record type txt rejected: %v", err)
	}
	for _, recordType := range []string{"cname", "a", "null"} {
		cfg := validConfig()
		cfg.RecordType = recordType
		if err := cfg.validate(); err == nil {
			t.Fatalf("dnstt record type %q accepted", recordType)
		}
	}
}

func TestClientIDSizeBoundsPerMode(t *testing.T) {
	for _, size := range []int{1, 2, 8} {
		cfg := validConfig()
		cfg.Transport = "vaydns"
		cfg.ClientIDSize = size
		if err := cfg.validate(); err != nil {
			t.Fatalf("vaydns client ID size %d rejected: %v", size, err)
		}
	}
	for _, size := range []int{-1, 9} {
		cfg := validConfig()
		cfg.Transport = "vaydns"
		cfg.ClientIDSize = size
		if err := cfg.validate(); err == nil {
			t.Fatalf("vaydns client ID size %d accepted", size)
		}
	}
	// DNSTT-compat mode: only 0 (default 8) or exactly 8.
	cfg := validConfig()
	cfg.ClientIDSize = 8
	if err := cfg.validate(); err != nil {
		t.Fatalf("dnstt client ID size 8 rejected: %v", err)
	}
	for _, size := range []int{1, 2, 7, 9} {
		cfg := validConfig()
		cfg.ClientIDSize = size
		if err := cfg.validate(); err == nil {
			t.Fatalf("dnstt client ID size %d accepted", size)
		}
	}
}

func TestMaxQnameLenBounds(t *testing.T) {
	for _, transport := range []string{"dnstt", "vaydns"} {
		for _, qname := range []int{64, 101, 253} {
			cfg := validConfig()
			cfg.Transport = transport
			cfg.MaxQnameLen = qname
			if err := cfg.validate(); err != nil {
				t.Fatalf("%s max QNAME %d rejected: %v", transport, qname, err)
			}
		}
		for _, qname := range []int{63, 254} {
			cfg := validConfig()
			cfg.Transport = transport
			cfg.MaxQnameLen = qname
			if err := cfg.validate(); err == nil {
				t.Fatalf("%s max QNAME %d accepted", transport, qname)
			}
		}
	}
}

func TestIdleAndKeepaliveBounds(t *testing.T) {
	for _, transport := range []string{"dnstt", "vaydns"} {
		cfg := validConfig()
		cfg.Transport = transport
		cfg.IdleTimeoutSeconds = 9
		if err := cfg.validate(); err == nil {
			t.Fatalf("%s idle timeout 9s accepted", transport)
		}
		cfg.IdleTimeoutSeconds = 301
		if err := cfg.validate(); err == nil {
			t.Fatalf("%s idle timeout 301s accepted", transport)
		}
		cfg.IdleTimeoutSeconds = 0
		cfg.KeepaliveSeconds = 0
		if err := cfg.validate(); err != nil {
			t.Fatalf("%s idle 0 / keepalive 0 rejected: %v", transport, err)
		}
		cfg.KeepaliveSeconds = 61
		if err := cfg.validate(); err == nil {
			t.Fatalf("%s keep-alive 61s accepted", transport)
		}
		// Keep-alive must be shorter than the idle timeout when both are set.
		cfg.KeepaliveSeconds = 60
		cfg.IdleTimeoutSeconds = 60
		if err := cfg.validate(); err == nil {
			t.Fatalf("%s keep-alive equal to idle timeout accepted", transport)
		}
		cfg.IdleTimeoutSeconds = 61
		if err := cfg.validate(); err != nil {
			t.Fatalf("%s keep-alive 60s with idle 61s rejected: %v", transport, err)
		}
	}
}

func TestCompatForcing(t *testing.T) {
	// DNSTT-compat mode rejects a non-txt record type outright.
	cfg := validConfig()
	cfg.RecordType = "cname"
	if err := cfg.validate(); err == nil {
		t.Fatal("dnstt + record-type=cname accepted")
	}
	// VayDNS mode with dnstt_compat forced on is accepted with defaults:
	// the effective wire is compat.
	cfg = validConfig()
	cfg.Transport = "vaydns"
	cfg.DnsttCompat = true
	if err := cfg.validate(); err != nil {
		t.Fatalf("vaydns + dnstt_compat=true rejected: %v", err)
	}
	if !cfg.effectiveCompat() || cfg.effectiveClientIDSize() != 8 || cfg.effectiveMaxQnameLen() != 253 {
		t.Fatalf("vaydns + dnstt_compat=true did not resolve to the compat preset: compat=%v clientid=%d qname=%d", cfg.effectiveCompat(), cfg.effectiveClientIDSize(), cfg.effectiveMaxQnameLen())
	}
	if cfg.effectiveIdleTimeout() != 2*time.Minute || cfg.effectiveKeepAlive() != 10*time.Second {
		t.Fatalf("vaydns + dnstt_compat=true timeout preset wrong: idle=%v keepalive=%v", cfg.effectiveIdleTimeout(), cfg.effectiveKeepAlive())
	}
	// Explicit values still override the mode default.
	cfg = validConfig()
	cfg.Transport = "vaydns"
	cfg.ClientIDSize = 4
	cfg.MaxQnameLen = 120
	cfg.IdleTimeoutSeconds = 60
	cfg.KeepaliveSeconds = 5
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.effectiveClientIDSize() != 4 || cfg.effectiveMaxQnameLen() != 120 || cfg.effectiveIdleTimeout() != 60*time.Second || cfg.effectiveKeepAlive() != 5*time.Second {
		t.Fatalf("explicit wire values not honoured: clientid=%d qname=%d idle=%v keepalive=%v", cfg.effectiveClientIDSize(), cfg.effectiveMaxQnameLen(), cfg.effectiveIdleTimeout(), cfg.effectiveKeepAlive())
	}
}

func TestCompatForcingRejectsNonCompatWireValues(t *testing.T) {
	// vaydns + dnstt_compat=true is compat wire format, so a non-txt
	// record type must be rejected, not silently forced to txt by the
	// library.
	cfg := validConfig()
	cfg.Transport = "vaydns"
	cfg.DnsttCompat = true
	cfg.RecordType = "cname"
	if err := cfg.validate(); err == nil {
		t.Fatal("vaydns + dnstt_compat=true + record-type=cname accepted")
	}
	// Same for a non-8-byte client ID in forced-compat mode.
	cfg = validConfig()
	cfg.Transport = "vaydns"
	cfg.DnsttCompat = true
	cfg.ClientIDSize = 2
	if err := cfg.validate(); err == nil {
		t.Fatal("vaydns + dnstt_compat=true + clientid-size=2 accepted")
	}
}

// --- SlipStream (Stage 3) ---

func slipstreamConfig() config {
	cfg := validConfig()
	cfg.Transport = "slipstream"
	cfg.PublicKey = "" // SlipStream has no server public key.
	return cfg
}

// testCertDER returns a self-signed certificate as base64url-encoded DER.
func testCertDER(t *testing.T) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(der)
}

func TestSlipstreamConfigPassesWithoutPubkey(t *testing.T) {
	if err := slipstreamConfig().validate(); err != nil {
		t.Fatal(err)
	}
	// The dnstt/vaydns wire fields do not apply to SlipStream and are
	// ignored, not rejected.
	cfg := slipstreamConfig()
	cfg.RecordType = "cname"
	cfg.ClientIDSize = 2
	cfg.MaxQnameLen = 120
	cfg.IdleTimeoutSeconds = 60
	cfg.KeepaliveSeconds = 5
	if err := cfg.validate(); err != nil {
		t.Fatalf("slipstream with dnstt wire fields rejected: %v", err)
	}
}

func TestSlipstreamDefaults(t *testing.T) {
	cfg := slipstreamConfig()
	if cfg.effectiveCongestionControl() != "bbr" || cfg.effectiveKeepAliveIntervalMs() != 400 {
		t.Fatalf("slipstream defaults wrong: congestion=%q keepalive=%dms", cfg.effectiveCongestionControl(), cfg.effectiveKeepAliveIntervalMs())
	}
	cfg.CongestionControl = "dcubic"
	cfg.KeepAliveIntervalMs = 1000
	if cfg.effectiveCongestionControl() != "dcubic" || cfg.effectiveKeepAliveIntervalMs() != 1000 {
		t.Fatalf("slipstream explicit values not honoured: congestion=%q keepalive=%dms", cfg.effectiveCongestionControl(), cfg.effectiveKeepAliveIntervalMs())
	}
}

func TestSlipstreamCertValidation(t *testing.T) {
	cfg := slipstreamConfig()
	cfg.Cert = testCertDER(t)
	if err := cfg.validate(); err != nil {
		t.Fatalf("slipstream with a valid DER cert rejected: %v", err)
	}
	for _, cert := range []string{"not-base64!!!", base64.RawURLEncoding.EncodeToString([]byte("not a certificate"))} {
		cfg := slipstreamConfig()
		cfg.Cert = cert
		if err := cfg.validate(); err == nil {
			t.Fatalf("slipstream cert %q accepted", cert)
		}
	}
}

func TestSlipstreamCongestionControlAndKeepAliveBounds(t *testing.T) {
	for _, cc := range []string{"", "bbr", "dcubic"} {
		cfg := slipstreamConfig()
		cfg.CongestionControl = cc
		if err := cfg.validate(); err != nil {
			t.Fatalf("slipstream congestion control %q rejected: %v", cc, err)
		}
	}
	for _, cc := range []string{"cubic", "BBR"} {
		cfg := slipstreamConfig()
		cfg.CongestionControl = cc
		if err := cfg.validate(); err == nil {
			t.Fatalf("slipstream congestion control %q accepted", cc)
		}
	}
	for _, ms := range []int{0, 1, 400, 65535} {
		cfg := slipstreamConfig()
		cfg.KeepAliveIntervalMs = ms
		if err := cfg.validate(); err != nil {
			t.Fatalf("slipstream keep-alive %dms rejected: %v", ms, err)
		}
	}
	for _, ms := range []int{-1, 65536} {
		cfg := slipstreamConfig()
		cfg.KeepAliveIntervalMs = ms
		if err := cfg.validate(); err == nil {
			t.Fatalf("slipstream keep-alive %dms accepted", ms)
		}
	}
}

func TestSlipstreamAuthoritativeMustBeIP(t *testing.T) {
	for _, authoritative := range []string{"203.0.113.10:53", "203.0.113.10"} {
		cfg := slipstreamConfig()
		cfg.Authoritative = authoritative
		if err := cfg.validate(); err != nil {
			t.Fatalf("slipstream authoritative %q rejected: %v", authoritative, err)
		}
	}
	for _, authoritative := range []string{"example.com", "203.0.113.10:0", "203.0.113.10:99999"} {
		cfg := slipstreamConfig()
		cfg.Authoritative = authoritative
		if err := cfg.validate(); err == nil {
			t.Fatalf("slipstream authoritative %q accepted", authoritative)
		}
	}
}

func TestSlipstreamJSONConfigRoundTrips(t *testing.T) {
	cert := testCertDER(t)
	raw := `{"zone":"s.example.com","backend":{"type":"socks"},"listen":"127.0.0.1:10887","dial_timeout_seconds":90,"transport":"slipstream","cert":"` + cert + `","authoritative":"203.0.113.10:53","congestion_control":"dcubic","keep_alive_interval":1000}`
	cfg := defaults()
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.effectiveTransport() != "slipstream" || cfg.Cert != cert || cfg.Authoritative != "203.0.113.10:53" || cfg.effectiveCongestionControl() != "dcubic" || cfg.effectiveKeepAliveIntervalMs() != 1000 {
		t.Fatalf("slipstream JSON fields lost: %+v", cfg)
	}
}

func TestFindSlipstreamClientIn(t *testing.T) {
	dir := t.TempDir()
	if _, err := findSlipstreamClientIn(dir); err == nil {
		t.Fatal("slipstream client found in an empty directory")
	}
	name := slipstreamClientCandidates()[0]
	if err := os.WriteFile(filepath.Join(dir, name), []byte("fake"), 0o755); err != nil {
		t.Fatal(err)
	}
	found, err := findSlipstreamClientIn(dir)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(found) != name {
		t.Fatalf("wrong slipstream client found: %s", found)
	}
	// A non-executable file is not a usable helper.
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, name), []byte("fake"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := findSlipstreamClientIn(dir2); err == nil {
		t.Fatal("non-executable slipstream client accepted")
	}
}

func TestWriteCertPEMFile(t *testing.T) {
	path, err := writeCertPEMFile(testCertDER(t))
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(path)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cert PEM permissions are %o, want 0600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("cert PEM did not decode as a CERTIFICATE block")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		t.Fatalf("cert PEM is not a valid certificate: %v", err)
	}
	if _, err := writeCertPEMFile("not-base64!!!"); err == nil {
		t.Fatal("invalid cert accepted for PEM conversion")
	}
}

func TestSlipstreamScanOnlyRejected(t *testing.T) {
	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config.json")
	_ = os.WriteFile(cfgFile, []byte(`{"zone":"s.example.com","backend":{"type":"socks"},"listen":"127.0.0.1:10887","dial_timeout_seconds":90,"transport":"slipstream"}`), 0o600)
	resolversFile := filepath.Join(dir, "resolvers")
	_ = os.WriteFile(resolversFile, []byte("1.1.1.1\n"), 0o600)
	err := run(context.Background(), []string{"-config", cfgFile, "-resolvers", resolversFile, "-scan-only"})
	if err == nil || !strings.Contains(err.Error(), "not supported for SlipStream") {
		t.Fatalf("slipstream -scan-only did not fail as expected: %v", err)
	}
}
