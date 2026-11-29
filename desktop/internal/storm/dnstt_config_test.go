package storm

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"

	"whitedns-desktop/internal/model"
)

// Regression guard: a Stage 1 profile (no transport or wire fields stored)
// must render the DNSTT-compat preset — transport "dnstt" with every wire
// field at its zero/default, which the wrapper resolves to DnsttCompat=true,
// TXT records, 8-byte ClientID, 253-byte QNAME, 2m idle, 10s keep-alive
// (see TestStage1ConfigDefaultsToCompatPreset in Dnstt/main_test.go).
func TestStage1ProfileRendersCompatPreset(t *testing.T) {
	connection := model.ConnectionProfile{
		Name:          "My DNSTT",
		ImportType:    model.ImportTypeDnstt,
		Domain:        "t.example.com",
		Domains:       []string{"t.example.com"},
		EncryptionKey: strings.Repeat("ab", 32),
		DnsttSettings: &model.DnsttSettings{BackendType: "socks"},
	}
	runtime := model.DefaultDnsttSettingsProfile()
	raw, err := renderDnsttConfig(connection, runtime)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Zone               string `json:"zone"`
		Pubkey             string `json:"pubkey"`
		Listen             string `json:"listen"`
		DialTimeoutSeconds int    `json:"dial_timeout_seconds"`
		Transport          string `json:"transport"`
		DnsttCompat        bool   `json:"dnstt_compat"`
		RecordType         string `json:"record_type"`
		ClientIDSize       int    `json:"clientid_size"`
		MaxQnameLen        int    `json:"max_qname_len"`
		IdleTimeoutSeconds int    `json:"idle_timeout_seconds"`
		KeepaliveSeconds   int    `json:"keepalive_seconds"`
		Backend            struct {
			Type string `json:"type"`
		} `json:"backend"`
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Zone != "t.example.com" || cfg.Pubkey != strings.Repeat("ab", 32) || cfg.Backend.Type != "socks" || cfg.DialTimeoutSeconds != 90 {
		t.Fatalf("Stage 1 base fields changed: %+v", cfg)
	}
	if cfg.Transport != "dnstt" || cfg.DnsttCompat || cfg.RecordType != "" || cfg.ClientIDSize != 0 || cfg.MaxQnameLen != 0 || cfg.IdleTimeoutSeconds != 0 || cfg.KeepaliveSeconds != 0 {
		t.Fatalf("Stage 1 profile did not render the compat preset: %+v", cfg)
	}

	// A profile with no DnsttSettings at all renders the same preset.
	connection.DnsttSettings = nil
	raw, err = renderDnsttConfig(connection, runtime)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != "dnstt" || cfg.RecordType != "" || cfg.ClientIDSize != 0 || cfg.MaxQnameLen != 0 || cfg.IdleTimeoutSeconds != 0 || cfg.KeepaliveSeconds != 0 {
		t.Fatalf("nil-settings profile did not render the compat preset: %+v", cfg)
	}
}

func TestVaydnsProfileRendersWireFields(t *testing.T) {
	settings := model.DefaultDnsttSettings()
	settings.Transport = "vaydns"
	settings.RecordType = "cname"
	settings.ClientIdSize = 4
	settings.MaxQnameLen = 120
	settings.IdleTimeoutSeconds = 60
	settings.KeepaliveSeconds = 5
	connection := model.ConnectionProfile{
		Name:          "My VayDNS",
		ImportType:    model.ImportTypeDnstt,
		Domain:        "t.example.com",
		Domains:       []string{"t.example.com"},
		EncryptionKey: strings.Repeat("ab", 32),
		DnsttSettings: &settings,
	}
	raw, err := renderDnsttConfig(connection, model.DefaultDnsttSettingsProfile())
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Transport          string `json:"transport"`
		DnsttCompat        bool   `json:"dnstt_compat"`
		RecordType         string `json:"record_type"`
		ClientIDSize       int    `json:"clientid_size"`
		MaxQnameLen        int    `json:"max_qname_len"`
		IdleTimeoutSeconds int    `json:"idle_timeout_seconds"`
		KeepaliveSeconds   int    `json:"keepalive_seconds"`
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != "vaydns" || cfg.DnsttCompat || cfg.RecordType != "cname" || cfg.ClientIDSize != 4 || cfg.MaxQnameLen != 120 || cfg.IdleTimeoutSeconds != 60 || cfg.KeepaliveSeconds != 5 {
		t.Fatalf("vaydns wire fields lost in render: %+v", cfg)
	}
}

func TestSlipstreamProfileRendersSlipstreamKeys(t *testing.T) {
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
	cert := base64.RawURLEncoding.EncodeToString(der)
	settings := model.DefaultDnsttSettings()
	settings.Transport = "slipstream"
	settings.Cert = cert
	settings.Authoritative = "203.0.113.10:53"
	settings.CongestionControl = "dcubic"
	settings.KeepAliveIntervalMs = 1000
	connection := model.ConnectionProfile{
		Name:          "My Slipstream",
		ImportType:    model.ImportTypeDnstt,
		Domain:        "s.example.com",
		Domains:       []string{"s.example.com"},
		EncryptionKey: "",
		DnsttSettings: &settings,
	}
	raw, err := renderDnsttConfig(connection, model.DefaultDnsttSettingsProfile())
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Transport          string `json:"transport"`
		Pubkey             string `json:"pubkey"`
		RecordType         string `json:"record_type"`
		ClientIDSize       int    `json:"clientid_size"`
		MaxQnameLen        int    `json:"max_qname_len"`
		IdleTimeoutSeconds int    `json:"idle_timeout_seconds"`
		KeepaliveSeconds   int    `json:"keepalive_seconds"`
		Cert               string `json:"cert"`
		Authoritative      string `json:"authoritative"`
		CongestionControl  string `json:"congestion_control"`
		KeepAliveMs        int    `json:"keep_alive_interval"`
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Transport != "slipstream" || cfg.Pubkey != "" {
		t.Fatalf("slipstream profile rendered wrong transport/pubkey: %+v", cfg)
	}
	if cfg.Cert != cert || cfg.Authoritative != "203.0.113.10:53" || cfg.CongestionControl != "dcubic" || cfg.KeepAliveMs != 1000 {
		t.Fatalf("slipstream keys lost in render: %+v", cfg)
	}
	if cfg.RecordType != "" || cfg.ClientIDSize != 0 || cfg.MaxQnameLen != 0 || cfg.IdleTimeoutSeconds != 0 || cfg.KeepaliveSeconds != 0 {
		t.Fatalf("slipstream profile rendered dnstt/vaydns wire fields: %+v", cfg)
	}
}
