package model

import (
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// DnsttSettings carries the backend type and its credentials plus the
// Stage 2 transport/wire fields. Transport "" (stored Stage 1 profiles
// have no transport key) means DNSTT-compat, the same as "dnstt". Wire
// fields are 0/empty for the mode default; explicit values override it.
// The dnstt* preset in Dnstt/main.go is the DNSTT-compat default.
type DnsttSettings struct {
	BackendType     string `json:"backendType"`
	BackendUser     string `json:"backendUser,omitempty"`
	BackendPassword string `json:"backendPassword,omitempty"`
	// BackendPK is the SSH private key as base64url-encoded PEM bytes.
	BackendPK string `json:"backendPk,omitempty"`
	// Transport is "" (DNSTT-compat), "dnstt" or "vaydns" (VayDNS-native).
	Transport string `json:"transport,omitempty"`
	// DnsttCompat forces DNSTT-compat wire format even in vaydns mode.
	DnsttCompat bool `json:"dnsttCompat,omitempty"`
	// RecordType is "" (= "txt") or a record type; see Validate().
	RecordType string `json:"recordType,omitempty"`
	// ClientIdSize, MaxQnameLen, IdleTimeoutSeconds and KeepaliveSeconds
	// are 0 for the mode default, otherwise an explicit value.
	ClientIdSize       int `json:"clientIdSize,omitempty"`
	MaxQnameLen        int `json:"maxQnameLen,omitempty"`
	IdleTimeoutSeconds int `json:"idleTimeoutSeconds,omitempty"`
	KeepaliveSeconds   int `json:"keepaliveSeconds,omitempty"`
}

func DefaultDnsttSettings() DnsttSettings {
	return DnsttSettings{BackendType: "socks", Transport: "dnstt"}
}

// effectiveTransport treats an empty transport as DNSTT-compat, so stored
// Stage 1 profiles (no transport key) keep validating as DNSTT-compat.
func (s DnsttSettings) effectiveTransport() string {
	if s.Transport == "" {
		return "dnstt"
	}
	return s.Transport
}

// effectiveCompat is true for DNSTT-compat mode and for native mode with
// DnsttCompat set. Wire validation keys on it, not on the transport name:
// vaydns + dnstt_compat=true is compat wire format, so non-txt record
// types and non-8-byte client IDs must be rejected there too.
func (s DnsttSettings) effectiveCompat() bool {
	return s.effectiveTransport() == "dnstt" || s.DnsttCompat
}

// VayDNS-native record types from the dnstt-url-spec set. "null" and "caa"
// exist in the wire spec but are not accepted: this build cannot emit them.
var vaydnsRecordTypes = map[string]bool{
	"txt": true, "cname": true, "a": true, "aaaa": true,
	"mx": true, "ns": true, "srv": true,
}

func (s DnsttSettings) Validate() error {
	switch s.effectiveTransport() {
	case "dnstt", "vaydns":
	default:
		return errors.New("DNSTT transport must be dnstt or vaydns")
	}
	if s.effectiveCompat() {
		if s.RecordType != "" && s.RecordType != "txt" {
			return errors.New("DNSTT-compat mode only supports txt records")
		}
		if s.ClientIdSize != 0 && s.ClientIdSize != 8 {
			return errors.New("DNSTT-compat mode requires an 8-byte client ID")
		}
	} else if s.RecordType != "" && !vaydnsRecordTypes[s.RecordType] {
		return errors.New("VayDNS record type must be txt, cname, a, aaaa, mx, ns or srv")
	} else if s.ClientIdSize != 0 && (s.ClientIdSize < 1 || s.ClientIdSize > 8) {
		return errors.New("VayDNS client ID size must be between 1 and 8 bytes")
	}
	if s.MaxQnameLen != 0 && (s.MaxQnameLen < 64 || s.MaxQnameLen > 253) {
		return errors.New("max QNAME length must be between 64 and 253")
	}
	if s.IdleTimeoutSeconds != 0 && (s.IdleTimeoutSeconds < 10 || s.IdleTimeoutSeconds > 300) {
		return errors.New("idle timeout must be between 10 and 300 seconds")
	}
	if s.KeepaliveSeconds != 0 && (s.KeepaliveSeconds < 1 || s.KeepaliveSeconds > 60) {
		return errors.New("keep-alive must be between 1 and 60 seconds")
	}
	if s.IdleTimeoutSeconds != 0 && s.KeepaliveSeconds != 0 && s.KeepaliveSeconds >= s.IdleTimeoutSeconds {
		return errors.New("keep-alive must be shorter than the idle timeout")
	}
	switch s.BackendType {
	case "socks":
		if (s.BackendUser == "") != (s.BackendPassword == "") || len(s.BackendUser) > 255 || len(s.BackendPassword) > 255 {
			return errors.New("SOCKS backend authentication needs both username and password, each at most 255 bytes")
		}
	case "ssh":
		if s.BackendUser == "" || len(s.BackendUser) > 255 {
			return errors.New("SSH backend needs a username of at most 255 bytes")
		}
		if s.BackendPassword == "" && s.BackendPK == "" {
			return errors.New("SSH backend needs a password or a private key")
		}
		if len(s.BackendPassword) > 255 {
			return errors.New("SSH backend password must be at most 255 bytes")
		}
	default:
		return errors.New("DNSTT backend must be socks or ssh")
	}
	return nil
}

func ValidateDnsttProfile(p ConnectionProfile) error {
	domains := ConnectionDomains(p)
	if len(domains) != 1 || len(domains[0]) > 45 || !strings.Contains(domains[0], ".") {
		return errors.New("DNSTT needs one ASCII tunnel domain of at most 45 characters")
	}
	for _, label := range strings.Split(domains[0], ".") {
		if len(label) == 0 || len(label) > 63 || !regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$`).MatchString(label) {
			return errors.New("invalid DNSTT tunnel domain")
		}
	}
	// DNSTT public keys are HEX, unlike Soar's base64 Ed25519 keys.
	key, err := hex.DecodeString(strings.TrimSpace(p.EncryptionKey))
	if err != nil || len(key) != 32 {
		return errors.New("DNSTT requires a 64-hex-digit (32-byte Curve25519) server public key")
	}
	if p.DnsttSettings != nil {
		if err := p.DnsttSettings.Validate(); err != nil {
			return fmt.Errorf("DNSTT settings: %w", err)
		}
	}
	return nil
}

func DefaultDnsttSettingsProfile() SettingsProfile {
	p := DefaultSettingsProfile()
	p.ID = DefaultDnsttSettingsID
	p.Name = "DNSTT proxy"
	p.ImportType = ImportTypeDnstt
	return p
}
