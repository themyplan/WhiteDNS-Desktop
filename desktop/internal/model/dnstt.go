package model

import (
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// DnsttSettings is deliberately minimal: only the backend type and its
// credentials are profile-level. All wire values are fixed in the DNSTT
// wrapper (DnsttCompat=true, TXT records, 8-byte ClientID, 253-byte QNAME)
// and there are no tunable wire fields here, in the config, or in the UI.
type DnsttSettings struct {
	BackendType     string `json:"backendType"`
	BackendUser     string `json:"backendUser,omitempty"`
	BackendPassword string `json:"backendPassword,omitempty"`
	// BackendPK is the SSH private key as base64url-encoded PEM bytes.
	BackendPK string `json:"backendPk,omitempty"`
}

func DefaultDnsttSettings() DnsttSettings {
	return DnsttSettings{BackendType: "socks"}
}

func (s DnsttSettings) Validate() error {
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
