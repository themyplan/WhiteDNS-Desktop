package storm

import (
	"encoding/json"
	"fmt"
	"net"
	"strconv"

	"whitedns-desktop/internal/model"
)

// DNSTT is a separate protocol. MasterDNS encryption and MTU knobs are never
// translated into DNSTT options; only the common local proxy settings are used.
// Wire values are fixed in the DNSTT wrapper (DnsttCompat=true, TXT records,
// 8-byte ClientID, 253-byte QNAME); no VayDNS/SlipStream option exists here.
func renderDnsttConfig(connection model.ConnectionProfile, runtime model.SettingsProfile) (string, error) {
	if err := model.ValidateDnsttProfile(connection); err != nil {
		return "", err
	}
	settings := model.DefaultDnsttSettings()
	if connection.DnsttSettings != nil {
		settings = *connection.DnsttSettings
	}
	host := runtime.ListenIP
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return "", fmt.Errorf("the internal DNSTT listener must use a loopback address")
	}
	cfg := struct {
		Zone     string `json:"zone"`
		Pubkey   string `json:"pubkey"`
		Backend  struct {
			Type     string `json:"type"`
			User     string `json:"user"`
			Password string `json:"password"`
			PK       string `json:"pk"`
		} `json:"backend"`
		Listen             string   `json:"listen"`
		Username           string   `json:"username"`
		Password           string   `json:"password"`
		SystemResolvers    []string `json:"system_resolvers"`
		DialTimeoutSeconds int      `json:"dial_timeout_seconds"`
	}{
		Zone:               connection.Domain,
		Pubkey:             connection.EncryptionKey,
		Listen:             net.JoinHostPort(host, strconv.Itoa(runtime.ListenPort)),
		Username:           runtime.SOCKSUsername,
		Password:           runtime.SOCKSPassword,
		SystemResolvers:    connection.BootstrapResolvers,
		DialTimeoutSeconds: 90,
	}
	cfg.Backend.Type = settings.BackendType
	cfg.Backend.User = settings.BackendUser
	cfg.Backend.Password = settings.BackendPassword
	cfg.Backend.PK = settings.BackendPK
	if !runtime.SOCKS5Authentication {
		cfg.Username = ""
		cfg.Password = ""
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	return string(raw), err
}
