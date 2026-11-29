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
// Wire values come from the profile's transport mode (DnsttSettings): an
// empty transport means DNSTT-compat, the compat preset from Dnstt/main.go.
// SlipStream (Stage 3) renders its own keys (cert, authoritative,
// congestion_control, keep_alive_interval) instead of the dnstt/vaydns wire
// fields. The resolvers are not rendered here: like the other transports,
// they travel in the -resolvers file the runtime writes from
// BootstrapResolvers, and the wrapper reads them from there.
func renderDnsttConfig(connection model.ConnectionProfile, runtime model.SettingsProfile) (string, error) {
	if err := model.ValidateDnsttProfile(connection); err != nil {
		return "", err
	}
	settings := model.DefaultDnsttSettings()
	if connection.DnsttSettings != nil {
		settings = *connection.DnsttSettings
	}
	if settings.Transport == "" {
		settings.Transport = "dnstt"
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
		Transport          string   `json:"transport"`
		DnsttCompat        bool     `json:"dnstt_compat"`
		RecordType         string   `json:"record_type"`
		ClientIDSize       int      `json:"clientid_size"`
		MaxQnameLen        int      `json:"max_qname_len"`
		IdleTimeoutSeconds int      `json:"idle_timeout_seconds"`
		KeepaliveSeconds   int      `json:"keepalive_seconds"`
		// SlipStream-only keys (Stage 3). Resolvers are not rendered:
		// they travel in the -resolvers file (see the comment above).
		Cert              string   `json:"cert"`
		Authoritative     string   `json:"authoritative"`
		CongestionControl string   `json:"congestion_control"`
		KeepAliveMs       int      `json:"keep_alive_interval"`
	}{
		Zone:               connection.Domain,
		Pubkey:             connection.EncryptionKey,
		Listen:             net.JoinHostPort(host, strconv.Itoa(runtime.ListenPort)),
		Username:           runtime.SOCKSUsername,
		Password:           runtime.SOCKSPassword,
		SystemResolvers:    connection.BootstrapResolvers,
		DialTimeoutSeconds: 90,
		Transport:          settings.Transport,
		DnsttCompat:        settings.DnsttCompat,
		RecordType:         settings.RecordType,
		ClientIDSize:       settings.ClientIdSize,
		MaxQnameLen:        settings.MaxQnameLen,
		IdleTimeoutSeconds: settings.IdleTimeoutSeconds,
		KeepaliveSeconds:   settings.KeepaliveSeconds,
		Cert:               settings.Cert,
		Authoritative:      settings.Authoritative,
		CongestionControl:  settings.CongestionControl,
		KeepAliveMs:        settings.KeepAliveIntervalMs,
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
