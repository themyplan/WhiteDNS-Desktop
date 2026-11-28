package profiles

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"whitedns-desktop/internal/model"
)

const stormDNSProfileSchema = "whitedns.profile"

var stormDNSProfileURLPattern = regexp.MustCompile(`(?i)(soar|cottendns|stormdns|masterdns)://([A-Za-z0-9+/_=-]+)`)

// dnst:// links carry their parameters in the path and query string, not in
// a base64 payload, so they need their own pattern: dnst://<domain>/dnstt/<backend>?pubkey=...#tag
// or dnst://<base64url JSON>.
var dnsttProfileURLPattern = regexp.MustCompile(`(?i)dnst://[^\s]+`)

type stormDNSProfilePayload struct {
	Schema     string `json:"schema"`
	Version    int    `json:"version"`
	ImportType string `json:"import_type,omitempty"`
	Profile    struct {
		Name          string                 `json:"name"`
		ID            string                 `json:"id,omitempty"`
		SoarSettings  *model.SoarSettings    `json:"soarSettings,omitempty"`
		DnsttSettings *model.DnsttSettings   `json:"dnsttSettings,omitempty"`
		Resolvers     []string               `json:"resolvers,omitempty"`
		Server        stormDNSProfileServer  `json:"server"`
	} `json:"profile"`
}

type stormDNSProfileServer struct {
	Domain                string   `json:"domain"`
	PublicKey             string   `json:"public_key,omitempty"`
	Domains               []string `json:"domains,omitempty"`
	EncryptionKey         string   `json:"encryption_key"`
	EncryptionKeyCamel    string   `json:"encryptionKey,omitempty"`
	EncryptionMethod      *int     `json:"encryption_method"`
	EncryptionMethodCamel *int     `json:"encryptionMethod,omitempty"`
}

func ParseConnectionProfileImports(rawText, resolverProfileID string, importType string) ([]model.ConnectionProfile, error) {
	matches := stormDNSProfileURLPattern.FindAllStringSubmatch(rawText, -1)
	dnsttMatches := dnsttProfileURLPattern.FindAllString(rawText, -1)
	if len(matches) == 0 && len(dnsttMatches) == 0 {
		return nil, fmt.Errorf("no supported Soar, MasterDNS, StormDNS, CottenDNS, or DNSTT profiles found")
	}

	profiles := make([]model.ConnectionProfile, 0, len(matches)+len(dnsttMatches))
	for idx, match := range matches {
		profile, err := parseStormDNSProfile(match[2], resolverProfileID, match[1], importType)
		if err != nil {
			return nil, fmt.Errorf("profile %d: %w", idx+1, err)
		}
		profiles = append(profiles, profile)
	}
	for idx, link := range dnsttMatches {
		profile, err := parseDnsttLink(link, resolverProfileID)
		if err != nil {
			return nil, fmt.Errorf("profile %d: %w", len(matches)+idx+1, err)
		}
		profiles = append(profiles, profile)
	}
	return profiles, nil
}

func ExportConnectionProfile(profile model.ConnectionProfile) (string, error) {
	name := strings.TrimSpace(profile.Name)
	domains := model.ConnectionDomains(profile)
	key := strings.TrimSpace(profile.EncryptionKey)
	if len(domains) == 0 {
		return "", fmt.Errorf("at least one DNS tunnel domain is required")
	}
	if key == "" {
		return "", fmt.Errorf("MasterDNS/StormDNS encryption key is required")
	}
	method := profile.EncryptionMethod
	if method < 0 || method > 5 {
		return "", fmt.Errorf("unsupported encryption method")
	}
	if name == "" {
		name = domains[0]
	}

	if model.NormalizeImportType(profile.ImportType) == model.ImportTypeDnstt {
		return exportDnsttProfile(profile)
	}

	payload := stormDNSProfilePayload{
		Schema:     stormDNSProfileSchema,
		Version:    1,
		ImportType: model.NormalizeImportType(profile.ImportType),
	}
	payload.Profile.Name = name
	payload.Profile.Server.Domain = domains[0]
	payload.Profile.Server.Domains = domains
	payload.Profile.Server.EncryptionKey = key
	payload.Profile.Server.EncryptionMethod = &method
	if model.NormalizeImportType(profile.ImportType) == model.ImportTypeSoar {
		if err := model.ValidateSoarProfile(profile); err != nil {
			return "", err
		}
		payload.Profile.ID = profile.RemoteID
		payload.Profile.SoarSettings = profile.SoarSettings
		payload.Profile.Resolvers = profile.BootstrapResolvers
		payload.Profile.Server.PublicKey = key
		payload.Profile.Server.EncryptionKey = ""
		payload.Profile.Server.EncryptionMethod = nil
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return model.NormalizeImportType(profile.ImportType) + "://" + base64.RawURLEncoding.EncodeToString(raw), nil
}

func ExportConnectionProfiles(connectionProfiles []model.ConnectionProfile) (string, error) {
	links := make([]string, 0, len(connectionProfiles))
	for _, profile := range connectionProfiles {
		if !IsExportableConnectionProfile(profile) {
			continue
		}
		link, err := ExportConnectionProfile(profile)
		if err != nil {
			return "", err
		}
		links = append(links, link)
	}
	if len(links) == 0 {
		return "", fmt.Errorf("no complete connection profiles to export")
	}
	return strings.Join(links, "\n"), nil
}

func IsExportableConnectionProfile(profile model.ConnectionProfile) bool {
	return len(model.ConnectionDomains(profile)) > 0 && strings.TrimSpace(profile.EncryptionKey) != ""
}

// dnst:// link, dnst-url-spec v1.0. Two forms are supported in Stage 1:
//
//	Human: dnst://<domain>/dnstt/<backend>?pubkey=<64-hex>&user=..&password=..#tag
//	JSON:   dnst://<base64url JSON {tag, transport:{type:"dnstt",domain,pubkey}, backend:{type,user,password,pk}}>
//
// Transport must be exactly "dnstt" and backend "socks" or "ssh". VayDNS,
// SlipStream, MasterDNS transports and shadowsocks/custom backends are
// rejected: they are not part of Stage 1.
func parseDnsttLink(link, resolverProfileID string) (model.ConnectionProfile, error) {
	rest := link
	if idx := strings.Index(strings.ToLower(rest), "dnst://"); idx >= 0 {
		rest = rest[idx+len("dnst://"):]
	}
	if profile, ok, err := parseDnsttJSONLink(rest, resolverProfileID); ok || err != nil {
		return profile, err
	}

	// Human form: dnst://<domain>/dnstt/<backend>?pubkey=...#tag
	tag := ""
	if idx := strings.Index(rest, "#"); idx >= 0 {
		tag, rest = rest[idx+1:], rest[:idx]
		if unescaped, err := url.PathUnescape(tag); err == nil {
			tag = unescaped
		}
	}
	queryPart := ""
	if idx := strings.Index(rest, "?"); idx >= 0 {
		queryPart, rest = rest[idx+1:], rest[:idx]
	}
	parts := strings.Split(rest, "/")
	if len(parts) != 3 || parts[0] == "" {
		return model.ConnectionProfile{}, fmt.Errorf("invalid dnst:// link: expected dnst://<domain>/dnstt/<backend>?pubkey=<64-hex>#tag")
	}
	domain := strings.ToLower(strings.TrimSpace(parts[0]))
	switch transport := strings.ToLower(parts[1]); transport {
	case "dnstt":
	case "vaydns", "slipstream", "masterdns":
		return model.ConnectionProfile{}, fmt.Errorf("DNSTT transport %q is not available in this build; only dnstt is supported", transport)
	default:
		return model.ConnectionProfile{}, fmt.Errorf("unsupported DNSTT transport %q; expected dnstt", transport)
	}
	backendType := strings.ToLower(parts[2])
	switch backendType {
	case "socks", "ssh":
	case "shadowsocks", "custom":
		return model.ConnectionProfile{}, fmt.Errorf("DNSTT backend %q is not available in Stage 1; only socks and ssh are supported", backendType)
	default:
		return model.ConnectionProfile{}, fmt.Errorf("unsupported DNSTT backend %q; expected socks or ssh", backendType)
	}
	query, err := url.ParseQuery(queryPart)
	if err != nil {
		return model.ConnectionProfile{}, fmt.Errorf("invalid dnst:// link query")
	}
	return buildDnsttProfile(domain, query.Get("pubkey"), backendType, query.Get("user"), query.Get("password"), query.Get("pk"), tag, resolverProfileID)
}

type dnsttJSONLink struct {
	Tag       string `json:"tag"`
	Transport struct {
		Type   string `json:"type"`
		Domain string `json:"domain"`
		Pubkey string `json:"pubkey"`
	} `json:"transport"`
	Backend struct {
		Type     string `json:"type"`
		User     string `json:"user"`
		Password string `json:"password"`
		PK       string `json:"pk"`
	} `json:"backend"`
}

func parseDnsttJSONLink(rest, resolverProfileID string) (model.ConnectionProfile, bool, error) {
	raw, err := decodeStormDNSProfile(rest)
	if err != nil {
		return model.ConnectionProfile{}, false, nil
	}
	var payload dnsttJSONLink
	if err := json.Unmarshal(raw, &payload); err != nil {
		return model.ConnectionProfile{}, false, nil
	}
	if payload.Transport.Type == "" && payload.Transport.Domain == "" {
		return model.ConnectionProfile{}, false, nil
	}
	switch transport := strings.ToLower(strings.TrimSpace(payload.Transport.Type)); transport {
	case "dnstt":
	case "vaydns", "slipstream", "masterdns":
		return model.ConnectionProfile{}, true, fmt.Errorf("DNSTT transport %q is not available in this build; only dnstt is supported", transport)
	default:
		return model.ConnectionProfile{}, true, fmt.Errorf("unsupported DNSTT transport %q; expected dnstt", transport)
	}
	backendType := strings.ToLower(strings.TrimSpace(payload.Backend.Type))
	switch backendType {
	case "socks", "ssh":
	case "shadowsocks", "custom":
		return model.ConnectionProfile{}, true, fmt.Errorf("DNSTT backend %q is not available in Stage 1; only socks and ssh are supported", backendType)
	default:
		return model.ConnectionProfile{}, true, fmt.Errorf("unsupported DNSTT backend %q; expected socks or ssh", backendType)
	}
	profile, err := buildDnsttProfile(
		strings.ToLower(strings.TrimSpace(payload.Transport.Domain)),
		payload.Transport.Pubkey, backendType,
		payload.Backend.User, payload.Backend.Password, payload.Backend.PK,
		payload.Tag, resolverProfileID,
	)
	return profile, true, err
}

func buildDnsttProfile(domain, pubkeyHex, backendType, user, password, pk, tag, resolverProfileID string) (model.ConnectionProfile, error) {
	pubkeyHex = strings.TrimSpace(pubkeyHex)
	key, err := hex.DecodeString(pubkeyHex)
	if err != nil || len(key) != 32 {
		return model.ConnectionProfile{}, fmt.Errorf("DNSTT requires a 64-hex-digit (32-byte Curve25519) server public key")
	}
	if tag == "" {
		tag = domain
	}
	profile := model.ConnectionProfile{
		Name:               strings.TrimSpace(tag),
		ImportType:         model.ImportTypeDnstt,
		Domain:             domain,
		Domains:            []string{domain},
		EncryptionKey:      hex.EncodeToString(key),
		EncryptionMethod:   0,
		ResolverProfileID:  strings.TrimSpace(resolverProfileID),
		BootstrapResolvers: []string{"1.1.1.1"},
		DnsttSettings: &model.DnsttSettings{
			BackendType:     backendType,
			BackendUser:     user,
			BackendPassword: password,
			BackendPK:       pk,
		},
	}
	if err := model.ValidateDnsttProfile(profile); err != nil {
		return model.ConnectionProfile{}, err
	}
	return profile, nil
}

func exportDnsttProfile(profile model.ConnectionProfile) (string, error) {
	if err := model.ValidateDnsttProfile(profile); err != nil {
		return "", err
	}
	domains := model.ConnectionDomains(profile)
	settings := model.DefaultDnsttSettings()
	if profile.DnsttSettings != nil {
		settings = *profile.DnsttSettings
	}
	name := strings.TrimSpace(profile.Name)
	if name == "" {
		name = domains[0]
	}
	// A private key has no slot in the human form, so profiles that carry
	// one are exported as base64url JSON instead.
	if settings.BackendPK != "" {
		payload := dnsttJSONLink{Tag: name}
		payload.Transport.Type = "dnstt"
		payload.Transport.Domain = domains[0]
		payload.Transport.Pubkey = strings.TrimSpace(profile.EncryptionKey)
		payload.Backend.Type = settings.BackendType
		payload.Backend.User = settings.BackendUser
		payload.Backend.Password = settings.BackendPassword
		payload.Backend.PK = settings.BackendPK
		raw, err := json.Marshal(payload)
		if err != nil {
			return "", err
		}
		return "dnst://" + base64.RawURLEncoding.EncodeToString(raw), nil
	}
	var b strings.Builder
	b.WriteString("dnst://")
	b.WriteString(domains[0])
	b.WriteString("/dnstt/")
	b.WriteString(settings.BackendType)
	b.WriteString("?pubkey=")
	b.WriteString(strings.TrimSpace(profile.EncryptionKey))
	if settings.BackendUser != "" {
		b.WriteString("&user=")
		b.WriteString(url.QueryEscape(settings.BackendUser))
	}
	if settings.BackendPassword != "" {
		b.WriteString("&password=")
		b.WriteString(url.QueryEscape(settings.BackendPassword))
	}
	b.WriteString("#")
	b.WriteString(url.PathEscape(name))
	return b.String(), nil
}

func parseStormDNSProfile(encoded, resolverProfileID, scheme, legacyType string) (model.ConnectionProfile, error) {
	raw, err := decodeStormDNSProfile(encoded)
	if err != nil {
		return model.ConnectionProfile{}, err
	}

	var payload stormDNSProfilePayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return model.ConnectionProfile{}, fmt.Errorf("invalid profile JSON")
	}
	if payload.Schema != stormDNSProfileSchema {
		return model.ConnectionProfile{}, fmt.Errorf("unsupported profile schema")
	}
	if payload.Version != 1 {
		return model.ConnectionProfile{}, fmt.Errorf("unsupported profile version")
	}
	importType, err := connectionImportType(scheme, payload.ImportType, legacyType)
	if err != nil {
		return model.ConnectionProfile{}, err
	}

	domains := model.NormalizeConnectionDomains(payload.Profile.Server.Domain, payload.Profile.Server.Domains)
	if len(domains) == 0 {
		return model.ConnectionProfile{}, fmt.Errorf("at least one DNS tunnel domain is required")
	}

	key := strings.TrimSpace(payload.Profile.Server.EncryptionKey)
	if model.NormalizeImportType(importType) == model.ImportTypeSoar {
		key = strings.TrimSpace(payload.Profile.Server.PublicKey)
	}
	if key == "" {
		key = strings.TrimSpace(payload.Profile.Server.EncryptionKeyCamel)
	}
	if key == "" {
		return model.ConnectionProfile{}, fmt.Errorf("MasterDNS/StormDNS encryption key is required")
	}

	method := 1
	if payload.Profile.Server.EncryptionMethod != nil {
		method = *payload.Profile.Server.EncryptionMethod
	} else if payload.Profile.Server.EncryptionMethodCamel != nil {
		method = *payload.Profile.Server.EncryptionMethodCamel
	}
	if method < 0 || method > 5 {
		return model.ConnectionProfile{}, fmt.Errorf("unsupported encryption method")
	}

	name := strings.TrimSpace(payload.Profile.Name)
	if name == "" {
		name = domains[0]
	}

	profile := model.ConnectionProfile{
		Name:              name,
		ImportType:        model.NormalizeImportType(importType),
		Domain:            domains[0],
		Domains:           domains,
		EncryptionKey:     key,
		EncryptionMethod:  method,
		ResolverProfileID: strings.TrimSpace(resolverProfileID),
		RemoteID:          payload.Profile.ID, SoarSettings: payload.Profile.SoarSettings, DnsttSettings: payload.Profile.DnsttSettings, BootstrapResolvers: payload.Profile.Resolvers,
	}
	if profile.ImportType == model.ImportTypeDnstt {
		profile.EncryptionMethod = 0
		if profile.DnsttSettings == nil {
			value := model.DefaultDnsttSettings()
			profile.DnsttSettings = &value
		}
		if err := model.ValidateDnsttProfile(profile); err != nil {
			return model.ConnectionProfile{}, err
		}
		if len(profile.BootstrapResolvers) == 0 {
			profile.BootstrapResolvers = []string{"1.1.1.1"}
		}
		if len(profile.BootstrapResolvers) > 8192 {
			return model.ConnectionProfile{}, fmt.Errorf("too many DNSTT resolvers")
		}
		for _, address := range profile.BootstrapResolvers {
			if _, err := netip.ParseAddr(address); err != nil {
				if ap, err := netip.ParseAddrPort(address); err != nil || ap.Port() == 0 {
					return model.ConnectionProfile{}, fmt.Errorf("DNSTT resolvers must be IP or IP:port addresses")
				}
			}
		}
	}
	if profile.ImportType == model.ImportTypeSoar {
		profile.EncryptionMethod = 0
		if profile.SoarSettings == nil {
			value := model.DefaultSoarSettings()
			profile.SoarSettings = &value
		}
		if err := model.ValidateSoarProfile(profile); err != nil {
			return model.ConnectionProfile{}, err
		}
		if len(profile.BootstrapResolvers) == 0 {
			profile.BootstrapResolvers = []string{"1.1.1.1"}
		}
		if len(profile.BootstrapResolvers) > 8192 {
			return model.ConnectionProfile{}, fmt.Errorf("too many Soar resolvers")
		}
		for _, address := range profile.BootstrapResolvers {
			if _, err := netip.ParseAddr(address); err != nil {
				if ap, err := netip.ParseAddrPort(address); err != nil || ap.Port() == 0 {
					return model.ConnectionProfile{}, fmt.Errorf("Soar resolvers must be IP or IP:port addresses")
				}
			}
		}
	}
	return profile, nil
}

func connectionImportType(scheme, declared, legacyType string) (string, error) {
	// Old clients used stormdns:// for several engines. A payload marker takes
	// precedence there; the advanced choice is only a fallback for unmarked links.
	if !strings.EqualFold(scheme, model.ImportTypeStormDNS) {
		return model.NormalizeImportType(scheme), nil
	}
	value := strings.ToLower(strings.TrimSpace(declared))
	if value == "" {
		value = strings.ToLower(strings.TrimSpace(legacyType))
	}
	if value == "" {
		return model.ImportTypeMasterDNS, nil
	}
	switch value {
	case model.ImportTypeSoar, model.ImportTypeDnstt, model.ImportTypeCottenDNS, model.ImportTypeMasterDNS, model.ImportTypeStormDNS:
		return value, nil
	default:
		return "", fmt.Errorf("unsupported profile import type")
	}
}

func decodeStormDNSProfile(encoded string) ([]byte, error) {
	value := strings.TrimSpace(encoded)
	if value == "" {
		return nil, fmt.Errorf("empty profile payload")
	}

	padded := value
	if remainder := len(padded) % 4; remainder != 0 {
		padded += strings.Repeat("=", 4-remainder)
	}

	attempts := []struct {
		encoding *base64.Encoding
		value    string
	}{
		{base64.StdEncoding, padded},
		{base64.URLEncoding, padded},
		{base64.RawStdEncoding, strings.TrimRight(value, "=")},
		{base64.RawURLEncoding, strings.TrimRight(value, "=")},
	}
	for _, attempt := range attempts {
		raw, err := attempt.encoding.DecodeString(attempt.value)
		if err == nil {
			return raw, nil
		}
	}
	return nil, fmt.Errorf("invalid base64 profile payload")
}
