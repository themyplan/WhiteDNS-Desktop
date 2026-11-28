package profiles

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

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

// dnst:// link, dnst-url-spec v1.0. Two forms are supported in Stage 2:
//
//	Human: dnst://<domain>/dnstt|vaydns/<backend>?pubkey=<64-hex>&record-type=..&dnstt-compat=..&clientid-size=..&max-qname-len=..&idle-timeout=..&keepalive=..#tag
//	JSON:   dnst://<base64url JSON {tag, transport:{type:"dnstt"|"vaydns",domain,pubkey}, backend:{type,user,password,pk}, record_type, dnstt_compat, clientid_size, max_qname_len, idle_timeout, keepalive}>
//
// Transport is "dnstt" (DNSTT-compat, the default) or "vaydns"
// (VayDNS-native). SlipStream and MasterDNS transports and
// shadowsocks/custom backends are rejected: they are not part of Stage 2.
// On a /dnstt/ link the wire parameters are ignored, except a non-txt
// record-type, which is rejected. Durations (idle-timeout, keepalive) are
// Go duration strings ("90s", "2m"); idle_timeout/keepalive in the JSON
// form accept a duration string or a plain number of seconds.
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
		return model.ConnectionProfile{}, fmt.Errorf("invalid dnst:// link: expected dnst://<domain>/dnstt|vaydns/<backend>?pubkey=<64-hex>#tag")
	}
	domain := strings.ToLower(strings.TrimSpace(parts[0]))
	transport := strings.ToLower(parts[1])
	switch transport {
	case "dnstt", "vaydns":
	case "slipstream", "masterdns":
		return model.ConnectionProfile{}, fmt.Errorf("DNSTT transport %q is not available in this build; only dnstt and vaydns are supported", transport)
	default:
		return model.ConnectionProfile{}, fmt.Errorf("unsupported DNSTT transport %q; expected dnstt or vaydns", transport)
	}
	backendType := strings.ToLower(parts[2])
	switch backendType {
	case "socks", "ssh":
	case "shadowsocks", "custom":
		return model.ConnectionProfile{}, fmt.Errorf("DNSTT backend %q is not available in Stage 2; only socks and ssh are supported", backendType)
	default:
		return model.ConnectionProfile{}, fmt.Errorf("unsupported DNSTT backend %q; expected socks or ssh", backendType)
	}
	query, err := url.ParseQuery(queryPart)
	if err != nil {
		return model.ConnectionProfile{}, fmt.Errorf("invalid dnst:// link query")
	}
	wire, err := parseDnsttHumanWire(query)
	if err != nil {
		return model.ConnectionProfile{}, err
	}
	return buildDnsttProfile(domain, query.Get("pubkey"), backendType, query.Get("user"), query.Get("password"), query.Get("pk"), tag, resolverProfileID, transport, wire)
}

// parseDnsttHumanWire reads the wire parameters of a human-form dnst://
// link. max-qname-len is an extra parameter beyond the spec list so a
// profile with a tuned QNAME length survives a link round-trip.
func parseDnsttHumanWire(query url.Values) (model.DnsttSettings, error) {
	var wire model.DnsttSettings
	wire.RecordType = strings.ToLower(strings.TrimSpace(query.Get("record-type")))
	if raw := strings.TrimSpace(query.Get("dnstt-compat")); raw != "" {
		value, err := strconv.ParseBool(raw)
		if err != nil {
			return wire, fmt.Errorf("invalid dnst:// dnstt-compat value %q", raw)
		}
		wire.DnsttCompat = value
	}
	if raw := strings.TrimSpace(query.Get("clientid-size")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil {
			return wire, fmt.Errorf("invalid dnst:// clientid-size value %q", raw)
		}
		wire.ClientIdSize = value
	}
	if raw := strings.TrimSpace(query.Get("max-qname-len")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil {
			return wire, fmt.Errorf("invalid dnst:// max-qname-len value %q", raw)
		}
		wire.MaxQnameLen = value
	}
	for _, field := range []struct {
		name string
		set  func(int)
	}{
		{"idle-timeout", func(v int) { wire.IdleTimeoutSeconds = v }},
		{"keepalive", func(v int) { wire.KeepaliveSeconds = v }},
	} {
		if raw := strings.TrimSpace(query.Get(field.name)); raw != "" {
			value, err := parseDnsttDuration(raw, field.name)
			if err != nil {
				return wire, err
			}
			field.set(value)
		}
	}
	return wire, nil
}

// parseDnsttDuration parses a Go duration string ("90s", "2m") into whole
// seconds; sub-second and negative values are rejected.
func parseDnsttDuration(raw, name string) (int, error) {
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid dnst:// %s value %q", name, raw)
	}
	seconds := int(d.Seconds())
	if time.Duration(seconds)*time.Second != d {
		return 0, fmt.Errorf("dnst:// %s value %q must be whole seconds", name, raw)
	}
	return seconds, nil
}

// parseDnsttJSONDuration accepts a JSON duration string ("90s") or a plain
// number of seconds for the JSON form's idle_timeout / keepalive fields.
func parseDnsttJSONDuration(raw json.RawMessage, name string) (int, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return parseDnsttDuration(text, name)
	}
	var seconds int
	if err := json.Unmarshal(raw, &seconds); err != nil || seconds < 0 {
		return 0, fmt.Errorf("invalid dnst:// %s value %s", name, string(raw))
	}
	return seconds, nil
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
	// Wire fields (Stage 2). IdleTimeout/Keepalive are a duration string
	// ("90s") or a plain number of seconds; see parseDnsttJSONDuration.
	RecordType  string          `json:"record_type,omitempty"`
	DnsttCompat bool            `json:"dnstt_compat,omitempty"`
	ClientIDSize int            `json:"clientid_size,omitempty"`
	MaxQnameLen int            `json:"max_qname_len,omitempty"`
	IdleTimeout json.RawMessage `json:"idle_timeout,omitempty"`
	Keepalive   json.RawMessage `json:"keepalive,omitempty"`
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
	transport := strings.ToLower(strings.TrimSpace(payload.Transport.Type))
	switch transport {
	case "dnstt", "vaydns":
	case "slipstream", "masterdns":
		return model.ConnectionProfile{}, true, fmt.Errorf("DNSTT transport %q is not available in this build; only dnstt and vaydns are supported", transport)
	default:
		return model.ConnectionProfile{}, true, fmt.Errorf("unsupported DNSTT transport %q; expected dnstt or vaydns", transport)
	}
	backendType := strings.ToLower(strings.TrimSpace(payload.Backend.Type))
	switch backendType {
	case "socks", "ssh":
	case "shadowsocks", "custom":
		return model.ConnectionProfile{}, true, fmt.Errorf("DNSTT backend %q is not available in Stage 2; only socks and ssh are supported", backendType)
	default:
		return model.ConnectionProfile{}, true, fmt.Errorf("unsupported DNSTT backend %q; expected socks or ssh", backendType)
	}
	wire := model.DnsttSettings{
		RecordType:   strings.ToLower(strings.TrimSpace(payload.RecordType)),
		DnsttCompat:  payload.DnsttCompat,
		ClientIdSize: payload.ClientIDSize,
		MaxQnameLen:  payload.MaxQnameLen,
	}
	var err error
	if wire.IdleTimeoutSeconds, err = parseDnsttJSONDuration(payload.IdleTimeout, "idle_timeout"); err != nil {
		return model.ConnectionProfile{}, true, err
	}
	if wire.KeepaliveSeconds, err = parseDnsttJSONDuration(payload.Keepalive, "keepalive"); err != nil {
		return model.ConnectionProfile{}, true, err
	}
	profile, err := buildDnsttProfile(
		strings.ToLower(strings.TrimSpace(payload.Transport.Domain)),
		payload.Transport.Pubkey, backendType,
		payload.Backend.User, payload.Backend.Password, payload.Backend.PK,
		payload.Tag, resolverProfileID, transport, wire,
	)
	return profile, true, err
}

func buildDnsttProfile(domain, pubkeyHex, backendType, user, password, pk, tag, resolverProfileID, transport string, wire model.DnsttSettings) (model.ConnectionProfile, error) {
	pubkeyHex = strings.TrimSpace(pubkeyHex)
	key, err := hex.DecodeString(pubkeyHex)
	if err != nil || len(key) != 32 {
		return model.ConnectionProfile{}, fmt.Errorf("DNSTT requires a 64-hex-digit (32-byte Curve25519) server public key")
	}
	if tag == "" {
		tag = domain
	}
	if transport == "" {
		transport = "dnstt"
	}
	if transport == "dnstt" {
		// A /dnstt/ link is DNSTT-compat by definition: wire tuning is
		// ignored, except a non-txt record type, which is rejected.
		if wire.RecordType != "" && wire.RecordType != "txt" {
			return model.ConnectionProfile{}, fmt.Errorf("DNSTT-compat links only support txt records")
		}
		wire = model.DnsttSettings{}
	}
	settings := wire
	settings.Transport = transport
	settings.BackendType = backendType
	settings.BackendUser = user
	settings.BackendPassword = password
	settings.BackendPK = pk
	profile := model.ConnectionProfile{
		Name:               strings.TrimSpace(tag),
		ImportType:         model.ImportTypeDnstt,
		Domain:             domain,
		Domains:            []string{domain},
		EncryptionKey:      hex.EncodeToString(key),
		EncryptionMethod:   0,
		ResolverProfileID:  strings.TrimSpace(resolverProfileID),
		BootstrapResolvers: []string{"1.1.1.1"},
		DnsttSettings:      &settings,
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
	transport := "dnstt"
	if settings.Transport == "vaydns" {
		transport = "vaydns"
	}
	// Wire parameters are written only for vaydns links, and only when
	// non-default: a /dnstt/ link is DNSTT-compat by definition, and its
	// wire parameters would be ignored on import.
	writeWireQuery := func(b *strings.Builder) {
		if transport != "vaydns" {
			return
		}
		if settings.RecordType != "" && settings.RecordType != "txt" {
			b.WriteString("&record-type=")
			b.WriteString(url.QueryEscape(settings.RecordType))
		}
		if settings.DnsttCompat {
			b.WriteString("&dnstt-compat=true")
		}
		if settings.ClientIdSize != 0 {
			b.WriteString("&clientid-size=")
			b.WriteString(strconv.Itoa(settings.ClientIdSize))
		}
		if settings.MaxQnameLen != 0 {
			b.WriteString("&max-qname-len=")
			b.WriteString(strconv.Itoa(settings.MaxQnameLen))
		}
		if settings.IdleTimeoutSeconds != 0 {
			b.WriteString("&idle-timeout=")
			b.WriteString(url.QueryEscape((time.Duration(settings.IdleTimeoutSeconds) * time.Second).String()))
		}
		if settings.KeepaliveSeconds != 0 {
			b.WriteString("&keepalive=")
			b.WriteString(url.QueryEscape((time.Duration(settings.KeepaliveSeconds) * time.Second).String()))
		}
	}
	// A private key has no slot in the human form, so profiles that carry
	// one are exported as base64url JSON instead.
	if settings.BackendPK != "" {
		payload := dnsttJSONLink{Tag: name}
		payload.Transport.Type = transport
		payload.Transport.Domain = domains[0]
		payload.Transport.Pubkey = strings.TrimSpace(profile.EncryptionKey)
		payload.Backend.Type = settings.BackendType
		payload.Backend.User = settings.BackendUser
		payload.Backend.Password = settings.BackendPassword
		payload.Backend.PK = settings.BackendPK
		if transport == "vaydns" {
			payload.RecordType = settings.RecordType
			payload.DnsttCompat = settings.DnsttCompat
			payload.ClientIDSize = settings.ClientIdSize
			payload.MaxQnameLen = settings.MaxQnameLen
			if settings.IdleTimeoutSeconds != 0 {
				payload.IdleTimeout, _ = json.Marshal((time.Duration(settings.IdleTimeoutSeconds) * time.Second).String())
			}
			if settings.KeepaliveSeconds != 0 {
				payload.Keepalive, _ = json.Marshal((time.Duration(settings.KeepaliveSeconds) * time.Second).String())
			}
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return "", err
		}
		return "dnst://" + base64.RawURLEncoding.EncodeToString(raw), nil
	}
	var b strings.Builder
	b.WriteString("dnst://")
	b.WriteString(domains[0])
	b.WriteString("/")
	b.WriteString(transport)
	b.WriteString("/")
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
	writeWireQuery(&b)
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
