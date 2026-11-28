package profiles

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"whitedns-desktop/internal/model"
)

const sampleStormDNSProfile = "stormdns://eyJzY2hlbWEiOiJ3aGl0ZWRucy5wcm9maWxlIiwidmVyc2lvbiI6MSwicHJvZmlsZSI6eyJuYW1lIjoiQE1hc2lyX1NlZmlk8J-ViuKtkO-4jygxKSIsInNlcnZlciI6eyJkb21haW4iOiJ2MS5tYXNpci1zZWZpZC5teSIsImVuY3J5cHRpb25fa2V5IjoiVGVsZWdyYW0tQ2hhbm5lbC0tLT5ATWFzaXJfU2VmaWQiLCJlbmNyeXB0aW9uX21ldGhvZCI6MX19fQ"

func TestParseConnectionProfileImportsParsesStormDNSURLAsMasterDNSByDefault(t *testing.T) {
	profiles, err := ParseConnectionProfileImports(sampleStormDNSProfile, "resolver-custom", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 {
		t.Fatalf("expected 1 profile, got %d", len(profiles))
	}

	profile := profiles[0]
	if profile.Name != "@Masir_Sefid\U0001f54a\u2b50\ufe0f(1)" {
		t.Fatalf("unexpected profile name: %q", profile.Name)
	}
	if profile.Domain != "v1.masir-sefid.my" {
		t.Fatalf("unexpected domain: %q", profile.Domain)
	}
	if profile.EncryptionKey != "Telegram-Channel--->@Masir_Sefid" {
		t.Fatalf("unexpected key: %q", profile.EncryptionKey)
	}
	if profile.EncryptionMethod != 1 {
		t.Fatalf("unexpected encryption method: %d", profile.EncryptionMethod)
	}
	if profile.ResolverProfileID != "resolver-custom" {
		t.Fatalf("unexpected resolver profile ID: %q", profile.ResolverProfileID)
	}
	if profile.ImportType != model.ImportTypeMasterDNS {
		t.Fatalf("unexpected import type: %q", profile.ImportType)
	}
}

func TestParseConnectionProfileImportsPreservesStormDNSWhenRequested(t *testing.T) {
	profiles, err := ParseConnectionProfileImports(sampleStormDNSProfile, "resolver-custom", model.ImportTypeStormDNS)
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 {
		t.Fatalf("expected 1 profile, got %d", len(profiles))
	}
	if profiles[0].ImportType != model.ImportTypeStormDNS {
		t.Fatalf("unexpected import type: %q", profiles[0].ImportType)
	}
}

func TestParseConnectionProfileImportsParsesMultipleURLs(t *testing.T) {
	first := encodedStormDNSProfile(t, "First", "one.example.com", "key-1", 1)
	second := encodedStormDNSProfile(t, "Second", "two.example.com.", "key-2", 2)

	profiles, err := ParseConnectionProfileImports(strings.Join([]string{first, " ", second}, "\n"), "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 2 {
		t.Fatalf("expected 2 profiles, got %d", len(profiles))
	}
	if profiles[0].Domain != "one.example.com" || profiles[1].Domain != "two.example.com" {
		t.Fatalf("unexpected imported domains: %#v", profiles)
	}
}

func TestParseConnectionProfileImportsRejectsMissingURLs(t *testing.T) {
	if _, err := ParseConnectionProfileImports("plain text", "", ""); err == nil {
		t.Fatal("expected missing profile error")
	}
}

func TestParseConnectionProfileImportsRejectsInvalidProfile(t *testing.T) {
	link := encodedStormDNSProfile(t, "Broken", "", "key", 1)
	if _, err := ParseConnectionProfileImports(link, "", ""); err == nil {
		t.Fatal("expected invalid profile error")
	}
}

func TestExportConnectionProfileRoundTripsAsMasterDNSURL(t *testing.T) {
	link, err := ExportConnectionProfile(modelConnectionProfile("Export", "export.example.com.", "secret", 3))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(link, "masterdns://") {
		t.Fatalf("expected masterdns link, got %q", link)
	}

	profiles, err := ParseConnectionProfileImports(link, "resolver-export", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 {
		t.Fatalf("expected 1 exported profile, got %d", len(profiles))
	}
	profile := profiles[0]
	if profile.Name != "Export" || profile.Domain != "export.example.com" || profile.EncryptionKey != "secret" || profile.EncryptionMethod != 3 {
		t.Fatalf("unexpected exported profile: %#v", profile)
	}
	if profile.ResolverProfileID != "resolver-export" {
		t.Fatalf("unexpected resolver ID: %q", profile.ResolverProfileID)
	}
	if profile.ImportType != model.ImportTypeMasterDNS {
		t.Fatalf("unexpected import type: %q", profile.ImportType)
	}
}

func TestConnectionProfileImportExportPreservesMultipleDomains(t *testing.T) {
	profile := modelConnectionProfile("Multi", "one.example.com", "secret", 2)
	profile.Domains = []string{"one.example.com", "two.example.com.", "ONE.EXAMPLE.COM"}
	link, err := ExportConnectionProfile(profile)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := ParseConnectionProfileImports(link, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(imported) != 1 || len(imported[0].Domains) != 2 {
		t.Fatalf("expected one multi-domain profile, got %#v", imported)
	}
	if imported[0].Domain != "one.example.com" || imported[0].Domains[1] != "two.example.com" {
		t.Fatalf("unexpected normalized domains: %#v", imported[0])
	}
}

func TestParseConnectionProfileImportsAcceptsCottenDNSScheme(t *testing.T) {
	link := strings.TrimPrefix(encodedStormDNSProfile(t, "Cotten", "cotten.example.com", "key", 1), "stormdns://")
	profiles, err := ParseConnectionProfileImports("cottendns://"+link, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 1 || profiles[0].ImportType != model.ImportTypeCottenDNS {
		t.Fatalf("expected CottenDNS import, got %#v", profiles)
	}
}

func TestCottenDNSSchemeTakesPrecedenceOverImportDialogDefault(t *testing.T) {
	link := strings.Replace(encodedStormDNSProfile(t, "Cotten", "cot.example.org", "test-key", 5), "stormdns://", "cottendns://", 1)
	for _, requested := range []string{"", model.ImportTypeMasterDNS, model.ImportTypeStormDNS, model.ImportTypeSoar} {
		t.Run("requested="+requested, func(t *testing.T) {
			imported, err := ParseConnectionProfileImports(link, "resolver-test", requested)
			if err != nil {
				t.Fatal(err)
			}
			p := imported[0]
			if p.ImportType != model.ImportTypeCottenDNS {
				t.Fatalf("explicit cottendns:// imported as %s with dialog type %q", p.ImportType, requested)
			}
			if p.EncryptionMethod != 5 || p.EncryptionKey != "test-key" || p.ResolverProfileID != "resolver-test" {
				t.Fatal("CottenDNS connection settings were altered during import")
			}
		})
	}
}

func TestExportConnectionProfilesSkipsIncompleteProfiles(t *testing.T) {
	raw, err := ExportConnectionProfiles([]model.ConnectionProfile{
		modelConnectionProfile("Incomplete", "", "", 1),
		modelConnectionProfile("First", "one.example.com", "key-1", 1),
		modelConnectionProfile("Second", "two.example.com", "key-2", 2),
	})
	if err != nil {
		t.Fatal(err)
	}

	profiles, err := ParseConnectionProfileImports(raw, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 2 {
		t.Fatalf("expected 2 exported profiles, got %d", len(profiles))
	}
	if profiles[0].Domain != "one.example.com" || profiles[1].Domain != "two.example.com" {
		t.Fatalf("unexpected exported domains: %#v", profiles)
	}
}

func TestExportConnectionProfilesRejectsEmptyExport(t *testing.T) {
	if _, err := ExportConnectionProfiles([]model.ConnectionProfile{
		modelConnectionProfile("Incomplete", "", "", 1),
	}); err == nil {
		t.Fatal("expected empty export error")
	}
}

func TestImportEngineMarkersTakePrecedenceOverLegacyChoice(t *testing.T) {
	for _, engine := range []string{model.ImportTypeMasterDNS, model.ImportTypeStormDNS, model.ImportTypeCottenDNS} {
		t.Run(engine, func(t *testing.T) {
			profile := modelConnectionProfile("Marked", "marked.example.org", "test-key", 1)
			profile.ImportType = engine
			link, err := ExportConnectionProfile(profile)
			if err != nil {
				t.Fatal(err)
			}
			for _, choice := range []string{"", model.ImportTypeMasterDNS, model.ImportTypeSoar} {
				values, err := ParseConnectionProfileImports(link, "resolver", choice)
				if err != nil {
					t.Fatal(err)
				}
				if values[0].ImportType != engine {
					t.Fatalf("engine %s overridden by %q", engine, choice)
				}
			}
		})
	}
	// The historical stormdns scheme without a payload marker keeps its
	// MasterDNS default and still accepts an explicit legacy choice.
	link := encodedStormDNSProfile(t, "Legacy", "legacy.example.org", "key", 1)
	for _, choice := range []string{"", model.ImportTypeStormDNS, model.ImportTypeCottenDNS} {
		values, err := ParseConnectionProfileImports(link, "resolver", choice)
		if err != nil {
			t.Fatal(err)
		}
		want := choice
		if want == "" {
			want = model.ImportTypeMasterDNS
		}
		if values[0].ImportType != want {
			t.Fatalf("legacy choice %q resolved to %s", choice, values[0].ImportType)
		}
	}
}

func TestLegacySchemeUsesSoarPayloadMarker(t *testing.T) {
	link := strings.Replace(soarLink(t, "synthetic-account", 8), "soar://", "stormdns://", 1)
	values, err := ParseConnectionProfileImports(link, "resolver", model.ImportTypeMasterDNS)
	if err != nil {
		t.Fatal(err)
	}
	if values[0].ImportType != model.ImportTypeSoar || values[0].SoarSettings == nil {
		t.Fatal("Soar payload marker was overridden")
	}
}

func encodedStormDNSProfile(t *testing.T, name, domain, key string, method int) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"schema":  stormDNSProfileSchema,
		"version": 1,
		"profile": map[string]any{
			"name": name,
			"server": map[string]any{
				"domain":            domain,
				"encryption_key":    key,
				"encryption_method": method,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return "stormdns://" + base64.RawURLEncoding.EncodeToString(raw)
}

func modelConnectionProfile(name, domain, key string, method int) model.ConnectionProfile {
	return model.ConnectionProfile{
		Name:             name,
		ImportType:       model.ImportTypeMasterDNS,
		Domain:           domain,
		EncryptionKey:    key,
		EncryptionMethod: method,
	}
}

const dnsttTestKey = "abababababababababababababababababababababababababababababababab"

func dnsttWireSettings(t *testing.T, profile model.ConnectionProfile) model.DnsttSettings {
	t.Helper()
	if profile.DnsttSettings == nil {
		t.Fatal("profile has no DNSTT settings")
	}
	return *profile.DnsttSettings
}

func TestDnsttHumanVaydnsLinkRoundTripsWireFields(t *testing.T) {
	link := "dnst://t.example.com/vaydns/socks?pubkey=" + dnsttTestKey + "&record-type=cname&clientid-size=4&max-qname-len=120&idle-timeout=2m&keepalive=5s#My%20VayDNS"
	profiles, err := ParseConnectionProfileImports(link, "resolver-custom", "")
	if err != nil {
		t.Fatal(err)
	}
	settings := dnsttWireSettings(t, profiles[0])
	if settings.Transport != "vaydns" || settings.RecordType != "cname" || settings.ClientIdSize != 4 || settings.MaxQnameLen != 120 || settings.IdleTimeoutSeconds != 120 || settings.KeepaliveSeconds != 5 {
		t.Fatalf("vaydns link wire fields wrong: %+v", settings)
	}
	exported, err := ExportConnectionProfile(profiles[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(exported, "/vaydns/") {
		t.Fatalf("vaydns profile exported as dnstt link: %q", exported)
	}
	again, err := ParseConnectionProfileImports(exported, "resolver-custom", "")
	if err != nil {
		t.Fatal(err)
	}
	roundTripped := dnsttWireSettings(t, again[0])
	if roundTripped != settings {
		t.Fatalf("vaydns round-trip lost wire fields: %+v != %+v", roundTripped, settings)
	}
}

func TestDnsttHumanDnsttLinkRoundTrips(t *testing.T) {
	link := "dnst://t.example.com/dnstt/socks?pubkey=" + dnsttTestKey + "#My%20DNSTT"
	profiles, err := ParseConnectionProfileImports(link, "resolver-custom", "")
	if err != nil {
		t.Fatal(err)
	}
	settings := dnsttWireSettings(t, profiles[0])
	if settings.Transport != "dnstt" || settings.RecordType != "" || settings.ClientIdSize != 0 || settings.MaxQnameLen != 0 || settings.IdleTimeoutSeconds != 0 || settings.KeepaliveSeconds != 0 {
		t.Fatalf("Stage 1 dnstt link gained wire fields: %+v", settings)
	}
	exported, err := ExportConnectionProfile(profiles[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(exported, "/dnstt/") || strings.Contains(exported, "record-type") || strings.Contains(exported, "clientid-size") {
		t.Fatalf("dnstt profile exported unexpected wire params: %q", exported)
	}
}

func TestDnsttLinkIgnoresWireParamsAndRejectsNonTxtRecord(t *testing.T) {
	ignored := "dnst://t.example.com/dnstt/socks?pubkey=" + dnsttTestKey + "&clientid-size=4&idle-timeout=60s&keepalive=5s#Ignored"
	profiles, err := ParseConnectionProfileImports(ignored, "resolver-custom", "")
	if err != nil {
		t.Fatal(err)
	}
	settings := dnsttWireSettings(t, profiles[0])
	if settings.ClientIdSize != 0 || settings.IdleTimeoutSeconds != 0 || settings.KeepaliveSeconds != 0 {
		t.Fatalf("dnstt link wire params were not ignored: %+v", settings)
	}
	rejected := "dnst://t.example.com/dnstt/socks?pubkey=" + dnsttTestKey + "&record-type=cname#Rejected"
	if _, err := ParseConnectionProfileImports(rejected, "resolver-custom", ""); err == nil {
		t.Fatal("dnstt link with record-type=cname accepted")
	}
}

func TestDnsttJSONVaydnsLinkRoundTrips(t *testing.T) {
	raw, err := json.Marshal(map[string]any{
		"tag": "My VayDNS JSON",
		"transport": map[string]any{
			"type": "vaydns", "domain": "t.example.com", "pubkey": dnsttTestKey,
		},
		"backend": map[string]any{"type": "ssh", "user": "mehmet", "password": "secret"},
		"record_type": "srv", "dnstt_compat": false, "clientid_size": 3,
		"max_qname_len": 200, "idle_timeout": "90s", "keepalive": 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	link := "dnst://" + base64.RawURLEncoding.EncodeToString(raw)
	profiles, err := ParseConnectionProfileImports(link, "resolver-custom", "")
	if err != nil {
		t.Fatal(err)
	}
	settings := dnsttWireSettings(t, profiles[0])
	if settings.Transport != "vaydns" || settings.RecordType != "srv" || settings.DnsttCompat || settings.ClientIdSize != 3 || settings.MaxQnameLen != 200 || settings.IdleTimeoutSeconds != 90 || settings.KeepaliveSeconds != 10 {
		t.Fatalf("vaydns JSON link wire fields wrong: %+v", settings)
	}
	exported, err := ExportConnectionProfile(profiles[0])
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseConnectionProfileImports(exported, "resolver-custom", "")
	if err != nil {
		t.Fatal(err)
	}
	if roundTripped := dnsttWireSettings(t, again[0]); roundTripped != settings {
		t.Fatalf("vaydns JSON round-trip lost wire fields: %+v != %+v", roundTripped, settings)
	}
}

func TestDnsttTransportsSlipstreamAndMasterdnsStillRejected(t *testing.T) {
	for _, transport := range []string{"slipstream", "masterdns"} {
		link := "dnst://" + "t.example.com/" + transport + "/socks?pubkey=" + dnsttTestKey + "#Nope"
		if _, err := ParseConnectionProfileImports(link, "resolver-custom", ""); err == nil {
			t.Fatalf("dnstt transport %q accepted", transport)
		}
	}
}
