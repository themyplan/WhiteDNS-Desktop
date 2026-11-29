package storm

import (
	"strings"

	"whitedns-desktop/internal/model"
)

// The pinned DNSTT helper limits explicit resolver scanning to eight workers.
const MaxDnsttScannerParallel = 8

func RenderDnsttScannerConfig(connection model.ConnectionProfile, parallel int) (string, error) {
	if err := model.ValidateDnsttProfile(connection); err != nil {
		return "", err
	}
	// DNSTT has no discovery: the scan list is exactly the resolvers under
	// test. The worker cap (MaxDnsttScannerParallel) is enforced by the
	// scanner entry point and by the helper itself. The wire values come
	// from the profile's transport mode (renderDnsttConfig); there is no
	// separate scanner config.
	connection.Domain = model.ConnectionDomains(connection)[0]
	connection.EncryptionKey = strings.TrimSpace(connection.EncryptionKey)
	runtime := model.DefaultDnsttSettingsProfile()
	runtime.ListenIP = "127.0.0.1"
	runtime.ListenPort = 10887 // Required by validation; scan-only does not bind it.
	runtime.SOCKS5Authentication = false
	return renderDnsttConfig(connection, runtime)
}
