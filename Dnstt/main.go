// WhiteDNS DNSTT engine: local SOCKS5 CONNECT over a VayDNS client library
// tunnel, with a SOCKS5 or SSH backend per stream.
//
// Stage 2: two wire modes share this wrapper. "dnstt" (the default) speaks
// the original dnstt wire format (DnsttCompat=true, 8-byte ClientID, TXT
// records, 253-byte QNAME) and can talk to original DNSTT servers.
// "vaydns" is the VayDNS-native mode (DnsttCompat=false unless
// dnstt_compat is set): record type, ClientID size, QNAME length, idle
// timeout and keep-alive are tunable, with the library's native defaults.
// Both sides of a tunnel must use the same mode; a mismatched mode fails
// silently (no handshake).
//
// Stage 3: "slipstream" uses the prebuilt slipstream-client (Rust, Mygod
// slipstream-rust v0.1.1) as a child process instead of the VayDNS library.
// The child's TCP listener is a PLAIN TCP port-forward, not SOCKS5: each
// accepted connection is one QUIC stream, and the SOCKS5/SSH backend
// protocol is spoken OVER that stream to the server backend. So the
// wrapper dials the child's listener for every stream and reuses the
// existing SOCKS/SSH backend dialers. There is no pubkey for SlipStream
// (the server is pinned with an optional certificate instead), no
// shadowsocks backend and no max_num_labels, RPS or DoH/DoT control
// anywhere in this stage.
package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/net2share/vaydns/client"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/proxy"
)

// engineMarker identifies this helper in the built desktop binary; the
// packaging check in desktop/scripts/verify-dnstt-package.py looks for it.
const engineMarker = "WhiteDNS DNSTT engine"

// Fixed DNSTT-compat wire values. These are the DNSTT-compat preset: the
// values a Stage 1 config (no transport/wire fields) resolves to, and the
// defaults whenever the effective mode is DNSTT-compat.
const (
	dnsttRecordType     = "txt"
	dnsttClientIDSize   = 8
	dnsttMaxQnameLen    = 253
	dnsttIdleTimeout    = 2 * time.Minute
	dnsttKeepAlive      = 10 * time.Second
	dnsttMaxStreams     = 128
	dnsttDefaultListen  = "127.0.0.1:10887"
	dnsttDefaultDialSec = 90
)

// VayDNS-native defaults (the library's applyDefaults for native mode).
const (
	vaydnsClientIDSize  = 2
	vaydnsMaxQnameLen   = 101
	vaydnsIdleTimeout   = 10 * time.Second
	vaydnsKeepAlive     = 2 * time.Second
)

// SlipStream defaults (slipstream-client CLI defaults).
const (
	slipstreamDefaultCongestionControl = "bbr"
	slipstreamDefaultKeepAliveMs       = 400
)

// VayDNS-native record types from the dnstt-url-spec set. "null" and "caa"
// exist in the wire spec but are not accepted: this build cannot emit them.
var vaydnsRecordTypes = map[string]bool{
	"txt": true, "cname": true, "a": true, "aaaa": true,
	"mx": true, "ns": true, "srv": true,
}

var fallbackResolvers = []string{"8.8.8.8:53", "1.1.1.1:53"}

type backendConfig struct {
	Type     string `json:"type"`
	User     string `json:"user"`
	Password string `json:"password"`
	// PK is the SSH private key as base64url-encoded PEM bytes. Only used
	// by the ssh backend; empty means password authentication.
	PK string `json:"pk"`
}

type config struct {
	Zone               string        `json:"zone"`
	PublicKey          string        `json:"pubkey"`
	Resolvers          []string      `json:"resolvers"`
	SystemResolvers    []string      `json:"system_resolvers"`
	Backend            backendConfig `json:"backend"`
	Listen             string        `json:"listen"`
	Username           string        `json:"username"`
	Password           string        `json:"password"`
	DialTimeoutSeconds int           `json:"dial_timeout_seconds"`
	// Transport is "" (DNSTT-compat), "dnstt", "vaydns" (VayDNS-native)
	// or "slipstream" (prebuilt slipstream-client child process).
	Transport string `json:"transport"`
	// DnsttCompat forces DNSTT-compat wire format even in vaydns mode.
	DnsttCompat bool `json:"dnstt_compat"`
	// RecordType is "" (= "txt") or a record type; see validate().
	RecordType string `json:"record_type"`
	// ClientIDSize, MaxQnameLen, IdleTimeoutSeconds and KeepaliveSeconds
	// are 0 for the mode default, otherwise an explicit value.
	ClientIDSize       int `json:"clientid_size"`
	MaxQnameLen        int `json:"max_qname_len"`
	IdleTimeoutSeconds int `json:"idle_timeout_seconds"`
	KeepaliveSeconds   int `json:"keepalive_seconds"`
	// SlipStream-only fields (ignored by the dnstt/vaydns modes).
	// Cert is the server leaf certificate as base64url-encoded DER bytes;
	// empty means no pinning (the child warns that this allows MITM).
	Cert string `json:"cert"`
	// Authoritative is an optional authoritative DNS server (IP:port)
	// passed to slipstream-client as --authoritative.
	Authoritative string `json:"authoritative"`
	// CongestionControl is "" (= "bbr"), "bbr" or "dcubic".
	CongestionControl string `json:"congestion_control"`
	// KeepAliveIntervalMs is 0 (= 400) or a keep-alive interval in
	// milliseconds for the SlipStream QUIC connection.
	KeepAliveIntervalMs int `json:"keep_alive_interval"`
}

// effectiveTransport normalises an empty transport to the DNSTT-compat
// default, so Stage 1 configs (no transport key) keep working unchanged.
func (c config) effectiveTransport() string {
	if c.Transport == "" {
		return "dnstt"
	}
	return c.Transport
}

// effectiveCompat is true for DNSTT-compat mode and for native mode with
// dnstt_compat forced on.
func (c config) effectiveCompat() bool {
	return c.effectiveTransport() == "dnstt" || c.DnsttCompat
}

func (c config) effectiveRecordType() string {
	if c.RecordType == "" {
		return dnsttRecordType
	}
	return c.RecordType
}

func (c config) effectiveClientIDSize() int {
	if c.ClientIDSize != 0 {
		return c.ClientIDSize
	}
	if c.effectiveCompat() {
		return dnsttClientIDSize
	}
	return vaydnsClientIDSize
}

func (c config) effectiveMaxQnameLen() int {
	if c.MaxQnameLen != 0 {
		return c.MaxQnameLen
	}
	if c.effectiveCompat() {
		return dnsttMaxQnameLen
	}
	return vaydnsMaxQnameLen
}

func (c config) effectiveIdleTimeout() time.Duration {
	if c.IdleTimeoutSeconds != 0 {
		return time.Duration(c.IdleTimeoutSeconds) * time.Second
	}
	if c.effectiveCompat() {
		return dnsttIdleTimeout
	}
	return vaydnsIdleTimeout
}

func (c config) effectiveKeepAlive() time.Duration {
	if c.KeepaliveSeconds != 0 {
		return time.Duration(c.KeepaliveSeconds) * time.Second
	}
	if c.effectiveCompat() {
		return dnsttKeepAlive
	}
	return vaydnsKeepAlive
}

// effectiveCongestionControl is the SlipStream QUIC congestion control:
// "bbr" unless "dcubic" is configured.
func (c config) effectiveCongestionControl() string {
	if c.CongestionControl != "" {
		return c.CongestionControl
	}
	return slipstreamDefaultCongestionControl
}

// effectiveKeepAliveIntervalMs is the SlipStream keep-alive interval in
// milliseconds: 400 unless configured.
func (c config) effectiveKeepAliveIntervalMs() int {
	if c.KeepAliveIntervalMs != 0 {
		return c.KeepAliveIntervalMs
	}
	return slipstreamDefaultKeepAliveMs
}

// decodeCertDER decodes a base64url-encoded DER certificate (the "cert"
// config value) and parses it, so a bad pin is rejected at startup
// instead of failing the first connection.
func decodeCertDER(encoded string) ([]byte, error) {
	value := strings.TrimSpace(encoded)
	var raw []byte
	var err error
	for _, encoding := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding} {
		if raw, err = encoding.DecodeString(value); err == nil {
			break
		}
	}
	if err != nil {
		return nil, errors.New("SlipStream cert must be base64url-encoded DER")
	}
	if _, err := x509.ParseCertificate(raw); err != nil {
		return nil, errors.New("SlipStream cert is not a valid DER certificate")
	}
	return raw, nil
}

func defaults() config {
	return config{
		Listen:             dnsttDefaultListen,
		Backend:            backendConfig{Type: "socks"},
		DialTimeoutSeconds: dnsttDefaultDialSec,
	}
}

func (c config) validate() error {
	if len(c.SystemResolvers) > 8 {
		return errors.New("at most eight network DNS servers are supported")
	}
	for _, resolver := range c.SystemResolvers {
		if _, ok := normalizedResolver(resolver); !ok {
			return errors.New("network DNS server must be an IP address")
		}
	}
	for _, resolver := range c.Resolvers {
		if _, ok := normalizedResolver(resolver); !ok {
			return errors.New("resolver must be an IP address")
		}
	}
	ip, port, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return errors.New("listen must be a loopback IP:port")
	}
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.IsLoopback() || port == "" {
		return errors.New("SOCKS listener must use loopback, for example 127.0.0.1:10887")
	}
	if ap, err := netip.ParseAddrPort(c.Listen); err != nil || ap.Port() == 0 {
		return errors.New("listen port must be between 1 and 65535")
	}
	if c.Zone != strings.ToLower(c.Zone) || len(c.Zone) > 45 || !strings.Contains(c.Zone, ".") {
		return errors.New("use one lowercase ASCII tunnel domain, maximum 45 characters")
	}
	for _, label := range strings.Split(c.Zone, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return errors.New("invalid tunnel domain")
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return errors.New("tunnel domain must use ASCII letters, numbers, dots and hyphens")
			}
		}
	}
	key, err := hex.DecodeString(strings.TrimSpace(c.PublicKey))
	if err != nil || len(key) != 32 {
		// SlipStream has no server public key: the server is pinned with
		// an optional certificate (config "cert") instead.
		if c.effectiveTransport() != "slipstream" {
			return errors.New("server public key must be 64 hex digits (32-byte Curve25519 key)")
		}
	}
	if (c.Username == "") != (c.Password == "") || len(c.Username) > 255 || len(c.Password) > 255 {
		return errors.New("SOCKS authentication needs both username and password, each at most 255 bytes")
	}
	if err := c.Backend.validate(); err != nil {
		return err
	}
	switch c.effectiveTransport() {
	case "dnstt", "vaydns", "slipstream":
	default:
		return errors.New("transport must be dnstt, vaydns or slipstream")
	}
	if c.effectiveTransport() == "slipstream" {
		// The dnstt/vaydns wire fields do not apply to SlipStream and
		// are ignored; only the SlipStream fields are validated.
		if c.Cert != "" {
			if _, err := decodeCertDER(c.Cert); err != nil {
				return err
			}
		}
		if c.Authoritative != "" {
			if _, ok := normalizedResolver(c.Authoritative); !ok {
				return errors.New("SlipStream authoritative server must be an IP address or IP:port")
			}
		}
		switch c.CongestionControl {
		case "", "bbr", "dcubic":
		default:
			return errors.New("SlipStream congestion control must be bbr or dcubic")
		}
		if c.KeepAliveIntervalMs != 0 && (c.KeepAliveIntervalMs < 1 || c.KeepAliveIntervalMs > 65535) {
			return errors.New("SlipStream keep-alive interval must be between 1 and 65535 milliseconds")
		}
	} else if c.effectiveCompat() {
		if c.RecordType != "" && c.RecordType != "txt" {
			return errors.New("DNSTT-compat mode only supports txt records")
		}
		if c.ClientIDSize != 0 && c.ClientIDSize != 8 {
			return errors.New("DNSTT-compat mode requires an 8-byte client ID")
		}
	} else if c.RecordType != "" && !vaydnsRecordTypes[c.RecordType] {
		return errors.New("VayDNS record type must be txt, cname, a, aaaa, mx, ns or srv")
	} else if c.ClientIDSize != 0 && (c.ClientIDSize < 1 || c.ClientIDSize > 8) {
		return errors.New("VayDNS client ID size must be between 1 and 8 bytes")
	}
	if c.effectiveTransport() != "slipstream" {
		if c.MaxQnameLen != 0 && (c.MaxQnameLen < 64 || c.MaxQnameLen > 253) {
			return errors.New("max QNAME length must be between 64 and 253")
		}
		if c.IdleTimeoutSeconds != 0 && (c.IdleTimeoutSeconds < 10 || c.IdleTimeoutSeconds > 300) {
			return errors.New("idle timeout must be between 10 and 300 seconds")
		}
		if c.KeepaliveSeconds != 0 && (c.KeepaliveSeconds < 1 || c.KeepaliveSeconds > 60) {
			return errors.New("keep-alive must be between 1 and 60 seconds")
		}
		if c.IdleTimeoutSeconds != 0 && c.KeepaliveSeconds != 0 && c.KeepaliveSeconds >= c.IdleTimeoutSeconds {
			return errors.New("keep-alive must be shorter than the idle timeout")
		}
	}
	if c.DialTimeoutSeconds < 5 || c.DialTimeoutSeconds > 120 {
		return errors.New("dial timeout must be between 5 and 120 seconds")
	}
	return nil
}

func (b backendConfig) validate() error {
	switch b.Type {
	case "socks":
		if (b.User == "") != (b.Password == "") || len(b.User) > 255 || len(b.Password) > 255 {
			return errors.New("SOCKS backend authentication needs both username and password, each at most 255 bytes")
		}
	case "ssh":
		if b.User == "" || len(b.User) > 255 {
			return errors.New("SSH backend needs a username of at most 255 bytes")
		}
		if b.Password == "" && b.PK == "" {
			return errors.New("SSH backend needs a password or a private key")
		}
		if len(b.Password) > 255 {
			return errors.New("SSH backend password must be at most 255 bytes")
		}
		if b.PK != "" {
			if _, err := decodePrivateKeyPEM(b.PK); err != nil {
				return errors.New("SSH backend private key must be base64url-encoded PEM")
			}
		}
	default:
		return errors.New("DNSTT backend must be socks or ssh")
	}
	return nil
}

func normalizedResolver(raw string) (string, bool) {
	if ip, err := netip.ParseAddr(raw); err == nil {
		return net.JoinHostPort(ip.String(), "53"), true
	}
	if ap, err := netip.ParseAddrPort(raw); err == nil && ap.Port() != 0 {
		return ap.String(), true
	}
	return "", false
}

func loadResolvers(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("resolver file could not be opened")
	}
	defer f.Close()
	if stat, err := f.Stat(); err != nil || stat.Size() > 16<<20 {
		return nil, errors.New("resolver file exceeds the 16 MiB input limit")
	}
	var out []string
	seen := map[string]bool{}
	s := bufio.NewScanner(io.LimitReader(f, 16<<20))
	for s.Scan() {
		line := strings.TrimSpace(strings.SplitN(s.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		var addr string
		if ip, err := netip.ParseAddr(line); err == nil {
			addr = net.JoinHostPort(ip.String(), "53")
		} else if ap, err := netip.ParseAddrPort(line); err == nil && ap.Port() != 0 {
			addr = ap.String()
		} else {
			return nil, errors.New("resolver file must contain one IP or IP:port per line")
		}
		if !seen[addr] {
			seen[addr] = true
			out = append(out, addr)
		}
	}
	return out, s.Err()
}

// effectiveResolvers is the resolver chain: profile resolvers, then system
// resolvers, then the public fallbacks.
func (c config) effectiveResolvers() []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range append(append(append([]string{}, c.Resolvers...), c.SystemResolvers...), fallbackResolvers...) {
		if resolver, ok := normalizedResolver(raw); ok && !seen[resolver] {
			seen[resolver] = true
			out = append(out, resolver)
		}
	}
	return out
}

func decodePrivateKeyPEM(encoded string) ([]byte, error) {
	value := strings.TrimSpace(encoded)
	for _, encoding := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding,
	} {
		if raw, err := encoding.DecodeString(value); err == nil {
			return raw, nil
		}
	}
	return nil, errors.New("invalid base64 private key")
}

// --- SlipStream (Stage 3) ---
//
// slipstream-client is a prebuilt Rust binary shipped beside this wrapper
// (see vendor/slipstream.json; Windows x64 only). Its TCP listener is a
// PLAIN TCP port-forward, not SOCKS5: each accepted connection is one QUIC
// stream, and the SOCKS5/SSH backend protocol is spoken OVER that stream.
// So this wrapper dials the child's listener for every stream and reuses
// the existing backend dialers (backendConfig.dialStream).

// slipstreamClientCandidates are the file names looked for beside this
// wrapper's executable, in order: the plain name the desktop runtime
// extracts to <RuntimeDir>/helper/, then the platform name the Makefile
// downloads into desktop/clients/.
func slipstreamClientCandidates() []string {
	exe := ""
	if runtime.GOOS == "windows" {
		exe = ".exe"
	}
	return []string{
		"slipstream-client" + exe,
		"slipstream-client-" + runtime.GOOS + "-" + runtime.GOARCH + exe,
	}
}

// findSlipstreamClientIn returns the first candidate that exists and is
// executable in dir. There is deliberately no build fallback here:
// slipstream-client is Rust and cannot be built by this Go wrapper.
func findSlipstreamClientIn(dir string) (string, error) {
	for _, name := range slipstreamClientCandidates() {
		candidate := filepath.Join(dir, name)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && isExecutableFile(info) {
			return candidate, nil
		}
	}
	return "", errors.New("slipstream-client helper not found beside the DNSTT wrapper; reinstall the app")
}

// isExecutableFile reports whether info is an executable helper. On
// Windows, executability is by extension (candidates already end in
// .exe), not by permission bits — a permission-bit check would reject
// every file there.
func isExecutableFile(info os.FileInfo) bool {
	if runtime.GOOS == "windows" {
		return true
	}
	return info.Mode().Perm()&0o111 != 0
}

func findSlipstreamClient() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", errors.New("slipstream-client helper location could not be determined")
	}
	return findSlipstreamClientIn(filepath.Dir(exe))
}

// writeCertPEMFile converts the base64url DER certificate from the config
// into a PEM file (what slipstream-client --cert expects) with 0600
// permissions. The caller removes the file when done.
func writeCertPEMFile(encoded string) (string, error) {
	der, err := decodeCertDER(encoded)
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp("", "slipstream-cert-*.pem")
	if err != nil {
		return "", errors.New("SlipStream certificate file could not be created")
	}
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
		_ = os.Remove(f.Name())
		return "", errors.New("SlipStream certificate file could not be secured")
	}
	if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		_ = os.Remove(f.Name())
		return "", errors.New("SlipStream certificate file could not be written")
	}
	return f.Name(), nil
}

// pickFreeTCPPort reserves a free 127.0.0.1 port for the slipstream-client
// listener. The listener is opened by the child right after start, so the
// port is only briefly unbound.
func pickFreeTCPPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, errors.New("no free loopback port for the SlipStream client")
	}
	defer listener.Close()
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || addr.Port == 0 {
		return 0, errors.New("no free loopback port for the SlipStream client")
	}
	return addr.Port, nil
}

// startSlipstreamClient launches the child and returns it. It deliberately
// uses exec.Command, not CommandContext: the caller owns stopping (see
// stopSlipstreamClient), so a context cancel gives the child 2s of grace
// instead of killing it at once. The child logs to stderr so its output
// cannot be mistaken for this wrapper's WD_* stdout protocol lines.
func startSlipstreamClient(cfg config, clientPath string, port int, certPath string) (*exec.Cmd, error) {
	resolvers := cfg.effectiveResolvers()
	if len(resolvers) == 0 {
		return nil, errors.New("SlipStream needs at least one resolver")
	}
	args := []string{
		"--domain", cfg.Zone,
		"--resolver", resolvers[0],
		"--tcp-listen-host", "127.0.0.1",
		"--tcp-listen-port", strconv.Itoa(port),
		"--congestion-control", cfg.effectiveCongestionControl(),
		"--keep-alive-interval", strconv.Itoa(cfg.effectiveKeepAliveIntervalMs()),
	}
	if cfg.Authoritative != "" {
		if authoritative, ok := normalizedResolver(cfg.Authoritative); ok {
			args = append(args, "--authoritative", authoritative)
		}
	}
	if certPath != "" {
		args = append(args, "--cert", certPath)
	}
	cmd := exec.Command(clientPath, args...)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("slipstream-client could not be started: %w", err)
	}
	return cmd, nil
}

// stopSlipstreamClient stops a child started by startSlipstreamClient:
// SIGTERM on non-Windows (a plain Kill on Windows, which has no graceful
// console signal for the child), 2s of grace, then Kill. It waits until
// the child has exited (childDone is closed by the Wait goroutine) or the
// grace-plus-kill path has run. It is safe to call twice: childDone is a
// closed channel, so a second call returns right away.
func stopSlipstreamClient(cmd *exec.Cmd, childDone <-chan struct{}) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if runtime.GOOS != "windows" {
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}
	select {
	case <-childDone:
	case <-time.After(2 * time.Second):
		_ = cmd.Process.Kill()
		<-childDone
	}
}

// waitSlipstreamReady polls the child's plain TCP listener until it
// accepts a connection (deadline 10s). Each probe dial opens one QUIC
// stream and closes it right away; that is harmless.
func waitSlipstreamReady(ctx context.Context, port int) error {
	deadline := time.Now().Add(10 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("slipstream-client did not open its TCP listener within 10s")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// slipstreamDialer opens one TCP connection to the slipstream-client
// listener per stream (one connection = one QUIC stream) and speaks the
// configured backend protocol over it.
type slipstreamDialer struct {
	cfg  config
	addr string
}

func (d *slipstreamDialer) dial(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	stream, err := dialer.DialContext(ctx, "tcp", d.addr)
	if err != nil {
		return nil, err
	}
	return d.cfg.Backend.dialStream(stream, network, address)
}

// buildTunnel establishes one VayDNS session using the documented
// step-by-step client API. The wire values come from the configured
// transport mode: the dnstt* constants are the DNSTT-compat preset and the
// vaydns* constants the VayDNS-native defaults; explicit config values
// override the mode default.
func buildTunnel(cfg config, resolver string) (*client.Tunnel, error) {
	r, err := client.NewResolver(client.ResolverTypeUDP, resolver)
	if err != nil {
		return nil, err
	}
	ts, err := client.NewTunnelServer(cfg.Zone, cfg.PublicKey)
	if err != nil {
		return nil, err
	}
	ts.DnsttCompat = cfg.effectiveCompat()
	ts.RecordType = cfg.effectiveRecordType()
	ts.ClientIDSize = cfg.effectiveClientIDSize()
	ts.MaxQnameLen = cfg.effectiveMaxQnameLen()
	t, err := client.NewTunnel(r, ts)
	if err != nil {
		return nil, err
	}
	t.IdleTimeout = cfg.effectiveIdleTimeout()
	t.KeepAlive = cfg.effectiveKeepAlive()
	t.OpenStreamTimeout = time.Duration(cfg.DialTimeoutSeconds) * time.Second
	t.MaxStreams = dnsttMaxStreams
	if err := t.InitiateResolverConnection(); err != nil {
		_ = t.Close()
		return nil, err
	}
	if err := t.InitiateDNSPacketConn(ts.Addr); err != nil {
		_ = t.Close()
		return nil, err
	}
	if err := t.InitiateKCPConn(ts.MTU); err != nil {
		_ = t.Close()
		return nil, err
	}
	if err := t.InitiateNoiseChannel(); err != nil {
		_ = t.Close()
		return nil, err
	}
	if err := t.InitiateSmuxSession(); err != nil {
		_ = t.Close()
		return nil, err
	}
	return t, nil
}

// onceDialer hands a single already-open tunnel stream to a proxy dialer.
// golang.org/x/net/proxy dials the backend address through this dialer, so
// the SOCKS5 handshake runs over the tunnel stream, not over a local TCP
// connection: the DNSTT server decides where the backend lives.
type onceDialer struct {
	mu   sync.Mutex
	conn net.Conn
}

func (d *onceDialer) Dial(_, _ string) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conn == nil {
		return nil, errors.New("tunnel stream already used")
	}
	conn := d.conn
	d.conn = nil
	return conn, nil
}

// dialStream speaks the configured backend protocol over one tunnel stream
// and dials the final destination through it.
func (b backendConfig) dialStream(stream net.Conn, network, address string) (net.Conn, error) {
	switch b.Type {
	case "socks":
		var auth *proxy.Auth
		if b.User != "" {
			auth = &proxy.Auth{User: b.User, Password: b.Password}
		}
		dialer, err := proxy.SOCKS5("tcp", "dnstt-backend", auth, &onceDialer{conn: stream})
		if err != nil {
			_ = stream.Close()
			return nil, err
		}
		return dialer.Dial(network, address)
	case "ssh":
		sshConfig, err := b.sshClientConfig()
		if err != nil {
			_ = stream.Close()
			return nil, err
		}
		sshConn, channels, requests, err := ssh.NewClientConn(stream, "dnstt-backend", sshConfig)
		if err != nil {
			_ = stream.Close()
			return nil, err
		}
		// ssh.NewClient takes over the channels/requests: it discards
		// global requests and rejects unknown channels internally, so
		// no manual DiscardRequests / channel-reject goroutine is needed.
		// ssh.Conn itself has no Dial method; *ssh.Client does.
		client := ssh.NewClient(sshConn, channels, requests)
		return client.Dial(network, address)
	default:
		_ = stream.Close()
		return nil, errors.New("DNSTT backend must be socks or ssh")
	}
}

func (b backendConfig) sshClientConfig() (*ssh.ClientConfig, error) {
	cfg := &ssh.ClientConfig{
		User:            b.User,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	if b.PK != "" {
		raw, err := decodePrivateKeyPEM(b.PK)
		if err != nil {
			return nil, err
		}
		signer, err := ssh.ParsePrivateKey(raw)
		if err != nil {
			return nil, errors.New("SSH backend private key could not be parsed")
		}
		cfg.Auth = append(cfg.Auth, ssh.PublicKeys(signer))
	}
	if b.Password != "" {
		cfg.Auth = append(cfg.Auth, ssh.Password(b.Password))
	}
	if len(cfg.Auth) == 0 {
		return nil, errors.New("SSH backend needs a password or a private key")
	}
	return cfg, nil
}

type dialFunc func(context.Context, string, string) (net.Conn, error)

// tunnelManager keeps one live VayDNS session, rebuilds it on failure and
// rotates the resolver after three consecutive failures.
type tunnelManager struct {
	cfg config

	mu          sync.Mutex
	tunnel      *client.Tunnel
	resolvers   []string
	resolverIdx int
	failures    int
}

func newTunnelManager(cfg config) *tunnelManager {
	return &tunnelManager{cfg: cfg, resolvers: cfg.effectiveResolvers()}
}

func (m *tunnelManager) currentResolver() string {
	if len(m.resolvers) == 0 {
		return fallbackResolvers[0]
	}
	return m.resolvers[m.resolverIdx%len(m.resolvers)]
}

func (m *tunnelManager) noteFailureLocked() {
	m.failures++
	if m.failures >= 3 {
		m.failures = 0
		if len(m.resolvers) > 0 {
			m.resolverIdx = (m.resolverIdx + 1) % len(m.resolvers)
		}
	}
}

// ensure returns the live session, building one if needed.
func (m *tunnelManager) ensure(ctx context.Context) (*client.Tunnel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tunnel != nil {
		return m.tunnel, nil
	}
	t, err := buildTunnel(m.cfg, m.currentResolver())
	if err != nil {
		m.noteFailureLocked()
		return nil, err
	}
	m.failures = 0
	m.tunnel = t
	return t, nil
}

func (m *tunnelManager) invalidate(t *client.Tunnel) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tunnel == t {
		_ = t.Close()
		m.tunnel = nil
	}
}

func (m *tunnelManager) dial(ctx context.Context, network, address string) (net.Conn, error) {
	t, err := m.ensure(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := t.OpenStream()
	if err != nil {
		m.invalidate(t)
		t, err = m.ensure(ctx)
		if err != nil {
			return nil, err
		}
		stream, err = t.OpenStream()
		if err != nil {
			m.invalidate(t)
			return nil, err
		}
	}
	return m.cfg.Backend.dialStream(stream, network, address)
}

func (m *tunnelManager) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tunnel != nil {
		_ = m.tunnel.Close()
		m.tunnel = nil
	}
}

// probeBackend verifies a real transfer through the tunnel: dial the backend
// check host and read an HTTP response through it.
func probeBackend(ctx context.Context, dial dialFunc) error {
	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := dial(dialCtx, "tcp", "www.gstatic.com:80")
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.0\r\nHost: www.gstatic.com\r\n\r\n"); err != nil {
		return err
	}
	buf := make([]byte, 512)
	if _, err := io.ReadFull(conn, buf[:1]); err != nil {
		return err
	}
	return nil
}

type localProxy struct {
	cfg      config
	dial     dialFunc
	manager  *tunnelManager
	upload   atomic.Int64
	download atomic.Int64
}

func (p *localProxy) handle(ctx context.Context, local net.Conn) {
	defer local.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = local.Close()
		case <-done:
		}
	}()
	_ = local.SetDeadline(time.Now().Add(15 * time.Second))
	var hello [2]byte
	if _, err := io.ReadFull(local, hello[:]); err != nil || hello[0] != 5 || hello[1] == 0 {
		return
	}
	methods := make([]byte, int(hello[1]))
	if _, err := io.ReadFull(local, methods); err != nil {
		return
	}
	want := byte(0)
	if p.cfg.Username != "" {
		want = 2
	}
	found := false
	for _, method := range methods {
		if method == want {
			found = true
		}
	}
	if !found {
		_, _ = local.Write([]byte{5, 255})
		return
	}
	if _, err := local.Write([]byte{5, want}); err != nil {
		return
	}
	if want == 2 {
		if _, err := io.ReadFull(local, hello[:]); err != nil || hello[0] != 1 || hello[1] == 0 {
			return
		}
		username := make([]byte, int(hello[1]))
		if _, err := io.ReadFull(local, username); err != nil {
			return
		}
		var size [1]byte
		if _, err := io.ReadFull(local, size[:]); err != nil || size[0] == 0 {
			return
		}
		password := make([]byte, int(size[0]))
		if _, err := io.ReadFull(local, password); err != nil {
			return
		}
		if !hmac.Equal(username, []byte(p.cfg.Username)) || !hmac.Equal(password, []byte(p.cfg.Password)) {
			_, _ = local.Write([]byte{1, 1})
			return
		}
		if _, err := local.Write([]byte{1, 0}); err != nil {
			return
		}
	}
	var header [4]byte
	if _, err := io.ReadFull(local, header[:]); err != nil || header[0] != 5 || header[2] != 0 {
		return
	}
	reply := func(code byte) { _, _ = local.Write([]byte{5, code, 0, 1, 127, 0, 0, 1, 0, 0}) }
	if header[1] != 1 {
		reply(7)
		return
	} // BIND and UDP ASSOCIATE are unsupported.
	var host string
	switch header[3] {
	case 1, 4:
		size := 4
		if header[3] == 4 {
			size = 16
		}
		raw := make([]byte, size)
		if _, err := io.ReadFull(local, raw); err != nil {
			return
		}
		host = net.IP(raw).String()
	case 3:
		var size [1]byte
		if _, err := io.ReadFull(local, size[:]); err != nil || size[0] == 0 {
			return
		}
		raw := make([]byte, int(size[0]))
		if _, err := io.ReadFull(local, raw); err != nil {
			return
		}
		host = string(raw)
		if strings.ContainsAny(host, "\x00\r\n") {
			reply(8)
			return
		}
	default:
		reply(8)
		return
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(local, portBytes[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes[:])
	if port == 0 {
		reply(2)
		return
	}
	// The negotiation deadline must not shorten a slow authenticated tunnel dial.
	_ = local.SetDeadline(time.Time{})
	dialCtx, cancel := context.WithTimeout(ctx, time.Duration(p.cfg.DialTimeoutSeconds)*time.Second)
	remote, err := p.dial(dialCtx, "tcp", net.JoinHostPort(host, fmt.Sprint(port)))
	cancel()
	if err != nil {
		reply(5)
		return
	}
	defer remote.Close()
	go func() {
		select {
		case <-ctx.Done():
			_ = remote.Close()
		case <-done:
		}
	}()
	reply(0)
	_ = local.SetDeadline(time.Time{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, err := io.Copy(&countWriter{writer: remote, count: &p.upload}, local)
		if half, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
		if err != nil {
			_ = remote.Close()
			_ = local.Close()
		}
	}()
	_, err = io.Copy(&countWriter{writer: local, count: &p.download}, remote)
	if half, ok := local.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
	// If the origin ends its response while the app still holds its upload open,
	// close the app connection to avoid retaining the stream forever.
	_ = local.Close()
	if err != nil {
		_ = remote.Close()
	}
	wg.Wait()
}

type countWriter struct {
	writer io.Writer
	count  *atomic.Int64
}

func (w *countWriter) Write(data []byte) (int, error) {
	n, err := w.writer.Write(data)
	w.count.Add(int64(n))
	return n, err
}

func (p *localProxy) serve(ctx context.Context, listener net.Listener) error {
	ctx, cancel := context.WithCancel(ctx)
	defer listener.Close()
	go func() { <-ctx.Done(); _ = listener.Close() }()
	slots := make(chan struct{}, dnsttMaxStreams)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	for {
		local, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = local.Close()
			continue
		}
		wg.Add(1)
		go func() { defer wg.Done(); defer func() { <-slots }(); p.handle(ctx, local) }()
	}
}

func telemetry(ctx context.Context, p *localProxy) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var previousUp, previousDown int64
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			up, down := p.upload.Load(), p.download.Load()
			fmt.Printf("WD_TRAFFIC %d B/s (Total: %d B) | %d B/s (Total: %d B)\n", up-previousUp, up, down-previousDown, down)
			previousUp, previousDown = up, down
			resolver := "-"
			if p.manager != nil {
				m := p.manager
				m.mu.Lock()
				if len(m.resolvers) > 0 {
					resolver = m.currentResolver()
				}
				m.mu.Unlock()
			}
			fmt.Printf("WD_RESOLVERS active=%s standby=- valid=%s\n", resolver, resolver)
		}
	}
}

func scan(ctx context.Context, cfg config, resolvers []string) error {
	ctx, cancel := context.WithCancel(ctx)
	var completed, valid int
	var progressLock sync.Mutex
	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				progressLock.Lock()
				fmt.Printf("WD_PROGRESS phase=probing completed=%d total=%d valid=%d rejected=%d percent=%d\n", completed, len(resolvers), valid, completed-valid, completed*100/max(len(resolvers), 1))
				progressLock.Unlock()
			}
		}
	}()
	defer func() { cancel(); <-heartbeatDone }()
	workers := min(8, len(resolvers))
	if workers < 1 {
		workers = 1
	}
	work := make(chan string)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for resolver := range work {
				probeCtx, cancel := context.WithTimeout(ctx, time.Duration(cfg.DialTimeoutSeconds)*time.Second)
				manager := newTunnelManager(cfg)
				manager.mu.Lock()
				manager.resolvers = []string{resolver}
				manager.mu.Unlock()
				accepted := probeBackend(probeCtx, manager.dial) == nil
				manager.close()
				cancel()
				event := "rejected"
				progressLock.Lock()
				if accepted {
					event = "valid"
					valid++
				}
				completed++
				fmt.Printf("WD_SCAN event=%s resolver=%s\n", event, resolver)
				fmt.Printf("WD_PROGRESS phase=probing completed=%d total=%d valid=%d rejected=%d percent=%d\n", completed, len(resolvers), valid, completed-valid, completed*100/max(len(resolvers), 1))
				progressLock.Unlock()
			}
		}()
	}
	for _, resolver := range resolvers {
		select {
		case work <- resolver:
		case <-ctx.Done():
			close(work)
			wg.Wait()
			return ctx.Err()
		}
	}
	close(work)
	wg.Wait()
	fmt.Printf("WD_SCAN event=complete total=%d valid=%d rejected=%d\n", len(resolvers), valid, len(resolvers)-valid)
	return nil
}

func run(ctx context.Context, args []string) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	fs := flag.NewFlagSet("whitedns-dnstt", flag.ContinueOnError)
	configFile := fs.String("config", "", "JSON engine configuration")
	resolverFile := fs.String("resolvers", "", "resolver list file")
	scanOnly := fs.Bool("scan-only", false, "validate each resolver with the DNSTT server key")
	version := fs.Bool("version", false, "print version")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *version {
		fmt.Println(engineMarker + " 1.0.0; VayDNS v0.2.8 DNSTT-compat + VayDNS native; SlipStream v0.1.1 (prebuilt slipstream-client)")
		return nil
	}
	if *configFile == "" || *resolverFile == "" || fs.NArg() != 0 {
		return errors.New("-config and -resolvers are required")
	}
	f, err := os.Open(*configFile)
	if err != nil {
		return errors.New("engine configuration could not be opened")
	}
	cfg := defaults()
	decoder := json.NewDecoder(io.LimitReader(f, 65536))
	decoder.DisallowUnknownFields()
	err = decoder.Decode(&cfg)
	_ = f.Close()
	if err != nil {
		return errors.New("invalid DNSTT engine JSON configuration")
	}
	if cfg.DialTimeoutSeconds == 0 {
		cfg.DialTimeoutSeconds = dnsttDefaultDialSec
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	resolvers, err := loadResolvers(*resolverFile)
	if err != nil {
		return err
	}
	cfg.Resolvers = resolvers
	if *scanOnly {
		// The resolver scanner probes with the DNSTT server public key;
		// SlipStream has no pubkey, so there is no probe design for it.
		if cfg.effectiveTransport() == "slipstream" {
			return errors.New("resolver scan is not supported for SlipStream profiles")
		}
		return scan(ctx, cfg, resolvers)
	}
	fmt.Println("WD_PROGRESS phase=session percent=90")
	// SlipStream replaces the VayDNS tunnel manager: the child owns the
	// tunnel, and dialing its plain TCP listener opens one QUIC stream
	// per connection, over which the backend protocol is spoken.
	if cfg.effectiveTransport() == "slipstream" {
		return runSlipstream(ctx, cfg)
	}
	manager := newTunnelManager(cfg)
	defer manager.close()
	p := &localProxy{cfg: cfg, dial: manager.dial, manager: manager}
	go telemetry(ctx, p)
	// DNSTT is slow: the first connection takes many seconds. Keep probing
	// (rebuilding the session and rotating resolvers on failure) until the
	// backend answers, and only then expose the local SOCKS listener.
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := probeBackend(ctx, manager.dial); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return errors.New("local SOCKS port is unavailable; stop the other connection or choose another proxy port")
	}
	fmt.Println("DNSTT_READY authenticated=1 probe=1")
	fmt.Println("WD_PROGRESS phase=connected percent=100")
	return p.serve(ctx, listener)
}

// runSlipstream starts the slipstream-client child, waits for its TCP
// listener, probes the backend through it, and then serves the same local
// authenticated SOCKS5 listener as the DNSTT/VayDNS path. The child is
// stopped (SIGTERM, 2s grace, Kill) when the context ends.
func runSlipstream(ctx context.Context, cfg config) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	clientPath, err := findSlipstreamClient()
	if err != nil {
		return err
	}
	port, err := pickFreeTCPPort()
	if err != nil {
		return err
	}
	certPath := ""
	if cfg.Cert != "" {
		certPath, err = writeCertPEMFile(cfg.Cert)
		if err != nil {
			return err
		}
		defer os.Remove(certPath)
	}
	cmd, err := startSlipstreamClient(cfg, clientPath, port, certPath)
	if err != nil {
		return err
	}
	childDone := make(chan struct{})
	go func() { _ = cmd.Wait(); close(childDone) }()
	// A context cancel stops the child; the deferred stop covers any
	// other exit path. stopSlipstreamClient is safe to call twice: the
	// second call finds the closed childDone channel right away.
	go func() {
		<-ctx.Done()
		stopSlipstreamClient(cmd, childDone)
	}()
	defer stopSlipstreamClient(cmd, childDone)
	if err := waitSlipstreamReady(ctx, port); err != nil {
		return err
	}
	dialer := &slipstreamDialer{cfg: cfg, addr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	p := &localProxy{cfg: cfg, dial: dialer.dial, manager: nil}
	go telemetry(ctx, p)
	// Like DNSTT, only expose the local SOCKS listener after a backend
	// probe succeeds through the tunnel.
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := probeBackend(ctx, dialer.dial); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return errors.New("local SOCKS port is unavailable; stop the other connection or choose another proxy port")
	}
	fmt.Println("DNSTT_READY authenticated=1 probe=1")
	fmt.Println("WD_PROGRESS phase=connected percent=100")
	return p.serve(ctx, listener)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	// STOP on stdin stops the process, like the Rawline dnstt wrapper.
	go func() {
		scanner := bufio.NewScanner(os.Stdin)
		scanner.Buffer(make([]byte, 1024), 64*1024)
		for scanner.Scan() {
			if strings.TrimSpace(scanner.Text()) == "STOP" {
				cancel()
				return
			}
		}
	}()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "DNSTT_ERROR: "+err.Error())
		os.Exit(1)
	}
}
