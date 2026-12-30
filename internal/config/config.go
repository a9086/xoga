package config

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultConfigDir  = "/etc/xoga"
	DefaultConfigPath = "/etc/xoga/xoga.conf"
	DefaultBinDir     = "/usr/local/xoga"
)

// Config represents the complete node configuration, 100% compatible with soga.conf keys
// plus CPU & memory runtime optimization parameters.
type Config struct {
	// Base panel settings
	Type       string // v2board, xboard, newv2board, sspanel
	ServerType string // v2ray, vmess, vless, trojan, ss, shadowsocks
	NodeID     int    // primary node_id (first entry of NodeIDs)
	NodeIDs    []int  // multi-node list (e.g. `node_id=781,782,783` in soga.conf)
	SogaKey    string // kept for compatibility with soga.conf scripts (unused/free)
	API        string // webapi

	// VMess legacy MD5 authentication, scoped to explicitly configured user IDs.
	VMessLegacyUsers          map[int]int // user ID to maximum legacy AlterID
	VMessAuthMode             string      // "auto" (default: AEAD + legacy MD5 for all users, like Soga) or "aead" (AEAD only)
	ForwardExtraPortRequested bool        // legacy Soga setting surfaced at startup

	// WebAPI connection
	WebAPIURL string
	WebAPIKey string // supports both webapi_key and webapi_mukey

	// Manual TLS certificates
	CertFile string
	KeyFile  string

	// Automatic ACME certificates
	CertMode      string // http, tls, self, none
	CertDomain    string
	CertKeyLength string
	DNSProvider   string
	ForceCloseSSL bool

	// Transit / Relay
	ProxyProtocol      bool
	ForceProxyProtocol bool
	// FallbackAddr (host:port, e.g. 127.0.0.1:80) receives Trojan/VLESS/AnyTLS connections that fail
	// authentication, so active probers see a normal website instead of a dropped connection.
	FallbackAddr string
	// FallbackRules route failed-auth traffic by TLS SNI / ALPN / HTTP path before FallbackAddr.
	FallbackRules     []FallbackRule
	UDPProxyProtocol  bool
	TrustForwardedIP  bool     // explicitly trust HTTP forwarded client-IP headers from any peer
	WSCheckHost       bool     // ws: require the Host header to match the panel host; mismatches go to fallback
	TrustedProxyCIDRs []string // specific public relay/CDN IPs, CIDRs, or "cloudflare" whose forwarded HTTP headers are trusted
	ForwardedIPHeader string   // header selection mode: "auto" (default), "x-forwarded-for", "x-real-ip", or "cf-connecting-ip"
	ListenIP          string
	ListenPort        int // optional local port override (0 = follow panel server_port)

	// Redis global IP limit (RESP wire protocol, zero heavy SDK)
	RedisIPLimitEnable   bool
	RedisIPLimitAddr     string
	RedisIPLimitPassword string
	RedisIPLimitDB       int
	RedisIPLimitTLS      bool
	RedisIPLimitExpiry   int

	// Dynamic speed limiter (soga dy_limit_* compatible)
	DyLimitEnable       bool
	DyLimitDuration     []DyLimitWindow // optional daily time windows when dynamic limiting may trigger (empty = all day)
	DyLimitTriggerTime  int             // seconds sustaining trigger speed
	DyLimitTriggerSpeed float64         // Mbps threshold
	DyLimitSpeed        float64         // Mbps throttled speed
	DyLimitTime         int             // seconds to throttle
	DyLimitWhiteUserIDs map[int]struct{}

	// Static limits & intervals
	DeviceLimitEnable   bool    // enforce per-user online IP/device limit (default false)
	UserConnLimit       int     // max concurrent IP/devices per user when DeviceLimitEnable=true (0 = follow panel device_limit)
	UserSpeedLimit      float64 // Mbps static per-user cap (0 = follow panel speed_limit)
	UserTCPLimit        int     // max concurrent TCP streams per user (0 = unlimited)
	NodeSpeedLimit      float64 // Mbps total node cap (0 = unlimited)
	CheckInterval       int     // seconds between panel config/user pulls
	SubmitInterval      int     // seconds between traffic/alive pushes
	ForbiddenBitTorrent bool
	ForbiddenPorts      string // e.g. "25,26,6881-6999" (soga forbidden_ports)
	BanPrivateIP        bool   // block RFC1918/loopback targets when true
	VLESS               bool   // soga `vless=true` when `server_type=v2ray`
	VLESSFlow           string // soga `vless_flow=` (e.g. `xtls-rprx-vision`)
	V2rayReduceMemory   bool   // soga `v2ray_reduce_memory=true`

	// REALITY / Hysteria2 / AnyTLS local overrides (optional when pulled from panel)
	Reality            bool
	RealityDest        string
	RealityPrivateKey  string
	RealityShortIDs    []string
	RealityServerNames []string
	Hy2Obfs            string
	Hy2ObfsPassword    string
	Hy2UpMbps          int
	Hy2Congestion      string // "bbr" (default) or "reno": used when the client declares no bandwidth
	Hy2DownMbps        int
	Hy2IgnoreClientBW  bool
	ECHServerKeys      string // "ECH KEYS" PEM (or file path) enabling server-side Encrypted Client Hello on TLS inbounds
	Hy2Masquerade      string // https://site to reverse-proxy, or file:/dir, for non-Hysteria HTTP/3 requests
	AnyTLSPadding      string

	// TUIC v5 local overrides
	TUICCongestionControl  string   // cubic | new_reno | bbr (default bbr)
	TUICZeroRTT            bool     // allow 0-RTT handshakes
	TUICAuthTimeoutSec     int      // seconds a connection has to authenticate (default 3)
	TUICHeartbeatSec       int      // server heartbeat interval (default 10)
	TUICALPN               []string // TLS ALPN (default h3)
	GRPCServiceName        string   // local gRPC serviceName override
	NaiveDisableTLS        bool     // naive_enable_tls=false: plain h2c/HTTP CONNECT behind a TLS-terminating proxy
	MieruTransport         string   // TCP (default) | UDP
	MieruTrafficPattern    string   // base64 TrafficPattern protobuf
	MieruUserHintMandatory bool
	MieruTCPIdleSec        int

	SSRMethod   string // SSR stream cipher (aes-256-cfb, chacha20-ietf, rc4-md5, none ...)
	SSRPassword string // SSR single-port (mu) password
	SSRProtocol string // auth_aes128_md5 | auth_aes128_sha1 | auth_chain_a | auth_chain_b
	SSRObfs     string // plain | http_simple | http_post | tls1.2_ticket_auth

	// Shadowsocks plugins (heki ss_obfs): shadow_tls | simple_obfs_http | simple_obfs_tls
	SSObfs              string
	SSShadowTLSVersion  int
	SSShadowTLSPassword string
	SSShadowTLSServer   string
	TUICUsePasswd       bool // authenticate with the panel password instead of the UUID
	TUICZeroRTTSet      bool
	TUICDisableUDP      bool
	TUICMaxIdleSec      int    // QUIC idle timeout (default 15)
	TUICStreamWindow    uint64 // per-stream receive window in bytes (0 = quic-go default)
	TUICConnWindow      uint64 // per-connection receive window in bytes
	DefaultDNS          []string
	DNSStrategy         string // ipv4_first, ipv6_first, ipv4_only, ipv6_only
	DNSCacheTime        int    // minutes (soga `dns_cache_time=10`)
	DNSConfigURL        string // optional remote URL to fetch dns.yml
	DomainSniff         bool   // rewrite target IP with sniffed SNI/Host (Soga/Xray destOverride: ["http","tls"], routeOnly=false)
	ForceDomainSniff    bool   // always rewrite target IP with sniffed SNI/Host
	LogLevel            string

	// Rule file paths
	BlockListPath string
	WhiteListPath string
	RoutesPath    string
	DNSConfigPath string

	// CPU & Memory optimization settings (xoga enhancements)
	EnableZeroCopy bool   // Linux splice(2) kernel zero-copy when unthrottled
	MemLimitMB     int    // Soft GOMEMLIMIT in MiB (0 = disabled / Go default)
	GCPercent      int    // Go GOGC target percentage
	GCPercentSet   bool   // true when gc_percent was explicitly set via config or env
	ConnIdleSec    int    // Idle TCP stream timeout in seconds (default 300)
	UDPIdleSec     int    // Idle UDP session timeout in seconds (default 60)
	PprofAddr      string // Optional localhost pprof address (e.g. 127.0.0.1:16060)

	// heki-compatible extras
	AutoOutIP            bool   // auto_out_ip: direct outbound leaves from the inbound local IP (源进源出)
	MPTCP                bool   // mptcp: accept Multipath TCP on TCP listeners
	WSHeartbeat          int    // ws_heartbeat: seconds between server WebSocket pings (0 = off)
	SSDecryptConcurrency int    // ss_decrypt_concurrency: goroutines for classic SS multi-user key search (0 = auto)
	InvalidAccessEnable  bool   // ban client IPs after repeated failed authentications
	InvalidAccessCount   int    // failures within InvalidAccessWindow that trigger a ban
	InvalidAccessWindow  int    // seconds
	InvalidAccessBanSec  int    // seconds
	IPLimitPrefixV4      int    // user_ip_limit_cidr_prefix_v4: count IPv4 devices per /N (32 = per IP)
	IPLimitPrefixV6      int    // user_ip_limit_cidr_prefix_v6: count IPv6 devices per /N (128 = per IP)
	BlockListURL         string // remote blockList (replaces the local file when it loads)
	WhiteListURL         string // remote whiteList
	RoutesURL            string // remote routes.toml
	RulesUpdateInterval  int    // seconds between remote rule refreshes (default check_interval)
	SubmitMinTrafficKB   int    // submit_traffic_min_traffic: per-user bytes (KB) below which traffic waits for the next cycle
	TrafficStateDir      string // directory for unsent-traffic state (survives restarts); "" = config dir, "false" = off

	fbHost, fbPort string // heki-style *_fallback_addr / *_fallback_port pairs

	// Raw key-value preservation for `xoga config` editing
	RawPath string
}

func Default() *Config {
	return &Config{
		Type:                "v2board",
		ServerType:          "auto",
		API:                 "webapi",
		CertKeyLength:       "ec-256",
		ForwardedIPHeader:   "auto",
		RedisIPLimitExpiry:  60,
		DyLimitTriggerTime:  60,
		DyLimitTriggerSpeed: 100,
		DyLimitSpeed:        30,
		DyLimitTime:         600,
		DyLimitWhiteUserIDs: make(map[int]struct{}),
		CheckInterval:       60,
		SubmitInterval:      60,
		ForbiddenBitTorrent: true,
		DNSStrategy:         "ipv4_first",
		DomainSniff:         true,
		LogLevel:            "info",
		EnableZeroCopy:      true,
		MemLimitMB:          0,
		GCPercent:           100,
		ConnIdleSec:         120,
		UDPIdleSec:          60,
		InvalidAccessCount:  30,
		InvalidAccessWindow: 60,
		InvalidAccessBanSec: 600,
		IPLimitPrefixV4:     32,
		IPLimitPrefixV6:     128,
	}
}

// Load parses a soga.conf / xoga.conf INI-style key=value file.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	cfg := Default()
	cfg.RawPath = path
	baseDir := filepath.Dir(path)
	cfg.BlockListPath = filepath.Join(baseDir, "blockList")
	cfg.WhiteListPath = filepath.Join(baseDir, "whiteList")
	cfg.RoutesPath = filepath.Join(baseDir, "routes.toml")
	cfg.DNSConfigPath = filepath.Join(baseDir, "dns.yml")

	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		// Strip inline comments unless inside quotes
		if strings.HasPrefix(val, "\"") && strings.HasSuffix(val, "\"") && len(val) >= 2 {
			val = val[1 : len(val)-1]
		} else if idx := strings.Index(val, " #"); idx >= 0 {
			val = strings.TrimSpace(val[:idx])
		}
		cfg.ApplyKV(key, val)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) applyFallbackPair() {
	if c.fbHost == "" {
		return
	}
	if _, _, err := net.SplitHostPort(c.fbHost); err == nil {
		c.FallbackAddr = c.fbHost
		return
	}
	if p, err := strconv.Atoi(c.fbPort); err == nil && p > 0 && p < 65536 {
		c.FallbackAddr = net.JoinHostPort(c.fbHost, c.fbPort)
	}
}

func (c *Config) ApplyKV(key, val string) {
	switch strings.ToLower(key) {
	case "type":
		c.Type = strings.ToLower(val)
	case "server_type":
		if strings.TrimSpace(val) == "" {
			c.ServerType = "auto"
		} else {
			c.ServerType = strings.ToLower(strings.TrimSpace(val))
		}
	case "node_id":
		c.NodeIDs = parseNodeIDList(val)
		if len(c.NodeIDs) > 0 {
			c.NodeID = c.NodeIDs[0]
		} else {
			c.NodeID = 0
		}
	case "soga_key":
		c.SogaKey = val
	case "api":
		if val != "" {
			c.API = strings.ToLower(val)
		}
	case "webapi_url":
		c.WebAPIURL = strings.TrimRight(val, "/")
	case "webapi_key", "webapi_mukey":
		if val != "" {
			c.WebAPIKey = val
		}
	case "cert_file", "naive_cert_file", "tuic_cert_file", "hysteria_cert_file", "anytls_cert_file":
		c.CertFile = val
	case "key_file", "naive_key_file", "tuic_key_file", "hysteria_key_file", "anytls_key_file":
		c.KeyFile = val
	case "cert_mode":
		c.CertMode = strings.ToLower(val)
	case "cert_domain":
		c.CertDomain = val
	case "cert_key_length":
		c.CertKeyLength = val
	case "dns_provider":
		c.DNSProvider = val
	case "force_close_ssl":
		c.ForceCloseSSL = parseBool(val, false)
	case "proxy_protocol":
		c.ProxyProtocol = parseBool(val, false)
	case "udp_proxy_protocol":
		c.UDPProxyProtocol = parseBool(val, false)
	case "trust_forwarded_ip":
		c.TrustForwardedIP = parseBool(val, false)
	case "ws_check_host":
		c.WSCheckHost = parseBool(val, false)
	case "trusted_proxy_cidrs":
		c.TrustedProxyCIDRs = nil
		for _, part := range strings.Split(val, ",") {
			if p := strings.TrimSpace(part); p != "" {
				c.TrustedProxyCIDRs = append(c.TrustedProxyCIDRs, p)
			}
		}
	case "forwarded_ip_header", "trusted_proxy_header":
		if strings.TrimSpace(val) == "" {
			c.ForwardedIPHeader = "auto"
		} else {
			c.ForwardedIPHeader = strings.ToLower(strings.TrimSpace(val))
		}
	case "listen_ip", "listen":
		if v := strings.TrimSpace(val); strings.EqualFold(v, "all") {
			c.ListenIP = ""
		} else {
			c.ListenIP = v
		}
	case "auto_out_ip":
		c.AutoOutIP = parseBool(val, false)
	case "mptcp":
		c.MPTCP = parseBool(val, false)
	case "ws_heartbeat":
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n >= 0 && n <= 86400 {
			c.WSHeartbeat = n
		}
	case "ss_decrypt_concurrency":
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n >= 0 && n <= 256 {
			c.SSDecryptConcurrency = n
		}
	case "invalid_access_enable", "vmess_aead_invalid_access_enable", "ss_invalid_access_enable", "anytls_invalid_access_enable":
		c.InvalidAccessEnable = parseBool(val, false)
	case "invalid_access_count", "vmess_aead_invalid_access_count", "ss_invalid_access_count", "anytls_invalid_access_count":
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n > 0 {
			c.InvalidAccessCount = n
		}
	case "invalid_access_duration", "vmess_aead_invalid_access_duration", "ss_invalid_access_duration", "anytls_invalid_access_duration":
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n > 0 {
			c.InvalidAccessWindow = n
		}
	case "invalid_access_forbidden_time", "vmess_aead_invalid_access_forbidden_time", "ss_invalid_access_forbidden_time", "anytls_invalid_access_forbidden_time":
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n > 0 {
			c.InvalidAccessBanSec = n
		}
	case "user_ip_limit_cidr_prefix_v4":
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n >= 8 && n <= 32 {
			c.IPLimitPrefixV4 = n
		}
	case "user_ip_limit_cidr_prefix_v6":
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n >= 16 && n <= 128 {
			c.IPLimitPrefixV6 = n
		}
	case "block_list_url":
		c.BlockListURL = strings.TrimSpace(val)
	case "white_list_url":
		c.WhiteListURL = strings.TrimSpace(val)
	case "routes_url":
		c.RoutesURL = strings.TrimSpace(val)
	case "rules_update_interval":
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n >= 10 {
			c.RulesUpdateInterval = n
		}
	case "submit_traffic_min_traffic":
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n >= 0 {
			c.SubmitMinTrafficKB = n
		}
	case "traffic_state_dir", "ip_user_cache_save_dir":
		c.TrafficStateDir = strings.TrimSpace(val)
	case "tcp_timeout": // heki: minutes, 0 = never
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n >= 0 {
			if n == 0 {
				c.ConnIdleSec = 7 * 24 * 3600
			} else {
				c.ConnIdleSec = max(15, n*60)
			}
		}
	case "udp_timeout": // heki: minutes, 0 = protocol default
		if n, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && n > 0 {
			c.UDPIdleSec = n * 60
		}
	case "force_vmess_aead":
		if parseBool(val, false) {
			c.VMessAuthMode = "aead"
		}
	case "v2ray_fallback_addr", "trojan_remote_addr", "anytls_fallback_addr":
		c.fbHost = strings.TrimSpace(val)
		c.applyFallbackPair()
	case "v2ray_fallback_port", "trojan_remote_port", "anytls_fallback_port":
		c.fbPort = strings.TrimSpace(val)
		c.applyFallbackPair()
	case "listen_port":
		c.ListenPort, _ = strconv.Atoi(val)
	case "redis_ip_limit_enable", "redis_enable":
		c.RedisIPLimitEnable = parseBool(val, false)
	case "redis_ip_limit_addr", "redis_addr":
		c.RedisIPLimitAddr = val
	case "redis_ip_limit_password", "redis_password":
		c.RedisIPLimitPassword = val
	case "redis_ip_limit_db", "redis_db":
		c.RedisIPLimitDB, _ = strconv.Atoi(val)
	case "redis_ip_limit_tls", "redis_tls":
		c.RedisIPLimitTLS = parseBool(val, false)
	case "redis_ip_limit_expiry", "conn_limit_expiry":
		if n, err := strconv.Atoi(val); err == nil && n > 0 {
			c.RedisIPLimitExpiry = n
		}
	case "dy_limit_enable":
		c.DyLimitEnable = parseBool(val, false)
	case "dy_limit_duration":
		c.DyLimitDuration = parseDyLimitDuration(val)
	case "dy_limit_trigger_time":
		if n, err := strconv.Atoi(val); err == nil && n > 0 {
			c.DyLimitTriggerTime = n
		}
	case "dy_limit_trigger_speed":
		if f, err := strconv.ParseFloat(val, 64); err == nil && f > 0 {
			c.DyLimitTriggerSpeed = f
		}
	case "dy_limit_speed":
		if f, err := strconv.ParseFloat(val, 64); err == nil && f > 0 {
			c.DyLimitSpeed = f
		}
	case "dy_limit_time":
		if n, err := strconv.Atoi(val); err == nil && n > 0 {
			c.DyLimitTime = n
		}
	case "dy_limit_white_user_id":
		c.DyLimitWhiteUserIDs = make(map[int]struct{})
		for _, part := range strings.Split(val, ",") {
			if id, err := strconv.Atoi(strings.TrimSpace(part)); err == nil && id > 0 {
				c.DyLimitWhiteUserIDs[id] = struct{}{}
			}
		}
	case "vmess_auth_mode":
		if strings.EqualFold(strings.TrimSpace(val), "aead") {
			c.VMessAuthMode = "aead"
		} else {
			c.VMessAuthMode = "auto"
		}
	case "vmess_legacy_users":
		c.VMessLegacyUsers = make(map[int]int)
		for _, entry := range strings.Split(val, ",") {
			user, count, _ := strings.Cut(strings.TrimSpace(entry), ":")
			id, idErr := strconv.Atoi(strings.TrimSpace(user))
			alterID, aidErr := strconv.Atoi(strings.TrimSpace(count))
			if idErr == nil && aidErr == nil && id > 0 && alterID >= 0 && alterID <= 64 {
				c.VMessLegacyUsers[id] = alterID
			}
		}
	case "device_limit_enable", "conn_limit_enable", "ip_limit_enable":
		c.DeviceLimitEnable = parseBool(val, false)
	case "user_conn_limit":
		c.UserConnLimit, _ = strconv.Atoi(val)
	case "user_speed_limit":
		c.UserSpeedLimit, _ = strconv.ParseFloat(val, 64)
	case "user_tcp_limit":
		c.UserTCPLimit, _ = strconv.Atoi(val)
	case "node_speed_limit":
		c.NodeSpeedLimit, _ = strconv.ParseFloat(val, 64)
	case "check_interval":
		if n, err := strconv.Atoi(val); err == nil && n >= 5 {
			c.CheckInterval = n
		}
	case "submit_interval":
		if n, err := strconv.Atoi(val); err == nil && n >= 5 {
			c.SubmitInterval = n
		}
	case "forbidden_bit_torrent":
		c.ForbiddenBitTorrent = parseBool(val, true)
	case "forbidden_ports":
		c.ForbiddenPorts = strings.TrimSpace(val)
	case "ban_private_ip":
		c.BanPrivateIP = parseBool(val, false)
	case "vless":
		c.VLESS = parseBool(val, false)
	case "vless_flow":
		c.VLESSFlow = strings.TrimSpace(val)
	case "reality", "enable_reality":
		c.Reality = parseBool(val, false)
	case "reality_dest", "dest":
		c.RealityDest = strings.TrimSpace(val)
	case "reality_private_key", "private_key":
		c.RealityPrivateKey = strings.TrimSpace(val)
	case "reality_short_ids", "reality_short_id", "short_id", "short_ids":
		c.RealityShortIDs = nil
		if strings.TrimSpace(val) != "" {
			for _, p := range strings.Split(val, ",") {
				c.RealityShortIDs = append(c.RealityShortIDs, strings.TrimSpace(p))
			}
		}
	case "reality_server_names", "server_names":
		c.RealityServerNames = nil
		for _, p := range strings.Split(val, ",") {
			if s := strings.TrimSpace(p); s != "" {
				c.RealityServerNames = append(c.RealityServerNames, s)
			}
		}
	case "hy2_obfs", "obfs", "hysteria_obfs_type":
		c.Hy2Obfs = strings.ToLower(strings.TrimSpace(val))
	case "hy2_obfs_password", "obfs_password", "hysteria_obfs_password":
		c.Hy2ObfsPassword = strings.TrimSpace(val)
	case "hy2_up_mbps", "up_mbps", "hysteria_up_mbps":
		c.Hy2UpMbps, _ = strconv.Atoi(strings.TrimSpace(val))
	case "hy2_down_mbps", "down_mbps", "hysteria_down_mbps":
		c.Hy2DownMbps, _ = strconv.Atoi(strings.TrimSpace(val))
	case "ech_server_keys", "ech_keys", "anytls_ech_server_keys", "hysteria_ech_server_keys", "tuic_ech_server_keys":
		c.ECHServerKeys = strings.TrimSpace(val)
	case "hy2_masquerade", "hysteria_masquerade":
		c.Hy2Masquerade = strings.TrimSpace(val)
	case "hy2_congestion", "congestion":
		c.Hy2Congestion = strings.ToLower(strings.TrimSpace(val))
	case "hy2_ignore_client_bandwidth", "ignore_client_bandwidth":
		c.Hy2IgnoreClientBW = parseBool(val, false)
	case "anytls_padding_scheme", "padding_scheme":
		c.AnyTLSPadding = strings.ReplaceAll(val, `\n`, "\n")
	case "v2ray_reduce_memory":
		c.V2rayReduceMemory = parseBool(val, false)
	case "dns_cache_time":
		if n, err := strconv.Atoi(val); err == nil && n > 0 {
			c.DNSCacheTime = n
		}
	case "default_dns":
		c.DefaultDNS = nil
		for _, d := range strings.Split(val, ",") {
			d = strings.TrimSpace(d)
			if d != "" {
				c.DefaultDNS = append(c.DefaultDNS, d)
			}
		}
	case "dns_strategy":
		if val != "" {
			c.DNSStrategy = strings.ToLower(val)
		}
	case "dns_config_url", "dns_rules_url":
		c.DNSConfigURL = strings.TrimSpace(val)
	case "domain_sniff":
		c.DomainSniff = parseBool(val, true)
	case "force_domain_sniff":
		c.ForceDomainSniff = parseBool(val, false)
	case "dns_file", "dns_config_file", "dns_rules_file":
		c.DNSConfigPath = val
	case "log_level":
		if val != "" {
			c.LogLevel = strings.ToLower(val)
		}
	case "block_list_file":
		c.BlockListPath = val
	case "white_list_file":
		c.WhiteListPath = val
	case "routes_file":
		c.RoutesPath = val
	case "enable_zero_copy":
		c.EnableZeroCopy = parseBool(val, true)
	case "mem_limit_mb":
		if n, err := strconv.Atoi(val); err == nil && n >= 0 {
			c.MemLimitMB = n
		}
	case "gc_percent":
		if n, err := strconv.Atoi(val); err == nil && n > 0 {
			c.GCPercent = n
			c.GCPercentSet = true
		}
	case "conn_idle_sec":
		if n, err := strconv.Atoi(val); err == nil && n >= 15 {
			c.ConnIdleSec = n
		}
	case "udp_idle_sec":
		if n, err := strconv.Atoi(val); err == nil && n >= 10 {
			c.UDPIdleSec = n
		}
	case "fallback_rules":
		c.FallbackRules = ParseFallbackRules(val)
	case "fallback_addr", "fallback":
		c.FallbackAddr = strings.TrimSpace(val)
	case "tuic_congestion_control", "congestion_control":
		c.TUICCongestionControl = strings.ToLower(strings.TrimSpace(val))
	case "tuic_zero_rtt_handshake", "zero_rtt_handshake":
		c.TUICZeroRTT = parseBool(val, true)
		c.TUICZeroRTTSet = true
	case "grpc_service_name", "vmess_grpc_service_name", "vless_grpc_service_name", "trojan_grpc_service_name", "anytls_grpc_service_name":
		c.GRPCServiceName = strings.TrimSpace(val)
	case "ss_obfs", "ss_plugin":
		c.SSObfs = strings.TrimSpace(val)
	case "ss_shadow_tls_version", "shadow_tls_version":
		c.SSShadowTLSVersion, _ = strconv.Atoi(strings.TrimSpace(val))
	case "ss_shadow_tls_password", "shadow_tls_password":
		c.SSShadowTLSPassword = strings.TrimSpace(val)
	case "ss_shadow_tls_server", "shadow_tls_server", "shadow_tls_handshake":
		c.SSShadowTLSServer = strings.TrimSpace(val)
	case "ssr_method", "ssr_cipher":
		c.SSRMethod = strings.ToLower(strings.TrimSpace(val))
	case "ssr_password", "ssr_mu_password":
		c.SSRPassword = strings.TrimSpace(val)
	case "ssr_protocol":
		c.SSRProtocol = strings.ToLower(strings.TrimSpace(val))
	case "ssr_obfs":
		c.SSRObfs = strings.ToLower(strings.TrimSpace(val))
	case "ssr_protocol_param", "ssr_obfs_param":
		// client-side only; accepted for heki config compatibility
	case "mieru_transport":
		c.MieruTransport = strings.ToUpper(strings.TrimSpace(val))
	case "mieru_traffic_pattern":
		c.MieruTrafficPattern = strings.TrimSpace(val)
	case "mieru_user_hint_is_mandatory":
		c.MieruUserHintMandatory = parseBool(val, false)
	case "mieru_tcp_idle_timeout":
		c.MieruTCPIdleSec = parseSecs(val)
		if c.MieruTCPIdleSec > 0 && c.MieruTCPIdleSec < 60 {
			c.MieruTCPIdleSec = 60
		}
	case "mieru_multiplexing", "mieru_handshake_timeout", "mieru_empty_timeout":
		// accepted for heki config compatibility; client-side or handled by the mux defaults
	case "naive_enable_tls":
		c.NaiveDisableTLS = !parseBool(val, true)
	case "tuic_disable_udp":
		c.TUICDisableUDP = parseBool(val, false)
	case "tuic_max_idle_time":
		c.TUICMaxIdleSec = parseSecs(val)
	case "tuic_initial_stream_window", "tuic_max_stream_window":
		c.TUICStreamWindow = parseMB(val)
	case "tuic_initial_conn_window", "tuic_max_conn_window":
		c.TUICConnWindow = parseMB(val)
	case "tuic_auth_timeout":
		c.TUICAuthTimeoutSec = parseSecs(val)
	case "tuic_heartbeat":
		c.TUICHeartbeatSec = parseSecs(val)
	case "tuic_alpn":
		c.TUICALPN = nil
		for _, a := range strings.Split(val, ",") {
			if a = strings.TrimSpace(a); a != "" {
				c.TUICALPN = append(c.TUICALPN, a)
			}
		}
	case "tuic_use_password":
		c.TUICUsePasswd = parseBool(val, false)
	case "pprof_addr":
		c.PprofAddr = strings.TrimSpace(val)
	case "force_proxy_protocol":
		c.ForceProxyProtocol = parseBool(val, false)
		if c.ForceProxyProtocol {
			c.ProxyProtocol = true
		}
	case "forward_extra_port_enable":
		c.ForwardExtraPortRequested = parseBool(val, false)
	case "dns_cache_enable", "tunnel_enable":
		// Accepted for 100% compatibility with soga.conf / Docker env vars
	}
}

// EffectiveNodeIDs returns the deduplicated list of node IDs configured via `node_id=`.
func (c *Config) EffectiveNodeIDs() []int {
	if len(c.NodeIDs) > 0 {
		return c.NodeIDs
	}
	if c.NodeID > 0 {
		return []int{c.NodeID}
	}
	return nil
}

// FormatNodeIDs returns a compact human-readable summary of configured node IDs.
func (c *Config) FormatNodeIDs() string {
	ids := c.EffectiveNodeIDs()
	if len(ids) == 0 {
		return "0"
	}
	if len(ids) <= 3 {
		parts := make([]string, len(ids))
		for i, id := range ids {
			parts[i] = strconv.Itoa(id)
		}
		return strings.Join(parts, ",")
	}
	return fmt.Sprintf("%d,%d,%d(+%d)", ids[0], ids[1], ids[2], len(ids)-3)
}

// CloneForNode returns a shallow copy of Config scoped to a single NodeID, sharing immutable maps/slices.
func (c *Config) CloneForNode(nodeID int) *Config {
	cp := *c
	cp.NodeID = nodeID
	cp.NodeIDs = []int{nodeID}
	return &cp
}

// LoadWithEnv loads `path` (falling back to `/etc/soga/soga.conf` or env-only bootstrap in Docker mode),
// overlays environment variables, and falls back to `/etc/soga/{routes.toml,dns.yml,blockList,whiteList}`
// in Docker mode when `/etc/xoga/` rule files are absent.
func LoadWithEnv(path string) (*Config, error) {
	isDocker := parseBool(os.Getenv("IS_DOCKER"), false)
	cfg, err := Load(path)
	if err != nil && isDocker && errors.Is(err, os.ErrNotExist) && path == DefaultConfigPath {
		if _, serr := os.Stat("/etc/soga/soga.conf"); serr == nil {
			cfg, err = Load("/etc/soga/soga.conf")
		}
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && (os.Getenv("node_id") != "" || os.Getenv("NODE_ID") != "" || os.Getenv("XOGA_NODE_ID") != "" || isDocker) {
			cfg = Default()
			cfg.NodeID = 0
			baseDir := DefaultConfigDir
			if path != "" {
				baseDir = filepath.Dir(path)
			}
			cfg.BlockListPath = filepath.Join(baseDir, "blockList")
			cfg.WhiteListPath = filepath.Join(baseDir, "whiteList")
			cfg.RoutesPath = filepath.Join(baseDir, "routes.toml")
			cfg.DNSConfigPath = filepath.Join(baseDir, "dns.yml")
		} else {
			return nil, err
		}
	}
	cfg.ApplyEnv()

	// Seamless vaxilu/soga Docker bind-mount compatibility (`/etc/soga/routes.toml`, etc.)
	if isDocker {
		cfg.RoutesPath = fallbackSogaRulePath(cfg.RoutesPath, "/etc/soga/routes.toml")
		cfg.DNSConfigPath = fallbackSogaRulePath(cfg.DNSConfigPath, "/etc/soga/dns.yml")
		cfg.BlockListPath = fallbackSogaRulePath(cfg.BlockListPath, "/etc/soga/blockList")
		cfg.WhiteListPath = fallbackSogaRulePath(cfg.WhiteListPath, "/etc/soga/whiteList")
	}
	return cfg, nil
}

func fallbackSogaRulePath(primary, fallback string) string {
	if _, err := os.Stat(primary); err == nil {
		return primary
	}
	if _, err := os.Stat(fallback); err == nil {
		return fallback
	}
	return primary
}

var knownEnvKeys = []string{
	"type", "server_type", "node_id", "soga_key", "api",
	"webapi_url", "webapi_key", "webapi_mukey",
	"cert_file", "key_file", "naive_cert_file", "tuic_cert_file", "hysteria_cert_file", "anytls_cert_file", "naive_key_file", "tuic_key_file", "hysteria_key_file", "anytls_key_file", "cert_mode", "cert_domain", "cert_key_length", "dns_provider", "force_close_ssl",
	"proxy_protocol", "force_proxy_protocol", "udp_proxy_protocol", "trust_forwarded_ip", "ws_check_host", "trusted_proxy_cidrs", "forwarded_ip_header", "trusted_proxy_header", "listen_ip", "listen_port",
	"redis_ip_limit_enable", "redis_enable", "redis_ip_limit_addr", "redis_addr",
	"redis_ip_limit_password", "redis_password", "redis_ip_limit_db", "redis_db",
	"redis_ip_limit_tls", "redis_tls", "redis_ip_limit_expiry", "conn_limit_expiry",
	"dy_limit_enable", "dy_limit_duration", "dy_limit_trigger_time", "dy_limit_trigger_speed",
	"dy_limit_speed", "dy_limit_time", "dy_limit_white_user_id",
	"device_limit_enable", "conn_limit_enable", "ip_limit_enable",
	"user_conn_limit", "user_speed_limit", "user_tcp_limit", "node_speed_limit",
	"check_interval", "submit_interval", "forbidden_bit_torrent", "forbidden_ports", "ban_private_ip",
	"vless", "vless_flow", "v2ray_reduce_memory", "vmess_legacy_users", "vmess_auth_mode", "forward_extra_port_enable",
	"reality", "enable_reality", "reality_dest", "dest", "reality_private_key", "private_key",
	"reality_short_ids", "reality_short_id", "short_id", "short_ids", "reality_server_names", "server_names",
	"hy2_obfs", "obfs", "hy2_obfs_password", "obfs_password", "hy2_up_mbps", "up_mbps", "hy2_down_mbps", "down_mbps",
	"hy2_ignore_client_bandwidth", "ignore_client_bandwidth", "hy2_congestion",
	"anytls_padding_scheme", "padding_scheme",
	"dns_cache_time", "default_dns", "dns_strategy", "dns_config_url",
	"domain_sniff", "force_domain_sniff", "dns_file", "dns_config_file",
	"log_level", "block_list_file", "white_list_file", "routes_file",
	"enable_zero_copy", "mem_limit_mb", "gc_percent", "conn_idle_sec", "udp_idle_sec", "pprof_addr", "tuic_congestion_control", "congestion_control", "tuic_zero_rtt_handshake", "zero_rtt_handshake", "tuic_auth_timeout", "tuic_heartbeat", "tuic_alpn", "tuic_use_password", "tuic_disable_udp", "naive_enable_tls", "ssr_method", "ssr_cipher", "ssr_password", "ssr_mu_password", "ssr_protocol", "ssr_obfs", "ssr_protocol_param", "ssr_obfs_param", "mieru_transport", "mieru_traffic_pattern", "mieru_user_hint_is_mandatory", "mieru_tcp_idle_timeout", "mieru_multiplexing", "mieru_handshake_timeout", "mieru_empty_timeout", "ss_obfs", "ss_plugin", "ss_shadow_tls_version", "shadow_tls_version", "ss_shadow_tls_password", "shadow_tls_password", "ss_shadow_tls_server", "shadow_tls_server", "shadow_tls_handshake", "grpc_service_name", "vmess_grpc_service_name", "vless_grpc_service_name", "trojan_grpc_service_name", "anytls_grpc_service_name", "tuic_max_idle_time", "tuic_initial_stream_window", "tuic_max_stream_window", "tuic_initial_conn_window", "tuic_max_conn_window", "fallback_addr", "fallback_rules",
	"listen", "auto_out_ip", "mptcp", "ws_heartbeat", "ss_decrypt_concurrency",
	"invalid_access_enable", "invalid_access_count", "invalid_access_duration", "invalid_access_forbidden_time",
	"user_ip_limit_cidr_prefix_v4", "user_ip_limit_cidr_prefix_v6", "block_list_url", "white_list_url", "routes_url",
	"rules_update_interval", "submit_traffic_min_traffic", "traffic_state_dir", "tcp_timeout", "udp_timeout",
	"force_vmess_aead", "dns_rules_url", "dns_rules_file", "hy2_masquerade", "hysteria_masquerade", "ech_server_keys",
}

// ApplyEnv overlays soga-compatible environment variables (lowercase `node_id`, uppercase `NODE_ID`, and `XOGA_NODE_ID`).
func (c *Config) ApplyEnv() {
	for _, k := range knownEnvKeys {
		upper := strings.ToUpper(k)
		if v, ok := os.LookupEnv(k); ok && strings.TrimSpace(v) != "" {
			c.ApplyKV(k, strings.TrimSpace(v))
		} else if v, ok := os.LookupEnv(upper); ok && strings.TrimSpace(v) != "" {
			c.ApplyKV(k, strings.TrimSpace(v))
		}
		if v, ok := os.LookupEnv("XOGA_" + upper); ok && strings.TrimSpace(v) != "" {
			c.ApplyKV(k, strings.TrimSpace(v))
		}
	}
}

func parseNodeIDList(raw string) []int {
	var out []int
	seen := make(map[int]struct{})
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if loStr, hiStr, ok := strings.Cut(part, "-"); ok {
			lo, err1 := strconv.Atoi(strings.TrimSpace(loStr))
			hi, err2 := strconv.Atoi(strings.TrimSpace(hiStr))
			if err1 == nil && err2 == nil && lo > 0 && hi >= lo && hi-lo <= 500 {
				for id := lo; id <= hi; id++ {
					if _, dup := seen[id]; !dup {
						seen[id] = struct{}{}
						out = append(out, id)
					}
				}
			}
			continue
		}
		if id, err := strconv.Atoi(part); err == nil && id > 0 {
			if _, dup := seen[id]; !dup {
				seen[id] = struct{}{}
				out = append(out, id)
			}
		}
	}
	return out
}

func (c *Config) Validate() error {
	if len(c.EffectiveNodeIDs()) == 0 {
		return errors.New("node_id must be greater than 0")
	}
	if c.WebAPIURL == "" {
		return errors.New("webapi_url is required")
	}
	if c.WebAPIKey == "" {
		return errors.New("webapi_key is required")
	}
	switch c.NormalizedPanelType() {
	case "uniproxy", "sspanel":
	default:
		return fmt.Errorf("unsupported panel type %q (supported: v2board, newv2board, xboard, sspanel)", c.Type)
	}
	switch c.NormalizedServerType() {
	case "auto", "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "anytls", "tuic", "naive", "mieru", "ssr":
	default:
		return fmt.Errorf("unsupported server_type %q (supported: v2ray, vmess, vless, reality, trojan, ss, shadowsocks, hy2, hysteria2, anytls, tuic, naive, mieru, ssr)", c.ServerType)
	}
	return nil
}

func (c *Config) NormalizedPanelType() string {
	switch strings.ToLower(c.Type) {
	case "v2board", "newv2board", "xboard", "v2board-new", "uniproxy":
		return "uniproxy"
	case "sspanel", "sspanel-uim", "sspanel_uim", "metron":
		return "sspanel"
	default:
		return ""
	}
}

func (c *Config) NormalizedServerType() string {
	switch strings.ToLower(strings.TrimSpace(c.ServerType)) {
	case "", "auto":
		if c.VLESS || c.Reality {
			return "vless"
		}
		return "auto"
	case "v2ray", "vmess":
		if c.VLESS || c.Reality {
			return "vless"
		}
		return "vmess"
	case "vless":
		return "vless"
	case "reality", "vless-reality":
		return "vless"
	case "trojan":
		return "trojan"
	case "ss", "shadowsocks":
		return "shadowsocks"
	case "hy2", "hysteria2", "hysteria":
		return "hysteria2"
	case "anytls":
		return "anytls"
	case "tuic", "tuic5", "tuic-v5":
		return "tuic"
	case "naive", "naiveproxy":
		return "naive"
	case "mieru":
		return "mieru"
	case "ssr", "shadowsocksr":
		return "ssr"
	default:
		return ""
	}
}

func (c *Config) IsRealityConfigured() bool {
	st := strings.ToLower(c.ServerType)
	return c.Reality || st == "reality" || st == "vless-reality"
}

// UpdateFile updates or appends k=v pairs in-place while preserving comments and layout,
// matching `soga config k1=v1 k2=v2` behavior.
func UpdateFile(path string, pairs []string) ([]string, error) {
	var existingLines []string
	if data, err := os.ReadFile(path); err == nil {
		raw := strings.ReplaceAll(string(data), "\r\n", "\n")
		existingLines = strings.Split(raw, "\n")
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	} else {
		existingLines = strings.Split(DefaultTemplate(), "\n")
	}

	var applied []string
	for _, kv := range pairs {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(kv[:eq])
		val := kv[eq+1:]
		if key == "" {
			continue
		}
		replaced := false
		for i, line := range existingLines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
				continue
			}
			leq := strings.IndexByte(trimmed, '=')
			if leq <= 0 {
				continue
			}
			lkey := strings.TrimSpace(trimmed[:leq])
			if strings.EqualFold(lkey, key) {
				existingLines[i] = key + "=" + val
				replaced = true
				break
			}
		}
		if !replaced {
			existingLines = append(existingLines, key+"="+val)
		}
		applied = append(applied, key+"="+val)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	out := strings.Join(existingLines, "\n")
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	if err := os.WriteFile(path, []byte(out), 0640); err != nil {
		return nil, err
	}
	return applied, nil
}

func DefaultTemplate() string {
	return `# ==================== 基础对接配置 (兼容 soga.conf) ====================
type=v2board
# server_type 默认为 auto，自动从面板获取节点协议
server_type=auto
node_id=1
api=webapi

# webapi 对接信息
webapi_url=
webapi_key=

# 手动证书配置
cert_file=
key_file=

# 自动证书配置 (http / self / 空)
cert_mode=
cert_domain=
cert_key_length=ec-256
force_close_ssl=false
# Trojan/VLESS/AnyTLS 认证失败时回落到的网站地址 (如 127.0.0.1:80)，留空则静默拖住连接
fallback_addr=
# 按条件回落 (按顺序匹配，都不匹配时用 fallback_addr)，例: sni:blog.example.com=127.0.0.1:8081;alpn:h2=127.0.0.1:8443;path:/api=127.0.0.1:9000
fallback_rules=

# proxy protocol 与 L7 中转/CDN 透传真实 IP 配置
proxy_protocol=false
udp_proxy_protocol=false
trust_forwarded_ip=false
# ws 传输: 校验 Host 头必须等于面板配置的 host（多个用逗号分隔），不匹配的请求交给回落/返回 404
# 注意: 前置 nginx 反代时需 proxy_set_header Host $host，否则请保持 false
ws_check_host=false

# 源进源出、防爆破、远程规则等（参考 heki，同名键可直接沿用）
auto_out_ip=false
mptcp=false
ws_heartbeat=0
ss_decrypt_concurrency=0
invalid_access_enable=false
invalid_access_count=30
invalid_access_duration=60
invalid_access_forbidden_time=600
user_ip_limit_cidr_prefix_v4=32
user_ip_limit_cidr_prefix_v6=128
block_list_url=
white_list_url=
routes_url=
traffic_state_dir=
hy2_masquerade=
# 指定信任的公网 L7 中转/CDN IP 或 CIDR（逗号分隔，支持 cloudflare 简写）
trusted_proxy_cidrs=
# 转发 IP 头选择策略: auto(默认: CF边缘优先CF-Connecting-IP，其他L7中转优先X-Forwarded-For防伪造) / x-forwarded-for / x-real-ip / cf-connecting-ip
forwarded_ip_header=auto

# 全局限制用户 IP 数配置 (原生轻量 RESP 协议，无需重量级 SDK)
redis_ip_limit_enable=false
redis_ip_limit_addr=
redis_ip_limit_password=
redis_ip_limit_db=0
redis_ip_limit_tls=false
redis_ip_limit_expiry=60

# 动态限速配置
dy_limit_enable=false
dy_limit_trigger_time=60
dy_limit_trigger_speed=100
dy_limit_speed=30
dy_limit_time=600
dy_limit_white_user_id=

# 流控与设备限制开关 (device_limit_enable 默认关闭)
device_limit_enable=false
user_conn_limit=0
user_speed_limit=0
user_tcp_limit=0
node_speed_limit=0

check_interval=60
submit_interval=60
forbidden_bit_torrent=true
default_dns=
dns_strategy=ipv4_first
dns_config_url=
domain_sniff=true
log_level=info

# ==================== CPU & 内存深度优化配置 ====================
enable_zero_copy=true
mem_limit_mb=0
# 留空/注释时自动跟随 v2ray_reduce_memory（true=75，false=100）；如需自定义可取消注释
# gc_percent=100
conn_idle_sec=120
udp_idle_sec=60
`
}

func parseBool(s string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

// DyLimitWindow is a daily local-time window in minutes since midnight; End may be < Start (crosses midnight).
type DyLimitWindow struct {
	Start, End int
}

// parseDyLimitDuration parses soga-style `dy_limit_duration`, e.g. "19:00-24:00,00:00-02:00".
// Invalid parts are ignored.
func parseDyLimitDuration(raw string) []DyLimitWindow {
	var out []DyLimitWindow
	for _, part := range strings.Split(raw, ",") {
		a, b, ok := strings.Cut(strings.TrimSpace(part), "-")
		if !ok {
			continue
		}
		start, ok1 := parseClockMinutes(a)
		end, ok2 := parseClockMinutes(b)
		if !ok1 || !ok2 || start == end {
			continue
		}
		out = append(out, DyLimitWindow{Start: start, End: end})
	}
	return out
}

func parseClockMinutes(s string) (int, bool) {
	h, m, ok := strings.Cut(strings.TrimSpace(s), ":")
	if !ok {
		return 0, false
	}
	hh, err1 := strconv.Atoi(strings.TrimSpace(h))
	mm, err2 := strconv.Atoi(strings.TrimSpace(m))
	if err1 != nil || err2 != nil || hh < 0 || mm < 0 || mm > 59 || hh > 24 || (hh == 24 && mm != 0) {
		return 0, false
	}
	return hh*60 + mm, true
}

// InDyLimitWindow reports whether dynamic speed limiting may trigger at t.
// With no dy_limit_duration configured it is always active.
func (c *Config) InDyLimitWindow(t time.Time) bool {
	if len(c.DyLimitDuration) == 0 {
		return true
	}
	cur := t.Hour()*60 + t.Minute()
	for _, w := range c.DyLimitDuration {
		if w.Start < w.End {
			if cur >= w.Start && cur < w.End {
				return true
			}
		} else if cur >= w.Start || cur < w.End {
			return true
		}
	}
	return false
}

// FallbackRule sends failed-auth connections matching all of its non-empty conditions to Addr.
type FallbackRule struct {
	SNI  string // exact TLS server name (case-insensitive)
	ALPN string // negotiated ALPN protocol, e.g. "h2" or "http/1.1"
	Path string // HTTP request path prefix, e.g. "/api"
	Addr string // host:port
}

// ParseFallbackRules parses `cond[,cond...]=host:port` entries separated by ';', where cond is
// sni:<name>, alpn:<proto> or path:<prefix>. Invalid entries are ignored.
func ParseFallbackRules(raw string) []FallbackRule {
	var out []FallbackRule
	for _, entry := range strings.Split(raw, ";") {
		entry = strings.TrimSpace(entry)
		conds, addr, ok := strings.Cut(entry, "=")
		addr = strings.TrimSpace(addr)
		if !ok || addr == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(addr); err != nil {
			continue
		}
		r := FallbackRule{Addr: addr}
		valid := true
		for _, c := range strings.Split(conds, ",") {
			k, v, ok := strings.Cut(strings.TrimSpace(c), ":")
			v = strings.TrimSpace(v)
			if !ok || v == "" {
				valid = false
				break
			}
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "sni":
				r.SNI = strings.ToLower(v)
			case "alpn":
				r.ALPN = v
			case "path":
				r.Path = v
			default:
				valid = false
			}
		}
		if valid && (r.SNI != "" || r.ALPN != "" || r.Path != "") {
			out = append(out, r)
		}
	}
	return out
}

// parseSecs parses "15", "15s", "2m" or "1m30s" into whole seconds (0 on error).
func parseSecs(v string) int {
	v = strings.TrimSpace(v)
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return n
	}
	if d, err := time.ParseDuration(v); err == nil && d > 0 {
		return int(d / time.Second)
	}
	return 0
}

// parseMB parses a window size: a bare number is MB, or "512KB" / "8MB" / bytes with "B".
func parseMB(v string) uint64 {
	v = strings.ToUpper(strings.TrimSpace(v))
	mult := uint64(1 << 20)
	switch {
	case strings.HasSuffix(v, "MB"):
		v = strings.TrimSuffix(v, "MB")
	case strings.HasSuffix(v, "KB"):
		v, mult = strings.TrimSuffix(v, "KB"), 1<<10
	case strings.HasSuffix(v, "B"):
		v, mult = strings.TrimSuffix(v, "B"), 1
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil || f <= 0 {
		return 0
	}
	return uint64(f * float64(mult))
}
