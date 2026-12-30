package transport

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/xtls/reality"
)

// RealityOptions configures a server-side REALITY TLS 1.3 camouflage listener.
type RealityOptions struct {
	Dest        string
	PrivateKey  string
	ShortIDs    []string
	ServerNames []string
	FallbackSNI string
}

func normalizeRealityDest(raw string) string {
	var parts []string
	for _, part := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			parts = append(parts, trimmed)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	first := parts[0]
	if h, p, err := net.SplitHostPort(first); err == nil && h != "" && p != "" {
		return net.JoinHostPort(h, p)
	}
	portStr := "443"
	if len(parts) > 1 {
		if _, p, err := net.SplitHostPort(parts[len(parts)-1]); err == nil && p != "" {
			if n, nerr := strconv.Atoi(p); nerr == nil && n > 0 && n <= 65535 {
				portStr = p
			}
		}
	}
	return net.JoinHostPort(strings.Trim(first, "[]"), portStr)
}

func cleanRealitySNI(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil && h != "" {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(s, "[]")
}

// BuildRealityListener wraps `inner` with official `github.com/xtls/reality.NewListener`,
// providing genuine TLS 1.3 certificate-less handshake & active-probing forward camouflage.
func BuildRealityListener(inner net.Listener, opts RealityOptions) (net.Listener, error) {
	privBytes, err := decodeRealityPrivateKey(opts.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("invalid REALITY X25519 private_key: %w", err)
	}
	privKey, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return nil, fmt.Errorf("construct X25519 private key: %w", err)
	}

	var sniList []string
	for _, rawSN := range opts.ServerNames {
		for _, s := range strings.Split(rawSN, ",") {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				sniList = append(sniList, trimmed)
			}
		}
	}
	if len(sniList) == 0 && opts.FallbackSNI != "" {
		for _, s := range strings.Split(opts.FallbackSNI, ",") {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				sniList = append(sniList, trimmed)
			}
		}
	}
	dest := normalizeRealityDest(opts.Dest)
	if dest == "" {
		if len(sniList) > 0 {
			dest = normalizeRealityDest(sniList[0])
		}
		if dest == "" {
			dest = "www.apple.com:443"
		}
	}

	serverNames := make(map[string]bool, max(len(sniList), 1))
	for _, s := range sniList {
		if sni := cleanRealitySNI(s); sni != "" {
			serverNames[sni] = true
		}
	}
	if len(serverNames) == 0 {
		host, _, err := net.SplitHostPort(dest)
		if err != nil || host == "" {
			host = "www.apple.com"
		}
		serverNames[host] = true
	}

	shortIDs := make(map[[8]byte]bool, max(len(opts.ShortIDs), 1))
	if len(opts.ShortIDs) == 0 {
		shortIDs[[8]byte{}] = true
	} else {
		for _, rawSID := range opts.ShortIDs {
			sid, err := parseShortIDHex(rawSID)
			if err != nil {
				return nil, err
			}
			shortIDs[sid] = true
		}
	}

	dialer := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	rcfg := &reality.Config{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
		Type:        "tcp",
		Dest:        dest,
		Xver:        0,
		ServerNames: serverNames,
		PrivateKey:  privKey,
		ShortIds:    shortIDs,
		MaxTimeDiff: 2 * time.Minute,
		// Like Xray: REALITY must not issue TLS session tickets. With tickets enabled the
		// forged handshake sends a NewSessionTicket that uTLS clients using Chrome/Safari/
		// randomized fingerprints reject ("tls: unexpected message"), breaking every connection.
		SessionTicketsDisabled: true,
	}

	return reality.NewListener(inner, rcfg), nil
}

func decodeRealityPrivateKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty private key")
	}
	trimmed := strings.TrimRight(s, "=")
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.StdEncoding,
	} {
		target := trimmed
		if enc == base64.URLEncoding || enc == base64.StdEncoding {
			target = s
		}
		if b, err := enc.DecodeString(target); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, fmt.Errorf("expected 32-byte X25519 key (base64url/base64/hex)")
}

func parseShortIDHex(s string) ([8]byte, error) {
	var out [8]byte
	s = strings.TrimSpace(strings.TrimPrefix(s, "0x"))
	if s == "" {
		return out, nil
	}
	if len(s) > 16 {
		return out, fmt.Errorf("short_id %q exceeds 16 hex chars", s)
	}
	if len(s)%2 == 1 {
		return out, fmt.Errorf("short_id %q must have an even number of hex characters", s)
	}
	decoded, err := hex.DecodeString(s)
	if err != nil {
		return out, fmt.Errorf("invalid hex short_id %q: %w", s, err)
	}
	copy(out[:], decoded)
	return out, nil
}
