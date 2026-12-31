package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// High-Speed Sovereign Zero-Trust Data Plane in Go (10,000+ req/s target).
// Performs sub-millisecond Virtual Patching WAF, Rate Limiting, optional Ed25519 token check,
// and forwards traffic to hidden internal/legacy services or the Node Control Plane.

type wafRule struct {
	ID       string
	Category string
	Pattern  *regexp.Regexp
}

var wafRules = []wafRule{
	{"WAF-SQLI-01", "SQL_INJECTION", regexp.MustCompile(`(?i)(\b(union\s+select|drop\s+table|or\s+1\s*=\s*1)\b|'--)`)},
	{"WAF-XSS-01", "XSS", regexp.MustCompile(`(?i)(<script\b|javascript:|onerror\s*=|<iframe\b)`)},
	{"WAF-XXE-01", "XXE_INJECTION", regexp.MustCompile(`(?i)(<!DOCTYPE\s+[^>]*\[|<!ENTITY\s+\w+\s+SYSTEM\b)`)},
	{"WAF-TRAVERSAL-01", "PATH_TRAVERSAL", regexp.MustCompile(`(?i)(\.\.[/\\]|%2e%2e%2f|/etc/passwd)`)},
	{"WAF-SSRF-01", "SSRF", regexp.MustCompile(`(?i)(169\.254\.169\.254|metadata\.google\.internal|gopher://)`)},
	{"WAF-JNDI-01", "LOG4SHELL_JNDI", regexp.MustCompile(`(?i)\$\{\s*(jndi|lower|upper)\s*:`)},
	{"WAF-CMDI-01", "COMMAND_INJECTION", regexp.MustCompile(`(?i)(;|\||&&|\$\()\s*(cat|whoami|curl|wget|bash|powershell)`)},
}

const defaultMaxRateLimiterEntries = 5000

type rateLimiter struct {
	mu         sync.Mutex
	buckets    map[string][]int64
	strikes    map[string]int
	banned     map[string]int64
	limit      int
	window     int64
	banMs      int64
	maxEntries int
}

func newRateLimiter(limit int, windowMs int64) *rateLimiter {
	return &rateLimiter{
		buckets:    make(map[string][]int64),
		strikes:    make(map[string]int),
		banned:     make(map[string]int64),
		limit:      limit,
		window:     windowMs,
		banMs:      5 * 60 * 1000, // 5-minute adaptive L7 auto-ban
		maxEntries: defaultMaxRateLimiterEntries,
	}
}

func (rl *rateLimiter) evictLocked(now int64) {
	cutoff := now - rl.window
	if len(rl.banned) > rl.maxEntries {
		for k, exp := range rl.banned {
			if now > exp {
				delete(rl.banned, k)
				delete(rl.strikes, k)
			}
		}
		for k := range rl.banned {
			if len(rl.banned) <= rl.maxEntries {
				break
			}
			delete(rl.banned, k)
			delete(rl.strikes, k)
		}
	}
	if len(rl.buckets) > rl.maxEntries {
		for k, list := range rl.buckets {
			if len(list) == 0 || list[len(list)-1] <= cutoff {
				delete(rl.buckets, k)
			}
		}
		for k := range rl.buckets {
			if len(rl.buckets) <= rl.maxEntries {
				break
			}
			delete(rl.buckets, k)
		}
	}
	if len(rl.strikes) > rl.maxEntries {
		for k := range rl.strikes {
			if _, isBanned := rl.banned[k]; !isBanned {
				if list, ok := rl.buckets[k]; !ok || len(list) == 0 || list[len(list)-1] <= cutoff {
					delete(rl.strikes, k)
				}
			}
		}
		for k := range rl.strikes {
			if len(rl.strikes) <= rl.maxEntries {
				break
			}
			delete(rl.strikes, k)
		}
	}
}

func (rl *rateLimiter) isBanned(key string) bool {
	now := time.Now().UnixMilli()
	rl.mu.Lock()
	defer rl.mu.Unlock()
	exp, ok := rl.banned[key]
	if !ok {
		return false
	}
	if now > exp {
		delete(rl.banned, key)
		delete(rl.strikes, key)
		return false
	}
	return true
}

func (rl *rateLimiter) recordStrike(key string, threshold int) bool {
	now := time.Now().UnixMilli()
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.strikes[key]++
	banned := false
	if rl.strikes[key] >= threshold {
		rl.banned[key] = now + rl.banMs
		banned = true
	}
	if len(rl.strikes) > rl.maxEntries || len(rl.banned) > rl.maxEntries {
		rl.evictLocked(now)
	}
	return banned
}

func (rl *rateLimiter) allow(key string) bool {
	now := time.Now().UnixMilli()
	cutoff := now - rl.window
	rl.mu.Lock()
	defer rl.mu.Unlock()
	list := rl.buckets[key]
	kept := list[:0]
	for _, ts := range list {
		if ts > cutoff {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	rl.buckets[key] = kept
	allowed := len(kept) <= rl.limit
	if len(rl.buckets) > rl.maxEntries {
		rl.evictLocked(now)
	}
	return allowed
}

var sqlCommentRe = regexp.MustCompile(`/\*[\s\S]*?\*/`)

func hexVal(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func tolerantPercentDecode(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := hexVal(s[i+1])
			lo, ok2 := hexVal(s[i+2])
			if ok1 && ok2 {
				b.WriteByte((hi << 4) | lo)
				i += 2
				continue
			}
		} else if s[i] == '+' {
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func deepNormalize(s string) (collapsed string, spaced string) {
	out := s
	for i := 0; i < 3; i++ {
		dec := tolerantPercentDecode(out)
		if dec == out {
			break
		}
		out = dec
	}
	out = strings.ReplaceAll(out, "\x00", "")
	collapsed = sqlCommentRe.ReplaceAllString(out, "")
	spaced = sqlCommentRe.ReplaceAllString(out, " ")
	return collapsed, spaced
}

func inspectWAF(rawURL, ua string) *wafRule {
	urlCollapsed, urlSpaced := deepNormalize(rawURL)
	uaCollapsed, uaSpaced := deepNormalize(ua)
	candidates := [6]string{rawURL, urlCollapsed, urlSpaced, ua, uaCollapsed, uaSpaced}
	for i := range wafRules {
		r := &wafRules[i]
		for _, c := range candidates {
			if c != "" && r.Pattern.MatchString(c) {
				return r
			}
		}
	}
	return nil
}

func extractClientKey(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil && host != "" {
		return host
	}
	return remoteAddr
}

func verifyEd25519Token(token string, pubKey ed25519.PublicKey) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	return ed25519.Verify(pubKey, []byte(parts[0]), sig)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("X-Sovereign-DataPlane", "go-high-speed")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	listenAddr := envOr("ZT_GO_ADDR", "127.0.0.1:8444")
	upstreamStr := envOr("ZT_UPSTREAM", "http://127.0.0.1:8443")
	sshAddr := envOr("ZT_SSH_BASTION_ADDR", "")

	targetURL, err := url.Parse(upstreamStr)
	if err != nil {
		log.Fatalf("invalid ZT_UPSTREAM: %v", err)
	}

	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	proxy.Transport = &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       60 * time.Second,
	}

	rl := newRateLimiter(5000, 10000)
	var totalReqs atomic.Uint64
	var blockedReqs atomic.Uint64

	if sshAddr != "" {
		go startSshBastion(sshAddr)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/dataplane/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"engine":      "sovereign-go-dataplane",
			"totalReqs":   totalReqs.Load(),
			"blockedReqs": blockedReqs.Load(),
		})
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		totalReqs.Add(1)
		clientKey := extractClientKey(r.RemoteAddr)
		if rl.isBanned(clientKey) {
			blockedReqs.Add(1)
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "L7_AUTO_IP_BANNED"})
			return
		}
		if !rl.allow(clientKey) {
			blockedReqs.Add(1)
			banned := rl.recordStrike(clientKey, 3)
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "RATE_LIMIT_EXCEEDED", "autoBanned": banned})
			return
		}
		if hit := inspectWAF(r.URL.RequestURI(), r.UserAgent()); hit != nil {
			blockedReqs.Add(1)
			banned := rl.recordStrike(clientKey, 2)
			writeJSON(w, http.StatusForbidden, map[string]any{
				"ok":         false,
				"error":      "VIRTUAL_PATCH_BLOCKED",
				"ruleId":     hit.ID,
				"category":   hit.Category,
				"autoBanned": banned,
			})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		r.Header.Set("X-Sovereign-DataPlane", "go-v1")
		proxy.ServeHTTP(w, r)
	})

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	fmt.Printf("[Go Data Plane] Listening on http://%s -> upstream %s\n", listenAddr, upstreamStr)
	log.Fatal(srv.ListenAndServe())
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
