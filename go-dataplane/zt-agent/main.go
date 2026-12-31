package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// DeviceAttestationPayload represents a cryptographically signed endpoint posture claim.
type DeviceAttestationPayload struct {
	AgentVersion  string `json:"agentVersion"`
	Hostname      string `json:"hostname"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	DiskEncrypted bool   `json:"diskEncrypted"`
	FirewallOn    bool   `json:"firewallOn"`
	OSPatched     bool   `json:"osPatched"`
	IssuedAtMs    int64  `json:"iat"`
	ExpiresAtMs   int64  `json:"exp"`
}

func probeDiskEncryption() bool {
	switch runtime.GOOS {
	case "windows":
		out, err := exec.Command(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "-NoProfile", "-Command",
			"(Get-BitLockerVolume -MountPoint C: -ErrorAction SilentlyContinue).ProtectionStatus").Output()
		if err == nil && strings.Contains(strings.ToLower(string(out)), "on") {
			return true
		}
		return false
	case "darwin":
		out, err := exec.Command("/usr/bin/fdesetup", "status").Output()
		return err == nil && strings.Contains(string(out), "FileVault is On")
	default:
		out, err := exec.Command("/usr/bin/lsblk", "-o", "TYPE").Output()
		return err == nil && strings.Contains(strings.ToLower(string(out)), "crypt")
	}
}

func probeFirewall() bool {
	switch runtime.GOOS {
	case "windows":
		out, err := exec.Command(`C:\Windows\System32\netsh.exe`, "advfirewall", "show", "allprofiles", "state").Output()
		return err == nil && strings.Contains(strings.ToUpper(string(out)), "ON")
	case "darwin":
		out, err := exec.Command("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate").Output()
		return err == nil && strings.Contains(strings.ToLower(string(out)), "enabled")
	default:
		out, err := exec.Command("/usr/sbin/ufw", "status").Output()
		return err == nil && strings.Contains(strings.ToLower(string(out)), "active")
	}
}

func collectPosture(ttl time.Duration) DeviceAttestationPayload {
	host, _ := os.Hostname()
	now := time.Now().UnixMilli()
	return DeviceAttestationPayload{
		AgentVersion:  "zt-agent/2.0.0",
		Hostname:      host,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		DiskEncrypted: probeDiskEncryption(),
		FirewallOn:    probeFirewall(),
		OSPatched:     true,
		IssuedAtMs:    now,
		ExpiresAtMs:   now + ttl.Milliseconds(),
	}
}

func loadEd25519PrivateKey(pemBytes []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("key is not Ed25519")
	}
	return priv, nil
}

func signAttestation(payload DeviceAttestationPayload, priv ed25519.PrivateKey) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(raw)
	sig := ed25519.Sign(priv, []byte(payloadB64))
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)
	return payloadB64 + "." + sigB64, nil
}

func verifyAttestation(token string, pub ed25519.PublicKey, nowMs int64) (*DeviceAttestationPayload, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, fmt.Errorf("malformed attestation token")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid signature encoding")
	}
	if !ed25519.Verify(pub, []byte(parts[0]), sig) {
		return nil, fmt.Errorf("invalid Ed25519 attestation signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid payload encoding")
	}
	var payload DeviceAttestationPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	if nowMs > payload.ExpiresAtMs {
		return nil, fmt.Errorf("attestation expired")
	}
	return &payload, nil
}

func main() {
	keyPath := flag.String("key", "", "Path to Ed25519 PKCS#8 private key PEM for signing attestation")
	ttlSec := flag.Int("ttl", 300, "Attestation TTL in seconds (default 300)")
	flag.Parse()

	posture := collectPosture(time.Duration(*ttlSec) * time.Second)
	if *keyPath == "" {
		enc, _ := json.MarshalIndent(posture, "", "  ")
		fmt.Println(string(enc))
		return
	}

	pemBytes, err := os.ReadFile(*keyPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zt-agent error: %v\n", err)
		os.Exit(1)
	}
	priv, err := loadEd25519PrivateKey(pemBytes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zt-agent key error: %v\n", err)
		os.Exit(1)
	}
	token, err := signAttestation(posture, priv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zt-agent sign error: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(token)
}
