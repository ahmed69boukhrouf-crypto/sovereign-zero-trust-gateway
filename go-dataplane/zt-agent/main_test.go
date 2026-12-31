package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func TestDeviceAttestationSignAndVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	now := time.Now().UnixMilli()
	payload := DeviceAttestationPayload{
		AgentVersion:  "zt-agent/2.0.0",
		Hostname:      "corp-laptop-01",
		OS:            "linux",
		Arch:          "amd64",
		DiskEncrypted: true,
		FirewallOn:    true,
		OSPatched:     true,
		IssuedAtMs:    now,
		ExpiresAtMs:   now + 300_000,
	}

	tok, err := signAttestation(payload, priv)
	if err != nil {
		t.Fatalf("signAttestation failed: %v", err)
	}
	verified, err := verifyAttestation(tok, pub, now+1000)
	if err != nil {
		t.Fatalf("expected valid attestation, got error: %v", err)
	}
	if !verified.DiskEncrypted || verified.Hostname != "corp-laptop-01" {
		t.Fatalf("unexpected verified payload: %+v", verified)
	}

	// Expired attestation must fail
	if _, err := verifyAttestation(tok, pub, now+400_000); err == nil {
		t.Fatalf("expected expired attestation to fail")
	}

	// Tampered attestation must fail
	if _, err := verifyAttestation(tok+"A", pub, now+1000); err == nil {
		t.Fatalf("expected tampered attestation to fail")
	}
}
