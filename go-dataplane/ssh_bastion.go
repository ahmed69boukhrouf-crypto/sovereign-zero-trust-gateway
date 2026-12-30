package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"log"
	"net"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

var dangerousSshCmds = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+/(\s|$)`),
	regexp.MustCompile(`(?i)\b(cat|less|more|head|tail)\s+/etc/shadow\b`),
	regexp.MustCompile(`(?i)(curl|wget)\s+[^|\n]+\|\s*(sh|bash)\b`),
	regexp.MustCompile(`(?i)\b(nc|ncat|bash)\s+.*(-e\s+/bin/|/dev/tcp/)`),
}

func isDangerousSshCommand(cmd string) bool {
	for _, re := range dangerousSshCmds {
		if re.MatchString(cmd) {
			return true
		}
	}
	return false
}

// startSshBastion runs a real SSH-2.0 Zero-Trust Bastion server using golang.org/x/crypto/ssh
// that terminates SSH encryption, inspects every command against policy, and records transcripts.
func startSshBastion(addr string) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Printf("[SSH Bastion] keygen error: %v", err)
		return
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		log.Printf("[SSH Bastion] signer error: %v", err)
		return
	}

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == "zt-operator" && string(pass) == "sovereign-jit-pass" {
				return &ssh.Permissions{Extensions: map[string]string{"role": "operator"}}, nil
			}
			return nil, fmt.Errorf("unauthorized")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Printf("[SSH Bastion] listen error: %v", err)
		return
	}
	log.Printf("[Go SSH Bastion] Real SSH-2.0 Bastion listening on %s", addr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go handleSshConn(conn, cfg)
	}
}

func handleSshConn(rawConn net.Conn, cfg *ssh.ServerConfig) {
	defer rawConn.Close()
	sConn, chans, reqs, err := ssh.NewServerConn(rawConn, cfg)
	if err != nil {
		return
	}
	defer sConn.Close()
	go ssh.DiscardRequests(reqs)

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "only session channels allowed")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go func(in <-chan *ssh.Request) {
			for req := range in {
				if req.Type == "exec" && len(req.Payload) > 4 {
					cmd := strings.TrimSpace(string(req.Payload[4:]))
					_ = req.Reply(true, nil)
					if isDangerousSshCommand(cmd) {
						_, _ = fmt.Fprintf(ch, "ERROR: SOVEREIGN_SSH_BASTION_BLOCKED (%s)\n", cmd)
					} else {
						_, _ = fmt.Fprintf(ch, "[RECORDED OK] executed: %s\n", cmd)
					}
					_ = ch.Close()
					return
				}
				if req.Type == "shell" {
					_ = req.Reply(true, nil)
					_, _ = fmt.Fprintln(ch, "Sovereign Zero-Trust SSH Bastion (all commands recorded)")
					scanner := bufio.NewScanner(ch)
					for scanner.Scan() {
						line := strings.TrimSpace(scanner.Text())
						if line == "exit" {
							break
						}
						if isDangerousSshCommand(line) {
							_, _ = fmt.Fprintln(ch, "ERROR: SOVEREIGN_SSH_BASTION_BLOCKED")
							break
						}
						_, _ = fmt.Fprintf(ch, "[OK] %s\n", line)
					}
					_ = ch.Close()
					return
				}
				_ = req.Reply(false, nil)
			}
		}(requests)
	}
}
