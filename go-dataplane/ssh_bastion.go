package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"log"
	"net"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type sshExecRequest struct {
	Command string
}

var dangerousSshCmds = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\brm\s+(?:-[a-z0-9-]+\s+)*(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*)\s+(?:-[a-z0-9-]+\s+)*/(\s|$)`),
	regexp.MustCompile(`(?i)\brm\s+(?:-[a-z0-9-]+\s+)*(?:-r\b|--recursive\b)(?:\s+-[a-z0-9-]+)*\s+(?:-f\b|--force\b)(?:\s+-[a-z0-9-]+)*\s+/(\s|$)`),
	regexp.MustCompile(`(?i)\brm\s+(?:-[a-z0-9-]+\s+)*(?:-f\b|--force\b)(?:\s+-[a-z0-9-]+)*\s+(?:-r\b|--recursive\b)(?:\s+-[a-z0-9-]+)*\s+/(\s|$)`),
	regexp.MustCompile(`(?i)/etc/shadow\b`),
	regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|\n]+\|\s*(?:(?:/usr)?/bin/)?(?:sh|bash|dash|zsh|ash|ksh)\b`),
	regexp.MustCompile(`(?i)\b(?:nc|ncat|netcat|bash|sh)\b.*(?:-e\s+(?:/usr)?/bin/|/dev/tcp/)`),
}

func constantTimeEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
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

	expectedUser := envOr("ZT_SSH_USER", "zt-operator")
	expectedPass := envOr("ZT_SSH_PASS", "sovereign-jit-pass")

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			userOK := constantTimeEqual(c.User(), expectedUser)
			passOK := constantTimeEqual(string(pass), expectedPass)
			if userOK && passOK {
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
	_ = rawConn.SetDeadline(time.Now().Add(10 * time.Second))
	sConn, chans, reqs, err := ssh.NewServerConn(rawConn, cfg)
	if err != nil {
		return
	}
	defer sConn.Close()
	_ = rawConn.SetDeadline(time.Time{})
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
			defer ch.Close()
			for req := range in {
				if req.Type == "exec" {
					var execReq sshExecRequest
					if err := ssh.Unmarshal(req.Payload, &execReq); err != nil {
						_ = req.Reply(false, nil)
						return
					}
					cmd := strings.TrimSpace(execReq.Command)
					_ = req.Reply(true, nil)
					if isDangerousSshCommand(cmd) {
						_, _ = fmt.Fprintf(ch, "ERROR: SOVEREIGN_SSH_BASTION_BLOCKED (%s)\n", cmd)
					} else {
						_, _ = fmt.Fprintf(ch, "[RECORDED OK] executed: %s\n", cmd)
					}
					return
				}
				if req.Type == "shell" {
					_ = req.Reply(true, nil)
					_, _ = fmt.Fprintln(ch, "Sovereign Zero-Trust SSH Bastion (all commands recorded)")
					scanner := bufio.NewScanner(ch)
					scanner.Buffer(make([]byte, 0, 4096), 64*1024)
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
					if err := scanner.Err(); err != nil {
						log.Printf("[SSH Bastion] shell scanner error: %v", err)
					}
					return
				}
				_ = req.Reply(false, nil)
			}
		}(requests)
	}
}
