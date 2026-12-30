# L3/L4 Anti-DDoS & Sovereign Edge Hardening Guide

Our **Go Data Plane (`sovereign-dataplane`)** handles **Layer 7 (HTTP/API) adaptive DDoS & Auto IP-Banning**. To protect against **Layer 3/4 Volumetric DDoS** while keeping **100% On-Premise Data Sovereignty**, combine:

## 1. Upstream L3/L4 Network Scrubbing (Zero Data Decryption)
- Enable your hosting provider or ISP's L3/L4 scrubbing (e.g., **OVH Anti-DDoS**, **Maroc Telecom / Orange Business / Inwi BGP DDoS mitigation**).
- Only encrypted TCP packets pass through the scrubbing edge; **TLS termination, Zero-Trust auth, HSM keys, and Audit Logs remain 100% on your sovereign server**.

## 2. Linux Kernel & `nftables` Edge Hardening (Drop Floods Before User Space)
Apply these kernel protections on the Sovereign Gateway host (`/etc/sysctl.d/99-sovereign-ddos.conf`):

```ini
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 8192
net.ipv4.tcp_synack_retries = 2
net.ipv4.conf.all.rp_filter = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
```

And apply `nftables` rate-limiting for new connections on port `8444` (Go Data Plane):

```nft
table inet sovereign_edge {
  chain input {
    type filter hook input priority 0; policy drop;
    iif "lo" accept
    ct state established,related accept
    tcp dport { 8444, 2222 } ct state new meter flood_limit { ip saddr limit rate over 60/second burst 100 packets } drop
    tcp dport { 8444, 2222 } accept
  }
}
```
