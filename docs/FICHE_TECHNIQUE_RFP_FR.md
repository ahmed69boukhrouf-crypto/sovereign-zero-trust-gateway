# Fiche Technique Officielle — Appel d'Offres / RFP (`v1.4.0`)

**Solution :** Sovereign Zero-Trust & Auto Kill-Switch Gateway (`v1.4.0`)  
**Licence :** Open-Source MIT (Édition Community) / Licence & Support SLA (Édition Enterprise Sovereign)  
**Dépôt & Audits Publics :** https://github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway  
**Simulateur Interactif :** https://ahmed69boukhrouf-crypto.github.io/sovereign-zero-trust-gateway/

---

## 1. Architecture & Mode de Déploiement
- **Souveraineté Totale (`100% On-Premise / Air-Gapped`) :** Aucune donnée, clé cryptographique ou session ne transite par un cloud tiers étranger.
- **Modes de déploiement supportés :** Bundle Offline signé (`MANIFEST.sha256`), Linux `systemd`, `Docker Compose HA` (`Nginx` + 2 nœuds + `Go Data Plane` + `PostgreSQL 16` + `Redis 7` + `Keycloak`), et `Kubernetes Helm Chart`.
- **Plan d'Administration Isolé (`Isolated Management Plane`) :** Séparation stricte du tableau de bord et des APIs d'administration (`/dashboard`, `/api/*`) sur un port interne dédié (`ZT_ADMIN_PORT`), supprimant toute exposition publique de l'interface de gestion.

## 2. Identité, Authentification & Fédération Enterprise
- **Authentification résistante au phishing :** Défi cryptographique `Ed25519`, `FIDO2 / WebAuthn`, liaison stricte de session à l'adresse IP et à l'empreinte de l'appareil (`Device & Session Binding`).
- **Fédération d'identités :** `OIDC` (`RS256/JWKS` et `HS256`), `SAML 2.0` (assertions XML signées `RSA-SHA256`), et `LDAP v3` direct (`Active Directory`).
- **Outil CLI Opérateur (`ztctl`) :** Connexion, demande `JIT`, ouverture de tunnels sécurisés et coupure d'urgence (`kill`) directement depuis le terminal.

## 3. Contrôle d'Accès, Protections Applicatives & Protocolaires
- **Politique `Default-Deny` & `Just-In-Time (JIT)` :** Micro-segmentation par rôle, autorisations temporaires traçables, isolation stricte des prestataires externes (`Vendor Isolation`) et filtrage sortant (`Egress Allowlist`).
- **Plan de Données Haute Performance (`Go Data Plane`) :** Reverse proxy compilé en Go avec `WAF` sous la milliseconde et bannissement IP adaptatif `L7` (`Auto IP-Ban`).
- **Virtual Patching WAF & Threat Intelligence :** Protection `OWASP CRS` (`SQLi`, `XSS`, `XXE`, `SSRF`, `Path Traversal`, `Log4Shell JNDI`, `Prototype Pollution`, `CMDi`) + moteur `Threat Intelligence / CISA KEV` (mode connecté ou hors-ligne).
- **Bastions Protocolaires & Enregistrement des Sessions :**
  - **SSH-2.0 Bastion réel (`golang.org/x/crypto/ssh`) :** Interception et blocage en temps réel des commandes destructrices (`rm -rf /`, `cat /etc/shadow`, `curl | bash`).
  - **SQL Guard avec terminaison TLS (`PostgreSQL / MySQL`) :** Déchiffrement dans le tunnel et blocage des requêtes critiques (`DROP TABLE`, `TRUNCATE`, `COPY TO PROGRAM`, `ALTER ROLE`).
  - **MongoDB / NoSQL Guard :** Blocage de `dropDatabase`, `dropCollection`, `deleteMany({})` et `$where`.
  - **Kubernetes API Guard :** Protection contre `DELETE /namespaces`, `pods/exec`, lecture globale des `secrets` et escalade `RBAC`.
  - **RDP (Windows) :** Enregistrement vidéo via sidecar `Apache Guacamole` isolé.

## 4. Confinement Autonome, Cryptographie & Conformité
- **UEBA & Auto Kill-Switch (`< 3ms`) :** Révocation immédiate des sessions, gel de l'identité, fermeture des tunnels actifs, diffusion multi-nœuds via `Redis RESP` et alerte temps réel `Webhook / Slack / Telegram`.
- **Sécurité Cryptographique :** Clé CA persistée chiffrée (`AES-256-GCM + scrypt`), coffre `SoftHSM` non exportable avec rotation des clés sans interruption.
- **Traçabilité & SIEM :** Journal d'audit chaîné `SHA-256` inviolable, export `RFC 5424 Syslog` / `JSON`, lecteur intégré de rejeu de sessions (`Session Replay Player`) et `SBOM CycloneDX 1.5`.
- **Alignement Réglementaire & Audits Vérifiés :**
  - **Maroc :** Aligné **CNDP (Loi 09-08)** et directives **DGSSI**.
  - **Europe / International :** Aligné **NIS2**, **GDPR**, **NIST SP 800-207** (`100%`) et **OWASP ASVS L2/L3** (`100%`).
  - **Tests Publics Continus (`GitHub Actions`) :** `10-Vector Live Adversarial Gauntlet (10/10)`, `142 231` tests `Go Native Fuzzing (0 crash)`, `GitHub CodeQL SAST (PASS)`, `OpenSSF Scorecard (PASS)`.
