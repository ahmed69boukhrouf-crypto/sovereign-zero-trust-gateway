# حقيبة النمو التجاري، الشراكات، والمناقصات (`GTM & RFP Execution Kit`)

---

## 1. عرض الشراكة لشركات الدمج والأمن السيبراني (`Channel Partner / Reseller Pitch`)

**الموضوع:** `Partenariat Revendeur / Intégrateur — Passerelle Zero-Trust Souveraine 100% On-Premise (Marge 25–30%)`

Bonjour,

Suite à notre présentation de **Sovereign Zero-Trust & Auto Kill-Switch Gateway (v1.3.0)**, nous ouvrons un **Programme Partenaires Intégrateurs** au Maroc et en Europe francophone.

**Pourquoi l'intégrer dans votre catalogue client ?**
- Répond immédiatement aux exigences de **souveraineté des données (`100% Air-Gapped`)** des administrations, banques et PME qui refusent le cloud étranger.
- Remplace 3 à 4 outils coûteux (`ZTNA + PAM/SSH Bastion + WAF + SQL/K8s Guard`) avec un déploiement en moins de 15 minutes (`Docker HA` / `Kubernetes Helm` / `Linux Systemd`).
- **Modèle Partenaire :** `25% à 30%` de marge sur les licences Enterprise / Support + accompagnement technique complet sur vos réponses aux **Appels d'Offres (`RFP`)**.

Démo interactive : https://ahmed69boukhrouf-crypto.github.io/sovereign-zero-trust-gateway/  
Release v1.3.0 : https://github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway/releases/tag/v1.3.0

Disponible pour un appel de 15 minutes cette semaine.

Cordialement,  
Ahmed Boukhrouf (`ahmed69boukhrouf@gmail.com`)

---

## 2. رسالة التقديم لحاضنات الأعمال والجمعيات (`AUSIM / Technopark / UM6P StartGate / 212 Founders`)

**الموضوع:** `Candidature / Présentation — Sovereign Zero-Trust Gateway (Cybersécurité Souveraine Made in Morocco)`

Bonjour l'équipe [AUSIM / Technopark / UM6P StartGate / 212 Founders],

Je développe **Sovereign Zero-Trust & Auto Kill-Switch Gateway (v1.3.0)**, une plateforme de cybersécurité **100% souveraine et On-Premise** conçue pour protéger les infrastructures critiques, systèmes legacy, bases de données et accès prestataires contre les cyberattaques modernes.

Le produit est déjà en ligne, audité automatiquement (**NIST SP 800-207 / OWASP ASVS 100%**, **142 231 tests Go Fuzzing**, **GitHub CodeQL & OpenSSF Scorecard PASS**) avec un simulateur interactif public :
- Simulateur Live : https://ahmed69boukhrouf-crypto.github.io/sovereign-zero-trust-gateway/
- GitHub & Release v1.3.0 : https://github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway

Je souhaite présenter le projet à votre réseau de DSI/RSSI ou intégrer votre programme d'accompagnement pour accélérer nos premiers pilotes industriels au Maroc.

Merci pour votre retour,  
Ahmed Boukhrouf

---

## 3. ورقة المواصفات التقنية الجاهزة لطلبات العروض (`Fiche Technique — Appel d'Offres / marchespublics.gov.ma`)

- **Nom de la solution :** Sovereign Zero-Trust & Auto Kill-Switch Gateway (`v1.3.0`)
- **Mode de déploiement :** `100% On-Premise` / `Air-Gapped` (`Linux Systemd`, `Docker Compose HA`, `Kubernetes Helm Chart`), zéro dépendance cloud externe.
- **Authentification & Fédération :** `FIDO2 / WebAuthn`, `Ed25519` challenge-response, `OIDC (RS256/JWKS)`, `SAML 2.0`, `LDAP v3 (Active Directory)`.
- **Contrôle d'accès :** `Default-Deny`, `Micro-segmentation`, `Just-In-Time (JIT)` temporaire, isolation prestataires (`Vendor Isolation`), filtrage `Egress`.
- **Protection applicative & protocolaire :**
  - `Go High-Speed Reverse Proxy` + `L7 Adaptive Auto IP-Ban`
  - `OWASP Virtual Patching WAF` (`SQLi`, `XSS`, `XXE`, `SSRF`, `Path Traversal`, `Log4Shell JNDI`, `CMDi`)
  - `Threat Intelligence & CISA KEV Feed` (Online & Offline)
  - `Real SSH-2.0 Bastion` (`golang.org/x/crypto/ssh`) + `TLS-Terminated SQL Guard` + `Kubernetes API Guard` + `RDP Video Recording` (`Guacamole` sidecar)
- **Réponse autonome & Audit :** `UEBA` comportemental, `Auto Kill-Switch` (`< 1ms`), `SoftHSM` avec rotation de clés sans coupure, journal d'audit chaîné `SHA-256` inviolable, export `SIEM (RFC 5424 Syslog / JSON)`, et `CycloneDX 1.5 SBOM`.
- **Conformité & Souveraineté réglementaire :** `NIST SP 800-207` & `OWASP ASVS L2/L3` (`100%`), aligné **`CNDP (Loi 09-08)`** (résidence locale stricte des données), directives **`DGSSI`** (isolation du plan d'administration, PAM/Bastion, traçabilité inviolable) et **`NIS2 / GDPR`** (isolation prestataires, confinement autonome `< 3ms`).
