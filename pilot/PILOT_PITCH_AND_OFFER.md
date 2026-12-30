# حقيبة التواصل الميداني وعرض التجربة المجانية (`Zero-Risk 14-Day Pilot`)

---

## 1. رسالة قصيرة لـ `LinkedIn` / البريد الإلكتروني (بالفرنسية — مثالية للشركات في المغرب وفرنسا)

**الموضوع:** `Pilot gratuit (14 jours) — Passerelle Zero-Trust 100% On-Premise pour sécuriser vos accès prestataires & systèmes legacy`

Bonjour [Prénom],

Avec la hausse récente des cyberattaques ciblant les accès prestataires, les APIs et les systèmes legacy, j'ai développé **Sovereign Zero-Trust Gateway** — une passerelle de sécurité **100% On-Premise / Air-Gapped** (Go Data Plane + Control Plane) qui réunit :
- Accès temporaire **Just-In-Time (JIT)** & isolation des prestataires externes
- **Virtual Patching WAF** + **SQL/SSH Bastion Guard** (bloque `DROP TABLE`, `cat /etc/shadow`, SQLi/SSRF)
- **Auto Kill-Switch** en millisecondes + enregistrement/replay des sessions & audit SHA-256 exportable vers votre SIEM

Le projet est open-source, audité (NIST SP 800-207 / OWASP ASVS / GitHub CodeQL / OpenSSF Scorecard) :
https://github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway

Je propose à [Nom de l'entreprise] un **Pilot gratuit de 14 jours sans risque** (installé en 10 min devant votre environnement de Staging ou vos accès prestataires uniquement — zéro impact sur la production). En échange, je demande simplement votre retour technique.

Seriez-vous disponible 10 minutes cette semaine pour une démo rapide ?

Cordialement,  
[Votre Nom]

---

## 2. رسالة قصيرة بالعربية (للمدراء التقنيين في المغرب والعالم العربي)

**الموضوع:** عرض تجربة مجانية (14 يوماً) — بوابة حماية `Zero-Trust` محلية 100% للأنظمة القديمة والمقاولين

السلام عليكم أستاذ [الاسم]،

طوّرتُ مشروع **Sovereign Zero-Trust Gateway**، وهو درع حماية سيادي يعمل **100% محلياً داخل خوادم المؤسسة (`On-Premise / Air-Gapped`)** لحماية الأنظمة القديمة (`Legacy`) والـ `APIs` وعزل المقاولين الخارجيين مع:
- صلاحيات دخول مؤقتة (`Just-In-Time`) وربط مع `Active Directory / OIDC / SAML`
- ترقيع افتراضي (`WAF`) + حارس أوامر `SSH` و `SQL` + احتواء تلقائي فوري (`Auto Kill-Switch`)
- تسجيل وإعادة عرض الجلسات (`Session Replay`) وتصدير سجلات `SIEM`

المشروع مفتوح المصدر ومتاح مع فحوصات أمان حية (`CodeQL`, `OpenSSF Scorecard`, `NIST 800-207`) هنا:
https://github.com/ahmed69boukhrouf-crypto/sovereign-zero-trust-gateway

أعرض على [اسم الشركة] **تجربة ميدانية مجانية لمدة 14 يوماً بدون أي مخاطرة** (يتم التركيب خلال 10 دقائق أمام بيئة الاختبار `Staging` أو بوابة المقاولين فقط). لا أطلب أي مقابل مالي، فقط ملاحظاتكم التقنية وشهادة تجربة في حال النجاح.

هل يناسبكم اجتماع قصير من 10 دقائق هذا الأسبوع لعرض تجريبي حي؟

تحياتي،  
[اسمك]

---

## 3. ورقة اتفاق التجربة الميدانية (`1-Page Zero-Risk Pilot Scope`)

- **المدة:** 14 يوماً تقويمياً.
- **النطاق الآمن:** خدمة اختبار واحدة (`Staging App` أو نفق `SSH/SQL` للمقاولين) — لا مساس بالنظام الإنتاجي الحرج خلال الأسبوع الأول.
- **معايير النجاح المتفق عليها (`Success KPIs`):**
  1. `Zero Downtime` وزمن تأخير أقل من `25ms`.
  2. حجب 100% من محاولات الاستغلال (`SQLi/SSRF/Traversal`) والأوامر المحظورة (`DROP TABLE` / `cat /etc/shadow`).
  3. سلامة سلسلة التدقيق (`SHA-256 Chain Valid = true`) وتسليم التقرير التنفيذي النهائي (`npm run pilot:report`).
- **التكلفة:** `0 MAD` (مجانية بالكامل مقابل تقييم تقني مكتوب بعد انتهاء التجربة).
