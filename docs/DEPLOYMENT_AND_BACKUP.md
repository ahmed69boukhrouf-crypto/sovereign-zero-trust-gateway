# دليل التثبيت السيادي المعزول والنسخ الاحتياطي (`Air-Gapped Deployment & Backup`)

## 1. المتطلبات
- `Node.js 20+` فقط (المشروع مبني بـ **Zero Dependencies** ولا يحتاج `npm install` أو أي اتصال بالإنترنت).
- نظام تشغيل `Linux` (يفضّل للإنتاج مع `systemd`) أو `Windows Server`.

## 2. التثبيت في شبكة معزولة (`Air-Gapped`)
1. أنشئ الحزمة السيادية على جهاز التطوير:
   ```bash
   npm run package:offline
   ```
2. انقل المجلد `dist/sovereign-zt-offline-bundle` عبر وسيط آمن إلى الخادم المعزول (مثلاً `/opt/sovereign-zt`).
3. تحقق من سلامة الملفات قبل التشغيل عبر `MANIFEST.sha256`:
   - على Linux:
     ```bash
     sha256sum -c MANIFEST.sha256
     ```
   - على Windows PowerShell:
     ```powershell
     Get-Content MANIFEST.sha256 | ForEach-Object {
       $parts = $_ -split '\s+'; $actual = (Get-FileHash $parts[1] -Algorithm SHA256).Hash.ToLower()
       if ($actual -ne $parts[0]) { throw "Integrity mismatch: $($parts[1])" }
     }
     "All files verified OK"
     ```
4. اضبط المتغيرات البيئية قبل التشغيل:
   - `ZT_ADMIN_KEY`: مفتاح إداري قوي وطويل (استبدل القيمة الافتراضية فوراً).
   - `ZT_HOST`: عنوان الاستماع (مثلاً `0.0.0.0` أو واجهة الشبكة الداخلية).
   - `ZT_PORT`: المنفذ (الافتراضي `8443`).
   - `ZT_AUDIT_LOG`: مسار سجل التدقيق المقاوم للتلاعب (مثلاً `/var/log/sovereign-zt/audit.jsonl`).
5. شغّل الخدمة:
   - **Windows:** `.\start-sovereign.ps1`
   - **Linux (`systemd`):** انسخ `sovereign-zt.service` إلى `/etc/systemd/system/` ثم نفّذ `systemctl enable --now sovereign-zt`.

## 3. عزل الأنظمة القديمة (`Legacy Hardening`)
- اربط كل خدمة قديمة (`Legacy`) بـ `127.0.0.1` أو شبكة `VLAN` داخلية لا يصلها إلا خادم البوابة (`Sovereign Zero-Trust Gateway`).
- فعّل جدار حماية النظام (`iptables` / `nftables` / `Windows Firewall`) لمنع أي اتصال خارجي مباشر بالخادم الخلفي.

## 4. خطة النسخ الاحتياطي والاستعادة (`Immutable Backup & Recovery`)
1. **ما يُنسخ احتياطياً يومياً:**
   - ملف الإعدادات `src/config.js` (خريطة الخدمات وقائمة `Egress Allowlist`).
   - سجل التدقيق المتسلسل (`data/audit.jsonl` أو `/var/log/sovereign-zt/audit.jsonl`).
2. **حفظ معزول غير قابل للتعديل (`Immutable / Offline`):**
   - انسخ ملفات النسخ الاحتياطي إلى وحدة تخزين منفصلة للقراءة فقط (`WORM` أو قرص معزول `Offline`) مع توقيع `SHA-256`.
3. **التحقق عند الاستعادة:**
   - بعد استعادة ملفات المشروع، شغّل `npm test` و `npm run security:redteam` للتأكد من سلامة البوابة وسلسلة التدقيق قبل إعادة توجيه حركة المرور.
