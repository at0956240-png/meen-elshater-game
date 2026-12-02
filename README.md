# مين الشاطر؟

لعبة أونلاين لاكتشاف الاختلافات بين صورتين.

## المشروع

- اسم اللعبة: مين الشاطر؟
- الواجهة: عربية RTL.
- الأجهزة: الموبايل والكمبيوتر.
- نظام الحسابات: اسم مستخدم وكلمة مرور.
- قاعدة البيانات: Cloudflare D1.
- تشغيل الخادم: Cloudflare Workers.

## Backend

- Worker entry point: `src/index.js`
- Configuration: `wrangler.jsonc`
- Static assets: `public/`
- D1 binding: `DB`
- Database: `meen-elshater-db`

## Deployment

يتم نشر المشروع باستخدام:

```bash
npx wrangler deploy
