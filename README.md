# sub-collector1 — جمع‌آوری همهٔ پروتکل‌ها

این پروژه از چند اشتراک (subscription) کانفیگ جمع می‌کند؛ **همهٔ پروتکل‌ها**،
نه فقط VLESS:

`VLESS` · `VMess` · `Trojan` · `Shadowsocks (ss)` · `SSR` · `Hysteria2 (hy2)` ·
`Hysteria` · `TUIC` · `WireGuard` · `SOCKS` · `AnyTLS` · `ShadowTLS` ·
`Naive` · پروکسی `HTTP/HTTPS`

اشتراک‌های متنی و Base64 (استاندارد و URL-safe، حتی Base64 تو در تو)
پشتیبانی می‌شوند. لینک‌ها اعتبارسنجی می‌شوند، تکراری‌ها حتی با نام متفاوت
حذف می‌شوند، خروجی یکی‌درمیان از پروتکل‌ها چیده می‌شود و هر کانفیگ نام
یکدست `JAVID-001-VLESS` (با حفظ نام اصلی) می‌گیرد.

## خروجی‌ها

| فایل | کاربرد |
|---|---|
| `javidsub` | فهرست کامل همهٔ پروتکل‌ها، متن ساده، هر لینک یک خط. برای v2rayNG، Streisand، Hiddify، sing-box و مشابه |
| `final_sub.txt` | اشتراک استاندارد **Base64** همهٔ پروتکل‌ها؛ برای v2rayNG و MahsaNG و مشابه (به‌عنوان Subscription اضافه کنید) |
| `json_configs/final_xray.json` | پیکربندی کامل **Xray** (JSON) با انتخاب خودکار کم‌تأخیرترین گره؛ برای Custom Config |
| `json_configs/configs_N.json` | همان فهرست کامل در بسته‌های ۱۰۰۰تایی |
| `json_configs/all_configs_b64.txt` | نسخهٔ Base64 فهرست کامل، برای برنامه‌هایی که اشتراک Base64 می‌خواهند |
| `json_configs/stats.json` | آمار تعداد هر پروتکل و زمان تولید |

### final_sub.txt و final_xray.json

`final_sub.txt` با همان نام قبلی، اشتراک Base64 استاندارد است؛ چون
v2rayNG و MahsaNG اشتراک را همین‌طور می‌خوانند و JSON کامل Xray را
به‌عنوان ساب وصل نمی‌کنند. نسخهٔ JSON برای استفاده به‌عنوان Custom
Config در `json_configs/final_xray.json` است و این‌طور تقویت شده:

- outbound همهٔ پروتکل‌های سازگار با Xray داخلش است: VLESS, VMess, Trojan,
  Shadowsocks, SOCKS, HTTP, WireGuard و Hysteria2 (با transportهای
  TCP/WS/gRPC/XHTTP/HTTPUpgrade/mKCP و امنیت TLS/Reality).
- پروتکل‌هایی که Xray ندارد (TUIC, SSR, AnyTLS, Naive و Hysteria2 دارای
  obfs یا port-hopping) در `javidsub` می‌مانند تا در برنامه‌های
  sing-box/Hiddify استفاده شوند؛ از خروجی حذف نمی‌شوند.
- انتخاب خودکار با `observatory` + balancer از نوع `leastPing`:
  گره‌ها دوره‌ای تست می‌شوند و ترافیک روی کم‌تأخیرترین گره سالم می‌رود؛
  اگر هیچ تستی هنوز جواب نداده باشد، اولین گره مسیر جایگزین است.
- حداکثر ۳۰۰ گره در `final_xray.json` می‌آید (با متغیر `MAX_FINAL_NODES`
  قابل تغییر) تا تست دوره‌ای سبک بماند؛ چون چیدمان یکی‌درمیان است، ترکیب
  پروتکلی متعادل می‌ماند. فهرست کامل همیشه در `javidsub` است.
- شبکهٔ خصوصی مستقیم می‌رود (عمداً دستهٔ geo کشور خاصی نیست تا نبودنش در فایل geo برنامه کل کانفیگ را خراب نکند)،
  DNS از مسیر پروکسی است تا نشت DNS نداشته باشیم، و هر دو ورودی SOCKS
  (10808) و HTTP (10809) فعال‌اند.

## تنظیم سکرت `SUB_URLS`

در GitHub به **Settings → Secrets and variables → Actions** بروید و سکرتی با
نام دقیق `SUB_URLS` بسازید؛ در هر خط یک آدرس اشتراک HTTP/HTTPS. خط‌های
خالی و خط‌هایی که با `#` شروع شوند نادیده گرفته می‌شوند. آدرس منبع‌ها در
لاگ چاپ نمی‌شود.

> **توجه امنیتی:** فایل‌های خروجی حاوی خود کانفیگ‌ها و شناسه‌های سرورها
> هستند و در مخزن commit می‌شوند. اگر مخزن عمومی باشد، همه می‌توانند
> آن‌ها را ببینند.

## اجرا

- خودکار: ورک‌فلو هر ۴ ساعت اجرا می‌شود و خروجی‌ها را commit می‌کند.
- دستی: **Actions → Auto Update Subscription Configs → Run workflow**
- محلی:

```bash
SUB_URLS="$(cat /path/to/SUB_URLS)" python collector.py
```

منبع‌ها موازی و با تلاش مجدد (۳ بار) دریافت می‌شوند. اگر یک منبع شکست
بخورد ولی بقیه سالم باشند، اجرا ادامه پیدا می‌کند؛ اگر هیچ کانفیگی پیدا
نشود، برنامه با خطا تمام می‌شود و **فایل‌های قبلی دست‌نخورده می‌مانند**
(نوشتن خروجی‌ها اتمیک است).

## تست

```bash
python -m unittest discover -s tests -v
```

تست‌ها آفلاین‌اند و همهٔ پروتکل‌ها، استخراج از Base64، حذف تکراری و ساخت
`final_sub.txt` و `final_xray.json` را پوشش می‌دهند. فقط Python 3.10+ لازم است و وابستگی
دیگری نصب نمی‌شود.
