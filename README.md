# VPN Subscription Aggregator

تجمیع چند Subscription ورودی، تست واقعی کانفیگ‌ها (TCP + Xray-core + Globalping)
و یک Subscription خروجی تمیز و خودکار. گزارش فنی: `../your_files/vpn-aggregator-technical-report.md`

## وضعیت مراحل
- [x] مرحله ۱: اسکلت پروژه، دیتابیس (SQLite)، مدیریت منابع ورودی، Parser
      (VLESS/VMess/Trojan/Shadowsocks)، dedupe با fingerprint، تشخیص
      کانفیگ جدید/حذف‌شده، جلوگیری از پردازش تکراری با ETag/hash، ضد SSRF در fetch
- [x] مرحله ۲: تست TCP + تست واقعی Xray-core (باینری v26.12.31) + فیلترینگ hysteresis + خروجی ساب
- [x] مرحله ۳: داشبورد وب فارسی + احراز هویت + API مدیریت + لینک خروجی ثابت با توکن قابل تعویض + زمان‌بندی خودکار
- [x] مرحله ۴: Globalping — همگام‌سازی Probeهای ایران، تست TCP از TCI، ایرانسل/همراه اول Unavailable، بودجه نرخ
- [x] مرحله ۵: استقرار روی سرور Muse (uvicorn + watchdog هر ۳۰ دقیقه)؛ فایل‌های Docker برای انتقال به VPS آماده‌اند

## اجرا (مرحله ۱)
هسته فعلی فقط با کتابخانه استاندارد Python 3.12 کار می‌کند:

```bash
python3 -m pytest tests/ -q
```

FastAPI/httpx در مرحله ۳ به `requirements.txt` اضافه می‌شوند.
