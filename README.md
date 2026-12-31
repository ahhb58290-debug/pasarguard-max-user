# pasarguard-max-user

سرویس سبک و مستقل (بدون دستکاری در کد یا ایمیج رسمی پاسارگاد) برای اعمال محدودیت **حداکثر IP همزمان** کاربران روی **PasarGuard Official** — با قابلیت اختیاری همگام‌سازی خودکار محدودیت `max_connections` از پنل فورک‌شده (**Dorna Panel**).

A lightweight standalone daemon (zero pip dependencies, pure Python 3.9+ stdlib) that enforces concurrent client IP limits on official **PasarGuard** panels via their REST API, leaving upstream containers completely untouched so official updates keep working seamlessly.

## ویژگی‌ها / Features

- **بدون دستکاری پنل اصلی:** فقط از API رسمی پاسارگاد (`/api/node/online_stats/{id}/ip` و `PUT /api/user/{username}`) استفاده می‌کند.
- **فیلد اختصاصی کنار `HWID Limit` داخل فرم کاربران پاسارگاد اصلی (`v1.1.0`):** با دستور `pg-max-user patch-ui` فیلد **«حداکثر اتصال همزمان (IP)»** دقیقاً زیر `HWID Limit` اضافه می‌شود (خالی یا `0` = نامحدود و بدون محدودیت). مقدار به‌صورت تگ مخفی `[max_ip:N]` در `note` ذخیره می‌شود تا دیتابیس و بک‌اند رسمی پاسارگاد ۱۰۰٪ دست‌نخورده بماند و بعد از آپدیت رسمی پاسارگاد هم خودکار دوباره اعمال شود.
- **مصرف منابع ناچیز:** فقط کاربران آنلاین اخیر را با همزمانی محدود (`max_concurrency=4`) چک می‌کند. محدودیت سخت‌افزاری سرویس: `Nice=10`، `CPUQuota=15%`، `MemoryMax=128M`.
- **بدون وابستگی خارجی:** فقط با کتابخانه استاندارد Python 3.9+ اجرا می‌شود (بدون `pip` / `venv`).
- **امن در برابر خطا و ری‌استارت:** وضعیت کاربران در cooldown داخل SQLite (WAL) ذخیره می‌شود و موقع آزادسازی، ابتدا وضعیت فعلی کاربر چک می‌شود تا کاربران `expired` یا `limited` هرگز دوباره فعال نشوند.
- **همگام‌سازی اختیاری با Dorna Panel:** می‌توان محدودیت `max_connections` کاربران لینک‌شده را خودکار از پنل فورک‌شده خواند و حتی در صورت تمایل IPهای VPN درنا را با Xray اصلی جمع زد.
- **آپدیت بدون از دست رفتن تنظیمات:** اسکریپت آپدیت، فایل `config.json` و دیتابیس قوانین را دست‌نخورده نگه می‌دارد.

## نصب سریع / One-Line Install

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/ahhb58290-debug/pasarguard-max-user/main/install.sh)
```

## آپدیت سریع / One-Line Update

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/ahhb58290-debug/pasarguard-max-user/main/update.sh)
```

یا از طریق دستور داخلی:

```bash
pg-max-user update
```

## حذف / Uninstall

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/ahhb58290-debug/pasarguard-max-user/main/uninstall.sh)
```

## دستورات مدیریت / CLI

اجرای بدون آرگومان منوی تعاملی را باز می‌کند:

```bash
pg-max-user
```

دستورات مستقیم:

```bash
pg-max-user status                    # وضعیت سرویس و آخرین چرخه
pg-max-user check <username>          # بررسی IPهای آنلاین و سقف مجاز کاربر
pg-max-user set-limit <user> <n>      # تنظیم محدودیت اختصاصی (0=نامحدود، clear=حذف)
pg-max-user set-default <n>           # تنظیم محدودیت پیش‌فرض سراسری (0=نامحدود)
pg-max-user exempt <user>             # معاف کردن کاربر
pg-max-user exempt <user> --remove    # لغو معافیت
pg-max-user ignore-ip <ip-or-cidr>    # نادیده گرفتن IP سرور تانل/رله
pg-max-user dry-run on                # حالت آزمایشی (فقط لاگ بدون قطع)
pg-max-user rules                     # مشاهده قوانین فعلی
pg-max-user logs --limit 50           # مشاهده لاگ تخلف‌ها
pg-max-user test-auth                 # تست اتصال به پنل اصلی و درنا
pg-max-user patch-ui                  # افزودن فیلد حداکثر اتصال همزمان زیر HWID Limit
pg-max-user unpatch-ui                # حذف فیلد و بازگردانی کامل داشبورد اصلی
```

## ترتیب اولویت محدودیت‌ها / Limit Precedence

1. معافیت کاربر (`exempt` در دیتابیس یا `exempt_users` در کانفیگ) ← نامحدود (`0`)
2. محدودیت اختصاصی در دیتابیس (`pg-max-user set-limit`)
3. محدودیت ثبت‌شده در فیلد فرم یوزرها / `note` (`[max_ip:N]`، `max_ip=N`، `max=N`؛ `0` = نامحدود)
4. محدودیت اختصاصی در `config.json` (`enforcement.user_limits`)
5. محدودیت `max_connections` سینک‌شده از **Dorna Panel** (در صورت فعال بودن `dorna_sync`)
6. بالاترین محدودیت مثبت بین گروه‌های کاربر (`enforcement.group_limits`)
7. محدودیت پیش‌فرض سراسری (`enforcement.default_max_ips`)

## نکته مهم درباره تانل ایران / Tunnel Note

- Xray تعداد **IP یکتا** را می‌بیند، نه تعداد دستگاه (دو گوشی روی یک Wi-Fi یک IP محسوب می‌شوند).
- اگر ترافیک از سرور ایران با NAT ساده (بدون Proxy Protocol) به نود خارج برود، نود خارج فقط IP سرور ایران را می‌بیند. می‌توانید IP سرور رله را با `pg-max-user ignore-ip <RELAY_IP>` نادیده بگیرید.
- فایل‌های سرویس و کانفیگ:
  - کد برنامه: `/opt/pasarguard-max-user`
  - تنظیمات (`chmod 600`): `/etc/pasarguard-max-user/config.json`
  - دیتابیس وضعیت: `/var/lib/pasarguard-max-user/state.db`
  - سرویس systemd: `pasarguard-max-user.service`
