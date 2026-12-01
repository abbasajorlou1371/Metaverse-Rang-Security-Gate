# Security Policy | سیاست امنیتی

## English
`Metaverse-Rang-Security-Gate` is the central open-source DevSecOps gate for the `iranpsc` organization.

- **Blocking Policy:** `CRITICAL`, `HIGH`, and `MEDIUM` findings block merges to `main`. Only `LOW` findings are permitted to merge with a warning.
- **False Positives:** Do not bypass branch protection. Open an issue using the **False Positive / Scanner Rule Fix** template in this repository.
- **Vulnerability Disclosure:** For vulnerabilities affecting the security gate itself or sensitive infrastructure secrets, please open a Security Advisory via GitHub Security tab or notify `@hosseinqadiri`.

---

## فارسی
مخزن `Metaverse-Rang-Security-Gate` دروازه امنیتی مرکزی و متن‌باز سازمان `iranpsc` است.

- **سیاست قفل شدن ادغام:** یافته‌های سطوح `CRITICAL`، `HIGH` و `MEDIUM` مانع Merge روی `main` می‌شوند و تنها سطح `LOW` با ثبت هشدار مجاز به ادغام است.
- **مدیریت خطای کاذب (False Positive):** هیچ مسیر دور زدن دستی (Bypass) وجود ندارد. در صورت خطای کاذب، از طریق تمپلیت استاندارد `False Positive` در همین مخزن ایشو ثبت کنید تا قانون مرکزی اصلاح شود.
- **گزارش آسیب‌پذیری‌های حساس:** برای گزارش نقص‌های امنیتی در خود دروازه امنیتی یا موارد حساس زیرساختی، از بخش GitHub Security Advisory استفاده کرده یا به `@hosseinqadiri` اطلاع دهید.
