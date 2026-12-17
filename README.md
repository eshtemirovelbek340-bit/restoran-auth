# Restoran buyurtma tizimi — autentifikatsiya va avtorizatsiya

"Foydalanishlarni boshqarish" fani, individual loyiha, **20-variant**.

| | |
|---|---|
| Tizim | Restoran buyurtma tizimi |
| Rollar | Mijoz, ofitsiant, oshpaz, menejer (+ tizim administratori) |
| ABAC qoidasi | Ofitsiant faqat o'z stollari buyurtmalarini o'zgartiradi |
| O'ziga xos vazifa | Chegirma berish faqat menejer PIN kodi bilan tasdiqlanadi |
| Texnologiya | Python 3.12+, Flask, SQLite, argon2-cffi, PyJWT, pyotp |

Tayyor auth-servislar (Firebase, Auth0, Clerk) ishlatilmagan: barcha mexanizmlar loyiha kodida.

## Ishga tushirish (Windows)

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env        # keyin .env ni to'ldiring (SECRET_KEY majburiy)
python -c "import secrets; print(secrets.token_hex(32))"   # SECRET_KEY uchun
flask --app app seed          # baza + demo foydalanuvchilar
flask --app app run --port 5000
```

Brauzerda: http://localhost:5000

Demo akkauntlar (`flask seed`): `admin@`, `menejer@`, `ofitsiant1@`, `ofitsiant2@`, `oshpaz@`, `mijoz1@`, `mijoz2@restoran.local`.
Parol `.env` dagi `DEMO_PASSWORD`, menejer PIN kodi esa `DEMO_MANAGER_PIN`. Ular bo'sh qolsa, `seed` ularni generatsiya qilib, bir marta ko'rsatadi.

Stollar: 1–3 → ofitsiant1, 4–6 → ofitsiant2, 7 → biriktirilmagan.

### Google orqali kirish

1. Google Cloud Console → APIs & Services → Credentials → **Create OAuth client ID** (Web application).
2. Authorized redirect URI: `http://localhost:5000/auth/google/callback`
3. Client ID va Client secret qiymatlarini `.env` ga yozing (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`).

### Parolni tiklash xatlari

`SMTP_*` sozlanmagan bo'lsa, xatlar `instance/mail_outbox.log` fayliga yoziladi (dev rejim).

Xat yuborish yo'li: `BREVO_API_KEY` bo'lsa Brevo HTTPS API, aks holda `SMTP_*`, ikkalasi ham bo'lmasa fayl. Render bepul tarifi SMTP portlarini (25/465/587) bloklaydi, shuning uchun saytda Brevo ishlatiladi: brevo.com da bepul akkaunt oching, **Senders** bo'limida `MAIL_FROM` manzilini tasdiqlang, **SMTP & API → API Keys** dan kalit yarating va uni Render'da `BREVO_API_KEY` ga kiriting.

## Bepul serverga joylash (Render.com)

1. https://render.com da GitHub akkaunti orqali ro'yxatdan o'ting (karta talab qilinmaydi).
2. **New → Blueprint** ni bosing, shu repozitoriyni tanlang. Render `render.yaml` ni o'qiydi.
3. So'ralgan maxfiy qiymatlarni kiriting:
   - `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`
   - `GOOGLE_REDIRECT_URI` = `https://<servis-nomi>.onrender.com/auth/google/callback`
   - `DEMO_PASSWORD`, `DEMO_MANAGER_PIN`
   `SECRET_KEY` ni Render o'zi generatsiya qiladi.
4. Google Cloud Console → Clients → OAuth client → **Authorized redirect URIs** ga shu
   `https://<servis-nomi>.onrender.com/auth/google/callback` manzilini qo'shing.

Bepul tarif cheklovlari: 15 daqiqa harakatsizlikdan keyin server uxlaydi (birinchi ochilish ~1 daqiqa);
disk vaqtinchalik, shuning uchun har ishga tushishda `flask seed` demo ma'lumotlarni qayta yaratadi.

## Testlar (T1–T12)

```powershell
python -m pytest -v
```

`tests/test_security.py` ichida T1–T12 xavfsizlik ssenariylari, shuningdek A2, A3, A4, A7, A9, A10, B1, B3, B4, C2, C3 va C5 uchun qo'shimcha testlar bor.

## Loyiha tuzilmasi

```
restoran/
  __init__.py      ilova fabrikasi, so'rov hayot sikli, xavfsizlik sarlavhalari
  schema.sql       ma'lumotlar bazasi sxemasi
  db.py            ruxsatlar matritsasi (ROLE_PERMISSIONS), seed
  security.py      Argon2id, parol siyosati, CSRF, audit, brute-force, safe_next
  sessions.py      server tomonidagi sessiyalar (B1–B4)
  authz.py         RBAC dekoratorlari, deny-by-default, ABAC qoidalari
  google_oauth.py  OAuth 2.0 + PKCE, id_token tekshiruvi
  totp.py          TOTP 2FA va zaxira kodlar
  auth.py          kirish/ro'yxat/2FA/Google/parol tiklash marshrutlari
  orders.py        menyu, stollar, buyurtmalar, PIN bilan chegirma
  admin.py         admin paneli: rollar, bloklash, sessiyalar, audit
tests/             pytest testlari
docs/HISOBOT.md    hisobot qoralamasi
```

## Maxfiy ma'lumotlar (D2)

`.env`, `instance/` (baza, pochta logi) `.gitignore` da. `client_secret`, parollar va tokenlar repozitoriyga tushmaydi.
