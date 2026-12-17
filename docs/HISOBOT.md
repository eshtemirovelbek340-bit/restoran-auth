# Hisobot: Restoran buyurtma tizimida autentifikatsiya va avtorizatsiya

**Fan:** Foydalanishlarni boshqarish  **Variant:** 20  **Talaba:** Eshtemirov Elbek Akbar o'g'li  **Guruh:** AMIT-KUN-AX-UZ-2402

---

## 1. Variant tavsifi

**Tizim:** restoran zalidagi buyurtmalarni boshqaradigan veb-ilova. Mijoz stolga buyurtma beradi, ofitsiant o'z stollariga xizmat ko'rsatadi, oshpaz buyurtmani tayyorlaydi, menejer esa menyu, stollar va chegirmalarni boshqaradi.

### Subyektlar (rollar)

| Rol | Tavsif |
|---|---|
| mijoz | Menyuni ko'radi, o'z nomidan buyurtma beradi, faqat o'z buyurtmalarini ko'radi va "yangi" holatdagisini bekor qiladi |
| ofitsiant | Faqat o'ziga biriktirilgan stollar buyurtmalarini ochadi, o'zgartiradi, xizmat ko'rsatadi va to'lovni qabul qiladi |
| oshpaz | Oshxona navbatini ko'radi va holatni o'zgartiradi: yangi → tayyorlanmoqda → tayyor |
| menejer | Menyu va stollarni boshqaradi, barcha buyurtmalarni ko'radi, chegirmani PIN kodi bilan tasdiqlaydi |
| admin | Tizim administratori: rol berish/olish, bloklash, sessiyalar, audit. Restoran biznes-amallariga ruxsati yo'q (vazifalar ajratilgan) |
| mehmon (anonim) | Faqat menyuni ko'radi |

### Obyektlar (resurslar)

`menu_items` (menyu), `restaurant_tables` (stol; `waiter_id` atributi bor), `orders` (buyurtma; `status`, `customer_id`, `discount_*`), `order_items`, `users`, `sessions`, `audit_log`.

## 2. Ruxsatlar matritsasi (C1)

Manba: `restoran/db.py` → `ROLE_PERMISSIONS`. Matritsa bazadagi `role_permissions` jadvalida saqlanadi; jonli ko'rinishi `/admin/matrix` sahifasida.

| Resurs : amal | mijoz | ofitsiant | oshpaz | menejer | admin |
|---|:-:|:-:|:-:|:-:|:-:|
| menu : read | ✔ | ✔ | ✔ | ✔ | |
| menu : create/update (manage) | | | | ✔ | |
| table : read (o'ziga biriktirilgan) | | ✔ | | | |
| table : read (barchasi) | | | | ✔ | |
| table : assign | | | | ✔ | |
| order : create (o'z nomidan) | ✔ | | | | |
| order : create (stol uchun) | | ✔ (ABAC) | | ✔ | |
| order : read (o'ziniki) | ✔ | | | | |
| order : read (o'z stollari) | | ✔ (ABAC) | | | |
| order : read (oshxona navbati) | | | ✔ | | |
| order : read (barchasi) | | | | ✔ | |
| order : update (o'z stollari) | | ✔ (ABAC) | | | |
| order : update (barchasi) | | | | ✔ | |
| order : cancel (o'ziniki, "yangi") | ✔ | | | | |
| order : kitchen_status | | | ✔ | | |
| order : serve / pay | | ✔ (ABAC) | | ✔ | |
| discount : request | | ✔ (ABAC) | | ✔ | |
| discount : approve (PIN egasi) | | | | ✔ | |
| user : read / block | | | | | ✔ |
| role : assign | | | | | ✔ |
| session : manage | | | | | ✔ |
| audit : read | | | | ✔ | ✔ |

## 3. ABAC qoidasi (C4) — formal yozuv

```
ruxsat(u, update, o) =
      ( 'order:update_all' ∈ ruxsatlar(u)            -- menejer
        ∧ o.status ∉ {paid, cancelled} )
   ∨  ( 'order:update_table' ∈ ruxsatlar(u)
        ∧ stol(o).waiter_id = u.id                   -- egalik atributi
        ∧ o.status ∈ {new, preparing} )              -- holat atributi
```

Kod: `restoran/authz.py` → `can_modify_order()`. Bu funksiya har bir o'zgartiruvchi endpointda (`/orders/<id>/items`, `/cancel`) server tomonida chaqiriladi.

Shu qoidadan kelib chiqadigan qo'shimcha qoidalar:
- Ofitsiant faqat o'z stoliga buyurtma ochadi (`can_use_table`).
- Xizmat ko'rsatish, to'lov va chegirmani faqat shu stol ofitsianti yoki menejer bajaradi (`can_act_on_table_order`).

### O'ziga xos vazifa: menejer PIN kodi bilan chegirma

```
chegirma_qo'llanadi(so'rovchi s, buyurtma o, menejer m, pin p, foiz f) =
      'discount:request' ∈ ruxsatlar(s)
    ∧ (stol(o).waiter_id = s.id  ∨  'order:update_all' ∈ ruxsatlar(s))
    ∧ o.status ∉ {paid, cancelled}
    ∧ 'menejer' ∈ rollar(m) ∧ m.is_active ∧ m.pin_hash ≠ NULL
    ∧ m.id ≠ s.id                                  -- SoD: o'z so'rovini o'zi tasdiqlay olmaydi
    ∧ ¬ pin_bloklangan(m)                          -- 5 ta xatodan keyin 15 daqiqa
    ∧ Argon2id.verify(m.pin_hash, p)
    ∧ 1 ≤ f ≤ 50
```

Kod: `restoran/orders.py` → `apply_discount()`. PIN Argon2id bilan xeshlanadi. Har bir urinish auditga yoziladi: kim so'radi, kim tasdiqladi, foiz. Chegirma maydonini boshqa endpoint orqali o'rnatib bo'lmaydi.

## 4. Autentifikatsiya oqimlari

### 4.1 Parol bilan kirish (+2FA)

```mermaid
sequenceDiagram
  participant B as Brauzer
  participant S as Server
  B->>S: POST /login (email, parol, csrf_token)
  S->>S: CSRF tekshiruvi, IP va akkaunt bloki (A8)
  S->>S: Argon2id.verify (foydalanuvchi bo'lmasa ham soxta verify)
  alt xato
    S->>S: failed_logins++, 5 dan keyin 15 daqiqa blok, audit
    S-->>B: 401 "Email yoki parol noto'g'ri"
  else to'g'ri, 2FA yoqilgan
    S->>S: sessiya ID yangilanadi, pending_2fa saqlanadi
    S-->>B: 302 /login/2fa
    B->>S: POST TOTP kodi yoki zaxira kod
  end
  S->>S: rotate_session(user) — yangi ID (B2), audit "login"
  S-->>B: Set-Cookie sid (HttpOnly, Secure, SameSite=Lax)
```

### 4.2 Google OAuth 2.0 + PKCE

```mermaid
sequenceDiagram
  participant B as Brauzer
  participant S as Ilova serveri
  participant G as Google
  B->>S: GET /auth/google
  S->>S: state, nonce, code_verifier yaratiladi (sessiyada)
  S-->>B: 302 accounts.google.com (state, nonce, code_challenge=S256)
  B->>G: login + rozilik
  G-->>B: 302 /auth/google/callback?code&state
  B->>S: callback
  S->>S: 5-qadam: state == sessiyadagi state (hmac.compare_digest), bir martalik
  S->>G: 6-qadam: code + code_verifier + client_secret
  G-->>S: id_token + access_token
  S->>S: 8-qadam: JWKS imzosi (RS256), iss, aud, exp, nonce, email_verified, azp
  S->>S: sub bo'yicha foydalanuvchi / email mos kelsa parol bilan tasdiqlab bog'lash (A7)
  S-->>B: yangi sessiya ID
```

### 4.3 Parolni tiklash (A10)

1. `POST /forgot`: javob har doim bir xil ("Agar email ro'yxatdan o'tgan bo'lsa…"), shuning uchun email mavjudligi oshkor bo'lmaydi.
2. Server `secrets.token_urlsafe(32)` tokenini yaratadi. Bazaga faqat uning SHA-256 xeshi yoziladi, muddati 15 daqiqa. Foydalanuvchining eski tokenlari bekor qilinadi.
3. `POST /reset/<token>`: token tekshiriladi (bor, ishlatilmagan, muddati o'tmagan), so'ng parol siyosati qo'llanadi. Keyin token "used" deb belgilanadi va foydalanuvchining **barcha sessiyalari yopiladi**.

## 5. Ma'lumotlar bazasi sxemasi (ER)

```mermaid
erDiagram
  direction LR
  users {
    int id PK
    text email UK
    text password_hash "Argon2id"
    text google_sub UK
    text totp_secret
    text manager_pin_hash "Argon2id"
    int failed_logins
    text locked_until
    int is_active
  }
  roles {
    int id PK
    text name UK
  }
  permissions {
    int id PK
    text name UK "order:update_table"
  }
  user_roles {
    int user_id FK
    int role_id FK
  }
  role_permissions {
    int role_id FK
    int permission_id FK
  }
  sessions {
    text id_hash PK "SHA-256(cookie)"
    int user_id FK
    text created_at
    text last_seen
  }
  audit_log {
    int id PK
    text ts
    int user_id
    text action
    text result
  }
  restaurant_tables {
    int id PK
    int number UK
    int waiter_id FK "ABAC atributi"
  }
  orders {
    int id PK
    int table_id FK
    int customer_id FK
    text status
    int discount_percent
    int discount_approved_by FK
  }
  order_items {
    int order_id FK
    int menu_item_id FK
    int qty
  }
  menu_items {
    int id PK
    text name
    int price
  }
  users ||--o{ user_roles : ""
  roles ||--o{ user_roles : ""
  roles ||--o{ role_permissions : ""
  permissions ||--o{ role_permissions : ""
  users ||--o{ sessions : ""
  users ||--o{ restaurant_tables : "ofitsiant"
  restaurant_tables ||--o{ orders : ""
  users ||--o{ orders : "mijoz / tasdiqlovchi"
  orders ||--|{ order_items : ""
  menu_items ||--o{ order_items : ""
```

To'liq sxema: `restoran/schema.sql`.

## 6. Asosiy kod fragmentlari

| Mavzu | Fayl → funksiya |
|---|---|
| Parol xeshlash (Argon2id, t=3, m=64 MiB, p=2) | `security.py` → `hash_password`, `verify_password` |
| Parol siyosati | `security.py` → `password_policy_errors` |
| PKCE, state, nonce | `google_oauth.py` → `new_pkce_pair`, `build_auth_request`, `state_matches` |
| id_token tekshiruvi | `google_oauth.py` → `verify_id_token` |
| Sessiya, fixation'dan himoya | `sessions.py` → `rotate_session`, `save_session` |
| Avtorizatsiya middleware'i (deny by default) | `authz.py` → `enforce_access` + dekoratorlar |
| Obyekt darajasidagi tekshiruv (IDOR) | `authz.py` → `can_view_order`; `orders.py` → `visible_orders_query` |
| ABAC qoidasi | `authz.py` → `can_modify_order` |
| Menejer PIN bilan chegirma | `orders.py` → `apply_discount` |
| Audit | `security.py` → `audit` |

## 7. Xavfsizlik testlari (T1–T12)

Avtomatik testlar `tests/test_security.py` faylida, ishga tushirish: `python -m pytest -v`. **Natija: 53 ta testning hammasi o'tdi.** Jadvaldan keyin testlar natijasi va saytdan olingan dalil skrinshotlari keltirilgan.

| № | Ssenariy | Qanday tekshirildi | Kutilgan | Haqiqiy natija | Test |
|---|---|---|---|---|---|
| T1 | IDOR | mijoz1 mijoz2 ning `/orders/<id>` sahifasini ochadi | 403/404 | 403, `access_denied` yozildi | `test_T1_*` |
| T2 | Vertikal huquq oshirish | ofitsiant `/admin/*` sahifalariga GET va rol berish uchun POST yuboradi | 403 + audit | 403, auditda bor | `test_T2_*` |
| T3 | Gorizontal huquq oshirish | ofitsiant1 ofitsiant2 ning 4-stol buyurtmasini o'zgartiradi | 403 | 403, ma'lumot o'zgarmadi | `test_T3_*` |
| T4 | Mass assignment | profil so'roviga `role=admin`, `email`, `is_active` qo'shiladi | e'tiborsiz | rollar o'zgarmadi | `test_T4_*` |
| T5 | Brute-force | 10 ta noto'g'ri parol | blok | 5 tadan keyin 429, to'g'ri parol ham rad etiladi | `test_T5_*` |
| T6 | Session fixation | login'dan oldingi va keyingi cookie solishtiriladi | ID o'zgaradi | o'zgardi, eski ID serverdan o'chirildi | `test_T6_*` |
| T7 | Logout'dan keyingi sessiya | logout'dan keyin eski cookie bilan so'rov | 401 / login | 302 → /login | `test_T7_*` |
| T8 | OAuth state | callback'ga state'siz va boshqa state bilan so'rov | rad | rad etildi, token endpointga murojaat qilinmadi | `test_T8_*` |
| T9 | Soxta id_token | boshqa kalit, o'zgartirilgan payload, aud, iss, exp, nonce, email_verified, alg=none | rad | 8 ta holatning hammasi rad etildi | `test_T9_*` |
| T10 | Open redirect | `next=https://evil.com`, `//evil.com`, `/\evil.com` | faqat ichki manzil | /dashboard ga yo'naltirildi | `test_T10_*` |
| T11 | CSRF | rol o'zgartirish formasi tokensiz yoki soxta token bilan yuboriladi | rad | 400, rol o'zgarmadi | `test_T11_*` |
| T12 | Variant qoidasini chetlab o'tish | PIN'siz, xato PIN, menejer bo'lmagan tasdiqlovchi, 90% chegirma, `discount_percent` mass assignment, boshqa stol, menejer o'zini o'zi tasdiqlashi, PIN brute-force | qoida buzilmaydi | barcha urinishlar rad etildi | `test_T12_*` |

![Avtomatik testlar natijasi: 53 ta testning hammasi o'tdi](img/screens/t_pytest.jpg)

![T1–T3: begona buyurtma (IDOR), admin paneli (vertikal) va boshqa ofitsiant stoli (gorizontal) — server 403 qaytaradi](img/screens/t1_t3_denied.jpg)

![T1–T3 urinishlari audit jurnalida «access_denied» sifatida yozilgan](img/screens/t_audit_denied.jpg)

![T5: 5 ta noto'g'ri paroldan keyin akkaunt 15 daqiqaga bloklandi](img/screens/t5_bruteforce.jpg)

![T12: noto'g'ri menejer PIN kodi bilan chegirma qo'llanmadi](img/screens/t12_wrong_pin.jpg)

![Variant vazifasi: to'g'ri PIN bilan menejer tasdiqlagan 10% chegirma](img/screens/ui_discount_ok.jpg)

![B1, B2, D2: ishlab turgan saytning (Render) xavfsizlik sarlavhalari va cookie bayroqlari](img/screens/t_headers.jpg)

## 8. Topilgan kamchiliklar va tuzatishlar (oldin → keyin)

| Kamchilik | Oldin | Keyin |
|---|---|---|
| Admin sahifasida shablondagi `roles` o'zgaruvchisi global `roles` bilan to'qnashdi | admin sahifasi 500 xato qaytardi | nomi `all_roles` ga o'zgartirildi |
| Flask'ning standart sessiyasi imzolangan cookie'da saqlanadi va serverda bekor qilib bo'lmaydi | logout'dan keyin cookie nusxasi ishlashi mumkin edi | server tomonidagi sessiyalar va o'z flash mexanizmi qo'llandi (T7) |
| Menejer PIN kodi 6 raqamli, ya'ni brute-force'ga moyil | cheklanmagan urinish | 5 ta xatodan keyin 15 daqiqa blok + audit |
| Menejer o'zi so'ragan chegirmani o'zi tasdiqlashi mumkin edi | SoD yo'q | `m.id ≠ s.id` tekshiruvi qo'shildi |
| Kirgan foydalanuvchi parolini o'zgartira olmasdi (faqat email orqali tiklash bor edi) | profilda parolni o'zgartirish yo'q | joriy parol (+2FA) bilan o'zgartirish, boshqa sessiyalar yopiladi; Google akkauntga faqat yaqinda (10 daqiqa) kirgandan keyin parol o'rnatish |
| SMTP xatosi parol tiklash sahifasida 500 berardi, sekin SMTP esa javob vaqtini uzaytirardi — ikkalasi ham email ro'yxatdan o'tganini oshkor qilardi | xato ushlanmasdi, xat so'rov ichida yuborilardi | xat fon oqimida yuboriladi, xato ushlanib auditga `mail_send / failure` bo'lib yoziladi; javob har doim bir xil |
| Zaxira kodlarni qayta yaratish va 2FA'ni o'chirishda noto'g'ri TOTP kodlari hisoblanmasdi — o'g'irlangan sessiya bilan kodni cheksiz taxmin qilib, yangi zaxira kodlarni olish mumkin edi | urinishlar soni cheklanmagan | har bir xato kirishdagi hisoblagichga qo'shiladi, 5 tadan keyin 15 daqiqa blok, audit |
| Parolsiz (Google) foydalanuvchi 2FA'ni o'chira olmasdi | parol talab qilinardi | TOTP kodi + so'nggi 10 daqiqada Google orqali kirgan bo'lish |
| 2FA yoqilganda/o'chirilganda boshqa sessiyalar ochiq qolardi | o'g'irlangan sessiya ishlayverardi | boshqa sessiyalar yopiladi, joriy sessiyaga yangi ID |
| Bir xil TOTP kodi yoki zaxira kod parallel ikki so'rovda ikki marta o'tishi mumkin edi | tekshirish va belgilash alohida | atomar `UPDATE ... WHERE` (faqat bitta so'rov o'tadi) |
| Admin «Berish» tugmasi rolni almashtirmay qo'shardi — eski rol saqlanib, huquqlar yig'ilardi (mijoz+ofitsiant, menejer+admin), oxirgi rol olinsa foydalanuvchi rolsiz qolardi | `INSERT OR IGNORE` (rol qo'shiladi) | «Tayinlash»: eski rollar o'chirilib, bitta yangi rol qo'yiladi; foydalanuvchi sessiyalari yopiladi; auditga `eski->yangi` yoziladi |

*(O'z tekshiruvingizda topgan boshqa kamchiliklarni shu jadvalga qo'shing.)*

## 9. Xulosa: cheklovlar va yaxshilash yo'llari

- **B5:** JWT ishlatilmagan, chunki server tomonidagi sessiya darhol bekor qilinadi (logout, bloklash, parol o'zgarishi). Mobil ilova kerak bo'lsa, qisqa muddatli access token va refresh token rotatsiyasini qo'shish mumkin.
- TOTP maxfiy kaliti bazada ochiq saqlanadi (ko'p tizimlarda shunday). Kuchliroq variant: uni server kaliti bilan shifrlash (masalan, AES-GCM, kalit `.env` da), shunda faqat baza o'g'irlansa 2FA kodlarini yasab bo'lmaydi.
- Brute-force hisoblagichi SQLite'da saqlanadi. Bir nechta server bo'lsa, Redis kabi umumiy omborga o'tkazish kerak.
- Audit jurnalini o'zgartirishdan himoya qilish uchun yozuvlarni xesh-zanjir bilan bog'lash yoki alohida faqat-qo'shish (append-only) omborga yuborish mumkin.
- Menejer PIN kodi umumiy qurilmada kiritiladi. Kuchliroq variant: menejerning o'z telefonidagi TOTP yoki push-tasdiqlash.
- Production'da HTTPS (HSTS), `__Host-` prefiksli cookie va email tasdiqlash xati qo'shilishi kerak.

## Ilova. Veb-sayt interfeysi (skrinshotlar)

Skrinshotlar ilovaning o'zidan, alohida sinov bazasida turli rollar bilan kirib olingan. Har bir rasm ustida ochilgan manzil va kirgan foydalanuvchi roli ko'rsatilgan. Ishlab turgan versiya: https://restoran-auth.onrender.com

![Kirish sahifasi: email/parol va Google orqali kirish](img/screens/ui_login.jpg)

![Menyu (mehmon uchun ham ochiq, faqat o'qish)](img/screens/ui_menu.jpg)

![Ofitsiantning bosh sahifasi](img/screens/ui_waiter_dashboard.jpg)

![Ofitsiant faqat o'z stollari (1–3) buyurtmalarini ko'radi (ABAC)](img/screens/ui_waiter_orders.jpg)

![Buyurtma sahifasi va menejer PIN kodi bilan chegirma formasi](img/screens/ui_order_view.jpg)

![Oshpaz: oshxona navbati (kanban)](img/screens/ui_kitchen.jpg)

![Menejerning bosh sahifasi](img/screens/ui_manager_dashboard.jpg)

![Menejer: stollarni ofitsiantlarga biriktirish](img/screens/ui_tables.jpg)

![Mijoz faqat o'z buyurtmalarini ko'radi](img/screens/ui_customer_orders.jpg)

![Profil: parolni o'zgartirish, 2FA va faol sessiyalar](img/screens/ui_account.jpg)

![Ikki faktorli autentifikatsiyani yoqish (TOTP, QR kod)](img/screens/ui_2fa_setup.jpg)

![Admin: foydalanuvchilar va rollarni boshqarish](img/screens/ui_admin_users.jpg)

![Admin: ruxsatlar matritsasi (kodda belgilangan rollardan avtomatik)](img/screens/ui_matrix.jpg)

![Admin: faol sessiyalar va ularni bekor qilish](img/screens/ui_sessions.jpg)

![Admin: audit jurnali](img/screens/ui_audit.jpg)
