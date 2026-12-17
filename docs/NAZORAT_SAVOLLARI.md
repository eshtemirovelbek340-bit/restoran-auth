# Himoya uchun nazorat savollariga javoblar

**Loyiha:** Restoran buyurtma tizimi (20-variant). Har bir javobda avval nazariy qism, so'ng **«Bizning tizimda»** bo'limida loyiha kodidan aniq misol (fayl → funksiya) berilgan. O'qituvchi kamida bitta savolni sizning kodingiz bo'yicha beradi, shuning uchun ko'rsatilgan funksiyalarni VS Code'da ochib ko'rsatishga tayyor turing.

---

## I. Autentifikatsiya

### 1. Identifikatsiya, autentifikatsiya va avtorizatsiyaning farqi nimada?

- **Identifikatsiya** — «Men kimman?» degan da'vo: foydalanuvchi o'z identifikatorini aytadi (login, email).
- **Autentifikatsiya** — shu da'voni isbotlash: «Siz haqiqatan o'shamisiz?» (parol, TOTP kodi, Google imzolagan token).
- **Avtorizatsiya** — autentifikatsiyadan o'tgan foydalanuvchiga «nima qilishga ruxsat bor?» degan savolga javob.

**Bizning tizimda:** ofitsiant `ofitsiant1@restoran.local` emailini kiritadi — bu identifikatsiya. Parol Argon2id xeshi bilan tekshiriladi, 2FA yoqilgan bo'lsa TOTP kodi ham so'raladi (`auth.py → login`, `login_2fa`) — bu autentifikatsiya. Keyin u 4-stol buyurtmasini o'zgartirmoqchi bo'lsa, `authz.py → can_modify_order` stol unga biriktirilmaganini aniqlab, 403 qaytaradi — bu avtorizatsiya. Autentifikatsiyadan o'tgan bo'lsa ham, avtorizatsiya rad etdi.

### 2. Nega parol shifrlanmaydi, balki xeshlanadi? Salt va cost parametri nima uchun kerak?

**Shifrlash qaytariladigan amal:** kalit bo'lsa, parolni qayta tiklash mumkin. Baza bilan birga kalit ham o'g'irlansa, barcha parollar ochiladi. Server esa parolni bilishi shart emas — faqat kiritilgan parol to'g'ri yoki noto'g'riligini tekshirishi kerak. Shuning uchun **bir tomonlama xesh** ishlatiladi: xeshdan parolni qaytarib bo'lmaydi, uni faqat taxmin qilib topish mumkin.

- **Salt** — har bir parol uchun alohida tasodifiy qiymat. U bir xil parollarning xeshlari har xil chiqishini ta'minlaydi va oldindan hisoblangan jadvallarga (rainbow table) qarshi himoya qiladi. Hujumchi har bir foydalanuvchi uchun alohida hisoblashga majbur bo'ladi.
- **Cost (ish narxi)** — bitta xeshni hisoblash ataylab sekin va qimmat qilinadi. Oddiy foydalanuvchi uchun 50–100 ms sezilmaydi, lekin milliardlab parolni tekshirmoqchi bo'lgan hujumchi uchun bu juda qimmat.

**Bizning tizimda:** `security.py`:
```
PasswordHasher(time_cost=3, memory_cost=64*1024, parallelism=2, hash_len=32, salt_len=16)
```
Salt 16 bayt, har bir xesh uchun avtomatik yaratiladi. Bazada `$argon2id$v=19$m=65536,t=3,p=2$<salt>$<xesh>` ko'rinishida saqlanadi: parametrlar xeshning o'zida yozilgani uchun ularni keyinchalik kuchaytirish mumkin. Parol ochiq ko'rinishda yoki MD5/SHA-1 bilan saqlanmaydi (`test_A2_argon2id_hash_stored`).

### 3. Argon2id bcrypt'dan qaysi jihati bilan ustun?

| | bcrypt | Argon2id |
|---|---|---|
| Xotira talabi | ~4 KB, sozlab bo'lmaydi | sozlanadi (bizda **64 MiB**) |
| GPU/ASIC hujumlariga chidamlilik | o'rtacha: kam xotira, ko'p parallel hisoblash mumkin | yuqori: har bir urinish 64 MiB xotira talab qiladi |
| Parol uzunligi | 72 baytdan keyingi qism e'tiborsiz qoldiriladi | cheklov yo'q |
| Parametrlar | faqat cost | vaqt (t), xotira (m), parallellik (p) |
| Standart | 1999 | Password Hashing Competition g'olibi (2015), RFC 9106, OWASP tavsiyasi |

Asosiy afzallik — **memory-hard**. GPU'da minglab yadro bor, lekin har bir yadroga 64 MiB xotira berib bo'lmaydi. Shuning uchun parallel brute-force juda qimmatlashadi. «id» varianti yon kanal hujumlariga chidamli Argon2i va GPU'ga chidamli Argon2d afzalliklarini birlashtiradi.

### 4. OAuth 2.0 va OpenID Connect o'rtasidagi farq nima? access_token va id_token qaysi maqsadda ishlatiladi?

- **OAuth 2.0 — avtorizatsiya protokoli.** U ilovaga foydalanuvchi nomidan biror resursga kirish huquqini beradi, masalan «Google Drive fayllarini o'qish». Foydalanuvchi kimligini aytmaydi.
- **OpenID Connect (OIDC)** — OAuth 2.0 ustiga qurilgan **autentifikatsiya qatlami**. U `openid` scope'ini va **id_token**ni qo'shadi.

| Token | Kim uchun | Maqsad |
|---|---|---|
| **id_token** | mijoz ilova (bizning server) | foydalanuvchi **kimligini** isbotlaydi. Imzolangan JWT: `sub`, `email`, `email_verified`, `aud`, `nonce` va boshqalar |
| **access_token** | resurs serveri (Google API) | API'ga **kirish ruxsati**. Ilova uchun uning ichi «shaffof emas» va undan kimlikni aniqlash uchun foydalanmaslik kerak |

**Bizning tizimda:** scope `openid email profile` (`google_oauth.py → SCOPE`). Kirish uchun faqat **id_token** ishlatiladi va to'liq tekshiriladi. access_token olinadi, lekin ishlatilmaydi, chunki bizga Google API kerak emas.

### 5. Authorization Code oqimida PKCE qanday hujumdan himoya qiladi?

PKCE (Proof Key for Code Exchange) **authorization code'ni ushlab qolish (interception)** hujumidan himoya qiladi. Hujumchi `code`ni qo'lga kiritishi mumkin: zararli ilova, brauzer tarixi, log yoki Referer orqali. PKCE bo'lmasa, u shu kod bilan tokenni o'zi olib qo'yadi.

1. Server tasodifiy `code_verifier` yaratadi va uni sir saqlaydi.
2. Google'ga faqat uning xeshi yuboriladi: `code_challenge = BASE64URL(SHA256(code_verifier))`, `code_challenge_method=S256`.
3. Kodni tokenga almashtirishda server asl `code_verifier`ni yuboradi. Google uni xeshlab, avvalgi challenge bilan solishtiradi.

Hujumchida `code` bor, lekin `code_verifier` yo'q. Xeshdan esa uni tiklab bo'lmaydi, shuning uchun kod unga foyda bermaydi.

**Bizning tizimda:** `google_oauth.py → new_pkce_pair()`. `secrets.token_urlsafe(64)` 86 belgili verifier hosil qiladi. Verifier faqat serverdagi sessiyada saqlanadi, brauzerga hech qachon yuborilmaydi. Keyin `exchange_code()` uni Google'ga yuboradi.

### 6. state va nonce parametrlarining vazifasi nima va ular qachon tekshiriladi?

| | **state** | **nonce** |
|---|---|---|
| Nimadan himoya qiladi | Login CSRF: hujumchi o'z `code`ini qurbon brauzeriga «tiqib», uni hujumchi akkauntiga kiritib qo'yishi | id_token **replay**: eski yoki boshqa sessiyaga berilgan tokenni qayta ishlatish |
| Qayerda qaytadi | callback URL'ida (`?state=...`) | id_token ichida (`nonce` claim) |
| Qachon tekshiriladi | callback'ga kelganda, **tokenga almashtirishdan oldin** (5-qadam) | id_token olingandan keyin, imzo tekshiruvi bilan birga (8-qadam) |

**Bizning tizimda:**
- Ikkalasi `secrets.token_urlsafe(32)` bilan yaratiladi va sessiyada saqlanadi (`build_auth_request`).
- Callback'da `g.session.pop("oauth")` ishlatiladi, ya'ni qiymatlar **bir martalik**. So'ng `state_matches()` → `hmac.compare_digest`. Mos kelmasa, Google'ga umuman murojaat qilinmaydi va bu auditga yoziladi (`test_T8_*`).
- nonce `verify_id_token()` ichida `hmac.compare_digest` bilan solishtiriladi.
- Google'dan qaytish uchun 10 daqiqa vaqt beriladi (`OAUTH_TTL = 600`).

### 7. id_token'ning qaysi maydonlarini tekshirish shart va nima uchun?

| Tekshiruv | Nima uchun |
|---|---|
| **Imzo (JWKS, RS256)** | Token haqiqatan Google tomonidan chiqarilgan va o'zgartirilmagan. Imzosiz hujumchi istalgan email bilan token yasay oladi |
| **alg = RS256 (qat'iy)** | `alg=none` hujumi va RS256 → HS256 almashtirish hujumiga qarshi |
| **iss** | Tokenni Google chiqargan (`accounts.google.com`), boshqa provayder emas |
| **aud = bizning client_id** | Token **bizning ilova uchun** berilgan. Aks holda boshqa saytga berilgan tokenni bizga olib kelish mumkin (token substitution) |
| **exp** (+iat) | Muddati o'tgan token qabul qilinmaydi |
| **nonce** | Token aynan shu login urinishi uchun chiqarilgan (replay'ga qarshi) |
| **email_verified = true** | Google email egasini tasdiqlagan. Aks holda birovning emaili bilan akkaunt ochish mumkin |
| **azp** (bo'lsa) | Token so'ragan tomon bizning client |

**Bizning tizimda:** `google_oauth.py → verify_id_token()`. Imzo kaliti `kid` bo'yicha Google JWKS'dan olinadi. `jwt.decode(..., algorithms=["RS256"], audience=client_id, options={"require": [...]}, leeway=60)` chaqiriladi, keyin `iss`, `azp`, `nonce` va `email_verified` alohida tekshiriladi. `test_T9_fake_id_tokens_rejected` 8 xil soxta tokenni tekshiradi: boshqa kalit bilan imzolangan, payload o'zgartirilgan, boshqa `aud`, boshqa `iss`, muddati o'tgan, boshqa `nonce`, tasdiqlanmagan email, `alg=none`. Hammasi rad etiladi.

### 8. Faqat email bo'yicha akkauntlarni bog'lash qanday xavf tug'diradi?

**Akkauntni egallab olish (account takeover).** Hujumchi qurbonning emailini boshqa provayderda, tasdiqlamasdan, ro'yxatdan o'tkazishi mumkin. Agar tizim «email bir xil, demak bir odam» deb avtomatik bog'lasa, hujumchi qurbon akkauntiga kirib oladi.

Teskari variant ham bor — **pre-hijacking**. Hujumchi qurbonning emaili bilan oldindan parol bilan akkaunt ochib qo'yadi. Keyin qurbon Google bilan kiradi va akkauntlar avtomatik bog'lanadi. Natijada hujumchi parol orqali kirish imkonini saqlab qoladi.

**Bizning tizimda (A7):** `auth.py → _google_login`. Avval `sub` bo'yicha qidiriladi — bu Google'ning o'zgarmas identifikatori. Email bir xil bo'lsa, **avtomatik bog'lanmaydi**: foydalanuvchi `google_link` sahifasiga yo'naltiriladi va **lokal akkaunt parolini** kiritishi kerak. Bundan tashqari, Google tomonidan `email_verified = true` bo'lishi shart (`test_A7_existing_email_requires_password_to_link`).

### 9. TOTP qanday ishlaydi? Nega SMS orqali 2FA kuchsizroq hisoblanadi?

**TOTP (RFC 6238):** server va ilova (Google Authenticator) QR kod orqali bitta **umumiy maxfiy kalit**ga ega bo'ladi. Har 30 soniyada ikkala tomon bir xil hisob-kitobni mustaqil bajaradi:
```
T   = floor(Unix_vaqt / 30)
kod = HOTP(kalit, T) = HMAC-SHA1(kalit, T) dan olingan 6 raqam
```
Kod tarmoq orqali uzatilmaydi va 30 soniyada eskiradi.

**SMS kuchsizroq, chunki:**
- **SIM-swap** — hujumchi operatordan qurbon raqamiga yangi SIM oladi;
- **SS7 zaifliklari** — SMS'ni tarmoq darajasida ushlab qolish mumkin;
- SMS shifrlanmagan va telefonning qulflangan ekranida ko'rinadi;
- telefondagi zararli ilovalar SMS'ni o'qiy oladi.

TOTP maxfiy kaliti faqat qurilmada saqlanadi va operatorga bog'liq emas.

**Bizning tizimda:** `totp.py → check_code()`:
- soat farqi uchun ±1 qadam (±30 s) qabul qilinadi;
- **replay himoyasi**: `totp_last_step` saqlanadi va ishlatilgan kod qayta qabul qilinmaydi;
- 10 ta **zaxira kod** Argon2id bilan xeshlangan holda saqlanadi va har biri bir marta ishlatiladi;
- noto'g'ri TOTP kodlari ham brute-force hisoblagichiga qo'shiladi (`auth.py → login_2fa`).

### 10. Session fixation hujumini tushuntiring va tizimingizda u qanday bartaraf etilgan.

**Hujum:**
1. Hujumchi saytdan o'ziga sessiya ID oladi.
2. Shu ID'ni qurbonga «o'rnatadi», masalan havola yoki subdomen orqali cookie bilan.
3. Qurbon tizimga kiradi.
4. Server **o'sha ID**ni autentifikatsiyalangan deb belgilaydi.
5. Hujumchi ID'ni bilgani uchun qurbon nomidan ishlaydi.

**Himoya:** muvaffaqiyatli kirishdan keyin sessiya ID **albatta yangilanishi** kerak.

**Bizning tizimda (B2):** `sessions.py → rotate_session()`. Eski sessiya **serverdagi bazadan o'chiriladi**, yangi 256-bitli tasodifiy ID yaratiladi. Bu `_complete_login`da ham, parol to'g'ri kiritilib 2FA bosqichiga o'tishda ham chaqiriladi. `test_T6_session_id_changes_after_login` kirishdan oldingi va keyingi cookie'ni solishtiradi va eski ID serverda yo'qligini tekshiradi.

### 11. HttpOnly, Secure, SameSite atributlari qaysi hujumlarga qarshi ishlaydi?

| Atribut | Ta'siri | Qarshi hujum |
|---|---|---|
| **HttpOnly** | JavaScript `document.cookie` orqali o'qiy olmaydi | **XSS** orqali sessiya cookie'sini o'g'irlash |
| **Secure** | Cookie faqat HTTPS orqali yuboriladi | Tarmoqda tinglash va **MITM**, masalan ochiq Wi-Fi'da |
| **SameSite=Lax** | Boshqa saytdan kelgan POST/iframe so'rovlarida cookie yuborilmaydi | **CSRF** |

**Bizning tizimda (B1):** `sessions.py → save_session()` cookie'ni `httponly=True, secure=True, samesite="Lax"` bilan o'rnatadi (`test_B1_cookie_flags`). Qo'shimcha himoyalar:
- CSRF uchun alohida sinxronizator token (`security.py → check_csrf`) — chuqur himoya (defense in depth);
- XSS'ga qarshi CSP sarlavhasi: inline script taqiqlangan.

Saytda tekshirish: DevTools → Application → Cookies → `sid`.

### 12. Sessiya va JWT yondashuvlarining afzallik va kamchiliklari qanday? JWT'ni qanday bekor qilish mumkin?

| | Server sessiyasi | JWT (stateless) |
|---|---|---|
| Holat qayerda | serverda (bazada) | token ichida, mijozda |
| Darhol bekor qilish | ✅ yozuvni o'chirish kifoya | ❌ token muddati tugaguncha amal qiladi |
| Masshtablash | umumiy ombor kerak | har bir server tokenni o'zi tekshiradi |
| Hajm | cookie'da faqat ID | katta token har so'rovda yuboriladi |
| Xavf | ombor ishonchliligiga bog'liq | `alg` chalkashligi, kalit sizishi, «abadiy» tokenlar |

**JWT'ni bekor qilish yo'llari:**
- **qisqa muddatli access token** (5–15 daqiqa) va **refresh token rotatsiyasi**: refresh token serverda saqlanadi, ishlatilganda yangisi beriladi, eskisi bekor qilinadi;
- **denylist** — bekor qilingan `jti`lar ro'yxati;
- foydalanuvchiga `token_version` maydoni: bu raqamni oshirish uning barcha tokenlarini bekor qiladi;
- imzolash kalitini almashtirish — barcha tokenlar bekor bo'ladi.

**Bizning tizimda:** **server sessiyasi** tanlangan, chunki logout, admin bloklashi, rol olinishi va parol o'zgarishi **darhol** kuchga kirishi kerak edi (`destroy_all_user_sessions`). B5 talabi shartli: JWT ishlatilmagani uchun u qo'llanmaydi. Google'dan keladigan id_token esa JWT va u to'liq tekshiriladi (7-savol).

---

## II. Avtorizatsiya

### 13. DAC, MAC, RBAC va ABAC modellarini solishtiring. Sizning variantingizga qaysi biri mos va nima uchun?

| Model | Kim ruxsat beradi | Misol | Kamchiligi |
|---|---|---|---|
| **DAC** (diskretsion) | resurs **egasi** o'z xohishiga ko'ra | fayl egasi chmod qiladi | markazlashgan nazorat yo'q, ruxsatlar tarqalib ketadi |
| **MAC** (majburiy) | tizim, **xavfsizlik belgilari** bo'yicha | «maxfiy» ≥ «sir» (Bell–LaPadula) | juda qattiq, biznes uchun noqulay |
| **RBAC** (rolga asoslangan) | administrator rollarga ruxsat beradi | ofitsiant → `order:update_table` | «faqat o'z stoli» kabi kontekstni ifodalay olmaydi |
| **ABAC** (atributga asoslangan) | subyekt, obyekt va muhit **atributlari** bo'yicha qoida | `stol.waiter_id = user.id` | qoidalar murakkablashadi, test qilish qiyinroq |

**Variantimizga RBAC + ABAC (gibrid) mos.**
- Rollar aniq va barqaror: mijoz, ofitsiant, oshpaz, menejer. Ular «qaysi turdagi amallar» mumkinligini RBAC orqali belgilaydi.
- «Ofitsiant **faqat o'z stollari** buyurtmalarini o'zgartiradi» qoidasi stolning `waiter_id` atributiga va buyurtmaning `status` atributiga bog'liq. Buni toza RBAC bilan ifodalab bo'lmaydi — har bir stol uchun alohida rol kerak bo'lardi. Shuning uchun ABAC.

### 14. «Deny by default» tamoyili nima? Kodingizda u qanday ifodalangan?

Ruxsat **aniq berilmagan** bo'lsa, kirish **rad etiladi**. Xatolik yuz bersa yoki qoida unutilsa, tizim xavfsiz holatda qoladi (fail-safe defaults, Saltzer–Schroeder).

**Bizning tizimda:** `authz.py → enforce_access()` har bir so'rovdan oldin ishlaydi (`before_request`). Har bir endpoint `@public`, `@login_required`, `@permission_required(...)` yoki `@any_permission(...)` bilan belgilanishi shart:
```python
rule = getattr(view, "_access", None)
if rule is None:
    deny(reason="no-access-rule")      # belgilanmagan endpoint -> 403
```
Dasturchi yangi sahifa qo'shib, dekoratorni unutsa ham, sahifa ochilmaydi. `test_C2_deny_by_default_for_undecorated_endpoint` buni hatto admin uchun ham tekshiradi.

Boshqa misollar:
- `can_modify_order()` faqat aniq shartlar bajarilsa `True` qaytaradi;
- yangi foydalanuvchiga faqat eng kam huquqli rol beriladi.

### 15. IDOR zaifligi nima va uni faqat frontendda bartaraf etib bo'lmasligining sababi?

**IDOR (Insecure Direct Object Reference):** server so'rovdagi obyekt identifikatorini (masalan `/orders/42`) ishlatadi, lekin **bu obyekt shu foydalanuvchiga tegishlimi** — tekshirmaydi. ID'ni 43 ga o'zgartirib, birovning buyurtmasini ko'rish mumkin bo'ladi.

**Frontendda bartaraf etib bo'lmaydi, chunki:**
- hujumchi brauzer interfeysidan umuman foydalanmasligi mumkin — `curl`, Burp yoki DevTools orqali istalgan so'rovni yuboradi;
- tugmani yashirish yoki ro'yxatda ko'rsatmaslik so'rov yuborishga to'sqinlik qilmaydi;
- mijoz tomonidagi har qanday kod hujumchi nazoratida.

Shuning uchun tekshiruv **serverda, har bir so'rovda** bo'lishi shart. Topshiriqda ham: «faqat frontendda bo'lsa, C mezonlari 0 ball».

**Bizning tizimda (C3):**
- `orders.py → view_order` → `require(can_view_order(order), ...)`;
- ro'yxat ham server tomonida filtrlanadi: `visible_orders_query()` SQL `WHERE` shartida `customer_id = ?` yoki `waiter_id = ?` ishlatadi;
- `test_T1_idor_other_customers_order`: mijoz1 mijoz2 ning buyurtmasini ochmoqchi bo'ladi → 403 va audit yozuvi.

### 16. Vertikal va gorizontal huquq oshirish o'rtasidagi farq nima?

- **Vertikal** — **yuqoriroq roldagi** huquqlarni egallash. Masalan, ofitsiant admin panelida o'ziga `admin` rolini bermoqchi bo'ladi. Tekshiruv: «bu rolda shu ruxsat bormi?» (RBAC).
- **Gorizontal** — **o'sha roldagi boshqa foydalanuvchi** resurslariga kirish. Masalan, ofitsiant1 ofitsiant2 ning stolidagi buyurtmani o'zgartiradi. Tekshiruv: «bu obyekt senikimi?» (obyekt darajasi / ABAC).

**Bizning tizimda:**
- **Vertikal:** `/admin/*` `@permission_required("user:read")` va `role:assign` bilan himoyalangan → 403 va auditga `access_denied` (`test_T2_*`). Admin o'z rolini ham o'zgartira olmaydi (`admin.py → change_role`, `test_C5_*`).
- **Gorizontal:** `can_modify_order()` `stol.waiter_id == user.id` ni tekshiradi → 403 (`test_T3_*`).

### 17. Eng kam imtiyoz (least privilege) va vazifalarni ajratish (SoD) tamoyillarini tizimingiz misolida tushuntiring.

**Least privilege** — har bir subyekt o'z vazifasi uchun **zarur bo'lgan minimal** huquqqa ega bo'ladi.
- Yangi ro'yxatdan o'tgan yoki Google orqali kirgan foydalanuvchi faqat **mijoz** rolini oladi.
- Oshpaz narx, chegirma va stollarni boshqara olmaydi: faqat oshxona navbatini ko'radi va holatni o'zgartiradi.
- **Admin** restoran biznes-amallarini (buyurtma, chegirma) bajara olmaydi: u faqat foydalanuvchilar, rollar va auditni boshqaradi.
- Ofitsiant hamma stolni emas, faqat o'z stollarini ko'radi.

**SoD (Separation of Duties)** — xavfli amal bitta odam qo'lida to'liq bo'lmasligi kerak.
- **Chegirma:** ofitsiant so'raydi, **boshqa shaxs** — menejer — PIN bilan tasdiqlaydi. Menejer o'zi so'ragan chegirmani o'zi tasdiqlay olmaydi (`orders.py → apply_discount`: `manager["id"] == g.user["id"]` → 403, `test_T12_manager_cannot_self_approve_*`).
- **Admin** rollarni boshqaradi, lekin o'z rolini o'zgartira olmaydi.

### 18. Ierarxik RBAC'da huquqlar merosi qanday ishlaydi va qanday xavf tug'dirishi mumkin?

Ierarxik RBAC'da yuqori rol quyi rollarning **barcha ruxsatlarini meros oladi**. Masalan: `menejer ⊇ ofitsiant ⊇ mijoz`. Bu boshqaruvni soddalashtiradi: ruxsat bir marta quyi rolga beriladi.

**Xavflari:**
- **Ortiqcha imtiyoz:** quyi rolga yangi ruxsat qo'shilsa, u yuqoridagi barcha rollarga avtomatik o'tadi va buni sezmay qolish mumkin. Bu least privilege tamoyilini buzadi.
- **SoD buzilishi:** agar menejer ofitsiantdan meros olsa, u ham «chegirma so'rash», ham «tasdiqlash» huquqiga ega bo'lib, o'zi-o'ziga chegirma berishi mumkin.
- **Murakkablik:** «bu foydalanuvchi aslida nima qila oladi?» degan savolga javob topish qiyinlashadi, audit murakkablashadi.

**Bizning tizimda:** ataylab **tekis (flat) RBAC** tanlangan: har bir rolning ruxsatlari `db.py → ROLE_PERMISSIONS`da aniq yozilgan, meros yo'q. Admin menejer huquqlarini meros qilib olmaydi. SoD esa kodda alohida tekshiriladi.

### 19. Ruxsatlar to'qnashganda (ACL ruxsat beradi, rol taqiqlaydi) qaysi biri ustun bo'lishi kerak?

Xavfsizlik nuqtai nazaridan **taqiq (deny) ustun** bo'lishi kerak: **«deny overrides»**. Sabablari:
- taqiq odatda ongli qaror sifatida qo'yiladi: xavf, cheklov yoki jazo;
- ruxsatni tasodifan berib yuborish taqiqni tasodifan berishdan ko'ra xavfliroq;
- bu deny-by-default va fail-safe tamoyillariga mos keladi.

**Bizning tizimda:** RBAC va ABAC **ikkalasi ham** ruxsat berishi kerak («AND»). Ofitsiantda RBAC bo'yicha `order:update_table` ruxsati bor. Lekin ABAC sharti bajarilmasa — stol boshqaniki yoki buyurtma allaqachon «served» — natija **rad etiladi** (`test_T3_*`: o'z stolidagi `served` holatidagi buyurtma ham 403). Ya'ni birorta qatlamning «yo'q» deyishi yetarli.

### 20. Audit jurnalida nima yozilishi va nima yozilmasligi kerak? Jurnalning o'zini o'zgartirishdan qanday himoya qilish mumkin?

**Yozilishi kerak (D1):**
- **vaqt** (UTC), **foydalanuvchi** (ID va email), **IP**;
- **amal**, **resurs**, **natija** (success / failure / denied);
- kirish, chiqish, muvaffaqiyatsiz urinish, bloklanish, rol o'zgarishi, ruxsat rad etilishi;
- 2FA yoqilishi va o'chirilishi, parolni tiklash, sessiya tugashi;
- variant bo'yicha: chegirmani kim so'radi, kim tasdiqladi, necha foiz, xato PIN urinishlari.

**Yozilmasligi kerak (D2):**
- parollar (hatto noto'g'ri kiritilganlari ham, chunki ular ko'pincha haqiqiy parolga juda yaqin bo'ladi);
- sessiya ID'lari, reset tokenlar, TOTP kodlari va maxfiy kalitlari, PIN;
- client_secret va API kalitlari;
- keraksiz shaxsiy ma'lumotlar.

**Bizning tizimda:** `security.py → audit()` jadvalga `ts, user_id, email, ip, action, resource, result, details` yozadi. `details` maydonida `password=`, `token=`, `secret=`, `pin=`, `code=`, `otp=` ko'rinishidagi matn bo'lsa, u `[redacted]` bilan almashtiriladi. `test_A10_*` reset token auditga tushmaganini tekshiradi.

**Jurnalni o'zgartirishdan himoya:**
- **ilova darajasida:** jurnalni o'zgartirish yoki o'chirish uchun hech qanday endpoint yo'q, admin uni faqat o'qiy oladi (`audit:read`). Bu bizda amalga oshirilgan;
- **append-only ombor:** bazada faqat `INSERT` huquqi beriladi, `UPDATE`/`DELETE` uchun trigger taqiq qo'yadi;
- **xesh-zanjir:** har bir yozuv oldingisining xeshini saqlaydi (`hash_n = SHA256(yozuv_n || hash_{n-1})`), bitta yozuv o'zgarsa zanjir buziladi;
- **tashqi saqlash:** loglarni darhol alohida serverga yoki SIEM'ga yuborish, WORM xotira.

Hozir loyihamizda faqat birinchi usul amalga oshirilgan. Server fayllariga to'g'ridan-to'g'ri kirish imkoni bor odam SQLite faylini o'zgartira oladi. Qolgan usullar hisobotning «Xulosa» bo'limida yaxshilash yo'li sifatida ko'rsatilgan. Himoyada buni ochiq aytish ma'qul.

---

## III. Himoyada testlarni joyida takrorlash

O'qituvchi T1–T12 dan tasodifiy 2 tasini so'raydi. Eng tez usul — avtomatik test:

```
.venv\Scripts\python -m pytest -v -k T5
```
`T5` o'rniga kerakli raqamni yozing. Barchasi: `python -m pytest -v`.

Brauzerda ko'rsatish uchun (demo akkauntlar, parol `.env` da):

| Test | Qanday ko'rsatiladi |
|---|---|
| **T1 IDOR** | mijoz1 bilan kiring → o'z buyurtmasini oching → manzil satrida ID'ni boshqa mijozning buyurtma raqamiga o'zgartiring → **403**. Keyin admin bilan Audit → «Rad etilgan» |
| **T2 Vertikal** | ofitsiant1 bilan kiring → manzilga `/admin/users` yozing → **403**, auditda `access_denied` |
| **T3 Gorizontal** | ofitsiant1 bilan kiring → `/orders/<4-6-stol buyurtmasi raqami>` → **403** |
| **T4 Mass assignment** | DevTools → Elements → profil formasiga `<input name="role" value="admin">` qo'shib yuboring → rol o'zgarmaydi (auditda `ignored:role`) |
| **T5 Brute-force** | 5 marta noto'g'ri parol → «Akkaunt 15 daqiqaga bloklangan» |
| **T6 Session fixation** | DevTools → Application → Cookies → `sid` qiymatini yozib oling → kiring → qiymat o'zgaradi |
| **T7 Logout** | `sid`ni nusxalang → Chiqish → cookie'ni DevTools'da qayta qo'ying → sahifani yangilang → login sahifasi |
| **T8 OAuth state** | `/auth/google/callback?code=x&state=soxta` → «state parametri noto'g'ri» |
| **T9 Soxta id_token** | `pytest -v -k T9` (8 xil soxta token) |
| **T10 Open redirect** | `/login?next=https://evil.com` orqali kiring → saytning o'z bosh sahifasiga o'tadi |
| **T11 CSRF** | admin panelida DevTools → `csrf_token` qiymatini o'chirib, formani yuboring → **400** |
| **T12 Variant** | ofitsiant1 → o'z buyurtmasi → chegirma → noto'g'ri PIN → qo'llanmaydi. Tasdiqlovchi sifatida o'zini tanlay olmaydi. 5 xatodan keyin PIN bloklanadi |
