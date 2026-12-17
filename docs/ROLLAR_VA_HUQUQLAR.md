# Rollar va huquqlar

**Tizim:** Restoran buyurtma tizimi (20-variant). Hujjat koddan olingan: ruxsatlar `restoran/db.py → ROLE_PERMISSIONS`da, qo'shimcha shartlar (ABAC) `restoran/authz.py`da, har bir sahifaning ruxsati `restoran/orders.py` va `restoran/admin.py`da belgilangan.

Tizim ikki qatlamda tekshiradi:

- **RBAC (rol bo'yicha):** foydalanuvchining roli shu turdagi amalga ruxsat beradimi? Masalan, ofitsiantda «buyurtmani o'zgartirish» ruxsati bor.
- **ABAC (atribut bo'yicha):** aynan shu obyekt bilan ishlash mumkinmi? Masalan, buyurtma **shu ofitsiantning stolida**mi va hali tayyorlanib bo'lmaganmi?

Ikkala tekshiruv ham **serverda**, har bir so'rovda bajariladi. Ruxsat aniq berilmagan bo'lsa, amal rad etiladi (deny by default) va bu urinish audit jurnaliga yoziladi.

---

## Qisqacha jadval

| Amal | Mehmon | Mijoz | Ofitsiant | Oshpaz | Menejer | Admin |
|---|---|---|---|---|---|---|
| Menyuni ko'rish | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| Buyurtma berish | — | ✅ o'zi uchun | ✅ faqat o'z stollariga | — | ✅ istalgan stolga | — |
| Buyurtmalarni ko'rish | — | faqat o'ziniki | faqat o'z stollaridagi | faqat oshxonadagi | hammasi | — |
| Buyurtma tarkibini o'zgartirish | — | — | ✅ o'z stoli, «yangi» yoki «tayyorlanmoqda» | — | ✅ to'lanmagan istalgan | — |
| Buyurtmani bekor qilish | — | ✅ o'ziniki, faqat «yangi» | ✅ o'z stoli, «yangi» yoki «tayyorlanmoqda» | — | ✅ | — |
| Tayyorlash holatini o'zgartirish | — | — | — | ✅ | — | — |
| Taomni mijozga berish | — | — | ✅ o'z stoli | — | ✅ | — |
| To'lovni qabul qilish | — | — | ✅ o'z stoli | — | ✅ | — |
| Chegirma so'rash | — | — | ✅ o'z stoli | — | ✅ | — |
| Chegirmani PIN bilan tasdiqlash | — | — | — | — | ✅ boshqa xodimning so'rovini | — |
| Menyuni boshqarish | — | — | — | — | ✅ | — |
| Stollarni ko'rish | — | — | o'z stollari | — | hammasi | — |
| Stolni ofitsiantga biriktirish | — | — | — | — | ✅ | — |
| Audit jurnalini ko'rish | — | — | — | — | ✅ | ✅ |
| Foydalanuvchilar, rollar, bloklash | — | — | — | — | — | ✅ |
| Faol sessiyalarni boshqarish | — | — | — | — | — | ✅ |
| Ruxsatlar matritsasini ko'rish | — | — | — | — | ✅ | ✅ |

---

## Mehmon (tizimga kirmagan)

**Qila oladi:**

- Menyuni ko'rish (taomlar, rasmlar, narxlar).
- Ro'yxatdan o'tish — yangi akkaunt avtomatik **mijoz** rolini oladi.
- Email/parol yoki Google orqali kirish.
- Parolni tiklash havolasini so'rash.

**Qila olmaydi:** buyurtma berish va boshqa har qanday sahifa. Himoyalangan sahifani ochsa, kirish sahifasiga yo'naltiriladi.

## Mijoz

Ruxsatlar: `menu:read`, `order:create_own`, `order:read_own`, `order:cancel_own`.

**Qila oladi:**

- Menyuni ko'rish.
- **O'z nomidan buyurtma berish:** stolni va taomlarni tanlaydi. Buyurtma har doim mijozning o'ziga yoziladi, boshqa odam nomidan buyurtma berib bo'lmaydi.
- **Faqat o'z buyurtmalarini** ko'rish: ro'yxat serverda filtrlanadi.
- O'z buyurtmasini bekor qilish — faqat u hali **«Yangi»** holatida bo'lsa. Oshxona tayyorlashni boshlagach, bekor qilib bo'lmaydi.

**Qila olmaydi:**

- Boshqa mijozning buyurtmasini ochish — manzilda raqamni o'zgartirsa ham 403 oladi (IDOR himoyasi).
- Buyurtma tarkibini o'zgartirish, chegirma so'rash, to'lov qabul qilish.
- O'ziga rol berish — profil formasiga `role=admin` qo'shilsa ham e'tiborsiz qoldiriladi.

## Ofitsiant

Ruxsatlar: `menu:read`, `table:read_assigned`, `order:create_table`, `order:read_table`, `order:update_table`, `order:serve`, `order:pay`, `discount:request`.

Ofitsiantning barcha amallari **ABAC sharti** bilan cheklangan: faqat menejer **unga biriktirgan stollar** bo'yicha. Demo ma'lumotlarda ofitsiant1 1–3-stollarga, ofitsiant2 esa 4–6-stollarga biriktirilgan.

**Qila oladi:**

- O'ziga biriktirilgan stollarni ko'rish.
- Faqat **o'z stoliga** yangi buyurtma ochish.
- O'z stollaridagi buyurtmalarni ko'rish.
- **Buyurtma tarkibini o'zgartirish yoki bekor qilish** — faqat ikki shart bajarilsa:
  - stol **unga biriktirilgan**;
  - buyurtma holati **«Yangi»** yoki **«Tayyorlanmoqda»**. Taom tayyor bo'lgach yoki berilgach, tarkibni o'zgartirib bo'lmaydi.
- Tayyor taomni mijozga berish: holat **«Tayyor» → «Berildi»**.
- To'lovni qabul qilish: holat **«Berildi» → «To'landi»**.
- **Chegirma so'rash** (1–50%, sabab majburiy). Chegirma faqat **menejer o'z PIN kodini kiritgandan** keyin qo'llanadi.

**Qila olmaydi:**

- **Boshqa ofitsiantning stolidagi** buyurtmani ko'rish yoki o'zgartirish → 403 va audit yozuvi.
- Chegirmani o'zi tasdiqlash yoki 50% dan ortiq chegirma qo'yish.
- Menyu, stollarni biriktirish, admin panel.

## Oshpaz

Ruxsatlar: `menu:read`, `order:read_kitchen`, `order:kitchen_status`.

**Qila oladi:**

- **Oshxona navbatini** ko'rish: «Yangi», «Tayyorlanmoqda» va «Tayyor» holatidagi barcha buyurtmalar.
- Tayyorlash holatini o'zgartirish: **«Yangi» → «Tayyorlanmoqda» → «Tayyor»**.

**Qila olmaydi:**

- Buyurtma tarkibini, narxni yoki chegirmani o'zgartirish.
- To'lov qabul qilish.
- Berilgan yoki to'langan buyurtmalarni ko'rish.
- Admin panel.

## Menejer

Ruxsatlar: `menu:read`, `menu:manage`, `table:read_all`, `table:assign`, `order:read_all`, `order:update_all`, `order:create_table`, `order:serve`, `order:pay`, `discount:request`, `discount:approve`, `audit:read`.

**Qila oladi:**

- **Barcha** buyurtmalarni ko'rish va o'zgartirish: istalgan stol, to'lanmagan va bekor qilinmagan buyurtmalar.
- Istalgan stolga buyurtma ochish, taomni berish, to'lov qabul qilish.
- **Menyuni boshqarish:** yangi taom qo'shish, taomni yashirish yoki qayta ko'rsatish.
- Barcha stollarni ko'rish va **stollarni ofitsiantlarga biriktirish**.
- **Chegirmani PIN kod bilan tasdiqlash** (variantning o'ziga xos vazifasi):
  - PIN Argon2id bilan xeshlangan holda saqlanadi;
  - 5 ta noto'g'ri PIN'dan keyin PIN 15 daqiqaga bloklanadi;
  - auditga kim so'ragani, kim tasdiqlagani va necha foiz ekani yoziladi.
- O'z PIN kodini o'rnatish yoki almashtirish (bunda parol talab qilinadi, oddiy PIN'lar qabul qilinmaydi).
- **Audit jurnalini** va ruxsatlar matritsasini ko'rish.

**Qila olmaydi:**

- **O'zi so'ragan chegirmani o'zi tasdiqlash.** Uni boshqa menejer tasdiqlashi kerak — vazifalarni ajratish (SoD).
- Foydalanuvchilarga rol berish, bloklash, sessiyalarni boshqarish — bu admin vazifasi.

## Admin (tizim administratori)

Ruxsatlar: `user:read`, `user:block`, `role:assign`, `session:manage`, `audit:read`.

**Qila oladi:**

- Barcha foydalanuvchilarni ko'rish.
- **Rol tayinlash.** Tanlangan rol eskisining **o'rniga** qo'yiladi — foydalanuvchida har doim bitta rol bo'ladi. Rol o'zgargach, foydalanuvchining ochiq sessiyalari yopiladi va u qayta kiradi.
- Foydalanuvchini **bloklash yoki blokdan chiqarish.** Bloklangan foydalanuvchining barcha sessiyalari darhol yopiladi.
- **Faol sessiyalarni** ko'rish va istalganini bekor qilish (majburan chiqarish).
- Audit jurnalini filtrlar bilan ko'rish: hammasi, muvaffaqiyatli, xato, rad etilgan.
- Ruxsatlar matritsasini ko'rish.

**Qila olmaydi:**

- **O'z rolini o'zgartirish yoki o'zini bloklash** → 403 va audit yozuvi.
- **Restoran amallari:** buyurtma, chegirma, menyu, stollar. Admin menejerning huquqlarini meros qilib olmaydi — eng kam imtiyoz tamoyili.
- Audit jurnalini o'zgartirish yoki o'chirish — buning uchun umuman sahifa yo'q.

---

## Kirgan har bir foydalanuvchi (rolidan qat'i nazar)

- **Profil:** faqat ismni o'zgartirish. Email, rol va holatni o'zgartirib bo'lmaydi.
- **Parolni o'zgartirish:**
  - joriy parol talab qilinadi, 2FA yoqilgan bo'lsa TOTP kodi ham;
  - parol o'zgargach, boshqa qurilmalardagi sessiyalar yopiladi.
- **Google akkauntga parol o'rnatish** — kirgandan keyingi 10 daqiqa ichida.
- **Ikki faktorli himoya (TOTP):**
  - yoqish, o'chirish, 10 ta zaxira kodni qayta yaratish;
  - noto'g'ri kodlar hisoblanadi: 5 tadan keyin akkaunt 15 daqiqaga bloklanadi.
- **O'z faol sessiyalarini** ko'rish va **barcha qurilmalardan chiqish**.

## Buyurtma holatlari va kim o'zgartiradi

| Holat | Keyingi holat | Kim o'tkaza oladi |
|---|---|---|
| Yangi | Tayyorlanmoqda | oshpaz |
| Tayyorlanmoqda | Tayyor | oshpaz |
| Tayyor | Berildi | shu stol ofitsianti yoki menejer |
| Berildi | To'landi | shu stol ofitsianti yoki menejer |
| Yangi | Bekor qilindi | mijoz (o'ziniki), shu stol ofitsianti, menejer |
| Tayyorlanmoqda | Bekor qilindi | shu stol ofitsianti, menejer |

## Demo akkauntlar

Parol va menejer PIN kodi repozitoriyda saqlanmaydi: ular `.env` faylida (`DEMO_PASSWORD`, `DEMO_MANAGER_PIN`).

| Email | Rol | Izoh |
|---|---|---|
| `mijoz1@restoran.local`, `mijoz2@restoran.local` | mijoz | |
| `ofitsiant1@restoran.local` | ofitsiant | 1–3-stollar |
| `ofitsiant2@restoran.local` | ofitsiant | 4–6-stollar |
| `oshpaz@restoran.local` | oshpaz | |
| `menejer@restoran.local` | menejer | chegirma PIN kodi o'rnatilgan |
| `admin@restoran.local` | admin | |
