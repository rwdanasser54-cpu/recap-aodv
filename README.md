# RECAP-AODV

> **النسخة الكاملة الشغالة موجودة هنا على main:** الشجرة كلها (البناء + الخمس سيناريوهات + الواجهة) جاهزة.
> خطوات البناء والتشغيل والواجهة بالتفصيل، وباكدجات apt المطلوبة، في ملف `README.txt`.
> باختصار: `sudo apt install build-essential cmake libssl-dev openssl` ثم
> `cmake -S . -B build -DCMAKE_BUILD_TYPE=Release` ثم `cmake --build build -j`، وبعدها `./build/recap_test all`.

تطبيق بروتوكول AODV فوق UDP حقيقي بين خمس عمليات، مع مصالحة موقّعة بـ HMAC-SHA-256 وإبطال للمسارات عند اعتماد Epoch جديدة.

## الخطة في أربعة أيام

- اليوم 1: الريبو والهيكل و types.hpp، وبناء ناجح عند كل عضو، وتشغيل عقدتين على جهازه.
- اليوم 2: AODV يعمل: RREQ و RREP و DATA على المسار A-B-E، مع الـ Codec و HMAC.
- اليوم 3: المصالحة والإبطال: REJOIN كامل و GBRC و RERR.
- اليوم 4: الأرقام والتسليم: السيناريوهات الخمسة في results/ والتقرير.

## البناء والتشغيل

بعد ما الكود يبقى موجود:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
```

```bash
./build/recap_node config/node_A.json
```

## إزاي كل عضو يشتغل من غير دعوة

1. اعمل Fork للريبو من زرار Fork اللى فوق.
2. اشتغل على النسخة اللى عندك، ولما تخلص اعمل Push على الفرع بتاعك.
3. افتح Pull Request من نسختك للريبو الأصلى، وروضه اللى تعمل Merge.
