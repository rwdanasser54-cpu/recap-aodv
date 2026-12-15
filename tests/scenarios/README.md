# سيناريوهات الاختبار الخمسة (القسم 12 من العقد)

كل سيناريو بيكتب لوج كامل في `results/` (`s1_baseline.log` … `s5_forged.log`)،
وبعدها `./build/recap_test metrics results/` يطلع زمن الاستعادة والحزم المرسلة/المسلَّمة/المفقودة والـ overhead.

اللوج هو الحُجّة: كل رقم في التقرير لازم يطلع من سطر في اللوج. الأحداث المكتوبة هنا هي نفسها اللي `recap_test metrics` بيقراها،
ولو حد سمّى حدث بشكل مختلف يقول لروضه قبل ما يشغّل السيناريو. `peer` في كل سطر هو الجار اللي اتبعتله أو اتستقبل منه، فهو اللي يثبت المسار.

## 1. خط الأساس — `s1_baseline`

1. تشغيل A و B و C و D و E من `config/node_*.json`، ثم إرسال DATA من A إلى E.
2. المتوقع: المسار A-B-E، كل الحزم تصل، صفر فقد، والـ overhead محسوب.
3. الأحداث: `MSG_SEND` بـ `msg=DATA` من A بـ `peer=B`، ثم `peer=E` من B، و`MSG_RECV` بـ `msg=DATA` و`result=OK` على E بنفس `packet_id`؛ صفر `MSG_DROP`.

## 2. إعادة تشغيل تحت الحمل — `s2_restart_under_load`

1. DATA شغّالة من A لـ E، ثم `kill -9` على B، وإعادته بعد ثانية.
2. المتوقع: مصالحة كاملة (القسم 9)، وزمن استعادة بالمللي ثانية، والحزم المفقودة أثناء الغياب محسوبة.
3. الأحداث: حدث `BOOT` تاني لـ B (أو `REJOIN_ANNOUNCE` منه)، ثم `CHALLENGE` و`EPOCH_PROOF` و`REJOIN_ACK` و`REJOIN_CONFIRM` و`REJOIN_READY`، وأول `MSG_RECV` بـ `msg=DATA` و`result=OK` بعدها؛ زمن الاستعادة = وقت أول DATA ناجحة ناقص وقت حدث الإقلاع.

## 3. إعادة تشغيل والمسار البديل شغّال — `s3_restart_alt_path`

1. `kill -9` على B والمسار A-C-D-E بيشتغل، وبعدها B يرجع.
2. المتوقع: التبديل للمسار البديل، وعودة B، والمسار يفضل سليم بعد عودته.
3. الأحداث: `RREP` من C و D، و`MSG_SEND` بـ `msg=DATA` بـ `peer=C` من A ثم `peer=D` ثم `peer=E`؛ وبعد `REJOIN_READY` بتاع B أسطر DATA جديدة تثبت المسار اللي اتبنى من جديد.

## 4. replay من جيل قديم — `s4_replay_old_epoch`

1. إعادة إرسال حزمة قديمة (بـ HMAC صحيح من epoch قديم) بعد اعتماد epoch جديدة.
2. المتوقع: DROP و`MSG_DROP`، ومفيش أي تأثير على المسار.
3. الأحداث: `MSG_DROP` بـ `result=FAIL` و`reason=EPOCH_MISMATCH` (أو `HMAC_FAIL` لو الحزمة اتعدّلت)، وبعدها صفر `RERR` وDATA لسه بتوصل.

## 5. ادعاء epoch مزوّر — `s5_forged_epoch`

1. عقدة تدّعي epoch أعلى من غير proof صحيح (أو بـ proof غلط).
2. المتوقع: `EPOCH_NACK`، ومفيش تغيير في `accepted_epoch` عند الجار.
3. الأحداث: `MSG_RECV` بـ `msg=EPOCH_NACK` و`result=FAIL` (reason من القسم 6: `STALE_EPOCH` أو `REPLAY`)، وصفر `REJOIN_ACK` للعقدة دي، وملف `state/peer_epoch_<node>.json` بتاع الجار زي ما كان قبل السيناريو.

## إزاي تشغلهم

المشروع كله C++، فالاختبارات كمان: `tests/scenarios/recap_test.cpp` هو الـ harness والـ metrics
في برنامج واحد، و`tests/scenarios/CMakeLists.txt` بيعرّف الهدف `recap_test`
(عبدالله بيضيف `add_subdirectory(tests/scenarios)` في الـ CMakeLists الرئيسي).

من جذر الريبو، بعد البناء:

```bash
./build/recap_test all                     # الخمسة بالترتيب
./build/recap_test s2                      # سيناريو واحد (s1 … s5)
./build/recap_test all s2 s4               # بعضهم بس
./build/recap_test all --stop-on-fail      # يقف عند أول فشل
./build/recap_test metrics results/s1_baseline.log --src A --dest E --packets 1-50
```

- `recap_test.cpp` فيه المشترك كله: المنافذ والجيران من القسم 4، الثوابت من القسم 7، تشغيل وإيقاف العقد، قراءة اللوج، وحساب الأرقام.
- كل سيناريو بيكتب `results/sN.json` (الفحوصات والأرقام)، و`results/sN.txt` (سطر لكل فحص)، و`results/sN_<name>.log` (اللوج المجمّع اللي الـ metrics بيقراه)، و`results/sN_metrics.json`.
- `recap_test metrics` بيطلع زمن الاستعادة والحزم المرسلة/المسلَّمة/المفقودة والـ overhead من اللوج، بنفس الأرقام اللي `results/sN.json` بيحمله.
- لو `./build/recap_node` أو `config/node_*.json` لسه مش موجودين، السيناريو بيطبع سطر واحد بيقول الناقص ومين صاحبه ويخرج بكود 2، من غير traceback.
- لو المتوقع مش حاصل، بيطبع سطر `FAIL ...` بيقول أول فحص وقع ويخرج بكود 1.
- `s4` و `s5` بيبعتوا حزمة واحدة بإيدهم بفريم القسم 5 (المفتاح من `secrets/hmac.key`)، لأن مفيش طريقة تانية تطلب من عقدة إنها تبعت حزمة قديمة أو proof مزوّر.
- `s1` بيعد الحزم في المدى 1-50 عشان الأرقام تبقى ثابتة، والباقي بيعدوا الرحلة كلها.
