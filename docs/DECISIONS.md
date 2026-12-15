# DECISIONS

أي عضو يلاقي تعارض أو غموض يكتبه هنا، وروضه ترد في نفس اليوم.

## 2026-12-12 — تثبيت أسماء الأحداث في اللوج (روضه)

اللوج الموحد (القسم 11) بيتقرأ بالاسم، فالأسماء اللي تحت هي الوحيدة اللي أي موديول يكتبها، وأي إضافة أو تغيير يعدّي على روضه الأول.

- أحداث ثابتة في العقد: `MSG_SEND`، `MSG_DROP`، `RETRY_PENDING`.
- أحداث زوّدتها في الـ Logger: `BOOT` (أول سطر بعد `init`، ومنه يتحسب زمن الاستعادة في `recap_test metrics`)، و`MSG_RECV` (كل رسالة واردة مقبولة).
- كل رسالة يتكتب نوعها في `msg`: `HELLO`، `RREQ`، `RREP`، `RERR`، `RERR_ACK`، `DATA`، `REJOIN_ANNOUNCE`، `CHALLENGE`، `EPOCH_PROOF`، `REJOIN_ACK`، `REJOIN_CONFIRM`، `REJOIN_READY`، `EPOCH_NACK`. يعني المصالحة تتسجل `MSG_SEND`/`MSG_RECV` بـ `msg=REJOIN_READY`، مش حدث اسمه `REJOIN_READY`.
- `MSG_DROP` لازم معاه `reason` من العقد: `HMAC_FAIL` أو `EPOCH_MISMATCH`، و`EPOCH_NACK` معاه `STALE_EPOCH` أو `REPLAY`.
- كل `MSG_SEND` يكتب حجم الـ datagram في `extra.bytes`، وهو المدخل الوحيد لحساب الـ overhead.

## 2026-12-15 — سبب رفض الحزمة المكرّرة جوه نافذة الـ replay (روضه)

العقد (القسم 7) بيحدد `REPLAY_WINDOW = 64`، والقسم 8 بيقول إن اعتماد epoch جديدة للجار بيصفّر `link_sequence` ونافذة الـ replay فى الاتجاه ده. بس العقد مسمّاش سبب `MSG_DROP` للحزمة اللى رقم تسلسلها اتشاف قبل كده جوه النافذة: أسباب `MSG_DROP` فى العقد هى `HMAC_FAIL` و`EPOCH_MISMATCH`، و`REPLAY` مذكور بس كسبب لـ `EPOCH_NACK`.

القرار: الحزمة المكرّرة جوه النافذة تتسجل `MSG_DROP` بـ `reason=EPOCH_MISMATCH`، وده متسق مع القسم 12 (السيناريو 4 بيسجل الحزمة المعادة بنفس السبب) ومع السطر اللى فوق. والـ `extra` بيوضح الحقيقة كاملة: `link_sequence` و`window_max` و`window=64`.
