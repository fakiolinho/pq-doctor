---
status: sent
notified_at: "2026-12-29"
replied_at: "2026-12-29"
reply_from: g.feretzakis@securagen.ai
from: fakiolasmarios@gmail.com
to: research@securagen.ai
message_id: "<CANtOZduRWU-k=UFU4+i9MrRqVVH80uAy1b5qnjYzPTajsc_srw@mail.gmail.com>"
subject: "pq-doctor self-check on the v2.0.0 lab dataset (144/144) and a question about held-out endpoints"
---
To: research@securagen.ai
Cc: Georgios Feretzakis, Alexandros Papaspyridis
Subject: pq-doctor self-check on the v2.0.0 lab dataset (144/144) and a question about held-out endpoints

Hello Georgios and Alexandros,

Your dataset mattered to us because it gave us an independent, ground-truth check on our per-group probing, not just our own test fixtures. We ran pq-doctor 0.64.0 against the public PQC TLS key-exchange lab dataset v2.0.0 (tag v2.0.0, commit 8c4238c7658fa6747f22ce30091e8d09c416dc22) using the dataset's own selfcheck_v2.py. Release 0.64.0 scored 144 correct, 0 wrong and 0 abstained across the sixteen scored endpoints and 144 accuracy cells, with every raw probe report, the answers file and the official self-check output published here:

https://postquantumindex.org/reports/pqc-tls-lab-selfcheck/

We describe this as a self-check against your ground truth, not as part of your scored results or a certification. The 48 behaviour cells (browser-like outcome, classical forced by HelloRetryRequest, retry behaviour) are not answered yet; the 144 accuracy cells are the ones scored. The report records the ghcr.io lab image digest, the pq-doctor 0.64.0 image digest, the dataset commit and the official self-check hashes. The tool was revised between three runs against the same 16 endpoints. We had no held-out endpoints available.

Two questions:

1. Is there a held-out endpoint set or a planned v2 extension we could run against, so the result is not only against the public scored endpoints?
2. Would you like to review the self-check transcript or suggest corrections to the report before we cite it in our release notes or a post?

We are not asking you to endorse the tool; we would value your check on the method and the wording.

Thank you,
Marios Fakiolas
HelloWorld PC
Post-Quantum Index
https://postquantumindex.org/

## Reply received 2026-12-29

Georgios Feretzakis replied at 15:54 on 2026-12-29. He requested four report changes (headline context, mode, labels and mapping) and confirmed the wording for mentioning the exchange:

> The dataset authors re-ran the offline self-check on the published answers file and obtained the same counts. They did not repeat the handshakes and do not endorse the tool.

All four requested changes were applied in commit `34d5e029db25cc84d77f0352564ad7d233fe0402`.
