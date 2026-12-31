# pq-lab changelog

Behaviour changes, newest first. A behaviour change is a new hostname or an
entry here, never silent.

## 0.1.0

- First public endpoint set: `lab`, `hello`, `pq-only`, `classical`, `mldsa44`,
  `mldsa65`, `mldsa87` and `mixed` under `lab.postquantumindex.org`.
- TLS 1.3 only on every hostname. Unknown or missing SNI receives a fatal
  handshake_failure alert and never a default certificate.
- `hello` and `lab` offer hybrids first, then pure ML-KEM, then classical groups.
  `pq-only` accepts only PQ and hybrid groups. `classical` is the negative
  control. `mldsa87` offers only SecP384r1MLKEM1024 and MLKEM1024.
- Handshake JSON reports K1, K2, K3, K4, A1, A2, A3 and A6 at the hosts that
  can decide them. On the ML-DSA and mixed hosts, receiving the JSON is the A2
  or A3 pass.
- No request bodies are read; no visitor addresses or ClientHello contents are
  stored. Only aggregate counters are kept, flushed hourly to one file.
