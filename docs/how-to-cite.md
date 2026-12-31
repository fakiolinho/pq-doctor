---
description: How to cite pq-doctor and the Post-Quantum Index dataset, including one measured row.
---

# How to cite

Both pq-doctor and the Post-Quantum Index dataset are authored solely by
Marios Fakiolas at HelloWorld PC. The code is MIT licensed; the dataset is
CC BY 4.0.

## Cite pq-doctor

Machine-readable metadata is in
[CITATION.cff](https://github.com/fakiolinho/pq-doctor/blob/main/CITATION.cff).
Concept DOI (all versions): https://doi.org/10.5281/zenodo.25815052

> Fakiolas, M. (2026). *pq-doctor: post-quantum readiness audit, layer by layer*
> (Version 0.65.4) [Computer software]. HelloWorld PC.
> https://doi.org/10.5281/zenodo.25815052

```bibtex
@software{pq_doctor,
  author = {Fakiolas, Marios},
  title = {pq-doctor: post-quantum readiness audit, layer by layer},
  year = {2026},
  version = {0.65.4},
  publisher = {HelloWorld PC},
  url = {https://github.com/fakiolinho/pq-doctor},
  doi = {10.5281/zenodo.25815052},
  note = {MIT licensed}
}
```

## Cite the Post-Quantum Index dataset

The dataset citation metadata is in
[index/CITATION.cff](https://github.com/fakiolinho/pq-doctor/blob/main/index/CITATION.cff)
and is published at
[postquantumindex.org/data/CITATION.cff](https://postquantumindex.org/data/CITATION.cff).

> Fakiolas, M. (2026). *Post-Quantum Index: measured post-quantum readiness of
> software versions* [Dataset]. HelloWorld PC.
> https://postquantumindex.org/data/

```bibtex
@misc{pqindex_dataset,
  author = {Fakiolas, Marios},
  title = {Post-Quantum Index: measured post-quantum readiness of software versions},
  year = {2026},
  publisher = {HelloWorld PC},
  url = {https://postquantumindex.org/data/},
  note = {CC BY 4.0}
}
```

Every product page, report page and the [data page](https://postquantumindex.org/data/)
has a ready-to-copy plain-text and BibTeX citation block that also records the
snapshot date and the first 12 characters of the snapshot tree hash.

## Cite one measured row

When you quote a single result, name the product, version, role and
configuration, then the snapshot date, the first 12 characters of its sha256
and the version page:

> Fakiolas, M. (2026). Post-Quantum Index: nginx 1.31, server, default.
> Snapshot 2026-12-30, sha256 181cb8bef4d7.
> https://postquantumindex.org/nginx/1.31/

The same values are in `results/latest.json` (`id`, `version`, `role`,
`config`) and in `signed/snapshot.json` (`generated_at`, `tree_sha256`). On any
product page, the **Cite this** block fills in the latest measured row for you.

## Method

Read the [methodology](https://postquantumindex.org/methodology/) for evidence
levels, version history, usage-share limits and the dispute process. The
dataset lists exact pinned artifacts, not certifications or security scores.
