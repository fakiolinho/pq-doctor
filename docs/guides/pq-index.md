# Query the Post-Quantum Index

`pq-doctor index` downloads the compact public dataset and prints the measured verdict for a product
version, with its evidence page and signed receipt links.

```sh
pq-doctor index nginx 1.31
pq-doctor index python 3.14 --json
pq-doctor index postgresql 19 --source ./index.json
```

`--source` accepts the public URL (default `https://postquantumindex.org/data/v1/index.json`) or a
local copy of the v1 JSON. The query contacts only the index host and is listed in the contact line
like every other target. Use `--plan` to see the read or contact before it happens.

`pq-doctor code . --online` fetches the same v1 dataset and matches Dockerfile and Compose images to
measured product versions, adding the index verdict, key exchange, test date and evidence URL to the
`code-deploy-runtime` row. Without `--online`, `code` stays offline and uses only its local tag rules.

The data is also available as `/data/v1/index.json`, on npm as
[`postquantumindex-data`](https://www.npmjs.com/package/postquantumindex-data), and on PyPI as
[`postquantumindex-data`](https://pypi.org/project/postquantumindex-data/).

Schema `postquantumindex.verdicts` version `1.1` added the version state `depends_on_base` for measured
versions whose default images disagree; each entry in `versions[].variants` carries `base_os`,
`tls_library_version` and `state` (`ready`, `after_config`, `partial`, `not_ready` or `unknown`).
`unknown` is reserved for untested versions. Version `1.2` adds the eleven profile checks and computed levels to each case row (`profile_version: "1.0"`). Each product also carries a `floor` object (`line`, `cause`, `evidence_keys`, `backport_check`, `status`, per-base-image details); lines below the floor, when listed, use `not_measured_below_floor` and are never counted as not ready.

```sh
npm install postquantumindex-data
pip install postquantumindex-data
pq-index-query python 3.15
```
