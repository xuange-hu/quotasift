# quotasift


[![ci](https://github.com/xuange-hu/quotasift/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/quotasift/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/quotasift/releases/tag/v1)

API quota and rate-limit fairness verifier。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd quotasift
python -m pip install "quotasift @ git+https://github.com/xuange-hu/quotasift@v1"
python -m quotasift --config config/example.json
python -m quotasift --config config/example.json --format json
python -m quotasift --config config/example.json --fail-on high
```

第一条命令输出：

```text
quotasift report
  policies    : 2
  endpoints   : 2
  findings    : 3
  effective acme:GET: 100/window
  effective acme:POST: 0/window
  [critical] QS004 example.json:4 non-positive limit
             evidence: policy=write limit=0
  [high    ] QS002 example.json:3 shared cross-tenant bucket
             evidence: policy=global-read tenant=* (shared bucket)
  [medium  ] QS003 example.json:3 burst below sustained limit
             evidence: policy=global-read burst=50 limit=100
  note: effective quota is the minimum matching limit; tenant='*' policies are shared buckets
```

## 设计要点

- Effective quota is the minimum among all matching policies for a tenant+method.
- tenant='*' is explicitly flagged as a shared bucket, not treated as a default.
- Write endpoints without any policy are separated from uncovered read endpoints.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 许可

MIT
