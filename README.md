# quotasift

API quota and rate-limit fairness verifier。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd quotasift
python -m pip install -e .
python -m quotasift --config config/example.json
python -m quotasift --config config/example.json --format json
python -m quotasift --config config/example.json --fail-on high
```

## 设计要点

- Effective quota is the minimum among all matching policies for a tenant+method.
- tenant='*' is explicitly flagged as a shared bucket, not treated as a default.
- Write endpoints without any policy are separated from uncovered read endpoints.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制退出码；`none` 恒为 0。

## 许可

MIT
