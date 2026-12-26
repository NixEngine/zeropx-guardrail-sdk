# `zeropx-guardrail` v1.0.0

**Deterministic Prompt Noise-Gate, Out-of-Model SQLite WAL Session Budget Circuit Breaker & Tamper-Evident WORM Audit Receipt SDK for Python AI Agents.**

- **50x Accelerated on Windows x64** via native C++26 `ZeroPxGuardrailRuntime.dll` (`ctypes` zero-copy JSON C ABI: `SHA-256` + `BLAKE3` + `LZ4` + `Zstd` + `SQLite WAL`).
- **100% Cross-Platform Fallback** on Linux / macOS containers using zero-dependency Python stdlib (`sqlite3` WAL + `zlib` MDL + `SHA-256` chained WORM receipts).

## Quick Start

```python
from zeropx_guardrail import GuardrailClient, guardrail_budget

client = GuardrailClient()

# 1. Deduplicate noisy tool/build logs before sending to GPT/Claude/Gemini
cleaned = client.noise_gate("INFO ok\nINFO ok\nINFO ok\nERROR timeout on shard 4\n")
print(cleaned["metrics"])

# 2. Enforce hard out-of-model USD & token caps
@guardrail_budget(client=client, session_id="prod-agent-01", max_usd=2.50, cost_per_call_usd=0.05)
def invoke_llm_step(prompt: str) -> str:
    return "Verified agent output"
```
