from __future__ import annotations

import sqlite3
from pathlib import Path
import pytest
from zeropx_guardrail import (
    BudgetExceededError,
    GuardrailClient,
    GuardrailRuntimeError,
    guardrail_budget,
)


def test_noise_gate_and_worm_tamper_detection(tmp_path: Path) -> None:
    client = GuardrailClient(data_dir=tmp_path / "ledger", force_python_fallback=True)
    assert client.backend == "python-stdlib-fallback"
    res = client.noise_gate("INFO ok\nINFO ok\nINFO ok\nERROR shard timeout\n")
    assert res["ok"] is True
    assert res["metrics"]["lines_kept"] == 2
    assert client.verify_ledger()["chain_valid"] is True
    db = tmp_path / "ledger" / "py_guardrail_ledger.sqlite"
    con = sqlite3.connect(str(db))
    con.execute("UPDATE worm_receipts SET decision = 'TAMPERED' WHERE seq = 1")
    con.commit()
    con.close()
    assert client.verify_ledger()["chain_valid"] is False


def test_budget_breaker_transitions_and_decorator(tmp_path: Path) -> None:
    client = GuardrailClient(data_dir=tmp_path / "b", force_python_fallback=True)
    r1 = client.budget_breaker(session_id="s1", cost_usd=0.5, max_usd=1.0)
    assert r1["allowed"] is True and r1["breaker_state"] == "CLOSED"
    r2 = client.budget_breaker(session_id="s1", cost_usd=0.4, max_usd=1.0)
    assert r2["allowed"] is True and r2["breaker_state"] == "HALF_OPEN"
    r3 = client.budget_breaker(session_id="s1", cost_usd=0.2, max_usd=1.0)
    assert r3["allowed"] is False and r3["breaker_state"] == "OPEN"

    @guardrail_budget(client=client, session_id="s2", max_usd=0.10, cost_per_call_usd=0.06)
    def step() -> str:
        return "ok"

    assert step() == "ok"
    with pytest.raises(BudgetExceededError):
        step()


def test_export_ledger_license_gate_and_attest(tmp_path: Path) -> None:
    free_c = GuardrailClient(data_dir=tmp_path / "free", force_python_fallback=True)
    sample = tmp_path / "doc.txt"
    sample.write_text("provenance", encoding="utf-8")
    att = free_c.file_attest(sample)
    assert att["files_hashed"] == 1
    with pytest.raises(GuardrailRuntimeError):
        free_c.export_ledger()
    pro_c = GuardrailClient(
        data_dir=tmp_path / "pro",
        force_python_fallback=True,
        license_key="ZPX1.unit_test_token",
    )
    pro_c.audit_receipt(action="deploy", input_payload={"v": 1})
    exp = pro_c.export_ledger()
    assert exp["chain_valid"] is True and exp["entries_exported"] == 1
