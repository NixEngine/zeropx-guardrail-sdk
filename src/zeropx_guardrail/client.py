from __future__ import annotations

import ctypes
import hashlib
import json
import math
import os
import sqlite3
import sys
import tempfile
import time
import zlib
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional


class GuardrailRuntimeError(RuntimeError):
    """Raised when the native C++26 ZeroPxGuardrailRuntime.dll reports an operational error."""


def _discover_dll(explicit_dll: Optional[str] = None) -> Optional[Path]:
    if sys.platform != "win32":
        return None
    candidates: List[Path] = []
    if explicit_dll:
        candidates.append(Path(explicit_dll))
    if os.environ.get("ZEROPX_GUARDRAIL_DLL"):
        candidates.append(Path(os.environ["ZEROPX_GUARDRAIL_DLL"]))
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        candidates.append(Path(local_app) / "Programs" / "ZeroPxGuardrailMCP" / "bin" / "ZeroPxGuardrailRuntime.dll")
    hub_v101 = Path(__file__).resolve().parents[3] / "00_zeropx_guardrail_mcp_v1_0_1" / "bin" / "ZeroPxGuardrailRuntime.dll"
    candidates.append(hub_v101)
    candidates.append(Path.home() / ".zeropx" / "bin" / "ZeroPxGuardrailRuntime.dll")
    for c in candidates:
        if c.exists():
            return c
    return None


def discover_host_license_key() -> Optional[str]:
    """Locate an activated ZPX1 license token on the current host if available."""
    env_key = os.environ.get("ZEROPX_LICENSE_KEY", "").lstrip("\ufeff").strip()
    if env_key.startswith("ZPX1."):
        return env_key
    candidates: List[Path] = []
    if os.environ.get("ZEROPX_DATA_DIR"):
        candidates.append(Path(os.environ["ZEROPX_DATA_DIR"]) / "license.key")
    if os.environ.get("LOCALAPPDATA"):
        candidates.append(Path(os.environ["LOCALAPPDATA"]) / "ZeroPxGuardrailMCP" / "license.key")
    candidates.append(Path.home() / ".zeropx" / "license.key")
    for p in candidates:
        if p.is_file():
            try:
                tok = p.read_text(encoding="utf-8-sig").lstrip("\ufeff").strip()
                if tok.startswith("ZPX1."):
                    return tok
            except OSError:
                continue
    return None


def _canonical_payload_str(payload: Any) -> str:
    if isinstance(payload, str):
        return payload
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class GuardrailClient:
    """Unified C++26 ctypes + pure-Python cross-platform Guardrail SDK."""

    def __init__(
        self,
        data_dir: Optional[str | Path] = None,
        dll_path: Optional[str] = None,
        force_python_fallback: bool = False,
        license_key: Optional[str] = None,
        auto_discover_host_license: bool = False,
    ) -> None:
        self.data_dir = Path(data_dir) if data_dir else (Path(tempfile.gettempdir()) / "zeropx_py_guardrail")
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._dll: Optional[ctypes.CDLL] = None
        self.dll_file: Optional[Path] = None

        resolved_key = (license_key or "").lstrip("\ufeff").strip()
        if not resolved_key and auto_discover_host_license:
            resolved_key = discover_host_license_key() or ""
        if resolved_key:
            if not resolved_key.startswith("ZPX1."):
                raise ValueError("license_key must start with 'ZPX1.'")
            lf = self.data_dir / "license.key"
            if not lf.exists() or lf.read_text(encoding="utf-8-sig").lstrip("\ufeff").strip() != resolved_key:
                lf.write_text(resolved_key + "\n", encoding="utf-8")
        self._license_key = resolved_key

        if not force_python_fallback:
            found = _discover_dll(dll_path)
            if found is not None:
                try:
                    lib = ctypes.CDLL(str(found))
                    lib.zpx_guardrail_call_json.argtypes = [ctypes.c_char_p]
                    lib.zpx_guardrail_call_json.restype = ctypes.c_void_p
                    lib.zpx_guardrail_free.argtypes = [ctypes.c_void_p]
                    lib.zpx_guardrail_free.restype = None
                    self._dll = lib
                    self.dll_file = found
                except OSError:
                    self._dll = None

        if self._dll is None:
            self._init_fallback_db()

    @property
    def backend(self) -> str:
        return "cpp26-native-dll" if self._dll is not None else "python-stdlib-fallback"

    def _call_native(self, tool: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        assert self._dll is not None
        req = {
            "tool": tool,
            "data_dir": str(self.data_dir),
            "arguments": arguments,
        }
        ptr = self._dll.zpx_guardrail_call_json(json.dumps(req).encode("utf-8"))
        if not ptr:
            raise GuardrailRuntimeError("Null response pointer from ZeroPxGuardrailRuntime.dll")
        try:
            raw = ctypes.string_at(ptr).decode("utf-8")
            parsed = json.loads(raw)
        finally:
            self._dll.zpx_guardrail_free(ptr)
        if not parsed.get("ok", False):
            raise GuardrailRuntimeError(str(parsed.get("error", f"Native {tool} call failed")))
        return parsed

    # ---------------- Fallback SQLite WAL Implementation ----------------
    def _fb_db(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.data_dir / "py_guardrail_ledger.sqlite"), timeout=10.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL")
        return con

    def _init_fallback_db(self) -> None:
        with closing(self._fb_db()) as con, con:
            con.executescript(
                """
                CREATE TABLE IF NOT EXISTS session_budgets (
                    session_id TEXT PRIMARY KEY,
                    breaker_state TEXT NOT NULL,
                    spent_usd REAL NOT NULL,
                    spent_tokens INTEGER NOT NULL,
                    call_count INTEGER NOT NULL,
                    max_usd REAL NOT NULL,
                    max_tokens INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS worm_receipts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts_utc INTEGER NOT NULL,
                    tool_name TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    input_sha256 TEXT NOT NULL,
                    output_sha256 TEXT NOT NULL,
                    prev_sha256 TEXT NOT NULL,
                    entry_sha256 TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                );
                """
            )

    def _fb_append_worm(
        self,
        tool: str,
        actor: str,
        decision: str,
        in_sha: str,
        out_sha: str,
        meta: Dict[str, Any],
    ) -> Dict[str, Any]:
        ts = int(time.time())
        meta_s = json.dumps(meta, sort_keys=True, separators=(",", ":"))
        with closing(self._fb_db()) as con, con:
            row = con.execute("SELECT entry_sha256, seq FROM worm_receipts ORDER BY seq DESC LIMIT 1").fetchone()
            prev_h = row["entry_sha256"] if row else ("0" * 64)
            canonical = f"{ts}|{tool}|{actor}|{decision}|{in_sha}|{out_sha}|{prev_h}|{meta_s}"
            ent_sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            ent_b2 = hashlib.blake2b(canonical.encode("utf-8"), digest_size=32).hexdigest()
            cur = con.execute(
                "INSERT INTO worm_receipts(ts_utc, tool_name, actor, decision, input_sha256, output_sha256, prev_sha256, entry_sha256, metadata_json) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (ts, tool, actor, decision, in_sha, out_sha, prev_h, ent_sha, meta_s),
            )
            return {
                "seq": cur.lastrowid,
                "prev_sha256": prev_h,
                "entry_sha256": ent_sha,
                "entry_blake3": ent_b2,
            }

    # ---------------- Public SDK Methods (All 8 Guardrail Tools) ----------------
    def noise_gate(self, text: str, prune_duplicates: bool = True) -> Dict[str, Any]:
        if not isinstance(text, str):
            raise ValueError("text must be a string")
        raw_b = text.encode("utf-8")
        if len(raw_b) < 1 or len(raw_b) > 4 * 1024 * 1024:
            raise ValueError("text must be between 1 byte and 4 MiB")

        if self._dll is not None:
            return self._call_native("zeropx_noise_gate", {"text": text, "prune_duplicates": bool(prune_duplicates)})

        lines = text.splitlines()
        kept: List[str] = []
        seen = set()
        for ln in lines:
            if prune_duplicates:
                key = ln.strip()
                if not key:
                    continue
                if key in seen:
                    continue
                seen.add(key)
                kept.append(ln.rstrip())
            else:
                kept.append(ln)
        filtered = "\n".join(kept) if prune_duplicates else text
        comp_ratio = len(zlib.compress(raw_b)) / max(1, len(raw_b))
        freq: Dict[int, int] = {}
        for b in raw_b:
            freq[b] = freq.get(b, 0) + 1
        entropy = -sum((c / len(raw_b)) * math.log2(c / len(raw_b)) for c in freq.values())
        orig_tok = (len(raw_b) + 3) // 4
        clean_tok = (len(filtered.encode("utf-8")) + 3) // 4
        saved_tok = max(0, orig_tok - clean_tok)
        in_sha = hashlib.sha256(raw_b).hexdigest()
        out_sha = hashlib.sha256(filtered.encode("utf-8")).hexdigest()
        rec = self._fb_append_worm(
            "zeropx_noise_gate",
            "py-sdk",
            "ALLOW",
            in_sha,
            out_sha,
            {"lines_kept": len(kept), "tokens_saved": saved_tok},
        )
        return {
            "ok": True,
            "decision": "ALLOW",
            "cleaned_text": filtered,
            "metrics": {
                "input_bytes": len(raw_b),
                "cleaned_bytes": len(filtered.encode("utf-8")),
                "lines_in": len(lines),
                "lines_kept": len(kept),
                "compression_ratio": round(comp_ratio, 4),
                "entropy_bits": round(entropy, 4),
                "estimated_tokens_in": orig_tok,
                "estimated_tokens_out": clean_tok,
                "estimated_tokens_saved": saved_tok,
            },
            "receipt": rec,
        }

    def budget_breaker(
        self,
        *,
        session_id: str,
        cost_usd: float,
        max_usd: float = 5.0,
        tokens: int = 0,
        max_tokens: int = 500_000,
        reset_breaker: bool = False,
    ) -> Dict[str, Any]:
        if not isinstance(session_id, str) or not session_id.strip() or len(session_id) > 128:
            raise ValueError("session_id must be a non-empty string <= 128 chars")
        cost_f = float(cost_usd)
        max_usd_f = float(max_usd)
        tok_i = int(tokens)
        max_tok_i = int(max_tokens)
        if (
            not math.isfinite(cost_f)
            or not math.isfinite(max_usd_f)
            or cost_f < 0.0
            or tok_i < 0
            or max_usd_f <= 0.0
            or max_tok_i <= 0
        ):
            raise ValueError("Budget parameters must be finite, non-negative, and caps strictly positive")

        if self._dll is not None:
            return self._call_native(
                "zeropx_budget_breaker",
                {
                    "session_id": session_id,
                    "cost_usd": cost_f,
                    "max_usd": max_usd_f,
                    "tokens": tok_i,
                    "max_tokens": max_tok_i,
                    "reset": bool(reset_breaker),
                },
            )

        with closing(self._fb_db()) as con, con:
            row = con.execute("SELECT * FROM session_budgets WHERE session_id = ?", (session_id,)).fetchone()
            if row and not reset_breaker:
                state = row["breaker_state"]
                spent_usd = float(row["spent_usd"])
                spent_tok = int(row["spent_tokens"])
                calls = int(row["call_count"])
            else:
                state, spent_usd, spent_tok, calls = "CLOSED", 0.0, 0, 0

            if state == "OPEN":
                allowed, decision = False, "HALT_BREAKER_OPEN"
            elif spent_usd + cost_f > max_usd_f:
                state, allowed, decision = "OPEN", False, "HALT_USD_CAP_EXCEEDED"
            elif spent_tok + tok_i > max_tok_i:
                state, allowed, decision = "OPEN", False, "HALT_TOKEN_CAP_EXCEEDED"
            else:
                spent_usd += cost_f
                spent_tok += tok_i
                calls += 1
                state = "HALF_OPEN" if (spent_usd >= 0.85 * max_usd_f or spent_tok >= int(0.85 * max_tok_i)) else "CLOSED"
                allowed, decision = True, "ALLOW"

            con.execute(
                "INSERT OR REPLACE INTO session_budgets VALUES (?,?,?,?,?,?,?)",
                (session_id, state, spent_usd, spent_tok, calls, max_usd_f, max_tok_i),
            )
        in_sha = hashlib.sha256(
            _canonical_payload_str({"session_id": session_id, "cost_usd": cost_f, "tokens": tok_i}).encode("utf-8")
        ).hexdigest()
        out_sha = hashlib.sha256(
            _canonical_payload_str({"decision": decision, "state": state, "spent_usd": round(spent_usd, 6)}).encode("utf-8")
        ).hexdigest()
        rec = self._fb_append_worm(
            "zeropx_budget_breaker", "py-sdk", decision, in_sha, out_sha, {"session_id": session_id, "breaker_state": state}
        )
        return {
            "ok": True,
            "session_id": session_id,
            "allowed": allowed,
            "decision": decision,
            "breaker_state": state,
            "ledger_state": {
                "spent_usd": round(spent_usd, 6),
                "max_usd": max_usd_f,
                "remaining_usd": round(max(0.0, max_usd_f - spent_usd), 6),
                "spent_tokens": spent_tok,
                "max_tokens": max_tok_i,
                "call_count": calls,
            },
            "receipt": rec,
        }

    def audit_receipt(
        self,
        *,
        action: str,
        input_payload: Any,
        output_payload: Any = "",
        actor: str = "py-sdk",
        decision: str = "RECORDED",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not action or not str(action).strip():
            raise ValueError("action must be non-empty")
        meta = metadata if metadata is not None else {}
        if not isinstance(meta, dict):
            raise ValueError("metadata must be a dict")
        if self._dll is not None:
            return self._call_native(
                "zeropx_audit_receipt",
                {
                    "action": action,
                    "actor": actor,
                    "decision": decision,
                    "input_payload": input_payload,
                    "output_payload": output_payload,
                    "metadata": meta,
                },
            )
        in_sha = hashlib.sha256(_canonical_payload_str(input_payload).encode("utf-8")).hexdigest()
        out_sha = hashlib.sha256(_canonical_payload_str(output_payload).encode("utf-8")).hexdigest()
        rec = self._fb_append_worm(action, actor, decision, in_sha, out_sha, meta)
        return {
            "ok": True,
            "action": action,
            "input_sha256": in_sha,
            "output_sha256": out_sha,
            "receipt": rec,
        }

    def verify_ledger(self) -> Dict[str, Any]:
        if self._dll is not None:
            return self._call_native("zeropx_verify_ledger", {})

        with closing(self._fb_db()) as con:
            rows = con.execute("SELECT * FROM worm_receipts ORDER BY seq ASC").fetchall()
        expected_prev = "0" * 64
        head = expected_prev
        for r in rows:
            canonical = (
                f"{r['ts_utc']}|{r['tool_name']}|{r['actor']}|{r['decision']}|"
                f"{r['input_sha256']}|{r['output_sha256']}|{r['prev_sha256']}|{r['metadata_json']}"
            )
            calc = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if r["prev_sha256"] != expected_prev or calc != r["entry_sha256"]:
                return {"ok": True, "chain_valid": False, "entries_verified": int(r["seq"]) - 1}
            expected_prev = calc
            head = calc
        return {"ok": True, "chain_valid": True, "entries_verified": len(rows), "head_sha256": head}

    def file_attest(self, path: str | Path, max_files: int = 64) -> Dict[str, Any]:
        target = Path(path)
        if not target.exists():
            raise FileNotFoundError(f"Target path does not exist: {target}")
        max_f = max(1, min(int(max_files), 500))
        if self._dll is not None:
            return self._call_native("zeropx_file_attest", {"path": str(target), "max_files": max_f})

        files: List[Dict[str, Any]] = []
        candidates = [target] if target.is_file() else [p for p in sorted(target.rglob("*")) if p.is_file()]
        for fp in candidates[:max_f]:
            raw = fp.read_bytes()
            files.append(
                {
                    "path": str(fp),
                    "size_bytes": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "blake2b_256": hashlib.blake2b(raw, digest_size=32).hexdigest(),
                }
            )
        manifest_sha = hashlib.sha256(_canonical_payload_str(files).encode("utf-8")).hexdigest()
        rec = self._fb_append_worm(
            "zeropx_file_attest", "py-sdk", "ATTESTED", manifest_sha, manifest_sha, {"files_hashed": len(files)}
        )
        return {"ok": True, "files_hashed": len(files), "manifest_sha256": manifest_sha, "files": files, "receipt": rec}

    def ifes_microstate(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        if not isinstance(events, list) or not events:
            raise ValueError("events must be a non-empty list of market event dicts")
        if self._dll is not None:
            return self._call_native("zeropx_ifes_microstate", {"events": events})

        imbalances = [float(ev.get("imbalance", 0.0)) for ev in events]
        spreads = [max(0.0, float(ev.get("spread", 0.0))) for ev in events]
        mean_imb = sum(imbalances) / len(imbalances)
        mean_spr = sum(spreads) / len(spreads)
        in_sha = hashlib.sha256(_canonical_payload_str(events).encode("utf-8")).hexdigest()
        rec = self._fb_append_worm(
            "zeropx_ifes_microstate", "py-sdk", "OBSERVED", in_sha, in_sha, {"events": len(events)}
        )
        return {
            "ok": True,
            "events_processed": len(events),
            "mean_imbalance": round(mean_imb, 6),
            "mean_spread": round(mean_spr, 6),
            "receipt": rec,
        }

    def license_status(self) -> Dict[str, Any]:
        if self._dll is not None:
            return self._call_native("zeropx_license_status", {})
        return {
            "ok": True,
            "backend": "python-stdlib-fallback",
            "tier": "PRO" if self._license_key.startswith("ZPX1.") else "FREE",
            "daily_call_limit": 1_000_000 if self._license_key.startswith("ZPX1.") else 500,
        }

    def export_ledger(
        self,
        output_path: Optional[str | Path] = None,
        include_inline: Optional[bool] = None,
    ) -> Dict[str, Any]:
        args: Dict[str, Any] = {}
        if output_path is not None:
            args["output_path"] = str(output_path)
        if include_inline is not None:
            args["include_inline"] = bool(include_inline)
        if self._dll is not None:
            return self._call_native("zeropx_export_ledger", args)

        if not self._license_key.startswith("ZPX1."):
            raise GuardrailRuntimeError(
                "zeropx_export_ledger requires an active PRO or ENTERPRISE ZPX1 license"
            )
        ver = self.verify_ledger()
        if not ver.get("chain_valid", False):
            raise GuardrailRuntimeError("Refusing forensic JSONL export: WORM ledger failed integrity verification")
        with closing(self._fb_db()) as con:
            rows = con.execute("SELECT * FROM worm_receipts ORDER BY seq ASC").fetchall()
        inc = bool(include_inline) if include_inline is not None else (output_path is None)
        entries: List[Dict[str, Any]] = []
        lines: List[str] = []
        for r in rows:
            obj = dict(r)
            lines.append(json.dumps(obj, sort_keys=True, separators=(",", ":")))
            if inc:
                entries.append(obj)
        jsonl_str = ("\n".join(lines) + "\n") if lines else ""
        raw_b = jsonl_str.encode("utf-8")
        res: Dict[str, Any] = {
            "ok": True,
            "backend": "python-stdlib-fallback",
            "tier": "PRO",
            "chain_valid": True,
            "entries_exported": len(rows),
            "head_sha256": ver.get("head_sha256", "0" * 64),
            "export_sha256": hashlib.sha256(raw_b).hexdigest(),
            "bytes_exported": len(raw_b),
        }
        if output_path is not None:
            out_p = Path(output_path).resolve()
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes(raw_b)
            res["output_path"] = str(out_p)
        if inc:
            res["jsonl"] = jsonl_str
            res["entries"] = entries
        return res
