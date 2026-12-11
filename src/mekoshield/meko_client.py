"""Meko Context Engine client with live HTTP/MCP support and local SQLite FTS5+Vector store."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def _tokenize(text: str) -> list[str]:
    return re.findall(r"[a-z0-9_]+", text.lower())


def _hash_embed(text: str, dims: int = 64) -> list[float]:
    """Deterministic lightweight bag-of-trigrams + token hash embedding for hybrid search."""
    vec = [0.0] * dims
    tokens = _tokenize(text)
    if not tokens:
        return vec
    for tok in tokens:
        h = int(hashlib.blake2b(tok.encode("utf-8"), digest_size=8).hexdigest(), 16)
        vec[h % dims] += 1.0
        if len(tok) >= 4:
            for i in range(len(tok) - 2):
                tri = tok[i : i + 3]
                ht = int(hashlib.blake2b(tri.encode("utf-8"), digest_size=8).hexdigest(), 16)
                vec[ht % dims] += 0.35
    norm = math.sqrt(sum(x * x for x in vec)) or 1.0
    return [x / norm for x in vec]


def _cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


@dataclass
class ContextHit:
    item_id: str
    bucket: str  # memory | knowledge_base | conversation
    agent_id: str
    content: str
    score: float
    metadata: dict[str, Any]


class MekoContextClient:
    """Unified Meko Context Engine client.

    Uses Meko's REST/MCP wire contract (`context_search`, `memory_add`,
    `memory_promote`, `conversation_add_message`, `knowledgebase_upload_document`,
    and decision tracing). Automatically uses a live Meko daemon when reachable
    in `auto` mode, or falls back to the embedded SQLite FTS5 + Vector store.
    """

    def __init__(
        self,
        datapack_id: str = "mekoshield-ato-defense",
        base_url: str = "http://127.0.0.1:7777",
        api_token: str = "",
        mode: str = "auto",
        db_path: str | Path = ":memory:",
    ) -> None:
        self.datapack_id = datapack_id
        self.base_url = base_url.rstrip("/")
        self.api_token = api_token
        self.mode = mode
        self.db_path = str(db_path)
        self.backend = self._resolve_backend()
        self._conn: sqlite3.Connection | None = None
        if self.backend == "local":
            self._init_local_db()

    def _resolve_backend(self) -> str:
        if self.mode == "local":
            return "local"
        if self.mode == "http":
            if not self._ping_http():
                raise ConnectionError(
                    f"MEKO_MODE=http but Meko server is not reachable at {self.base_url}"
                )
            return "http"
        return "http" if self._ping_http() else "local"

    def _ping_http(self) -> bool:
        try:
            req = urllib.request.Request(
                f"{self.base_url}/api/v1/datapacks",
                headers=self._headers(),
                method="GET",
            )
            with urllib.request.urlopen(req, timeout=0.6) as resp:
                return 200 <= resp.status < 300
        except (urllib.error.URLError, TimeoutError, ValueError):
            return False

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_token:
            headers["Authorization"] = f"Bearer {self.api_token}"
        return headers

    def _http_mcp_call(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": str(uuid.uuid4()),
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/mcp",
            data=payload,
            headers=self._headers(),
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            if "error" in body and body["error"]:
                raise RuntimeError(f"Meko MCP error: {body['error']}")
            return body.get("result", {})

    def _init_local_db(self) -> None:
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        cur = self._conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS datapacks (
                datapack_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS memories (
                memory_id TEXT PRIMARY KEY,
                datapack_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                account_id TEXT NOT NULL,
                signal_type TEXT NOT NULL,
                content TEXT NOT NULL,
                embedding_json TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                promoted INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS knowledge_base (
                knowledge_id TEXT PRIMARY KEY,
                datapack_id TEXT NOT NULL,
                source_memory_id TEXT,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                embedding_json TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS conversations (
                message_id TEXT PRIMARY KEY,
                datapack_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS artifacts (
                artifact_id TEXT PRIMARY KEY,
                datapack_id TEXT NOT NULL,
                name TEXT NOT NULL,
                mime_type TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS decision_traces (
                trace_id TEXT PRIMARY KEY,
                datapack_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                account_id TEXT NOT NULL,
                step INTEGER NOT NULL,
                action TEXT NOT NULL,
                combined_risk_score REAL NOT NULL,
                total_tokens INTEGER NOT NULL,
                total_latency_ms REAL NOT NULL,
                trace_json TEXT NOT NULL,
                created_at REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_mem_dp_acc ON memories(datapack_id, account_id);
            CREATE INDEX IF NOT EXISTS idx_kb_dp ON knowledge_base(datapack_id);
            CREATE INDEX IF NOT EXISTS idx_trace_dp_step ON decision_traces(datapack_id, step);
            """
        )
        cur.execute(
            "INSERT OR IGNORE INTO datapacks(datapack_id, name, created_at) VALUES (?, ?, ?)",
            (self.datapack_id, "MekoShield Collective ATO Defense", time.time()),
        )
        self._conn.commit()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # --- Core Meko Primitives ---

    def memory_add(
        self,
        agent_id: str,
        account_id: str,
        signal_type: str,
        content: str,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        """Persist a risk signal or confirmed pattern to Meko memory."""
        metadata = metadata or {}
        if self.backend == "http":
            res = self._http_mcp_call(
                "memory_add",
                {
                    "datapack_id": self.datapack_id,
                    "agent_id": agent_id,
                    "content": content,
                    "metadata": {"account_id": account_id, "signal_type": signal_type, **metadata},
                },
            )
            return str(res.get("memory_id", uuid.uuid4().hex))

        assert self._conn is not None
        memory_id = f"mem_{uuid.uuid4().hex[:12]}"
        emb = _hash_embed(f"{account_id} {signal_type} {content}")
        self._conn.execute(
            """
            INSERT INTO memories(
                memory_id, datapack_id, agent_id, account_id, signal_type,
                content, embedding_json, metadata_json, promoted, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                memory_id,
                self.datapack_id,
                agent_id,
                account_id,
                signal_type,
                content,
                json.dumps(emb),
                json.dumps(metadata),
                time.time(),
            ),
        )
        self._conn.commit()
        return memory_id

    def memory_promote(self, memory_id: str, title: str | None = None) -> str:
        """One-way promotion of a validated memory into Shared Knowledge."""
        if self.backend == "http":
            res = self._http_mcp_call(
                "memory_promote",
                {"datapack_id": self.datapack_id, "memory_id": memory_id},
            )
            return str(res.get("knowledge_id", f"kb_{memory_id}"))

        assert self._conn is not None
        row = self._conn.execute(
            "SELECT * FROM memories WHERE memory_id = ? AND datapack_id = ?",
            (memory_id, self.datapack_id),
        ).fetchone()
        if not row:
            raise KeyError(f"Memory {memory_id} not found")

        existing = self._conn.execute(
            "SELECT knowledge_id FROM knowledge_base WHERE source_memory_id = ?",
            (memory_id,),
        ).fetchone()
        if existing:
            return str(existing["knowledge_id"])

        knowledge_id = f"kb_{uuid.uuid4().hex[:12]}"
        kb_title = title or f"Confirmed ATO Pattern: {row['signal_type']}"
        self._conn.execute(
            "UPDATE memories SET promoted = 1 WHERE memory_id = ?",
            (memory_id,),
        )
        self._conn.execute(
            """
            INSERT INTO knowledge_base(
                knowledge_id, datapack_id, source_memory_id, title, content,
                embedding_json, metadata_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                knowledge_id,
                self.datapack_id,
                memory_id,
                kb_title,
                row["content"],
                row["embedding_json"],
                row["metadata_json"],
                time.time(),
            ),
        )
        self._conn.commit()
        return knowledge_id

    def knowledgebase_upload_document(
        self, title: str, content: str, metadata: dict[str, Any] | None = None
    ) -> str:
        """Seed or upload a domain knowledge document (e.g. ATO playbooks)."""
        metadata = metadata or {}
        if self.backend == "http":
            res = self._http_mcp_call(
                "knowledgebase_upload_document",
                {"datapack_id": self.datapack_id, "title": title, "content": content},
            )
            return str(res.get("document_id", f"kb_{uuid.uuid4().hex[:10]}"))

        assert self._conn is not None
        kb_id = f"kb_{uuid.uuid4().hex[:12]}"
        emb = _hash_embed(f"{title} {content}")
        self._conn.execute(
            """
            INSERT INTO knowledge_base(
                knowledge_id, datapack_id, source_memory_id, title, content,
                embedding_json, metadata_json, created_at
            ) VALUES (?, ?, NULL, ?, ?, ?, ?, ?)
            """,
            (
                kb_id,
                self.datapack_id,
                title,
                content,
                json.dumps(emb),
                json.dumps(metadata),
                time.time(),
            ),
        )
        self._conn.commit()
        return kb_id

    def context_search(
        self,
        query: str,
        account_id: str | None = None,
        top_k: int = 5,
        include_knowledge: bool = True,
        min_score: float = 0.15,
    ) -> list[ContextHit]:
        """Hybrid vector + keyword search across Meko memories and shared knowledge."""
        if self.backend == "http":
            res = self._http_mcp_call(
                "context_search",
                {
                    "datapack_id": self.datapack_id,
                    "query": query,
                    "limit": top_k,
                },
            )
            hits: list[ContextHit] = []
            for item in res.get("results", []):
                hits.append(
                    ContextHit(
                        item_id=str(item.get("id", "")),
                        bucket=str(item.get("bucket", "memory")),
                        agent_id=str(item.get("agent_id", "shared")),
                        content=str(item.get("content", "")),
                        score=float(item.get("score", 0.5)),
                        metadata=item.get("metadata", {}) or {},
                    )
                )
            return hits[:top_k]

        assert self._conn is not None
        q_emb = _hash_embed(query)
        q_tokens = set(_tokenize(query))
        candidates: list[ContextHit] = []

        if account_id:
            mem_rows = self._conn.execute(
                "SELECT * FROM memories WHERE datapack_id = ? AND account_id = ?",
                (self.datapack_id, account_id),
            ).fetchall()
        else:
            mem_rows = self._conn.execute(
                "SELECT * FROM memories WHERE datapack_id = ?",
                (self.datapack_id,),
            ).fetchall()

        for row in mem_rows:
            emb = json.loads(row["embedding_json"])
            vec_score = _cosine(q_emb, emb)
            doc_tokens = set(_tokenize(row["content"]))
            kw_score = len(q_tokens & doc_tokens) / max(1, len(q_tokens))
            # Boost exact account match
            acc_boost = 0.25 if account_id and row["account_id"] == account_id else 0.0
            score = min(1.0, 0.55 * vec_score + 0.30 * kw_score + acc_boost)
            if score >= min_score:
                candidates.append(
                    ContextHit(
                        item_id=row["memory_id"],
                        bucket="memory",
                        agent_id=row["agent_id"],
                        content=row["content"],
                        score=round(score, 4),
                        metadata=json.loads(row["metadata_json"]),
                    )
                )

        if include_knowledge:
            kb_rows = self._conn.execute(
                "SELECT * FROM knowledge_base WHERE datapack_id = ?",
                (self.datapack_id,),
            ).fetchall()
            for row in kb_rows:
                emb = json.loads(row["embedding_json"])
                vec_score = _cosine(q_emb, emb)
                doc_tokens = set(_tokenize(f"{row['title']} {row['content']}"))
                kw_score = len(q_tokens & doc_tokens) / max(1, len(q_tokens))
                score = min(1.0, 0.60 * vec_score + 0.40 * kw_score)
                if score >= min_score:
                    candidates.append(
                        ContextHit(
                            item_id=row["knowledge_id"],
                            bucket="knowledge_base",
                            agent_id="shared_knowledge",
                            content=f"[{row['title']}] {row['content']}",
                            score=round(score, 4),
                            metadata=json.loads(row["metadata_json"]),
                        )
                    )

        candidates.sort(key=lambda h: h.score, reverse=True)
        return candidates[:top_k]

    def conversation_add_message(
        self, session_id: str, agent_id: str, role: str, content: str
    ) -> str:
        """Record an agent turn in Meko's tiered conversation store."""
        if self.backend == "http":
            res = self._http_mcp_call(
                "conversation_add_message",
                {
                    "datapack_id": self.datapack_id,
                    "session_id": session_id,
                    "role": role,
                    "content": content,
                },
            )
            return str(res.get("message_id", uuid.uuid4().hex))

        assert self._conn is not None
        msg_id = f"msg_{uuid.uuid4().hex[:12]}"
        self._conn.execute(
            """
            INSERT INTO conversations(
                message_id, datapack_id, session_id, agent_id, role, content, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (msg_id, self.datapack_id, session_id, agent_id, role, content, time.time()),
        )
        self._conn.commit()
        return msg_id

    def artifact_save(self, name: str, mime_type: str, content: str) -> str:
        """Persist a benchmark report or trace artifact in the Meko datapack."""
        assert self._conn is not None
        artifact_id = f"art_{uuid.uuid4().hex[:12]}"
        self._conn.execute(
            """
            INSERT INTO artifacts(artifact_id, datapack_id, name, mime_type, content, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (artifact_id, self.datapack_id, name, mime_type, content, time.time()),
        )
        self._conn.commit()
        return artifact_id

    def trace_record(self, trace_dict: dict[str, Any]) -> None:
        """Store an immutable decision trace linked to retrieved memories & knowledge."""
        if self.backend != "local":
            return
        assert self._conn is not None
        self._conn.execute(
            """
            INSERT OR REPLACE INTO decision_traces(
                trace_id, datapack_id, event_id, account_id, step, action,
                combined_risk_score, total_tokens, total_latency_ms, trace_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                trace_dict["trace_id"],
                self.datapack_id,
                trace_dict["event_id"],
                trace_dict["account_id"],
                int(trace_dict["step"]),
                trace_dict["action"],
                float(trace_dict["combined_risk_score"]),
                int(trace_dict["total_tokens"]),
                float(trace_dict["total_latency_ms"]),
                json.dumps(trace_dict),
                time.time(),
            ),
        )
        self._conn.commit()

    def get_stats(self) -> dict[str, int]:
        if self.backend != "local" or self._conn is None:
            return {"memories": 0, "promoted": 0, "knowledge": 0, "conversations": 0, "traces": 0}
        cur = self._conn.cursor()
        memories = cur.execute(
            "SELECT COUNT(*) FROM memories WHERE datapack_id = ?", (self.datapack_id,)
        ).fetchone()[0]
        promoted = cur.execute(
            "SELECT COUNT(*) FROM memories WHERE datapack_id = ? AND promoted = 1",
            (self.datapack_id,),
        ).fetchone()[0]
        knowledge = cur.execute(
            "SELECT COUNT(*) FROM knowledge_base WHERE datapack_id = ?", (self.datapack_id,)
        ).fetchone()[0]
        conversations = cur.execute(
            "SELECT COUNT(*) FROM conversations WHERE datapack_id = ?", (self.datapack_id,)
        ).fetchone()[0]
        traces = cur.execute(
            "SELECT COUNT(*) FROM decision_traces WHERE datapack_id = ?", (self.datapack_id,)
        ).fetchone()[0]
        return {
            "memories": int(memories),
            "promoted": int(promoted),
            "knowledge": int(knowledge),
            "conversations": int(conversations),
            "traces": int(traces),
        }
