"""Heterogeneous entity graph agent for detecting coordinated multi-account fraud rings."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any

try:
    import networkx as nx
except ImportError:
    nx = None

from mekoshield.models import SecurityEvent

@dataclass
class GraphRiskFinding:
    account_id: str
    cluster_id: str
    suspicious_cluster_size: int
    linked_accounts: list[str]
    shared_infrastructure: list[str]
    connection_frequency: int
    relationship_risk: float
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)

class FraudGraphAgent:
    """Builds an entity graph (accounts, devices, IPs, beneficiaries) to detect fraud rings."""

    BENIGN_BENEFICIARIES = {"", "MERCHANT_LOCAL", "UTILITY_CA_02", "MERCHANT_UK_01", "MERCHANT"}

    def __init__(self) -> None:
        self.nodes: dict[str, dict[str, str]] = {}
        self.adj: dict[str, dict[str, int]] = {}
        self.flagged_entities: set[str] = set()
        self.graph = nx.Graph() if nx is not None else None

    def _node(self, kind: str, raw_id: str) -> str:
        return f"{kind}:{raw_id}"

    def _add_node(self, node_id: str, kind: str, label: str) -> None:
        self.nodes[node_id] = {"kind": kind, "label": label}
        self.adj.setdefault(node_id, {})
        if self.graph is not None:
            self.graph.add_node(node_id, kind=kind, label=label)

    def _add_edge(self, u: str, v: str, relation: str) -> None:
        self.adj.setdefault(u, {})[v] = self.adj.setdefault(u, {}).get(v, 0) + 1
        self.adj.setdefault(v, {})[u] = self.adj.setdefault(v, {}).get(u, 0) + 1
        if self.graph is not None:
            if self.graph.has_edge(u, v):
                self.graph[u][v]["weight"] += 1
            else:
                self.graph.add_edge(u, v, relation=relation, weight=1)

    def ingest_event(self, event: SecurityEvent, is_suspicious: bool = False) -> GraphRiskFinding:
        acc_node = self._node("account", event.account_id)
        dev_node = self._node("device", event.device_id)
        ip_node = self._node("ip", event.ip_address)

        self._add_node(acc_node, "account", event.account_id)
        self._add_node(dev_node, "device", event.device_id)
        self._add_node(ip_node, "ip", event.ip_address)
        self._add_edge(acc_node, dev_node, "login_device")
        self._add_edge(acc_node, ip_node, "login_ip")

        ben_node = ""
        if event.recipient_account and event.recipient_account not in self.BENIGN_BENEFICIARIES:
            ben_node = self._node("beneficiary", event.recipient_account)
            self._add_node(ben_node, "beneficiary", event.recipient_account)
            self._add_edge(acc_node, ben_node, "transfer")

        if is_suspicious or event.is_attack or "rogue" in event.device_id or "MULE" in event.recipient_account:
            self.flagged_entities.update({acc_node, dev_node, ip_node})
            if ben_node:
                self.flagged_entities.add(ben_node)

        return self.evaluate_account(event.account_id)

    def evaluate_account(self, account_id: str) -> GraphRiskFinding:
        acc_node = self._node("account", account_id)
        if acc_node not in self.nodes:
            return GraphRiskFinding(account_id, "none", 1, [account_id], [], 0, 0.0, "No graph edges recorded yet.")

        visited: set[str] = {acc_node}
        q = deque([acc_node])
        while q:
            curr = q.popleft()
            for nxt in self.adj.get(curr, {}):
                if nxt not in visited:
                    visited.add(nxt)
                    q.append(nxt)

        linked_accounts = sorted(self.nodes[n]["label"] for n in visited if self.nodes[n]["kind"] == "account")
        shared_infra = sorted(
            f"{self.nodes[n]['kind']}:{self.nodes[n]['label']}"
            for n in visited
            if self.nodes[n]["kind"] != "account" and len([x for x in self.adj.get(n, {}) if x in visited]) >= 2
        )
        edge_weights = [
            w for u in visited for v, w in self.adj.get(u, {}).items() if v in visited and u < v
        ]
        conn_freq = sum(edge_weights)
        flagged_in_cluster = len(visited.intersection(self.flagged_entities))

        if len(linked_accounts) >= 2 and flagged_in_cluster > 0:
            raw_risk = 0.58 + 0.12 * (len(linked_accounts) - 1) + 0.08 * len(shared_infra)
            rel_risk = min(0.98, round(raw_risk, 3))
            summary = f"Coordinated fraud ring detected: {len(linked_accounts)} accounts ({', '.join(linked_accounts)}) linked via {', '.join(shared_infra) or 'shared network'}."
        else:
            rel_risk = 0.0
            summary = "Account graph isolated or benign."

        cluster_id = f"ring_{abs(hash(tuple(linked_accounts))) % 10000:04d}"
        return GraphRiskFinding(
            account_id=account_id,
            cluster_id=cluster_id,
            suspicious_cluster_size=len(linked_accounts),
            linked_accounts=linked_accounts,
            shared_infrastructure=shared_infra,
            connection_frequency=conn_freq,
            relationship_risk=rel_risk,
            summary=summary,
            evidence={"nodes_in_cluster": len(visited), "edges_in_cluster": len(edge_weights), "flagged_nodes": flagged_in_cluster},
        )
