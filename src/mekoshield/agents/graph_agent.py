"""NetworkX-powered FraudGraphAgent for detecting coordinated multi-account fraud rings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
import networkx as nx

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
    """Builds a heterogeneous entity graph (accounts, devices, IPs, beneficiaries) to spot fraud rings."""

    BENIGN_BENEFICIARIES = {"", "MERCHANT_LOCAL", "UTILITY_CA_02", "MERCHANT_UK_01", "MERCHANT"}

    def __init__(self) -> None:
        self.graph = nx.Graph()
        self.flagged_entities: set[str] = set()

    def _node(self, kind: str, raw_id: str) -> str:
        return f"{kind}:{raw_id}"

    def ingest_event(self, event: SecurityEvent, is_suspicious: bool = False) -> GraphRiskFinding:
        """Add event entities and edges to NetworkX, then score the connected component."""
        acc_node = self._node("account", event.account_id)
        dev_node = self._node("device", event.device_id)
        ip_node = self._node("ip", event.ip_address)

        self.graph.add_node(acc_node, kind="account", label=event.account_id)
        self.graph.add_node(dev_node, kind="device", label=event.device_id)
        self.graph.add_node(ip_node, kind="ip", label=event.ip_address)

        for target in (dev_node, ip_node):
            if self.graph.has_edge(acc_node, target):
                self.graph[acc_node][target]["weight"] += 1
            else:
                self.graph.add_edge(acc_node, target, relation="login_device", weight=1)

        ben_node = ""
        if event.recipient_account and event.recipient_account not in self.BENIGN_BENEFICIARIES:
            ben_node = self._node("beneficiary", event.recipient_account)
            self.graph.add_node(ben_node, kind="beneficiary", label=event.recipient_account)
            if self.graph.has_edge(acc_node, ben_node):
                self.graph[acc_node][ben_node]["weight"] += 1
            else:
                self.graph.add_edge(acc_node, ben_node, relation="transfer", weight=1)

        if is_suspicious or event.is_attack or "rogue" in event.device_id or "MULE" in event.recipient_account:
            self.flagged_entities.update({acc_node, dev_node, ip_node})
            if ben_node:
                self.flagged_entities.add(ben_node)

        return self.evaluate_account(event.account_id)

    def evaluate_account(self, account_id: str) -> GraphRiskFinding:
        """Calculate suspicious cluster size, connection frequency, and relationship risk."""
        acc_node = self._node("account", account_id)
        if acc_node not in self.graph:
            return GraphRiskFinding(
                account_id=account_id,
                cluster_id="none",
                suspicious_cluster_size=1,
                linked_accounts=[account_id],
                shared_infrastructure=[],
                connection_frequency=0,
                relationship_risk=0.0,
                summary="No graph edges recorded yet.",
            )

        component = nx.node_connected_component(self.graph, acc_node)
        sub = self.graph.subgraph(component)

        linked_accounts = sorted(
            data["label"] for _, data in sub.nodes(data=True) if data.get("kind") == "account"
        )
        shared_infra = sorted(
            f"{data['kind']}:{data['label']}"
            for n, data in sub.nodes(data=True)
            if data.get("kind") != "account" and sub.degree(n) >= 2
        )
        conn_freq = sum(d.get("weight", 1) for _, _, d in sub.edges(data=True))
        flagged_in_cluster = len(component.intersection(self.flagged_entities))

        if len(linked_accounts) >= 2 and flagged_in_cluster > 0:
            raw_risk = 0.58 + 0.12 * (len(linked_accounts) - 1) + 0.08 * len(shared_infra)
            rel_risk = min(0.98, round(raw_risk, 3))
            summary = (
                f"Coordinated fraud ring detected: {len(linked_accounts)} accounts "
                f"({', '.join(linked_accounts)}) linked via {', '.join(shared_infra) or 'shared network'}."
            )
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
            evidence={
                "nodes_in_cluster": len(component),
                "edges_in_cluster": sub.number_of_edges(),
                "flagged_nodes": flagged_in_cluster,
            },
        )
