"""Identity graph and potential attack paths (NetworkX, deterministic, no AI).

Every edge comes from one collected evidence record. Edges that exist only through eligibility (PIM) are marked
`potential`. A path shows access the evidence says is reachable; it is never evidence of an executed attack.
"""

from __future__ import annotations

from typing import Any

import networkx as nx

from app.repositories.memory import EvidenceRecord
from app.rules import (
    HIGH_IMPACT_APP_PERMISSIONS,
    azure_assignment_privileged,
    directory_role_privileged,
)

MAX_PATH_EDGES = 4
MAX_PATHS = 20
PATH_STATEMENT = "Potential path: shows reachable access, not an executed attack."


def _subject(principal: str) -> str:
    return f"user:{principal}" if "@" in principal else f"group:{principal}"


def build_graph(evidence: list[EvidenceRecord], identities: list[str], service_principals: list[str]) -> nx.MultiDiGraph:
    g = nx.MultiDiGraph()
    for upn in identities:
        g.add_node(f"user:{upn}", type="user", label=upn, critical=False)
    for sp in service_principals:
        g.add_node(f"service_principal:{sp}", type="service_principal", label=sp, critical=False)

    def edge(src: str, dst: str, kind: str, e: EvidenceRecord, *, critical: bool = False, potential: bool = False,
             detail: str | None = None) -> None:
        for node in (src, dst):
            if node not in g:
                kind_, label = node.split(":", 1)
                g.add_node(node, type=kind_, label=label, critical=False)
        g.nodes[dst]["critical"] = g.nodes[dst]["critical"] or critical
        g.add_edge(src, dst, kind=kind, evidence_id=e.evidence_id, potential=potential, detail=detail, privileged=critical)

    for e in evidence:
        if e.collection_status != "collected":
            continue
        f = e.normalized_fields
        principal = str(f.get("principal") or (e.entity_references or [""])[0])
        if e.source_type == "group_memberships":
            for grp in f.get("groups") or []:
                edge(_subject(principal), f"group:{grp.get('displayName')}", "member_of", e)
        elif e.source_type in {"directory_role_assignments", "eligible_roles"}:
            eligible = e.source_type == "eligible_roles"
            for r in f.get("eligible_roles" if eligible else "active_roles") or []:
                edge(_subject(principal), f"directory_role:{r['role']}", "eligible_for" if eligible else "has_role", e,
                     critical=directory_role_privileged(r), potential=eligible)
        elif e.source_type == "azure_rbac_assignments":
            for a in f.get("assignments") or []:
                src = f"group:{a['inherited_from']}" if a.get("inherited_from") else _subject(principal)
                edge(src, f"azure_scope:{a.get('scope')}", "azure_role", e,
                     critical=azure_assignment_privileged(a), detail=a["role"])
        elif e.source_type == "service_principal_owners":
            for owner in f.get("owners") or []:
                if who := owner.get("userPrincipalName") or owner.get("displayName"):
                    edge(f"user:{who}", f"service_principal:{principal}", "owns", e)
        elif e.source_type == "owned_service_principals":
            for sp in f.get("owned") or []:
                edge(_subject(principal), f"service_principal:{sp.get('id')}", "owns", e)
        elif e.source_type == "service_principal_app_roles":
            for r in f.get("app_roles") or []:
                edge(f"service_principal:{principal}", f"api:{r.get('resourceDisplayName')}", "app_permission", e,
                     critical=r.get("permission") in HIGH_IMPACT_APP_PERMISSIONS, detail=r.get("permission"))
        elif e.source_type == "SigninLogs" and str(f.get("ResultType")) == "0" and f.get("IPAddress"):
            edge(f"user:{f.get('UserPrincipalName')}", f"ip:{f.get('IPAddress')}", "signed_in_from", e)
    return g


def attack_paths(g: nx.MultiDiGraph, sources: list[str]) -> list[dict[str, Any]]:
    """Paths of at most MAX_PATH_EDGES edges from incident identities to critical nodes, shortest first."""
    targets = {n for n, data in g.nodes(data=True) if data["critical"]}
    paths: list[dict[str, Any]] = []
    for source in (f"user:{s}" if f"user:{s}" in g else f"service_principal:{s}" for s in sources):
        if source not in g or not targets - {source}:
            continue
        for edges in nx.all_simple_edge_paths(g, source, targets - {source}, cutoff=MAX_PATH_EDGES):
            # Only an edge that grants the critical access may end a path (e.g. not a low-impact permission edge).
            last = g.edges[edges[-1]]
            if last["kind"] in {"app_permission", "azure_role"} and not last["privileged"]:
                continue
            steps = [{"from": u, "to": v, "kind": g.edges[u, v, k]["kind"], "detail": g.edges[u, v, k]["detail"],
                      "evidence_id": g.edges[u, v, k]["evidence_id"]} for u, v, k in edges]
            paths.append({"source": source, "target": edges[-1][1], "steps": steps,
                          "potential": any(g.edges[x]["potential"] for x in edges), "statement": PATH_STATEMENT})
            if len(paths) >= MAX_PATHS:
                break
        if len(paths) >= MAX_PATHS:
            break
    return sorted(paths, key=lambda p: len(p["steps"]))


def graph_summary(g: nx.MultiDiGraph) -> dict[str, Any]:
    return {
        "nodes": [{"id": n, **data} for n, data in g.nodes(data=True)],
        "edges": [{"from": u, "to": v, "kind": d["kind"], "detail": d["detail"], "evidence_id": d["evidence_id"],
                   "potential": d["potential"]} for u, v, d in g.edges(data=True)],
    }
