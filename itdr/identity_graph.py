"""Graph builder + attack-path agent: "from this identity, what can an attacker reach?"

Nodes: users, groups, roles, resources (crown jewels), service principals.
Edges (directed, "grants access to"):
    user  -member_of->  group  -has_role->  role  -controls->  resource|role
    user  -has_role->   role                     (direct assignment)
    sp    -has_role->   role/app permission
Audit events mutate the graph (an attacker's role assignment ADDS an edge), so
attack paths reflect the tenant as it is *after* the attacker's changes.

Production: Neo4j (Cypher shortestPath, APOC) or BloodHound-style tooling for
millions of edges; NetworkX is perfect for a laptop and for unit tests.
"""
from __future__ import annotations

import networkx as nx

from .normalize import Event

EDGE_WEIGHT = {"member_of": 1, "has_role": 1, "controls": 1, "escalates_to": 1}


def build_identity_graph(directory: dict, events: list[Event] | None = None) -> nx.DiGraph:
    g = nx.DiGraph()
    for u in directory["users"]:
        g.add_node(u["upn"], kind="user")
        for grp in u["groups"]:
            g.add_node(f"group:{grp}", kind="group")
            g.add_edge(u["upn"], f"group:{grp}", rel="member_of")
    for grp, roles in directory["group_roles"].items():
        for r in roles:
            g.add_node(f"role:{r}", kind="role")
            g.add_edge(f"group:{grp}", f"role:{r}", rel="has_role")
    upn = {u["id"]: u["upn"] for u in directory["users"]}
    for uid, roles in directory["direct_roles"].items():
        for r in roles:
            g.add_node(f"role:{r}", kind="role")
            g.add_edge(upn[uid], f"role:{r}", rel="has_role")
    for role, targets in directory["role_controls"].items():
        g.add_node(f"role:{role}", kind="role")
        for t in targets:
            node = f"role:{t}" if t in directory["role_controls"] else f"res:{t}"
            g.add_node(node, kind="role" if node.startswith("role:") else "resource",
                       jewel=directory["crown_jewels"].get(t, 0))
            g.add_edge(f"role:{role}", node, rel="controls" if node.startswith("res:") else "escalates_to")
    for e in events or []:
        apply_event(g, e)
    return g


def apply_event(g: nx.DiGraph, e: Event) -> None:
    """Keep the graph in sync with what happened in the tenant."""
    if e.event_type == "role_assignment":
        role = e.details.get("Role.DisplayName")
        tgt = e.target.get("name")
        if role and tgt:
            g.add_node(f"role:{role}", kind="role")
            g.add_node(tgt, kind="user")
            g.add_edge(tgt, f"role:{role}", rel="has_role", via_event=e.event_id)
    elif e.event_type in ("sp_created", "sp_app_role", "oauth_consent"):
        sp = f"sp:{e.target.get('name')}"
        g.add_node(sp, kind="service_principal")
        if e.event_type == "sp_created":
            g.add_edge(e.actor, sp, rel="owns", via_event=e.event_id)
        perm = e.details.get("AppRole.Value") or e.details.get("ConsentAction.Permissions")
        if perm:
            g.add_node(f"perm:{perm}", kind="permission")
            g.add_edge(sp, f"perm:{perm}", rel="has_role", via_event=e.event_id)
            if "RoleManagement.ReadWrite.Directory" in perm:  # can grant itself Global Admin
                g.add_edge(f"perm:{perm}", "role:Global Administrator", rel="escalates_to")
            if "Mail.Read" in perm:
                g.add_node("res:mailbox:user", kind="resource", jewel=6)
                g.add_edge(f"perm:{perm}", "res:mailbox:user", rel="controls")


def attack_paths(g: nx.DiGraph, identity: str, top: int = 5) -> list[dict]:
    """Rank reachable crown jewels by value / path length."""
    if identity not in g:
        return []
    lengths, paths = nx.single_source_dijkstra(g, identity, weight=lambda u, v, d: EDGE_WEIGHT.get(d.get("rel"), 1))
    out = []
    for node, dist in lengths.items():
        jewel = g.nodes[node].get("jewel", 0)
        if node.startswith("res:") and jewel:
            out.append({"target": node[4:], "value": jewel, "hops": int(dist), "score": round(jewel / (1 + dist), 2),
                        "path": paths[node]})
        if node == "role:Global Administrator":
            out.append({"target": "Global Administrator", "value": 10, "hops": int(dist), "score": round(10 / (1 + dist), 2),
                        "path": paths[node]})
    return sorted(out, key=lambda x: -x["score"])[:top]
