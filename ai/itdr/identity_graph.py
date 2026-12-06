"""itdr/identity_graph.py - graph builder + attack-path agent: "from this identity, what can an attacker reach?"

Purpose
    Model who can reach what in the tenant as a directed graph, then rank the crown jewels reachable
    from a compromised identity. Nodes: users, groups, roles, resources (crown jewels), service
    principals, app permissions. Edges mean "grants access to":

        user  -member_of->  group  -has_role->  role  -controls->  resource
        role  -escalates_to-> role             (e.g. Privileged Role Administrator -> Global Administrator)
        user  -has_role->   role               (direct assignment)
        sp    -has_role->   permission  -escalates_to/controls->  role/resource

    Audit events mutate the graph (an attacker's role assignment ADDS an edge), so attack paths reflect
    the tenant as it is AFTER the attacker's changes.

Outcome
    build_identity_graph(directory, events) -> networkx.DiGraph
    attack_paths(graph, "user002@contoso.example") ->
        [{"target": "Global Administrator", "value": 10, "hops": 2, "score": 3.33, "path": [...]}, ...]
        score = jewel value / (1 + hops): valuable and close beats valuable and far

Production note
    Neo4j (Cypher shortestPath) or BloodHound-style tooling for millions of edges; NetworkX is ideal
    for a laptop and for unit tests.

Used by
    itdr/graph.py (attack_path node).

Uses
    networkx, itdr/normalize.py (Event).
"""
from __future__ import annotations  # postponed annotations

import networkx as nx  # graph data structure and shortest paths

from .normalize import Event  # events that mutate the graph

EDGE_WEIGHT = {"member_of": 1, "has_role": 1, "controls": 1, "escalates_to": 1}  # every hop costs 1 (easy to tune)


def build_identity_graph(directory: dict, events: list[Event] | None = None) -> nx.DiGraph:
    """Build the graph from the directory snapshot, then apply the observed events in time order."""
    g = nx.DiGraph()  # directed: access flows one way
    for u in directory["users"]:  # every user
        g.add_node(u["upn"], kind="user")  # one node per user
        for grp in u["groups"]:  # each of the user's groups
            g.add_node(f"group:{grp}", kind="group")  # group node
            g.add_edge(u["upn"], f"group:{grp}", rel="member_of")  # user is a member of the group
    for grp, roles in directory["group_roles"].items():  # groups that grant roles
        for r in roles:  # each role
            g.add_node(f"role:{r}", kind="role")  # role node
            g.add_edge(f"group:{grp}", f"role:{r}", rel="has_role")  # group grants the role
    upn = {u["id"]: u["upn"] for u in directory["users"]}  # user id -> UPN
    for uid, roles in directory["direct_roles"].items():  # users with directly assigned roles
        for r in roles:  # each role
            g.add_node(f"role:{r}", kind="role")  # role node
            g.add_edge(upn[uid], f"role:{r}", rel="has_role")  # role assigned directly to the user
    for role, targets in directory["role_controls"].items():  # what each role controls
        g.add_node(f"role:{role}", kind="role")  # role node
        for t in targets:  # each controlled thing
            node = f"role:{t}" if t in directory["role_controls"] else f"res:{t}"  # target is a role or a resource
            g.add_node(node, kind="role" if node.startswith("role:") else "resource",
                       jewel=directory["crown_jewels"].get(t, 0))  # value of the target (0 = not a crown jewel)
            # resource edges = controls, role edges = escalates_to
            g.add_edge(f"role:{role}", node, rel="controls" if node.startswith("res:") else "escalates_to")
    for e in events or []:  # replay what happened in the tenant
        apply_event(g, e)  # attacker (and admin) changes add edges
    return g  # the finished graph


def apply_event(g: nx.DiGraph, e: Event) -> None:
    """Keep the graph in sync with what happened in the tenant."""
    if e.event_type == "role_assignment":  # someone got a role
        role = e.details.get("Role.DisplayName")  # e.g. "Global Administrator"
        tgt = e.target.get("name")  # who received it
        if role and tgt:  # both known
            g.add_node(f"role:{role}", kind="role")  # role node
            g.add_node(tgt, kind="user")  # assignee node
            g.add_edge(tgt, f"role:{role}", rel="has_role", via_event=e.event_id)  # remember which event added it
    elif e.event_type in ("sp_created", "sp_app_role", "oauth_consent"):  # an app was created, given a role, or consented to
        sp = f"sp:{e.target.get('name')}"  # service principal node
        g.add_node(sp, kind="service_principal")  # app node
        if e.event_type == "sp_created":  # a new app
            g.add_edge(e.actor, sp, rel="owns", via_event=e.event_id)  # creator owns the app
        perm = e.details.get("AppRole.Value") or e.details.get("ConsentAction.Permissions")  # permission(s) granted
        if perm:  # a permission was granted
            g.add_node(f"perm:{perm}", kind="permission")  # permission node
            g.add_edge(sp, f"perm:{perm}", rel="has_role", via_event=e.event_id)  # app holds the permission
            if "RoleManagement.ReadWrite.Directory" in perm:  # can grant itself Global Admin
                g.add_edge(f"perm:{perm}", "role:Global Administrator", rel="escalates_to")  # path to Global Administrator
            if "Mail.Read" in perm:  # can read users' mail
                g.add_node("res:mailbox:user", kind="resource", jewel=6)  # a generic mailbox jewel (value 6)
                g.add_edge(f"perm:{perm}", "res:mailbox:user", rel="controls")  # permission reaches mailboxes


def attack_paths(g: nx.DiGraph, identity: str, top: int = 5) -> list[dict]:
    """Rank reachable crown jewels from `identity` by value / (1 + path length)."""
    if identity not in g:  # unknown identity (e.g. an IP actor)
        return []  # no paths
    # shortest distance and path from the identity to every reachable node
    lengths, paths = nx.single_source_dijkstra(g, identity, weight=lambda u, v, d: EDGE_WEIGHT.get(d.get("rel"), 1))
    out = []  # ranked targets
    for node, dist in lengths.items():  # every reachable node and its distance
        jewel = g.nodes[node].get("jewel", 0)  # value if it is a crown jewel
        if node.startswith("res:") and jewel:  # a valuable resource
            # a reachable crown-jewel resource
            out.append({"target": node[4:], "value": jewel, "hops": int(dist), "score": round(jewel / (1 + dist), 2),
                        "path": paths[node]})
        if node == "role:Global Administrator":  # Global Admin is a jewel in itself
            # Global Administrator reachable
            out.append({"target": "Global Administrator", "value": 10, "hops": int(dist), "score": round(10 / (1 + dist), 2),
                        "path": paths[node]})
    return sorted(out, key=lambda x: -x["score"])[:top]  # best first
