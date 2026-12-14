# SPDX-License-Identifier: Apache-2.0
"""Headless SpatialGraphContract v1 engine: Okapi BM25 search, BFS shortest-path, drilldown, and delta."""

from __future__ import annotations

from collections import Counter, deque
from copy import deepcopy
import json
import math
import re
from typing import Any

from opscryer.core.contract import (
    CONTRACT_VERSION,
    DOMAINS,
    NODE_FIELDS,
    SEARCH_FIELDS,
    load_default_demo_catalog,
    resolve_external_graph_path,
    validate_spatial_graph_contract,
)
from opscryer.core.event_bus import get_delta, publish_event
from opscryer.core.layers import analyze_selection_graph_levels
from opscryer.security.sanitizer import sanitize_telemetry


def _tokens(text: str) -> list[str]:
    return re.findall(r"[^\W_]+", text.casefold(), flags=re.UNICODE)


def _build_search_index(
    nodes: list[dict[str, Any]],
) -> tuple[list[Counter[str]], list[int], float, Counter[str]]:
    documents = [
        Counter(
            _tokens(
                " ".join(json.dumps(node.get(field, ""), ensure_ascii=False) for field in SEARCH_FIELDS)
            )
        )
        for node in nodes
    ]
    lengths = [sum(doc.values()) for doc in documents]
    average = sum(lengths) / len(documents) if documents else 0.0
    frequencies = Counter(term for doc in documents for term in doc)
    return documents, lengths, average, frequencies


def _rank_bm25(
    nodes: list[dict[str, Any]],
    terms: set[str],
    limit: int,
    k1: float,
    b: float,
    index: tuple[list[Counter[str]], list[int], float, Counter[str]],
) -> list[dict[str, Any]]:
    documents, lengths, average, frequencies = index
    if not average:
        return []
    weighted_terms = [
        (term, math.log(1 + (len(nodes) - frequencies[term] + 0.5) / (frequencies[term] + 0.5)))
        for term in sorted(terms)
    ]
    hits: list[tuple[float, dict[str, Any]]] = []
    for node, doc, length in zip(nodes, documents, lengths):
        score = 0.0
        for term, idf in weighted_terms:
            freq = doc[term]
            if freq:
                score += idf * freq * (k1 + 1) / (freq + k1 * (1 - b + b * length / average))
        if score > 0:
            hits.append((score, node))
    hits.sort(key=lambda hit: (-hit[0], str(hit[1].get("id", ""))))
    return sanitize_telemetry([{**deepcopy(node), "score": score} for score, node in hits[:limit]])


def bm25_search_nodes(
    nodes: list[dict[str, Any]],
    query: str,
    limit: int = 10,
    k1: float = 1.5,
    b: float = 0.75,
) -> list[dict[str, Any]]:
    """Rank node dicts using Okapi BM25 over ``SEARCH_FIELDS`` with zero model dependencies."""
    if not isinstance(query, str):
        raise ValueError("query must be a string")
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("limit must be an integer from 1 to 100")
    if (
        type(k1) not in (int, float)
        or not math.isfinite(k1)
        or k1 <= 0
        or type(b) not in (int, float)
        or not math.isfinite(b)
        or not 0 <= b <= 1
    ):
        raise ValueError("invalid BM25 parameters")
    if not isinstance(nodes, list) or any(not isinstance(node, dict) for node in nodes):
        raise ValueError("nodes must be an array of objects")
    terms = set(_tokens(query))
    if not terms or not nodes:
        return []
    return _rank_bm25(nodes, terms, limit, k1, b, _build_search_index(nodes))


class KnowledgeGraphEngine:
    """Own a validated SpatialGraphContract v1 snapshot; all public results are detached copies."""

    def __init__(self, catalog: dict[str, Any] | None = None, *, allow_empty: bool = False) -> None:
        if catalog is None:
            ext_path = resolve_external_graph_path()
            catalog = (
                json.loads(ext_path.read_text(encoding="utf-8"))
                if ext_path is not None
                else load_default_demo_catalog()
            )
        if allow_empty and isinstance(catalog, dict) and catalog.get("nodes") == []:
            self._catalog = sanitize_telemetry(deepcopy(catalog))
            self._catalog["schema_version"] = CONTRACT_VERSION
            self._catalog["nodes"] = []
            self._catalog["edges"] = []
            self._catalog["node_count"] = 0
            self._catalog["edge_count"] = 0
        else:
            errors = validate_spatial_graph_contract(catalog)
            if errors:
                raise ValueError("; ".join(errors))
            self._catalog = sanitize_telemetry(deepcopy(catalog))
            self._catalog["node_count"] = len(self._catalog["nodes"])
            self._catalog["edge_count"] = len(self._catalog.get("edges", []))
            post_errors = validate_spatial_graph_contract(self._catalog)
            if post_errors:
                raise ValueError("sanitization produced an invalid graph")

        self._by_id: dict[str, dict[str, Any]] = {n["id"]: n for n in self._catalog["nodes"]}
        self._search_index = _build_search_index(self._catalog["nodes"])
        self._adj: dict[str, list[str]] = {nid: [] for nid in self._by_id}
        self._rebuild_adjacency()

    def _rebuild_adjacency(self) -> None:
        neighbors: dict[str, set[str]] = {nid: set() for nid in self._by_id}
        self._adj = {nid: [] for nid in self._by_id}
        links: list[tuple[str, str]] = [
            (node["id"], child)
            for node in self._by_id.values()
            for child in node.get("drilldown_children", [])
            if child in self._by_id
        ]
        links.extend(
            (edge["source"], edge["target"])
            for edge in self._catalog.get("edges", [])
            if edge.get("source") in self._by_id and edge.get("target") in self._by_id
        )
        for src, dst in links:
            for left, right in ((src, dst), (dst, src)):
                if right not in neighbors[left]:
                    neighbors[left].add(right)
                    self._adj[left].append(right)

    def catalog(self) -> dict[str, Any]:
        return deepcopy(self._catalog)

    def drilldown(self, node_id: str) -> dict[str, Any]:
        if not isinstance(node_id, str) or node_id not in self._by_id:
            raise KeyError("unknown node")
        node = self._by_id[node_id]
        children = [self._by_id[cid] for cid in node.get("drilldown_children", []) if cid in self._by_id]
        return deepcopy({"schema_version": CONTRACT_VERSION, "node": node, "children": children})

    def neighborhood(
        self,
        node_id: str,
        *,
        depth: int = 2,
        direction: str = "both",
        relation: str = "",
    ) -> dict[str, Any]:
        """Compute a bounded N-hop BFS neighborhood (inbound & outbound) over edges and containment."""
        if not isinstance(node_id, str) or node_id not in self._by_id:
            raise KeyError("unknown node")
        clamped_depth = max(1, min(4, int(depth or 2)))
        norm_dir = str(direction or "both").strip().lower()
        if norm_dir not in {"both", "inbound", "outbound"}:
            raise ValueError("direction must be 'both', 'inbound', or 'outbound'")
        rel_filter = str(relation or "").strip().lower()

        # Combine explicit edges with structural drilldown_children containment links.
        all_edges: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str]] = set()
        for e in self._catalog.get("edges", []):
            src, dst = str(e.get("source") or ""), str(e.get("target") or "")
            rel = str(e.get("relation") or "links_to")
            if src in self._by_id and dst in self._by_id and (src, dst, rel) not in seen:
                seen.add((src, dst, rel))
                all_edges.append({"source": src, "target": dst, "relation": rel})
        for nid, node in self._by_id.items():
            for cid in node.get("drilldown_children", []):
                if cid in self._by_id and (nid, cid, "contains") not in seen:
                    seen.add((nid, cid, "contains"))
                    all_edges.append({"source": nid, "target": cid, "relation": "contains"})

        out_adj: dict[str, list[dict[str, Any]]] = {}
        in_adj: dict[str, list[dict[str, Any]]] = {}
        for e in all_edges:
            if rel_filter and e["relation"].lower() != rel_filter:
                continue
            out_adj.setdefault(e["source"], []).append(e)
            in_adj.setdefault(e["target"], []).append(e)

        def _bfs_dir(start: str, adj: dict[str, list[dict[str, Any]]], key: str) -> list[dict[str, Any]]:
            visited: dict[str, int] = {start: 0}
            rel_by_node: dict[str, list[str]] = {}
            q: deque[tuple[str, int]] = deque([(start, 0)])
            while q:
                cur, dist = q.popleft()
                if dist >= clamped_depth:
                    continue
                for e in adj.get(cur, ()):
                    nxt = e[key]
                    if nxt == start:
                        continue
                    rel_by_node.setdefault(nxt, [])
                    if e["relation"] not in rel_by_node[nxt]:
                        rel_by_node[nxt].append(e["relation"])
                    if nxt not in visited:
                        visited[nxt] = dist + 1
                        q.append((nxt, dist + 1))
            items = [
                {"hop": hop, "relations": rel_by_node.get(nid, []), "node": deepcopy(self._by_id[nid])}
                for nid, hop in visited.items()
                if hop > 0
            ]
            items.sort(key=lambda item: (item["hop"], str(item["node"]["id"])))
            return items

        inbound = _bfs_dir(node_id, in_adj, "source") if norm_dir in {"both", "inbound"} else []
        outbound = _bfs_dir(node_id, out_adj, "target") if norm_dir in {"both", "outbound"} else []

        sub_ids = {node_id} | {i["node"]["id"] for i in inbound} | {o["node"]["id"] for o in outbound}
        sub_edges = [
            e for e in all_edges
            if (not rel_filter or e["relation"].lower() == rel_filter)
            and e["source"] in sub_ids
            and e["target"] in sub_ids
        ]
        rel_counts: dict[str, int] = {}
        for e in sub_edges:
            rel_counts[e["relation"]] = rel_counts.get(e["relation"], 0) + 1

        return deepcopy({
            "schema_version": CONTRACT_VERSION,
            "focus": self._by_id[node_id],
            "depth": clamped_depth,
            "direction": norm_dir,
            "relation_filter": rel_filter,
            "inbound": inbound,
            "outbound": outbound,
            "nodes": [self._by_id[nid] for nid in sorted(sub_ids)],
            "edges": sub_edges,
            "node_count": len(sub_ids),
            "edge_count": len(sub_edges),
            "relation_counts": dict(sorted(rel_counts.items())),
        })

    def shortest_path(self, source_id: str, target_id: str) -> dict[str, Any]:
        """Find a minimum-hop undirected BFS path over explicit edges and containment links."""
        if not isinstance(source_id, str) or not isinstance(target_id, str):
            raise ValueError("path endpoints must be strings")
        result: dict[str, Any] = {
            "schema_version": CONTRACT_VERSION,
            "source_id": sanitize_telemetry(source_id),
            "target_id": sanitize_telemetry(target_id),
            "path_found": False,
            "hop_count": 0,
            "path_ids": [],
            "path": [],
            "path_nodes": [],
            "ascii_lineage": "",
        }
        if source_id not in self._by_id or target_id not in self._by_id:
            return result
        queue: deque[str] = deque([source_id])
        parents: dict[str, str | None] = {source_id: None}
        while queue:
            current = queue.popleft()
            if current == target_id:
                break
            for neighbor in self._adj.get(current, ()):
                if neighbor not in parents:
                    parents[neighbor] = current
                    queue.append(neighbor)
        if target_id not in parents:
            return result
        path: list[str] = []
        cursor: str | None = target_id
        while cursor is not None:
            path.append(cursor)
            cursor = parents[cursor]
        path.reverse()
        path_nodes = [
            {field: self._by_id[nid][field] for field in ("id", "label", "domain", "kind")}
            for nid in path
        ]
        result.update(
            path_found=True,
            hop_count=len(path) - 1,
            path_ids=path,
            path=path,
            path_nodes=path_nodes,
            ascii_lineage=" -> ".join(f"{n['label']} ({n['id']})" for n in path_nodes),
        )
        return result

    def search(self, query: str, limit: int = 10) -> dict[str, Any]:
        if not isinstance(query, str):
            raise ValueError("query must be a string")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("limit must be an integer from 1 to 100")
        terms = set(_tokens(query))
        hits = (
            _rank_bm25(self._catalog["nodes"], terms, limit, 1.5, 0.75, self._search_index)
            if terms
            else []
        )
        return {
            "schema_version": CONTRACT_VERSION,
            "query": sanitize_telemetry(query),
            "algorithm": "BM25",
            "results": hits,
            "result_count": len(hits),
        }

    def levels(self, selected_ids: list[str] | None = None) -> dict[str, Any]:
        return analyze_selection_graph_levels(self._catalog, selected_ids)

    def delta(self, since_seq: int = 0) -> dict[str, Any]:
        return get_delta(since_seq=since_seq)

    def add_node(self, node: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(node, dict) or "id" not in node:
            raise ValueError("node must be a dictionary containing at least an 'id'")
        nid = str(node["id"])
        if nid in self._by_id:
            raise ValueError(f"node with id '{nid}' already exists")
        sanitized = sanitize_telemetry(deepcopy(node))
        sanitized.setdefault("drilldown_children", [])
        self._catalog["nodes"].append(sanitized)
        self._catalog["node_count"] = len(self._catalog["nodes"])
        self._by_id[nid] = sanitized
        self._rebuild_adjacency()
        self._search_index = _build_search_index(self._catalog["nodes"])
        publish_event("graph", "node_added", {"node": deepcopy(sanitized)})
        return deepcopy(sanitized)

    def update_node(self, node: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(node, dict) or "id" not in node:
            raise ValueError("node must be a dictionary containing at least an 'id'")
        nid = str(node["id"])
        if nid not in self._by_id:
            raise KeyError(f"unknown node '{nid}'")
        sanitized = sanitize_telemetry(deepcopy(node))
        self._by_id[nid].update(sanitized)
        self._rebuild_adjacency()
        self._search_index = _build_search_index(self._catalog["nodes"])
        publish_event("graph", "node_updated", {"node": deepcopy(self._by_id[nid])})
        return deepcopy(self._by_id[nid])

    def remove_node(self, node_id: str) -> dict[str, Any]:
        if not isinstance(node_id, str) or node_id not in self._by_id:
            raise KeyError(f"unknown node '{node_id}'")
        old_node = self._by_id.pop(node_id)
        self._catalog["nodes"] = [n for n in self._catalog["nodes"] if n["id"] != node_id]
        self._catalog["node_count"] = len(self._catalog["nodes"])
        self._catalog["edges"] = [
            e for e in self._catalog.get("edges", [])
            if e.get("source") != node_id and e.get("target") != node_id
        ]
        self._catalog["edge_count"] = len(self._catalog["edges"])
        for n in self._catalog["nodes"]:
            if node_id in n.get("drilldown_children", []):
                n["drilldown_children"] = [c for c in n["drilldown_children"] if c != node_id]
        self._rebuild_adjacency()
        self._search_index = _build_search_index(self._catalog["nodes"])
        publish_event("graph", "node_removed", {"node_id": node_id, "node": deepcopy(old_node)})
        return deepcopy(old_node)

    def add_edge(self, edge: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(edge, dict) or "source" not in edge or "target" not in edge:
            raise ValueError("edge must be a dictionary containing 'source' and 'target'")
        src, dst = str(edge["source"]), str(edge["target"])
        if src not in self._by_id or dst not in self._by_id:
            raise KeyError(f"source or target node not found: source='{src}', target='{dst}'")
        sanitized = sanitize_telemetry(deepcopy(edge))
        self._catalog.setdefault("edges", []).append(sanitized)
        self._catalog["edge_count"] = len(self._catalog["edges"])
        self._rebuild_adjacency()
        publish_event("graph", "edge_added", {"edge": deepcopy(sanitized)})
        return deepcopy(sanitized)

    def contract(self) -> dict[str, Any]:
        """Return a SpatialGraphContract v1 schema summary."""
        return {
            "schema_version": CONTRACT_VERSION,
            "domains": list(DOMAINS),
            "required_node_fields": list(NODE_FIELDS) + ["drilldown_children"],
            "search_fields": list(SEARCH_FIELDS),
        }


__all__ = ["KnowledgeGraphEngine", "bm25_search_nodes"]
