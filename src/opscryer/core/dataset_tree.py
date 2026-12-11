# SPDX-License-Identifier: Apache-2.0
"""Normalized Dataset Tree with contiguous DFS pre-order intervals for O(1) bitmask filtering."""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from opscryer.core.layers import (
    GRAPH_LEVEL_IDS,
    GRAPH_LEVEL_MAP,
    classify_node_graph_level,
)


DATASET_TREE_SCHEMA_VERSION = "1.0-normalized-dataset-tree"
PRIMARY_DATASET_ID = "primary_active_graph"


def build_normalized_dataset_tree(datasets: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Build a flat normalized hierarchy with contiguous DFS pre-order intervals ``[dfs_in, dfs_out)``.

    Hierarchy: Dataset -> Repo/Domain Group -> 7 Canonical Levels -> Leaf Graph Nodes.
    """
    tree_nodes: list[dict[str, Any]] = []
    leaf_graph_ids: list[str] = []
    initial_mask: list[int] = []
    root_ids: list[str] = []

    def _new_branch(
        tid: str,
        parent_id: str | None,
        label: str,
        node_kind: str,
        depth: int,
        *,
        dataset_id: str,
        icon: str = "",
        color: str = "#38BDF8",
        graph_node_id: str | None = None,
    ) -> dict[str, Any]:
        obj: dict[str, Any] = {
            "id": tid,
            "parent_id": parent_id,
            "label": label,
            "node_kind": node_kind,
            "depth": depth,
            "dataset_id": dataset_id,
            "icon": icon,
            "color": color,
            "graph_node_id": graph_node_id,
            "children_ids": [],
            "dfs_in": 0,
            "dfs_out": 0,
            "leaf_count": 0,
        }
        tree_nodes.append(obj)
        return obj

    for ds in datasets:
        ds_id = str(ds.get("dataset_id") or PRIMARY_DATASET_ID)
        ds_label = str(ds.get("label") or ds_id)
        enabled_default = 1 if ds.get("enabled_default", True) else 0
        raw_nodes = [n for n in (ds.get("nodes") or ()) if isinstance(n, Mapping) and n.get("id")]

        ds_tree_id = f"ds:{ds_id}"
        ds_branch = _new_branch(ds_tree_id, None, ds_label, "dataset", 0, dataset_id=ds_id, icon="🗂️", color="#38BDF8")
        root_ids.append(ds_tree_id)
        ds_branch["dfs_in"] = len(leaf_graph_ids)

        group_buckets: dict[str, list[Mapping[str, Any]]] = {}
        for node in raw_nodes:
            gkey = str(node.get("repo_id") or node.get("domain") or "graph").strip() or "graph"
            group_buckets.setdefault(gkey, []).append(node)

        for group_key in sorted(group_buckets.keys()):
            group_nodes = group_buckets[group_key]
            group_tid = f"ds:{ds_id}:group:{group_key}"
            group_branch = _new_branch(
                group_tid,
                ds_tree_id,
                group_key.replace("_", " "),
                "group",
                1,
                dataset_id=ds_id,
                icon="📦",
                color="#A855F7",
            )
            ds_branch["children_ids"].append(group_tid)
            group_branch["dfs_in"] = len(leaf_graph_ids)

            lvl_buckets: dict[str, list[Mapping[str, Any]]] = {lid: [] for lid in GRAPH_LEVEL_IDS}
            for node in group_nodes:
                lvl_buckets.setdefault(classify_node_graph_level(node), []).append(node)

            for lid in GRAPH_LEVEL_IDS:
                lvl_nodes = lvl_buckets.get(lid) or []
                if not lvl_nodes:
                    continue
                meta = GRAPH_LEVEL_MAP[lid]
                lvl_tid = f"ds:{ds_id}:group:{group_key}:lvl:{lid}"
                lvl_branch = _new_branch(
                    lvl_tid,
                    group_tid,
                    str(meta["label"]),
                    "level_group",
                    2,
                    dataset_id=ds_id,
                    icon=str(meta["icon"]),
                    color=str(meta["color"]),
                )
                group_branch["children_ids"].append(lvl_tid)
                lvl_branch["dfs_in"] = len(leaf_graph_ids)

                for node in sorted(lvl_nodes, key=lambda x: str(x.get("label") or x["id"]).lower()):
                    gid = str(node["id"])
                    leaf_idx = len(leaf_graph_ids)
                    leaf_graph_ids.append(gid)
                    initial_mask.append(enabled_default)
                    leaf_tid = f"ds:{ds_id}:leaf:{leaf_idx}"
                    leaf_obj = _new_branch(
                        leaf_tid,
                        lvl_tid,
                        str(node.get("label") or gid),
                        "leaf",
                        3,
                        dataset_id=ds_id,
                        icon=str(meta["icon"]),
                        color=str(meta["color"]),
                        graph_node_id=gid,
                    )
                    leaf_obj["dfs_in"] = leaf_idx
                    leaf_obj["dfs_out"] = leaf_idx + 1
                    leaf_obj["leaf_count"] = 1
                    lvl_branch["children_ids"].append(leaf_tid)

                lvl_branch["dfs_out"] = len(leaf_graph_ids)
                lvl_branch["leaf_count"] = lvl_branch["dfs_out"] - lvl_branch["dfs_in"]

            group_branch["dfs_out"] = len(leaf_graph_ids)
            group_branch["leaf_count"] = group_branch["dfs_out"] - group_branch["dfs_in"]

        ds_branch["dfs_out"] = len(leaf_graph_ids)
        ds_branch["leaf_count"] = ds_branch["dfs_out"] - ds_branch["dfs_in"]

    return {
        "schema_version": DATASET_TREE_SCHEMA_VERSION,
        "root_ids": root_ids,
        "total_leaves": len(leaf_graph_ids),
        "total_tree_nodes": len(tree_nodes),
        "leaf_graph_ids": leaf_graph_ids,
        "initial_mask": initial_mask,
        "tree_nodes": tree_nodes,
    }


__all__ = [
    "DATASET_TREE_SCHEMA_VERSION",
    "PRIMARY_DATASET_ID",
    "build_normalized_dataset_tree",
]
