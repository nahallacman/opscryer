# SPDX-License-Identifier: Apache-2.0
"""Regression tests for parameterized SQLiteInMemoryRAMCacheBackend queries."""

from __future__ import annotations

import unittest

from opscryer_abstraction import (
    MultiAgentRAMCacheHub,
    NoDatabaseDictRAMCacheBackend,
    SQLiteInMemoryRAMCacheBackend,
    STANDARD_RAMCACHE_TABLES,
)


class TestSQLiteRAMCacheParameterized(unittest.TestCase):
    """Verify static-table parameterized SQLite RAMCache parity and SQLi safety."""

    def test_01_crud_search_and_execute_query(self) -> None:
        backend = SQLiteInMemoryRAMCacheBackend()
        rec1 = backend.upsert(
            "agent_observations",
            "obs-1",
            {"agent_id": "agent-a", "system_id": "brain", "summary": "kubelet projected token", "_updated_at_epoch": 100.0},
        )
        rec2 = backend.upsert(
            "agent_observations",
            "obs-2",
            {"agent_id": "agent-b", "system_id": "gitlab", "summary": "semgrep static scan", "_updated_at_epoch": 200.0},
        )
        self.assertEqual(rec1["_key"], "obs-1")
        self.assertEqual(rec2["_key"], "obs-2")

        fetched = backend.get("agent_observations", "obs-1")
        self.assertIsNotNone(fetched)
        assert fetched is not None
        self.assertEqual(fetched["summary"], "kubelet projected token")

        selected = backend.select("agent_observations", where={"agent_id": "agent-b"}, limit=10)
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0]["_key"], "obs-2")

        ordered = backend.select("agent_observations", limit=1, order_by="_updated_at_epoch", descending=True)
        self.assertEqual([r["_key"] for r in ordered], ["obs-2"])

        hits = backend.search_text("agent_observations", "projected token", top_k=5)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["_key"], "obs-1")

        # Structured dict and SQL string execute_query forms
        res_sql = backend.execute_query("SELECT * FROM agent_observations WHERE agent_id = ? LIMIT 5", ("agent-a",))
        self.assertEqual([r["_key"] for r in res_sql], ["obs-1"])
        res_dict = backend.execute_query({"op": "search", "table": "agent_observations", "query": "semgrep", "limit": 5})
        self.assertEqual([r["_key"] for r in res_dict], ["obs-2"])

        self.assertTrue(backend.delete("agent_observations", "obs-1"))
        self.assertFalse(backend.delete("agent_observations", "obs-1"))
        self.assertIsNone(backend.get("agent_observations", "obs-1"))

    def test_02_parity_with_dict_backend_export_replace_and_hub_switch(self) -> None:
        sqlite_backend = SQLiteInMemoryRAMCacheBackend()
        dict_backend = NoDatabaseDictRAMCacheBackend()

        for backend in (sqlite_backend, dict_backend):
            backend.upsert("graph_nodes", "node-1", {"agent_id": "a1", "system_id": "k8s", "_updated_at_epoch": 10.0})

        sql_dump = sqlite_backend.export_all_tables()
        dict_dump = dict_backend.export_all_tables()
        self.assertEqual(set(sql_dump.keys()), set(STANDARD_RAMCACHE_TABLES))
        self.assertEqual(set(sql_dump.keys()), set(dict_dump.keys()))
        self.assertEqual(sql_dump["graph_nodes"]["node-1"]["system_id"], "k8s")

        # Replace clears previous rows while keeping empty standard tables registered
        sqlite_backend.replace_all_tables({"custom_table": {"k1": {"agent_id": "a2", "_updated_at_epoch": 20.0}}})
        replaced_dump = sqlite_backend.export_all_tables()
        for tbl in STANDARD_RAMCACHE_TABLES:
            self.assertIn(tbl, replaced_dump)
        self.assertEqual(replaced_dump["graph_nodes"], {})
        self.assertEqual(replaced_dump["custom_table"]["k1"]["agent_id"], "a2")

        # MultiAgentRAMCacheHub hot-swap from sqlite_memory_db -> no_db_dict_ramcache -> sqlite_memory_db
        hub = MultiAgentRAMCacheHub(initial_engine="sqlite_memory_db")
        hub.upsert("jev_receipts", "rec-1", {"agent_id": "jev", "system_id": "opscryer"})
        hub.switch_engine("no_db_dict_ramcache", migrate_data=True)
        self.assertEqual(hub.get("jev_receipts", "rec-1")["system_id"], "opscryer")
        hub.switch_engine("sqlite_memory_db", migrate_data=True)
        self.assertEqual(hub.get("jev_receipts", "rec-1")["system_id"], "opscryer")

    def test_03_sql_injection_table_name_and_empty_name_are_safe(self) -> None:
        backend = SQLiteInMemoryRAMCacheBackend()
        backend.upsert("agent_observations", "safe-1", {"agent_id": "a1", "system_id": "brain"})

        evil_table = "agent_observations; DROP TABLE ramcache_records; --"
        backend.upsert(evil_table, "evil-key", {"agent_id": "attacker"})

        # Original rows and tables remain intact and isolated
        safe_row = backend.get("agent_observations", "safe-1")
        self.assertIsNotNone(safe_row)
        assert safe_row is not None
        self.assertEqual(safe_row["system_id"], "brain")
        self.assertIsNotNone(backend.get(evil_table, "evil-key"))

        with self.assertRaises(ValueError):
            backend.upsert("", "k", {"agent_id": "x"})


if __name__ == "__main__":
    unittest.main()
