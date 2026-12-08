/* SPDX-License-Identifier: Apache-2.0 */
/* Top operational currencies bar renderer */

export function renderCurrenciesBar(container, currencies) {
  if (!container) return;
  if (!currencies || typeof currencies !== "object") {
    container.replaceChildren();
    return;
  }

  const chips = [
    ["Nodes", currencies.node_count ?? currencies.total_entities ?? 0],
    ["Edges", currencies.edge_count ?? currencies.total_links ?? 0],
    ["Cluster", String(currencies.cluster_status || "healthy").toUpperCase()],
    ["Ready", `${currencies.ready_nodes ?? 0}/${currencies.total_nodes ?? 0}`],
    ["Restarts", currencies.pod_restarts ?? 0],
    ["Hotspots", currencies.hotspot_count ?? 0],
  ];

  const nodes = chips.map(([label, value]) => {
    const chip = document.createElement("span");
    chip.className = "currency-chip";

    const lbl = document.createElement("span");
    lbl.className = "currency-label";
    lbl.textContent = label;

    const val = document.createElement("span");
    val.className = "currency-value";
    val.textContent = String(value);

    chip.append(lbl, val);
    return chip;
  });

  container.replaceChildren(...nodes);
}
