/* SPDX-License-Identifier: Apache-2.0 */
/* Backstage iframe postMessage host bridge with strict origin allowlisting */

import { notify, state } from "./state.js";

let allowedOrigins = new Set();

function isAllowedHostOrigin(origin) {
  if (!origin || origin === "null") return false;
  if (origin === window.location.origin) return true;
  return allowedOrigins.has(origin);
}

function postToParent(message, targetOrigin) {
  if (window.parent === window || !targetOrigin || targetOrigin === "*") {
    return;
  }
  window.parent.postMessage(message, targetOrigin);
}

export function initHostBridge(bootstrapConfig, onHostSnapshot) {
  const list = Array.isArray(bootstrapConfig?.allowed_host_origins)
    ? bootstrapConfig.allowed_host_origins
    : [];
  allowedOrigins = new Set(list.filter((o) => typeof o === "string" && o !== "*"));

  window.addEventListener("message", (event) => {
    if (!isAllowedHostOrigin(event.origin)) {
      return;
    }
    const data = event.data;
    if (!data || typeof data !== "object") {
      return;
    }

    if (data.type === "opscryer:setDelegatedToken") {
      const provider = String(data.provider || "default").trim();
      const token = String(data.token || "").trim();
      const accepted = Boolean(provider && token);
      if (accepted) {
        state.delegatedTokens[provider] = token;
        state.hostOrigin = event.origin;
        notify("auth");
      }
      postToParent(
        { type: "opscryer:delegatedTokenAck", provider, accepted },
        event.origin,
      );
      return;
    }

    if (data.type === "opscryer:clearDelegatedToken") {
      const provider = String(data.provider || "").trim();
      if (provider) {
        delete state.delegatedTokens[provider];
      } else {
        state.delegatedTokens = {};
      }
      notify("auth");
      return;
    }

    if (data.type === "OPSCRYER_HOST_SNAPSHOT" && data.payload && typeof onHostSnapshot === "function") {
      state.hostOrigin = event.origin;
      onHostSnapshot(data.payload);
    }
  });

  // Notify explicitly configured Backstage host origins that the embedded cockpit is ready.
  for (const origin of allowedOrigins) {
    postToParent({ type: "opscryer:ready", version: "2.0.0" }, origin);
    postToParent({ type: "OPSCRYER_READY", version: "2.0.0" }, origin);
  }
}
