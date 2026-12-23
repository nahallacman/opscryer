/* SPDX-License-Identifier: Apache-2.0 */
/* Backstage iframe postMessage host bridge with strict origin, source, token, and payload validation */

import { notify, state } from "./state.js";

const PROVIDER_KEY_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const PROTOTYPE_POLLUTION_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const MAX_DELEGATED_TOKEN_LEN = 4096;
const MAX_SNAPSHOT_DEPTH = 16;
const MAX_SNAPSHOT_NODES = 2000;
const MAX_SNAPSHOT_EDGES = 5000;
const MAX_SNAPSHOT_ITEMS = 2000;
const BEARER_VALUE_RE = /^\s*bearer\s+\S+/i;

const FORBIDDEN_SECRET_WORDS = new Set([
  "secret", "secrets", "password", "passwords", "passwd", "passphrase", "pwd",
  "privkey", "privatekey", "privatekeys", "apikey", "apikeys", "authorization",
  "kubeconfig", "credential", "credentials", "cookie", "cookies", "bearer",
]);

const FORBIDDEN_SECRET_PAIRS = new Set([
  "api:key", "api:keys", "private:key", "private:keys", "secret:key", "secret:keys",
  "signing:key", "encryption:key", "master:key", "session:key", "ssh:key", "tls:key",
  "ssl:key", "access:key", "auth:token", "access:token", "refresh:token", "bearer:token",
  "session:token", "oauth:token", "csrf:token", "private:token", "id:token",
  "bootstrap:token", "api:token", "gitlab:token", "github:token", "service:token",
  "account:token", "webhook:token", "client:secret",
]);

let allowedOrigins = new Set();
let activeMessageHandler = null;

function normalizeHttpOrigin(rawOrigin) {
  if (typeof rawOrigin !== "string") return null;
  const trimmed = rawOrigin.trim();
  if (!trimmed || trimmed === "*" || trimmed === "null") return null;
  try {
    const parsed = new URL(trimmed);
    // Permit only bare HTTP(S) origins without embedded RFC-3986 credentials.
    if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || parsed.username || parsed.password) {
      return null;
    }
    return parsed.origin;
  } catch {
    return null;
  }
}

function isAllowedHostOrigin(origin) {
  if (typeof origin !== "string" || !origin || origin === "null") return false;
  if (origin === window.location.origin) return true;
  return allowedOrigins.has(origin);
}

function isValidProviderKey(raw) {
  if (typeof raw !== "string") return false;
  const trimmed = raw.trim();
  if (!trimmed || PROTOTYPE_POLLUTION_KEYS.has(trimmed.toLowerCase())) {
    return false;
  }
  return PROVIDER_KEY_RE.test(trimmed);
}

function isValidDelegatedToken(raw) {
  if (typeof raw !== "string" || !raw || raw.length > MAX_DELEGATED_TOKEN_LEN) {
    return false;
  }
  // Reject whitespace, ASCII control bytes, and non-ASCII characters to block header injection.
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code <= 32 || code >= 127) {
      return false;
    }
  }
  return true;
}

function isPlainObject(val) {
  if (!val || typeof val !== "object" || Array.isArray(val)) return false;
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
}

function isForbiddenSecretKey(key) {
  if (typeof key !== "string") return true;
  const trimmed = key.trim();
  if (!trimmed) return false;
  if (PROTOTYPE_POLLUTION_KEYS.has(trimmed) || PROTOTYPE_POLLUTION_KEYS.has(trimmed.toLowerCase())) {
    return true;
  }
  const snake = trimmed
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_");
  const words = snake.split("_").filter(Boolean);
  if (words.length === 1 && (words[0] === "token" || words[0] === "tokens")) {
    return true;
  }
  if (words.some((w) => FORBIDDEN_SECRET_WORDS.has(w))) {
    return true;
  }
  for (let i = 0; i < words.length - 1; i += 1) {
    if (FORBIDDEN_SECRET_PAIRS.has(`${words[i]}:${words[i + 1]}`)) {
      return true;
    }
  }
  return false;
}

function sanitizeNodeUrl(rawUrl) {
  if (typeof rawUrl !== "string") return "";
  const trimmed = rawUrl.trim();
  if (!trimmed) return "";
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return "";
    }
    parsed.username = "";
    parsed.password = "";
    return parsed.href;
  } catch {
    return "";
  }
}

function cloneAndValidateValue(val, depth) {
  if (depth > MAX_SNAPSHOT_DEPTH) return undefined;
  if (val === null || typeof val === "boolean") return val;
  if (typeof val === "number") {
    return Number.isFinite(val) ? val : undefined;
  }
  if (typeof val === "string") {
    if (val.includes("\u0000") || BEARER_VALUE_RE.test(val)) {
      return undefined;
    }
    return val;
  }
  if (Array.isArray(val)) {
    if (val.length > MAX_SNAPSHOT_ITEMS) return undefined;
    const outArr = [];
    for (const item of val) {
      const cleanItem = cloneAndValidateValue(item, depth + 1);
      if (cleanItem === undefined) return undefined;
      outArr.push(cleanItem);
    }
    return outArr;
  }
  if (!isPlainObject(val)) return undefined;
  const outObj = {};
  for (const key of Object.getOwnPropertyNames(val)) {
    if (isForbiddenSecretKey(key)) {
      return undefined;
    }
    const cleanChild = cloneAndValidateValue(val[key], depth + 1);
    if (cleanChild === undefined) {
      return undefined;
    }
    Object.defineProperty(outObj, key, {
      value: cleanChild,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return outObj;
}

function sanitizeHostSnapshotPayload(rawPayload) {
  if (!isPlainObject(rawPayload)) return null;
  if (rawPayload.nodes !== undefined && !Array.isArray(rawPayload.nodes)) return null;
  if (rawPayload.edges !== undefined && !Array.isArray(rawPayload.edges)) return null;
  if (Array.isArray(rawPayload.nodes) && rawPayload.nodes.length > MAX_SNAPSHOT_NODES) return null;
  if (Array.isArray(rawPayload.edges) && rawPayload.edges.length > MAX_SNAPSHOT_EDGES) return null;

  const clean = cloneAndValidateValue(rawPayload, 0);
  if (!isPlainObject(clean)) return null;

  if (Array.isArray(clean.nodes)) {
    const cleanNodes = [];
    for (const node of clean.nodes) {
      // Every snapshot node must be a plain object with a non-empty string identifier.
      if (!isPlainObject(node) || typeof node.id !== "string" || !node.id.trim()) {
        return null;
      }
      if (node.primary_url !== undefined) {
        node.primary_url = sanitizeNodeUrl(node.primary_url);
      }
      if (node.web_url !== undefined) {
        node.web_url = sanitizeNodeUrl(node.web_url);
      }
      if (node.url !== undefined) {
        node.url = sanitizeNodeUrl(node.url);
      }
      cleanNodes.push(node);
    }
    clean.nodes = cleanNodes;
  }

  if (Array.isArray(clean.edges)) {
    for (const edge of clean.edges) {
      // Every snapshot edge must be a plain object with string source and target IDs.
      if (!isPlainObject(edge) || typeof edge.source !== "string" || typeof edge.target !== "string") {
        return null;
      }
    }
  }
  return clean;
}

function ensureNullProtoTokenMap() {
  if (!state.delegatedTokens || Object.getPrototypeOf(state.delegatedTokens) !== null) {
    const cleanMap = Object.create(null);
    if (state.delegatedTokens && typeof state.delegatedTokens === "object") {
      for (const k of Object.keys(state.delegatedTokens)) {
        if (isValidProviderKey(k)) {
          Object.defineProperty(cleanMap, k, {
            value: state.delegatedTokens[k],
            enumerable: true,
            writable: true,
            configurable: true,
          });
        }
      }
    }
    state.delegatedTokens = cleanMap;
  }
  return state.delegatedTokens;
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
  allowedOrigins = new Set(list.map(normalizeHttpOrigin).filter(Boolean));

  if (activeMessageHandler) {
    window.removeEventListener("message", activeMessageHandler);
    activeMessageHandler = null;
  }

  activeMessageHandler = (event) => {
    // Require actual iframe embedding and verify the direct parent window sent the message.
    if (window.parent === window || event.source !== window.parent) {
      return;
    }
    if (!isAllowedHostOrigin(event.origin)) {
      return;
    }
    const data = event.data;
    if (!isPlainObject(data)) {
      return;
    }

    if (data.type === "opscryer:setDelegatedToken") {
      const rawProvider = data.provider === undefined || data.provider === "" ? "default" : data.provider;
      const provider = typeof rawProvider === "string" ? rawProvider.trim() : "";
      const validProvider = isValidProviderKey(provider);
      const validToken = isValidDelegatedToken(data.token);
      const accepted = Boolean(validProvider && validToken);
      if (accepted) {
        const tokenMap = ensureNullProtoTokenMap();
        Object.defineProperty(tokenMap, provider, {
          value: data.token,
          enumerable: true,
          writable: true,
          configurable: true,
        });
        state.hostOrigin = event.origin;
        notify("auth");
      }
      postToParent(
        {
          type: "opscryer:delegatedTokenAck",
          provider: validProvider ? provider : "",
          accepted,
        },
        event.origin,
      );
      return;
    }

    if (data.type === "opscryer:clearDelegatedToken") {
      if (data.provider === undefined || data.provider === "") {
        state.delegatedTokens = Object.create(null);
        notify("auth");
        return;
      }
      const provider = typeof data.provider === "string" ? data.provider.trim() : "";
      if (isValidProviderKey(provider)) {
        const tokenMap = ensureNullProtoTokenMap();
        delete tokenMap[provider];
        notify("auth");
      }
      return;
    }

    if (data.type === "OPSCRYER_HOST_SNAPSHOT" && data.payload && typeof onHostSnapshot === "function") {
      const sanitized = sanitizeHostSnapshotPayload(data.payload);
      if (!sanitized) {
        return;
      }
      state.hostOrigin = event.origin;
      onHostSnapshot(sanitized);
    }
  };

  window.addEventListener("message", activeMessageHandler);

  // Notify explicitly configured Backstage host origins that the embedded cockpit is ready.
  const readyVersion = String(bootstrapConfig?.version || "2.2.0");
  for (const origin of allowedOrigins) {
    postToParent({ type: "opscryer:ready", version: readyVersion }, origin);
    postToParent({ type: "OPSCRYER_READY", version: readyVersion }, origin);
  }
}
