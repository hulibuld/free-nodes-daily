import crypto from "node:crypto";
import dns from "node:dns/promises";
import net from "node:net";

const MAX_TARGETS = 200;
const CONCURRENCY = 40;

function isPrivateOrReservedIPv4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmark / fake-ip
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isPrivateOrReservedIP(ip) {
  const ver = net.isIP(ip);
  if (ver === 4) return isPrivateOrReservedIPv4(ip);
  if (ver === 6) {
    const low = ip.toLowerCase();
    if (low === "::" || low === "::1") return true;
    if (low.startsWith("::ffff:")) {
      const mapped = low.slice(7);
      return net.isIP(mapped) === 4 ? isPrivateOrReservedIPv4(mapped) : true;
    }
    if (/^(fc|fd|fe[89ab]|ff)/.test(low)) return true; // ULA, link-local, multicast
    return false;
  }
  return true;
}

async function resolvePublicIP(host) {
  const trimmed = String(host || "").trim().replace(/^\[|\]$/g, "");
  if (!trimmed || trimmed.length > 253) return null;
  if (net.isIP(trimmed)) {
    return isPrivateOrReservedIP(trimmed) ? null : trimmed;
  }
  try {
    const records = await dns.lookup(trimmed, { all: true });
    if (!records.length || records.some((r) => isPrivateOrReservedIP(r.address))) {
      return null;
    }
    return records[0].address;
  } catch {
    return null;
  }
}

function safeBearerEquals(header, expected) {
  if (typeof header !== "string" || !header.startsWith("Bearer ")) return false;
  const provided = Buffer.from(header.slice(7));
  const target = Buffer.from(expected);
  if (provided.length !== target.length) return false;
  return crypto.timingSafeEqual(provided, target);
}

/**
 * 可选免费亚洲 TCP RTT 批量探针（部署到 Vercel Hobby，单区固定 hnd1 东京或 hkg1 香港）。
 * POST /api/probe  {"targets": [{"host": "1.2.3.4", "port": 443}], "timeout_ms": 2500}
 */
function tcpRtt(ip, port, timeoutMs) {
  return new Promise((resolve) => {
    const start = performance.now();
    let sock;
    try {
      sock = net.createConnection({ host: ip, port });
    } catch {
      resolve(null);
      return;
    }
    let done = false;
    const finish = (ms) => {
      if (done) return;
      done = true;
      sock.destroy();
      resolve(ms);
    };
    sock.setTimeout(timeoutMs, () => finish(null));
    sock.once("connect", () => finish(Math.max(1, Math.round(performance.now() - start))));
    sock.once("error", () => finish(null));
  });
}

async function mapWithConcurrency(items, limit, fn) {
  const results = new Array(items.length);
  let cursor = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await fn(items[idx]);
    }
  });
  await Promise.all(workers);
  return results;
}

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "POST only" });

  const expected = process.env.ASIA_PROBE_TOKEN;
  if (!expected) {
    return res.status(503).json({ error: "probe token not configured" });
  }
  if (!safeBearerEquals(req.headers.authorization, expected)) {
    return res.status(401).json({ error: "unauthorized" });
  }

  if (!req.body || typeof req.body !== "object" || Array.isArray(req.body)) {
    return res.status(400).json({ error: "invalid JSON object body" });
  }

  const { targets = [], timeout_ms = 2500 } = req.body;
  const rawList = Array.isArray(targets) ? targets : [];
  const list = rawList.slice(0, MAX_TARGETS);
  const timeout = Math.min(Math.max(Number(timeout_ms) || 2500, 500), 5000);

  const pairs = await mapWithConcurrency(list, CONCURRENCY, async (item) => {
    if (!item || typeof item !== "object") return null;
    const host = typeof item.host === "string" ? item.host.trim() : "";
    const p = Number(item.port);
    if (!host || !Number.isInteger(p) || p < 1 || p > 65535) return null;
    const ip = await resolvePublicIP(host);
    if (!ip) return null;
    const ms = await tcpRtt(ip, p, timeout);
    return ms ? [`${host}:${p}`, ms] : null;
  });

  const results = Object.fromEntries(pairs.filter(Boolean));
  res.status(200).json({
    region: process.env.VERCEL_REGION || "hnd1",
    truncated: Math.max(0, rawList.length - list.length),
    results,
  });
}
