import net from "node:net";

/**
 * 可选免费亚洲 TCP RTT 批量探针（部署到 Vercel Hobby，单区固定 hnd1 东京或 hkg1 香港）。
 * POST /api/probe  {"targets": [{"host": "1.2.3.4", "port": 443}], "timeout_ms": 2500}
 */
function tcpRtt(host, port, timeoutMs) {
  return new Promise((resolve) => {
    const start = performance.now();
    const sock = net.createConnection({ host, port });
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

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "POST only" });
  const expected = process.env.ASIA_PROBE_TOKEN;
  if (expected && req.headers.authorization !== `Bearer ${expected}`) {
    return res.status(401).json({ error: "unauthorized" });
  }
  const { targets = [], timeout_ms = 2500 } = req.body || {};
  const list = Array.isArray(targets) ? targets.slice(0, 200) : [];
  const timeout = Math.min(Math.max(Number(timeout_ms) || 2500, 500), 5000);

  const pairs = await Promise.all(
    list.map(async ({ host, port }) => {
      const p = Number(port);
      if (!host || !p) return null;
      const ms = await tcpRtt(String(host), p, timeout);
      return ms ? [`${host}:${p}`, ms] : null;
    })
  );

  const results = Object.fromEntries(pairs.filter(Boolean));
  res.status(200).json({ region: process.env.VERCEL_REGION || "hnd1", results });
}
