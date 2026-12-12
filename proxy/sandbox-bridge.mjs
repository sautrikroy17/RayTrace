/**
 * The sandbox bridge: where a local sandbox's Claude Code hook
 * (worker/sandbox/claude-hook.mjs) sends its transcript. A sandbox in the
 * Lima VM reaches this machine's loopback at 192.168.5.2, and the VM's
 * firewall (worker/sandbox/network.py) lets it reach this one port and no
 * other, so it listens on 127.0.0.1 only.
 *
 * Each request carries the sandbox's token (set at create, kept in
 * ~/.raytrace/sandboxes.json), which names the sandbox, and the transcript's
 * next whole lines from `offset`. `ingest(sandbox, note)` does the rest (the
 * proxy's ingestFromSandbox): an offset that is not where its copy ends is
 * answered 409 with the copy's size, and the hook resends from there.
 */
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { createExternalServiceRegistry } from './external-services.mjs';
import { createGithubConnector } from './connectors/github.mjs';
import { Readable } from 'node:stream';

const MAX_BODY = 4_500_000;
const GEMINI_ROUTE = /^\/raytace\/gemini\/([A-Za-z0-9_-]{40,100})(\/.*)$/;
const GEMINI_PATH = /^\/v1(?:beta)?\/models\/[^/]+:(?:stream)?(?:generateContent|countTokens)$|^\/v1beta\/models(?:\/[^/]+)?$/;
// OpenCode's relay: its config points this path at the proxy, carrying the
// sandbox token in the URL (like Gemini) so the user's provider key travels
// untouched in Authorization / x-api-key. Only the four API paths are relayed.
const OPENCODE_ROUTE = /^\/raytace\/opencode\/([A-Za-z0-9_-]{40,100})(\/.*)$/;
const HERMES_ROUTE = /^\/raytace\/hermes\/([A-Za-z0-9_-]{40,100})(\/.*)$/;
const OPENCODE_PATH = /^\/v1\/(?:models|responses|chat\/completions|messages)$/;

export function startSandboxBridge({
  dataDir,
  port,
  ingest,
  proxyUrl = null,
  maxBody = MAX_BODY,
  externalServices = createExternalServiceRegistry([createGithubConnector()]),
  recordExternalAccess = () => {},
}) {
  async function sandboxEntryFor(token) {
    if (typeof token !== 'string' || token.length < 40) return null;
    try {
      const boxes = JSON.parse(await readFile(join(dataDir, 'sandboxes.json'), 'utf8'));
      const id = Object.keys(boxes).find((key) => boxes[key]?.token === token) ?? null;
      return id ? { id, sandbox: boxes[id] } : null;
    } catch { return null; }
  }

  const server = createServer(async (req, res) => {
    const json = (status, body) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    const urlObj = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = urlObj.pathname;
    if (req.method === 'GET' && pathname === '/raytace/identity') {
      return json(200, { service: 'raytrace-bridge', version: 1 });
    }
    async function relayToProxy(entry, targetPath) {
      const base = typeof proxyUrl === 'function' ? proxyUrl() : proxyUrl;
      if (!base) return json(503, { error: 'Proxy URL unavailable.' });
      const headers = Object.fromEntries(Object.entries(req.headers).filter(([k]) => !['host', 'content-length', 'connection', 'transfer-encoding', 'keep-alive'].includes(k.toLowerCase()) && !k.toLowerCase().startsWith('x-raytace-')));
      headers['x-raytace-session-id'] = entry.id;
      headers['x-raytace-session-started-at'] = entry.sandbox?.created || new Date().toISOString();
      const hasBody = !['GET', 'HEAD'].includes(req.method || '');
      try {
        const up = await fetch(`${base.replace(/\/$/, '')}${targetPath}${urlObj.search}`, { method: req.method, headers, ...(hasBody ? { body: Readable.toWeb(req), duplex: 'half' } : {}) });
        const down = Object.fromEntries(up.headers);
        delete down['content-encoding']; delete down['transfer-encoding']; delete down['content-length'];
        res.writeHead(up.status, down);
        if (up.body) for await (const chunk of up.body) if (!res.write(chunk)) await new Promise((r) => res.once('drain', r));
        return res.end();
      } catch (error) { return json(502, { error: error.message }); }
    }
    const gem = GEMINI_ROUTE.exec(pathname);
    if (gem) {
      const entry = await sandboxEntryFor(gem[1]);
      if (!entry) return json(403, { error: 'Unknown sandbox token.' });
      if (!GEMINI_PATH.test(gem[2])) return json(403, { error: 'Unsupported Gemini bridge path.' });
      return relayToProxy(entry, gem[2]);
    }
    const oc = OPENCODE_ROUTE.exec(pathname) || HERMES_ROUTE.exec(pathname);
    if (oc) {
      const entry = await sandboxEntryFor(oc[1]);
      if (!entry) return json(403, { error: 'Unknown sandbox token.' });
      // The provider's baseURL ends at /v1; its requests append their own path.
      const target = oc[2] === '/v1' ? '/v1/models' : oc[2];
      if (!OPENCODE_PATH.test(target)) return json(403, { error: 'Unsupported agent bridge path.' });
      return relayToProxy(entry, target);
    }
    if (pathname.startsWith('/raytace/external/')) {
      const entry = await sandboxEntryFor(req.headers['x-raytace-sandbox-token']);
      if (!entry) return json(403, { error: 'Unknown sandbox token.' });
      try {
        const handled = await externalServices.dispatch(req, res, {
          pathname,
          sandboxId: entry.id,
          sandbox: entry.sandbox,
          recordAccess: recordExternalAccess,
        });
        if (!handled) return json(404, { error: 'Unknown external service.' });
      } catch (error) {
        if (!res.headersSent) json(500, { error: error.message });
      }
      return;
    }
    if (req.method !== 'POST' || !['/raytace/ingest/claude-code', '/raytace/ingest/codex'].includes(pathname)) return json(404, { error: 'Unknown endpoint.' });
    const entry = await sandboxEntryFor(req.headers['x-raytace-sandbox-token']);
    const sandbox = entry?.id ?? null;
    if (!sandbox) return json(403, { error: 'Unknown sandbox token.' });
    const chunks = []; let size = 0;
    for await (const part of req) {
      size += part.length;
      if (size > maxBody) {
        res.once('finish', () => req.destroy());
        return json(413, { error: 'Request too large.' });
      }
      chunks.push(part);
    }
    let note;
    try { note = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { return json(400, { error: 'Invalid JSON.' }); }
    if (!note || typeof note !== 'object' || Array.isArray(note)) return json(400, { error: 'Expected JSON object.' });
    try {
      const { status, body } = await ingest(sandbox, pathname.endsWith('/codex') ? { ...note, kind: 'codex-prompt' } : note);
      json(status, body);
    } catch (error) { json(500, { error: error.message }); }
  });
  server.on('error', (error) => console.error(`Sandbox bridge on :${port} did not start: ${error.message}. Local sandboxes' Claude Code sessions will not reach the dashboard.`));
  server.listen(port, '127.0.0.1', () => console.log(`Sandbox bridge listening on http://127.0.0.1:${port}`));
  return server;
}
