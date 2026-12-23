import http from 'node:http';
import { URL } from 'node:url';

const DEFAULT_CORS_ORIGIN = '*';
const DEFAULT_MAX_CLIENTS = 100;
const DEFAULT_MAX_CLIENTS_PER_IP = 5;
const DEFAULT_MAX_BUFFER_BYTES = 1024 * 1024;
const DEFAULT_MAX_LAG_LEDGERS = 100;
const DEFAULT_POLL_INTERVAL_MS = 1000;
const DEFAULT_HEARTBEAT_INTERVAL_MS = 15000;
const DEFAULT_MAX_LIMIT = 200;
const DEFAULT_LIMIT = 50;

/**
 * Create the indexer HTTP server.
 *
 * @param {object} deps
 * @param {object} deps.store                Store instance (see store.js)
 * @param {object} [deps.ingester]           Ingester instance (see ingest.js)
 * @param {string} [deps.corsOrigin]         Allowed CORS origin (default '*')
 * @param {number} [deps.maxClients]         Max concurrent SSE clients
 * @param {number} [deps.maxClientsPerIp]    Max concurrent SSE clients per IP
 * @param {number} [deps.maxBufferBytes]     Max buffered bytes per SSE client
 * @param {number} [deps.maxLagLedgers]      Max lag (in ledgers) before /health reports unhealthy
 * @returns {http.Server}
 */
export function createIndexerServer({
  store,
  ingester,
  corsOrigin = DEFAULT_CORS_ORIGIN,
  maxClients = DEFAULT_MAX_CLIENTS,
  maxClientsPerIp = DEFAULT_MAX_CLIENTS_PER_IP,
  maxBufferBytes = DEFAULT_MAX_BUFFER_BYTES,
  maxLagLedgers = DEFAULT_MAX_LAG_LEDGERS,
} = {}) {
  if (!store) throw new Error('createIndexerServer requires a store');

  const clients = new Set();
  const clientsByIp = new Map();

  const server = http.createServer(async (req, res) => {
    applyCors(res, corsOrigin);

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    try {
      const url = new URL(req.url, 'http://localhost');
      const { pathname } = url;

      if (req.method === 'GET' && pathname === '/health') {
        return handleHealth(res, store, maxLagLedgers);
      }

      if (req.method === 'GET' && pathname === '/events') {
        const cursor = url.searchParams.get('cursor');
        const limit = parseLimit(url.searchParams.get('limit'));
        const events = await store.listEvents({ cursor, limit });
        const nextCursor = events.length === limit ? events[events.length - 1].id : null;
        return sendJson(res, 200, { events, nextCursor });
      }

      if (req.method === 'GET' && pathname === '/stats') {
        const stats = await getStats(store);
        return sendJson(res, 200, stats);
      }

      if (req.method === 'GET' && pathname === '/agreements') {
        const address = url.searchParams.get('address');
        if (!address) {
          return sendJson(res, 400, { error: 'address query parameter is required' });
        }
        if (!isValidStellarAddress(address)) {
          return sendJson(res, 400, { error: 'invalid Stellar address' });
        }
        if (typeof store.agreementsForAddress !== 'function') {
          return sendJson(res, 501, { error: 'agreements lookup not supported' });
        }
        const agreements = await store.agreementsForAddress(address);
        return sendJson(res, 200, { address, agreements: agreements ?? [] });
      }

      if (req.method === 'GET' && pathname === '/stream/events') {
        return handleStreamEvents(req, res, {
          store,
          cursor: url.searchParams.get('cursor'),
          clients,
          clientsByIp,
          maxClients,
          maxClientsPerIp,
          maxBufferBytes,
        });
      }

      if (req.method === 'GET' && pathname === '/stream/stats') {
        return handleStreamStats(req, res, {
          store,
          clients,
          clientsByIp,
          maxClients,
          maxClientsPerIp,
          maxBufferBytes,
        });
      }

      return sendJson(res, 404, { error: 'not found' });
    } catch (err) {
      return sendJson(res, 500, { error: err.message });
    }
  });

  server.on('close', () => {
    for (const client of clients) {
      client.close();
    }
    clients.clear();
    clientsByIp.clear();
  });

  return server;
}

// Backwards-compatible alias.
export const createServer = createIndexerServer;

function applyCors(res, corsOrigin) {
  res.setHeader('access-control-allow-origin', corsOrigin);
  res.setHeader('access-control-allow-methods', 'GET, OPTIONS');
  res.setHeader('access-control-allow-headers', 'content-type');
}

function parseLimit(raw) {
  const n = Number.parseInt(raw ?? '', 10);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_LIMIT;
  return Math.min(n, DEFAULT_MAX_LIMIT);
}

// Stellar account addresses are StrKey-encoded ed25519 public keys: 'G' + 55 base32 chars.
const STELLAR_ADDRESS_RE = /^G[A-Z2-7]{55}$/;

function isValidStellarAddress(address) {
  return typeof address === 'string' && STELLAR_ADDRESS_RE.test(address);
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json',
    'content-length': Buffer.byteLength(body),
  });
  res.end(body);
}

async function handleHealth(res, store, maxLagLedgers) {
  let latestLedger = null;
  let latestLedgerAt = null;

  try {
    if (typeof store.getLatestLedger === 'function') {
      latestLedger = await store.getLatestLedger();
    } else if (typeof store.getStats === 'function') {
      const stats = await store.getStats();
      latestLedger = stats?.latestLedger ?? null;
      latestLedgerAt = stats?.latestLedgerAt ?? null;
    }
  } catch (err) {
    return sendJson(res, 503, { ok: false, error: err.message });
  }

  const lag = computeLag(latestLedgerAt, maxLagLedgers);
  const healthy = lag === null || lag <= maxLagLedgers;

  return sendJson(res, healthy ? 200 : 503, {
    ok: healthy,
    latestLedger,
    lag,
    maxLagLedgers,
  });
}

function computeLag(latestLedgerAt, maxLagLedgers) {
  if (!latestLedgerAt) return null;
  const at = typeof latestLedgerAt === 'number' ? latestLedgerAt : Date.parse(latestLedgerAt);
  if (!Number.isFinite(at)) return null;
  const ageMs = Date.now() - at;
  if (ageMs <= 0) return 0;
  // Assume ~5s per ledger; report lag in ledgers.
  return Math.floor(ageMs / 5000);
}

async function getStats(store) {
  if (typeof store.getStats === 'function') {
    return store.getStats();
  }
  if (typeof store.countEvents === 'function') {
    return { events: await store.countEvents() };
  }
  return {};
}

function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.length > 0) {
    return forwarded.split(',')[0].trim();
  }
  return req.socket?.remoteAddress ?? 'unknown';
}

function registerClient(clients, clientsByIp, ip, client, maxClients, maxClientsPerIp) {
  if (clients.size >= maxClients) {
    return { ok: false, reason: 'max clients reached' };
  }
  const ipCount = clientsByIp.get(ip) ?? 0;
  if (ipCount >= maxClientsPerIp) {
    return { ok: false, reason: 'max clients per IP reached' };
  }
  clients.add(client);
  clientsByIp.set(ip, ipCount + 1);
  return { ok: true };
}

function unregisterClient(clients, clientsByIp, ip, client) {
  if (!clients.delete(client)) return;
  const ipCount = clientsByIp.get(ip) ?? 0;
  if (ipCount <= 1) {
    clientsByIp.delete(ip);
  } else {
    clientsByIp.set(ip, ipCount - 1);
  }
}

function handleStreamEvents(req, res, opts) {
  const {
    store,
    cursor,
    clients,
    clientsByIp,
    maxClients,
    maxClientsPerIp,
    maxBufferBytes,
  } = opts;

  const ip = getClientIp(req);
  const client = { ip, res, closed: false, close: null };

  const registration = registerClient(
    clients,
    clientsByIp,
    ip,
    client,
    maxClients,
    maxClientsPerIp,
  );
  if (!registration.ok) {
    return sendJson(res, 429, { error: registration.reason });
  }

  res.writeHead(200, {
    'content-type': 'text/event-stream',
    'cache-control': 'no-cache',
    connection: 'keep-alive',
    'x-accel-buffering': 'no',
  });

  let lastId = cursor ?? null;
  let closed = false;
  let pollTimer = null;
  let heartbeatTimer = null;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    client.closed = true;
    if (pollTimer) clearInterval(pollTimer);
    if (heartbeatTimer) clearInterval(heartbeatTimer);
    unregisterClient(clients, clientsByIp, ip, client);
  };
  client.close = cleanup;

  req.on('close', cleanup);
  res.on('close', cleanup);
  res.on('error', cleanup);

  const write = (chunk) => {
    if (closed) return false;
    if (res.writableLength > maxBufferBytes) {
      // Slow client: drop the connection rather than buffering unbounded data.
      cleanup();
      try {
        res.destroy();
      } catch {
        // ignore
      }
      return false;
    }
    try {
      res.write(chunk);
      return true;
    } catch {
      cleanup();
      return false;
    }
  };

  const flush = async () => {
    if (closed) return;
    const events = await store.listEvents({ cursor: lastId, limit: 100 });
    for (const event of events) {
      if (closed) return;
      if (!write(`id: ${event.id}\n`)) return;
      if (!write(`data: ${JSON.stringify(event)}\n\n`)) return;
      lastId = event.id;
    }
  };

  flush().catch(() => cleanup());

  pollTimer = setInterval(() => {
    flush().catch(() => cleanup());
  }, DEFAULT_POLL_INTERVAL_MS);

  heartbeatTimer = setInterval(() => {
    write(': heartbeat\n\n');
  }, DEFAULT_HEARTBEAT_INTERVAL_MS);
}

function handleStreamStats(req, res, opts) {
  const {
    store,
    clients,
    clientsByIp,
    maxClients,
    maxClientsPerIp,
    maxBufferBytes,
  } = opts;

  const ip = getClientIp(req);
  const client = { ip, res, closed: false, close: null };

  const registration = registerClient(
    clients,
    clientsByIp,
    ip,
    client,
    maxClients,
    maxClientsPerIp,
  );
  if (!registration.ok) {
    return sendJson(res, 429, { error: registration.reason });
  }

  res.writeHead(200, {
    'content-type': 'text/event-stream',
    'cache-control': 'no-cache',
    connection: 'keep-alive',
    'x-accel-buffering': 'no',
  });

  let closed = false;
  let pollTimer = null;
  let heartbeatTimer = null;

  const cleanup = () => {
    if (closed) return;
    closed = true;
    client.closed = true;
    if (pollTimer) clearInterval(pollTimer);
    if (heartbeatTimer) clearInterval(heartbeatTimer);
    unregisterClient(clients, clientsByIp, ip, client);
  };
  client.close = cleanup;

  req.on('close', cleanup);
  res.on('close', cleanup);
  res.on('error', cleanup);

  const write = (chunk) => {
    if (closed) return false;
    if (res.writableLength > maxBufferBytes) {
      cleanup();
      try {
        res.destroy();
      } catch {
        // ignore
      }
      return false;
    }
    try {
      res.write(chunk);
      return true;
    } catch {
      cleanup();
      return false;
    }
  };

  const flush = async () => {
    if (closed) return;
    const stats = await getStats(store);
    write(`data: ${JSON.stringify(stats)}\n\n`);
  };

  flush().catch(() => cleanup());

  pollTimer = setInterval(() => {
    flush().catch(() => cleanup());
  }, DEFAULT_POLL_INTERVAL_MS);

  heartbeatTimer = setInterval(() => {
    write(': heartbeat\n\n');
  }, DEFAULT_HEARTBEAT_INTERVAL_MS);
}
