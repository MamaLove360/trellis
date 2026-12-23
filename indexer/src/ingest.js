import { EventEmitter } from 'node:events'
import { decodeBytesHex, decodeSymbol, decodeAgreementParties } from './scval.js'

const PAGE_LIMIT = 100
const RPC_TIMEOUT_MS = 30_000

async function rpcCall(rpcUrl, method, params) {
  const response = await fetch(rpcUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(RPC_TIMEOUT_MS),
  })
  if (!response.ok) throw new Error(`RPC HTTP ${response.status}`)
  const json = await response.json()
  if (json.error) {
    const err = new Error(`RPC error ${json.error.code}: ${json.error.message}`)
    err.rpcCode = json.error.code
    throw err
  }
  return json.result
}

const AGREEMENT_CREATED_TYPES = new Set(['trls_crte', 'created'])

function normalize(raw, contractId, log = console) {
  const topic = Array.isArray(raw.topic) ? raw.topic : []
  const eventType = topic[0] ? decodeSymbol(topic[0]) : null
  const valueXdr = raw.value?.xdr ?? raw.value ?? null
  const event = {
    id: raw.id ?? raw.pagingToken,
    ledger: raw.ledger,
    ledgerClosedAt: raw.ledgerClosedAt,
    txHash: raw.txHash,
    contractId: raw.contractId ?? contractId,
    eventType,
    agreementId: topic[1] ? decodeBytesHex(topic[1]) : null,
    topic,
    valueXdr,
  }

  if (eventType && AGREEMENT_CREATED_TYPES.has(eventType) && valueXdr) {
    try {
      const parties = decodeAgreementParties(valueXdr)
      if (parties) {
        event.payer = parties.payer ?? null
        event.payee = parties.payee ?? null
      }
    } catch (err) {
      // Malformed payloads must never break ingestion; index the event
      // without party addresses and keep going.
      log.warn(
        `[indexer] failed to decode parties for event ${event.id ?? '(unknown)'}:`,
        err instanceof Error ? err.message : String(err),
      )
    }
  }

  return event
}

/** The event as the frontend expects it — the RPC `getEvents` shape. */
export function toRpcEvent(e) {
  return {
    id: e.id,
    ledger: e.ledger,
    ledgerClosedAt: e.ledgerClosedAt,
    txHash: e.txHash,
    contractId: e.contractId,
    topic: e.topic,
    value: { xdr: e.valueXdr },
  }
}

/**
 * Polls Soroban RPC `getEvents` on a single schedule and persists every
 * contract event to the store.
 *
 * Emits:
 *   - `events` (normalizedEvents[]) — newly stored events after each poll
 *   - `gap` ({ cursor, resumedAtLedger, detectedAt }) — the stored cursor fell outside the
 *     RPC node's retention window; events in that range are unrecoverable
 *     from this node and must be backfilled from another source.
 */
export class Ingester extends EventEmitter {
  constructor({ store, rpcUrl, contractId, pollIntervalMs, log = console }) {
    super()
    this.store = store
    this.rpcUrl = rpcUrl
    this.contractId = contractId
    this.pollIntervalMs = pollIntervalMs
    this.log = log
    this.timer = null
    this.stopped = false
    this.rpcLatestLedger = null
    this.lastPollAt = null
    this.lastError = null
  }

  start() {
    this.stopped = false
    const loop = async () => {
      await this.pollOnce()
      if (!this.stopped) this.timer = setTimeout(loop, this.pollIntervalMs)
    }
    void loop()
  }

  stop() {
    this.stopped = true
    if (this.timer) clearTimeout(this.timer)
  }

  async pollOnce() {
    // Events stored but not yet broadcast. Emitted after each page so a
    // mid-cycle failure never drops events that already reached the store.
    let pending = []
    try {
      // Drain every available page so a long outage catches up in one cycle.
      for (;;) {
        const page = await this.fetchPage()
        const normalized = page.events.map((raw) => normalize(raw, this.contractId, this.log))
        const inserted = this.store.insertMany(normalized)
        if (inserted.length > 0) {
          pending = pending.concat(inserted)
          this.emit('events', inserted)
        }
        if (page.cursor) {
          this.store.setMeta('cursor', page.cursor)
        } else if (page.events.length === 0) {
          // Older RPCs return no top-level cursor. Without one, an empty page
          // would leave the cursor unset and every poll would restart from the
          // oldest ledger. Persist the latest ledger as the resume point.
          const resumeAt = page.latestLedger ?? this.rpcLatestLedger
          if (resumeAt != null) this.store.setMeta('cursor', String(resumeAt))
        }
        if (page.events.length < PAGE_LIMIT) break
      }
      this.lastPollAt = new Date().toISOString()
      this.lastError = null
    } catch (err) {
      this.lastError = err instanceof Error ? err.message : String(err)
      this.log.error('[indexer] poll failed:', this.lastError)
      if (pending.length > 0) this.emit('events', pending)
    }
  }

  async fetchPage() {
    const filters = [{ type: 'contract', contractIds: [this.contractId] }]
    const cursor = this.store.getMeta('cursor')

    if (cursor) {
      try {
        const result = await rpcCall(this.rpcUrl, 'getEvents', {
          filters,
          pagination: { cursor, limit: PAGE_LIMIT },
        })
        return this.pageFrom(result)
      } catch (err) {
        // A cursor older than the node's retention window is rejected with
        // -32600 (invalid request). Restart from the oldest ledger the node
        // still has and record the gap rather than stalling forever.
        if (err.rpcCode !== -32600) throw err
        const { oldestLedger } = await rpcCall(this.rpcUrl, 'getHealth')
        this.log.warn(`[indexer] cursor ${cursor} is outside RPC retention; resuming at ledger ${oldestLedger}`)
        const gap = { cursor, resumedAtLedger: oldestLedger, detectedAt: new Date().toISOString() }
        this.emit('gap', gap)
        this.store.setMeta('last_gap', JSON.stringify(gap))
        return this.firstPage(filters, oldestLedger)
      }
    }

    const configured = this.store.getMeta('start_ledger')
    const startLedger = configured
      ? Number(configured)
      : (await rpcCall(this.rpcUrl, 'getHealth')).oldestLedger
    return this.firstPage(filters, startLedger)
  }

  async firstPage(filters, startLedger) {
    const result = await rpcCall(this.rpcUrl, 'getEvents', {
      startLedger,
      filters,
      pagination: { limit: PAGE_LIMIT },
    })
    return this.pageFrom(result)
  }

  pageFrom(result) {
    const events = result?.events ?? []
    this.rpcLatestLedger = result?.latestLedger ?? this.rpcLatestLedger
    // Newer RPC versions return a top-level cursor; older ones only expose
    // per-event paging tokens.
    const last = events[events.length - 1]
    const cursor = result?.cursor ?? last?.id ?? last?.pagingToken ?? null
    return { events, cursor, latestLedger: result?.latestLedger ?? null }
  }
}
