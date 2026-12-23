// Minimal ScVal XDR helpers — just enough to index Trellis events by
// (event symbol, agreement_id) without pulling in @stellar/stellar-sdk.
//
// Every Trellis event publishes topics `(Symbol, BytesN<32>)` (see
// contracts/trellis_core/src/events.rs), so the indexer only ever needs to
// decode an scvSymbol and an scvBytes. Payloads (`value.xdr`) are stored
// verbatim and decoded by the frontend, which already ships the SDK.
//
// The `trls_crte` event additionally carries a struct payload with the payer
// and payee addresses, which the indexer decodes here so it can index
// agreements by party.

const SCV_BYTES = 13
const SCV_ADDRESS = 18
const SCV_MAP = 10

// ScAddress union discriminants (Stellar XDR).
const SC_ADDRESS_ACCOUNT = 0
const SC_ADDRESS_CONTRACT = 1

// Public key types (Stellar XDR).
const PUBLIC_KEY_TYPE_ED25519 = 0

const ED25519_PUBLIC_KEY_LENGTH = 32

// StrKey version bytes for ed25519 public keys ("G...").
const STRKEY_ED25519_PUBLIC_KEY_VERSION = 6 << 3

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

function readVarOpaque(buf, discriminant) {
  if (buf.length < 8 || buf.readInt32BE(0) !== discriminant) return null
  const len = buf.readUInt32BE(4)
  if (buf.length < 8 + len) return null
  return buf.subarray(8, 8 + len)
}

/** Decodes a base64 scvSymbol topic, or returns null for any other ScVal. */
export function decodeSymbol(base64) {
  try {
    const bytes = readVarOpaque(Buffer.from(base64, 'base64'), SCV_SYMBOL)
    return bytes ? bytes.toString('utf8') : null
  } catch {
    return null
  }
}

/** Decodes a base64 scvBytes topic to lowercase hex, or returns null. */
export function decodeBytesHex(base64) {
  try {
    const bytes = readVarOpaque(Buffer.from(base64, 'base64'), SCV_BYTES)
    return bytes ? bytes.toString('hex') : null
  } catch {
    return null
  }
}

/** Accepts either a base64 string or a raw Buffer/Uint8Array of XDR bytes. */
function toXdrBuffer(input) {
  if (Buffer.isBuffer(input)) return input
  if (input instanceof Uint8Array) return Buffer.from(input)
  if (typeof input === 'string') return Buffer.from(input, 'base64')
  return null
}

/** Encodes raw bytes as a StrKey ed25519 public key ("G..."). */
function encodeEd25519PublicKey(raw) {
  const payload = Buffer.concat([
    Buffer.from([STRKEY_ED25519_PUBLIC_KEY_VERSION]),
    raw,
  ])
  let bits = 0
  let value = 0
  let out = ''
  for (const byte of payload) {
    value = (value << 8) | byte
    bits += 8
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31]
  // StrKey payloads are always a multiple of 5 bits; pad to a full block.
  while (out.length % 8 !== 0) out += '='
  return out
}

/**
 * Decodes an scvAddress ScVal (base64 string or raw XDR bytes) into a Stellar
 * account address ("G..."). Returns null for malformed input or non-account
 * addresses (e.g. contract addresses).
 */
export function decodeAddress(input) {
  try {
    const buf = toXdrBuffer(input)
    if (!buf || buf.length < 4) return null
    if (buf.readInt32BE(0) !== SCV_ADDRESS) return null
    if (buf.length < 8) return null
    const addressType = buf.readInt32BE(4)
    if (addressType !== SC_ADDRESS_ACCOUNT) return null
    if (buf.length < 12) return null
    const keyType = buf.readInt32BE(8)
    if (keyType !== PUBLIC_KEY_TYPE_ED25519) return null
    if (buf.length < 12 + ED25519_PUBLIC_KEY_LENGTH) return null
    const raw = buf.subarray(12, 12 + ED25519_PUBLIC_KEY_LENGTH)
    return encodeEd25519PublicKey(raw)
  } catch {
    return null
  }
}

/** Reads a 4-byte XDR length-prefixed string at `offset`. */
function readString(buf, offset) {
  if (buf.length < offset + 4) return null
  const len = buf.readUInt32BE(offset)
  const start = offset + 4
  if (buf.length < start + len) return null
  const value = buf.subarray(start, start + len).toString('utf8')
  const padded = (len + 3) & ~3
  return { value, next: start + padded }
}

/** Reads an scvAddress at `offset`, returning the address and next offset. */
function readAddress(buf, offset) {
  if (buf.length < offset + 4) return null
  if (buf.readInt32BE(offset) !== SCV_ADDRESS) return null
  const addressType = buf.length >= offset + 8 ? buf.readInt32BE(offset + 4) : -1
  if (addressType !== SC_ADDRESS_ACCOUNT) return null
  if (buf.length < offset + 12) return null
  if (buf.readInt32BE(offset + 8) !== PUBLIC_KEY_TYPE_ED25519) return null
  const start = offset + 12
  if (buf.length < start + ED25519_PUBLIC_KEY_LENGTH) return null
  const raw = buf.subarray(start, start + ED25519_PUBLIC_KEY_LENGTH)
  return { value: encodeEd25519PublicKey(raw), next: start + ED25519_PUBLIC_KEY_LENGTH }
}

/** Skips over an arbitrary ScVal at `offset`, returning the next offset. */
function skipScVal(buf, offset) {
  if (buf.length < offset + 4) return null
  const type = buf.readInt32BE(offset)
  let pos = offset + 4
  switch (type) {
    case 0: // scvBool
      return buf.length >= pos + 4 ? pos + 4 : null
    case 1: // scvVoid
      return pos
    case 2: // scvError
    case 3: // scvU32
    case 4: // scvI32
      return buf.length >= pos + 4 ? pos + 4 : null
    case 5: // scvU64
    case 6: // scvI64
    case 7: // scvTimepoint
    case 8: // scvDuration
      return buf.length >= pos + 8 ? pos + 8 : null
    case 9: // scvU128
    case 10: // scvI128
      return buf.length >= pos + 16 ? pos + 16 : null
    case 11: // scvU256
    case 12: // scvI256
      return buf.length >= pos + 32 ? pos + 32 : null
    case 13: // scvBytes
    case 14: // scvString
    case 15: // scvSymbol
    case 16: // scvVec
    case 17: // scvMap
    case 18: // scvAddress
    case 19: // scvContractInstance
    case 20: // scvLedgerKeyContractInstance
    case 21: // scvLedgerKeyNonce
    default:
      return null
  }
}

/**
 * Decodes the `trls_crte` event payload (an scvMap of field name -> ScVal) and
 * returns `{ payer, payee }`. Accepts a base64 string or raw XDR bytes.
 * Returns null for malformed input or if either address is missing.
 */
export function decodeCreatedPayload(input) {
  try {
    const buf = toXdrBuffer(input)
    if (!buf || buf.length < 8) return null
    if (buf.readInt32BE(0) !== SCV_MAP) return null
    const count = buf.readUInt32BE(4)
    let pos = 8
    let payer = null
    let payee = null
    for (let i = 0; i < count; i++) {
      const key = readString(buf, pos)
      if (!key) return null
      pos = key.next
      if (key.value === 'payer' || key.value === 'payee') {
        const addr = readAddress(buf, pos)
        if (!addr) return null
        if (key.value === 'payer') payer = addr.value
        else payee = addr.value
        pos = addr.next
      } else {
        const next = skipScVal(buf, pos)
        if (next === null) return null
        pos = next
      }
    }
    if (!payer || !payee) return null
    return { payer, payee }
  } catch {
    return null
  }
}