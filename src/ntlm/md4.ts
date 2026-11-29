/**
 * MD4 (RFC 1320). OpenSSL 3, and so Node's `crypto`, provides MD4 only through
 * the legacy provider, but the NT hash is MD4 of the UTF-16LE password, so the
 * package carries its own.
 */

// Message word order for rounds 2 and 3 (RFC 1320 section 3.4).
const K2 = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15]
const K3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]
// Shift amounts per round.
const S1 = [3, 7, 11, 19]
const S2 = [3, 5, 9, 13]
const S3 = [3, 9, 11, 15]

const rotl = (x: number, s: number) => ((x << s) | (x >>> (32 - s))) >>> 0
const F = (x: number, y: number, z: number) => (x & y) | (~x & z)
const G = (x: number, y: number, z: number) => (x & y) | (x & z) | (y & z)
const H = (x: number, y: number, z: number) => x ^ y ^ z

/** The 16-byte MD4 digest of `input`. */
export function md4(input: Uint8Array): Buffer {
  const length = input.length
  // Pad to a multiple of 64 bytes, leaving room for 0x80 and a 64-bit length.
  const padded = (((length + 8) >> 6) + 1) << 6
  const data = Buffer.alloc(padded)
  data.set(input, 0)
  data[length] = 0x80
  data.writeBigUInt64LE(BigInt(length) * 8n, padded - 8)

  let a = 0x67452301
  let b = 0xefcdab89
  let c = 0x98badcfe
  let d = 0x10325476
  const x = new Uint32Array(16)

  for (let offset = 0; offset < padded; offset += 64) {
    for (let i = 0; i < 16; i++) x[i] = data.readUInt32LE(offset + i * 4)
    const [aa, bb, cc, dd] = [a, b, c, d]

    for (let i = 0; i < 16; i++) {
      const t = rotl((a + F(b, c, d) + x[i]) >>> 0, S1[i & 3])
      ;[a, b, c, d] = [d, t, b, c]
    }
    for (let i = 0; i < 16; i++) {
      const t = rotl((a + G(b, c, d) + x[K2[i]] + 0x5a827999) >>> 0, S2[i & 3])
      ;[a, b, c, d] = [d, t, b, c]
    }
    for (let i = 0; i < 16; i++) {
      const t = rotl((a + H(b, c, d) + x[K3[i]] + 0x6ed9eba1) >>> 0, S3[i & 3])
      ;[a, b, c, d] = [d, t, b, c]
    }

    a = (a + aa) >>> 0
    b = (b + bb) >>> 0
    c = (c + cc) >>> 0
    d = (d + dd) >>> 0
  }

  const out = Buffer.alloc(16)
  out.writeUInt32LE(a, 0)
  out.writeUInt32LE(b, 4)
  out.writeUInt32LE(c, 8)
  out.writeUInt32LE(d, 12)
  return out
}
