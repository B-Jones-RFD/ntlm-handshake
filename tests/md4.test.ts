import { describe, expect, it } from 'vitest'
import { md4 } from '../src/ntlm/md4.js'

const hex = (text: string) => md4(Buffer.from(text, 'utf8')).toString('hex')

describe('md4', () => {
  // The 62- and 80-byte vectors need a second block for the padding.
  it('matches the RFC 1320 test suite', () => {
    expect(hex('')).toBe('31d6cfe0d16ae931b73c59d7e0c089c0')
    expect(hex('a')).toBe('bde52cb31de33e46245e05fbdbd6fb24')
    expect(hex('abc')).toBe('a448017aaf21d8525fc10ae87aa6729d')
    expect(hex('message digest')).toBe('d9130a8164549fe818874806e1c7014b')
    expect(hex('abcdefghijklmnopqrstuvwxyz')).toBe(
      'd79e1c308aa5bbcdeea8ed63df412da9'
    )
    expect(
      hex('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789')
    ).toBe('043f8582f241db351ce627e153e7f0e4')
    expect(hex('1234567890'.repeat(8))).toBe('e33b4ddc9c38f2199c3e7b164fcc0536')
  })

  it('hashes a Uint8Array view at an offset', () => {
    const backing = Buffer.from('xxabcxx', 'utf8')
    const view = new Uint8Array(backing.buffer, backing.byteOffset + 2, 3)
    expect(md4(view).toString('hex')).toBe('a448017aaf21d8525fc10ae87aa6729d')
  })
})
