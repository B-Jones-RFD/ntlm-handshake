import { describe, expect, it } from 'vitest'
import { isTransientFailure, withRetry } from '../src/retry.js'
import { success } from '../src/result.js'
import type { Failure, Result } from '../src/types.js'
import { failureOf } from './test-utils.js'

/** An attempt that returns the queued results in order, repeating the last. */
function script<T>(...results: Result<T>[]) {
  let calls = 0
  const attempt = async () => results[Math.min(calls++, results.length - 1)]!
  return { attempt, calls: () => calls }
}

const fast = { baseDelayMs: 1, maxDelayMs: 10 }

describe('isTransientFailure', () => {
  it('matches NETWORK, TIMEOUT and HTTP 429/502/503/504 only', () => {
    expect(isTransientFailure(failureOf('NETWORK'))).toBe(true)
    expect(isTransientFailure(failureOf('TIMEOUT'))).toBe(true)
    for (const status of [429, 502, 503, 504])
      expect(isTransientFailure(failureOf('HTTP', status))).toBe(true)
    expect(isTransientFailure(failureOf('HTTP', 500))).toBe(false)
    expect(isTransientFailure(failureOf('AUTH', 401))).toBe(false)
    expect(isTransientFailure(failureOf('PROTOCOL'))).toBe(false)
    expect(isTransientFailure(failureOf('ABORTED'))).toBe(false)
  })
})

describe('withRetry', () => {
  it('runs once when retry is not set', async () => {
    const s = script(failureOf('NETWORK'), success(1))
    expect(await withRetry(undefined, undefined, s.attempt)).toMatchObject({
      code: 'NETWORK',
    })
    expect(s.calls()).toBe(1)
  })

  it('retries a transient failure until it succeeds', async () => {
    const s = script(failureOf('NETWORK'), failureOf('HTTP', 503), success(1))
    expect(await withRetry(fast, undefined, s.attempt)).toEqual(success(1))
    expect(s.calls()).toBe(3)
  })

  it('stops after the configured retries', async () => {
    const s = script(failureOf('TIMEOUT'))
    await withRetry({ ...fast, retries: 1 }, undefined, s.attempt)
    expect(s.calls()).toBe(2)
  })

  it('does not retry a failure that is not transient', async () => {
    const s = script(failureOf('AUTH', 401), success(1))
    await withRetry(fast, undefined, s.attempt)
    expect(s.calls()).toBe(1)
  })

  it('waits for Retry-After, and gives up when it exceeds maxDelayMs', async () => {
    const soon: Failure = { ...failureOf('HTTP', 429), retryAfterMs: 5 }
    const later: Failure = { ...failureOf('HTTP', 429), retryAfterMs: 60_000 }
    const s1 = script<number>(soon, success(1))
    expect(await withRetry(fast, undefined, s1.attempt)).toEqual(success(1))
    const s2 = script<number>(later, success(1))
    expect(await withRetry(fast, undefined, s2.attempt)).toBe(later)
    expect(s2.calls()).toBe(1)
  })

  it('stops on ABORTED and on an aborted signal', async () => {
    const s1 = script(failureOf('ABORTED'), success(1))
    await withRetry(fast, undefined, s1.attempt)
    expect(s1.calls()).toBe(1)
    const s2 = script(failureOf('NETWORK'), success(1))
    await withRetry(fast, AbortSignal.abort(), s2.attempt)
    expect(s2.calls()).toBe(1)
  })

  it('uses a custom retryOn with a 1-based attempt', async () => {
    const attempts: number[] = []
    const s = script(failureOf('AUTH', 401))
    await withRetry(
      {
        ...fast,
        retries: 3,
        retryOn: (_failure, attempt) => {
          attempts.push(attempt)
          return attempt < 2
        },
      },
      undefined,
      s.attempt
    )
    expect(attempts).toEqual([1, 2])
    expect(s.calls()).toBe(2)
  })
})
