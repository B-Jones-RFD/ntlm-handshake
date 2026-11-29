import { InvalidRequestError } from '../errors.js'

/** Whether `value` is a plain object (not `null` or an array). Internal. */
export function isPlainObject(value: unknown): value is object {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/**
 * Refuses malformed options every action takes, before any I/O and before
 * retry reads them. Internal.
 *
 * @throws {InvalidRequestError} When the options are not an object, or
 *   `timeout` or `signal` is malformed.
 */
export function checkCallOptions(call: unknown): void {
  if (!isPlainObject(call))
    throw new InvalidRequestError('The call options must be an object')
  const { timeout, signal } = call as { timeout?: unknown; signal?: unknown }
  // Zero would turn the inactivity timeout off, letting a stalled server hang the call.
  if (
    timeout !== undefined &&
    (typeof timeout !== 'number' || !Number.isInteger(timeout) || timeout <= 0)
  )
    throw new InvalidRequestError(
      `'timeout' must be a positive integer of milliseconds`
    )
  if (signal !== undefined && !(signal instanceof AbortSignal))
    throw new InvalidRequestError(`'signal' must be an AbortSignal`)
}
