import type { Success } from './types.js'

/** Builds a {@link Success}. Internal. */
export function success<T>(data: T): Success<T> {
  return { success: true, data }
}
