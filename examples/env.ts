/** Reads a required setting from the environment, so no secret is written in an example. */
export function env(name: string): string {
  const value = process.env[name]
  if (!value) throw new Error(`Set ${name}`)
  return value
}
