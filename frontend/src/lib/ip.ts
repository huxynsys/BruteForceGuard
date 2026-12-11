/** Client-side check so an obvious typo is caught before it is sent (error prevention). */
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/

export function isValidIp(value: string): boolean {
  const text = value.trim()
  if (!text) return false
  if (IPV4.test(text)) return true
  if (!text.includes(':') || !/^[0-9a-fA-F:.]+$/.test(text)) return false
  try {
    new URL(`http://[${text}]`)
    return true
  } catch {
    return false
  }
}
