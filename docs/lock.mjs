// The wrapping key proves knowledge of the password before downloading the editor.
const encoder = new TextEncoder()
export const iterations = 1200000
const algorithm = { name: 'AES-GCM', length: 256 }
const decode = value => Uint8Array.from(atob(value), ch => ch.charCodeAt(0))

export async function derive(password, salt, usage) {
  const secret = encoder.encode(password)
  const material = await crypto.subtle.importKey('raw', secret, 'PBKDF2', false, ['deriveKey'])
  secret.fill(0)
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    material, algorithm, false, [usage]
  )
}

export function header(kind, iv) {
  return { name: 'AES-GCM', iv, additionalData: encoder.encode('house-editor/v1/' + kind) }
}

export function validate(data) {
  if (data.version !== 1 || data.iterations !== iterations ||
      !/^[0-9a-f]{64}$/.test(data.sha256) || !Number.isSafeInteger(data.size) ||
      data.size < 17 || data.size > 100 * 1024 * 1024) throw Error('Invalid release')
  for (const [field, length] of [['salt', 16], ['keyIv', 12], ['iv', 12], ['wrapped', 48]]) {
    if (typeof data[field] !== 'string' || decode(data[field]).length !== length) {
      throw Error('Invalid release metadata')
    }
  }
  return data
}

export async function unlock(password, release) {
  validate(release)
  const key = await derive(password, decode(release.salt), 'unwrapKey')
  return crypto.subtle.unwrapKey(
    'raw', decode(release.wrapped), key, header('key', decode(release.keyIv)),
    algorithm, false, ['decrypt']
  )
}

export async function decrypt(key, release, contents) {
  if (contents.byteLength !== release.size) throw Error('Incomplete file')
  const compressed = await crypto.subtle.decrypt(header('game', decode(release.iv)), key, contents)
  const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream('gzip'))
  const html = await new Response(stream).text()
  if (!/^<!doctype html>/i.test(html)) throw Error('Invalid editor bundle')
  return html
}
