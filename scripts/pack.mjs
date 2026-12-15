import { readFile, writeFile } from 'node:fs/promises'
import { randomBytes, createHash } from 'node:crypto'
import { gzipSync } from 'node:zlib'
import { pathToFileURL } from 'node:url'
import { derive, header, iterations, validate } from '../docs/lock.mjs'

const encode = value => Buffer.from(value).toString('base64')

export async function seal(input, password) {
  if (!password || !password.trim()) throw Error('A non-empty password is required')
  if (!/^<!doctype html>/i.test(input.subarray(0, 15).toString())) throw Error('Expected an HTML document')
  const salt = randomBytes(16), iv = randomBytes(12), keyIv = randomBytes(12)
  const wrappingKey = await derive(password, salt, 'wrapKey')
  const dataKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt'])
  const wrapped = await crypto.subtle.wrapKey('raw', dataKey, wrappingKey, header('key', keyIv))
  const bytes = await crypto.subtle.encrypt(header('game', iv), dataKey, gzipSync(input, { level: 9 }))
  const release = validate({
    version: 1, iterations, salt: encode(salt), iv: encode(iv), keyIv: encode(keyIv),
    wrapped: encode(wrapped), size: bytes.byteLength, sha256: createHash('sha256').update(new Uint8Array(bytes)).digest('hex')
  })
  return { release, bytes: Buffer.from(bytes) }
}

// Never take the password in arguments, log it or store it on disk.
export async function readPassword() {
  const input = process.stdin
  if (!input.isTTY) {
    const chunks = []
    for await (const part of input) chunks.push(part)
    return Buffer.concat(chunks).toString('utf8').replace(/\r?\n$/, '')
  }
  input.setRawMode(true)
  input.setEncoding('utf8')
  input.resume()
  process.stderr.write('Password (input hidden): ')
  try {
    return await new Promise((resolve, reject) => {
      let value = ''
      const read = chunk => {
        for (const character of chunk) {
          if (character === '\x03' || character === '\x04') {
            input.off('data', read)
            reject(Error('Cancelled'))
            return
          }
          if (/[\r\n]/.test(character)) {
            input.off('data', read)
            resolve(value)
            return
          }
          if (/[\x7f\b]/.test(character)) value = value.slice(0, -1)
          else value += character
        }
      }
      input.on('data', read)
    })
  } finally {
    input.setRawMode(false)
    input.pause()
    process.stderr.write('\n')
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv.length !== 3) throw Error('Usage: node scripts/pack.mjs path/to/play.html')
  const html = await readFile(process.argv[2])
  const { release, bytes } = await seal(html, await readPassword())
  await writeFile(new URL('../docs/editor.bin', import.meta.url), bytes)
  await writeFile(new URL('../docs/release.json', import.meta.url), JSON.stringify(release, null, 2) + '\n')
  console.log('Encrypted', bytes.length, 'bytes. SHA-256:', release.sha256)
}
