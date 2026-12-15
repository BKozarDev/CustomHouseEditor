import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { createHash, randomBytes } from 'node:crypto'
import { decrypt, unlock, validate } from '../docs/lock.mjs'
import { seal } from '../scripts/pack.mjs'

test('Released ciphertext matches its manifest', async () => {
  const meta = validate(JSON.parse(await readFile(new URL('../docs/release.json', import.meta.url))))
  const file = await readFile(new URL('../docs/editor.bin', import.meta.url))
  assert.equal(file.byteLength, meta.size)
  assert.equal(createHash('sha256').update(file).digest('hex'), meta.sha256)
  assert.ok(!file.includes(Buffer.from('<!doctype html>')))
})

test('Password gate supports Unicode and rejects wrong passwords and changes', async () => {
  const password = 'Дом 🏠 ' + randomBytes(16).toString('hex')
  const html = Buffer.from('<!doctype html><title>Мой участок</title>')
  const { release, bytes } = await seal(html, password)
  assert.ok(!JSON.stringify(release).includes(password))
  await assert.rejects(unlock(password + ' ', release), { name: 'OperationError' })
  const key = await unlock(password, release)
  assert.equal(key.extractable, false)
  assert.equal(await decrypt(key, release, bytes), html.toString())
  const changed = Buffer.from(bytes)
  changed[0] ^= 0x80
  await assert.rejects(decrypt(key, release, changed), { name: 'OperationError' })
  await assert.rejects(decrypt(key, release, bytes.subarray(1)))
  assert.throws(() => validate({ ...release, version: 45 }))
  assert.throws(() => validate({ ...release, sha256: '../editor' }))
  await assert.rejects(seal(html, ''))
})
