// Runs after `vite build`: gives dist/sw.js a unique build id so every release produces a new service worker and cache name.
import { createHash } from 'node:crypto'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'

const file = 'dist/sw.js'
if (!existsSync(file)) { console.error('stamp-sw: dist/sw.js not found. Run the build first.'); process.exit(1) }
const src = readFileSync(file, 'utf8')
if (!src.includes('__BUILD_ID__')) { console.error('stamp-sw: dist/sw.js has no __BUILD_ID__ placeholder'); process.exit(1) }
const id = createHash('sha1').update(String(Date.now())).digest('hex').slice(0, 10)
writeFileSync(file, src.replaceAll('__BUILD_ID__', id))
console.log(`stamp-sw: service worker build id ${id}`)
