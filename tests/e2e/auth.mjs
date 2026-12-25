// End-to-end test for LilacAuth and for what plugins show on screen: a player
// joins, sees the title, the countdown and the code, registers, is moved from
// limbo to main, and comes back with a session. On every version, with real
// protocol clients that parse every packet.
//
//   cargo build --release
//   (cd lilacauth && cargo build --release --target wasm32-wasip2)
//   cd tests/e2e && npm install && node auth.mjs [versions...]

import { createServer } from 'node:http'
import { copyFileSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import mcDataLoader from 'minecraft-data'
import { PORT_A, PORT_B, PROXY_PORT, join_, runAll, sleep, startBackend, startProxy, textOf, waitFor } from './common.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const plugin = process.env.LILACAUTH_WASM ?? join(here, '../../lilacauth/target/wasm32-wasip2/release/lilacauth.wasm')

function writeFiles (dir) {
  // `main` comes first: only LilacAuth sends new players to limbo.
  writeFileSync(join(dir, 'lilac.yml'), `
bind: 127.0.0.1:${PROXY_PORT}
online-mode: false
forwarding: { mode: none, secret: "" }
servers:
  limbo: { address: 127.0.0.1:${PORT_A} }
  main: { address: 127.0.0.1:${PORT_B} }
priorities: [main, limbo]
plugins: { required: [lilacauth] }
antibot:
  connections-per-ip-per-second: 50
  max-accounts-per-ip: 50
  fast-chat: { enabled: true, min-ms-after-join: 300 }
`)
  const folder = join(dir, 'plugins', 'lilacauth')
  mkdirSync(folder, { recursive: true })
  copyFileSync(plugin, join(dir, 'plugins', 'lilacauth.wasm'))
  writeFileSync(join(folder, 'configuration.yml'), `
accessToken: e2e-token
profileServer: http://127.0.0.1:${PORT_A + 100}/
delayTitlesAfterJoinTime: 100
`)
  writeFileSync(join(folder, 'messages.yml'), "registerActionBarTimer: '&a%time% seconds left'\n")
}

async function testVersion (version) {
  const newer = mcDataLoader(version).version['>=']
  const dir = mkdtempSync(join(tmpdir(), 'lilac-auth-e2e-'))
  writeFiles(dir)
  const logs = []
  const log = (m) => logs.push(m)
  const limbo = startBackend(version, PORT_A, 1001, log)
  const main = startBackend(version, PORT_B, 2002, log)
  const proxy = startProxy(dir)
  const clients = []
  const player = (name) => {
    const c = join_(version, name)
    c.problems = []
    // A packet the client can't read shows up here.
    c.on('error', (e) => c.problems.push(e.message))
    clients.push(c)
    return c
  }
  try {
    while (!proxy.output.includes('listening on')) await sleep(100)
    const c = player('Newcomer')
    const seen = []
    const chat = (n, d, text) => (n === 'system_chat' || n === 'chat') && textOf(d).includes(text)
    c.on('packet', (data, meta) => seen.push([meta.name, data]))
    const code = waitFor(c, (n, d) => chat(n, d, 'Register with'), 'the code to register with')
    const moves = newer('1.9') ? waitFor(c, (n, d) => n === 'boss_bar' && d.action === 2 && d.health < 1, 'the countdown to move') : null
    const first = await waitFor(c, (n) => n === 'login', 'join game from limbo')
    if (first.entityId !== 1001) throw new Error(`a new player started on ${first.entityId}, not in limbo`)
    const captcha = textOf(await code).match(/> (\d{6})/)?.[1]
    if (!captcha) throw new Error('no code in the chat')
    await (moves ?? sleep(1500))
    await sleep(500)

    // What the plugin put on the screen, as this version calls it.
    const got = (name, test = () => true) => seen.some(([n, d]) => n === name && test(d))
    const has = (d, text) => JSON.stringify(d).includes(text)
    if (!newer('1.8')) {
      // 1.7 has no titles, action bar or boss bar; the chat says it all.
    } else if (newer('1.17')) {
      if (!got('set_title_text', (d) => has(d, 'You need to use'))) throw new Error('no title')
      if (!got('set_title_subtitle', (d) => has(d, '/register'))) throw new Error('no subtitle')
      if (!got('set_title_time', (d) => d.stay === 1200)) throw new Error('no title times')
    } else {
      if (!got('title', (d) => d.action === 0 && has(d, 'You need to use'))) throw new Error('no title')
      if (!got('title', (d) => d.action === 1 && has(d, '/register'))) throw new Error('no subtitle')
      if (!got('title', (d) => d.stay === 1200)) throw new Error('no title times')
    }
    if (newer('1.9')) {
      if (!got('boss_bar', (d) => d.action === 0 && has(d, 'Remain time') && d.health > 0.9)) throw new Error('no boss bar')
    }
    if (newer('1.8') && !seen.some(([, d]) => has(d, 'seconds left'))) throw new Error('no action bar')

    // Not logged in: no way out of limbo, and nothing typed reaches the server.
    c.chat('/server main')
    c.chat('let me out')
    await sleep(500)
    if (main.payloads.length) throw new Error('got to main without logging in')
    if (limbo.chats.length) throw new Error(`limbo got ${JSON.stringify(limbo.chats)}`)
    if (!limbo.payloads.some((p) => p.channel === 'lilacauth:state' && String(p.data).includes('UNREGISTERED'))) throw new Error('limbo was not told about the player')

    const moved = waitFor(c, (n, d) => n === 'login' && d.entityId === 2002, 'join game from main')
    c.chat(`/register good-password ${captcha}`)
    await moved
    await sleep(600)
    if (!main.payloads.some((p) => p.channel === 'lilacauth:state' && String(p.data).includes('LOGGED'))) throw new Error('main was not told about the player')
    if (main.payloads.some((p) => String(p.data).includes('BCRYPT'))) throw new Error('the password hash left the proxy')
    c.chat('hello main')
    await sleep(400)
    if (!main.chats.includes('hello main')) throw new Error(`main got ${JSON.stringify(main.chats)}`)
    if (c.problems.length) throw new Error(`the client could not read something: ${c.problems[0]}`)
    c.end()
    await sleep(300)

    // The session from registering: straight to main.
    const again = player('Newcomer')
    const back = await waitFor(again, (n) => n === 'login', 'join game with a session')
    if (back.entityId !== 2002) throw new Error('the session did not count')
    return { version, ok: true }
  } catch (e) {
    return { version, ok: false, error: e.message, proxy: proxy.output.split('\n').slice(-15).join('\n'), logs }
  } finally {
    for (const cl of clients) { try { cl.end() } catch {} }
    proxy.kill('SIGKILL')
    limbo.close()
    main.close()
    await sleep(300)
  }
}

// Plays Mojang: nobody has a paid account.
createServer((_, res) => { res.statusCode = 404; res.end() }).listen(PORT_A + 100, '127.0.0.1')

await runAll(testVersion)
