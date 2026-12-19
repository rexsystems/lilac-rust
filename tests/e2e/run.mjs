// End-to-end test: real Minecraft protocol clients and servers (node-minecraft-protocol)
// talking through Lilac. Everything runs on 127.0.0.1 with offline accounts.
//
//   cargo build --release && cd tests/e2e && npm install && node run.mjs [versions...]
//
// For each version it starts two backend servers, starts Lilac in front of them,
// joins, chats, runs /server to switch, and checks the antibot kicks a flood.

import { spawn } from 'node:child_process'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import mc from 'minecraft-protocol'
import mcDataLoader from 'minecraft-data'

const here = dirname(fileURLToPath(import.meta.url))
const binary = process.env.LILAC_BIN ?? join(here, '../../target/release/lilac')
const PROXY_PORT = 30000
const PORT_A = 30001
const PORT_B = 30002

const DEFAULT_VERSIONS = ['1.8.8', '1.12.2', '1.16.5', '1.18.2', '1.19.2', '1.19.4', '1.20.1', '1.20.2', '1.20.4', '1.20.6', '1.21.1', '1.21.4', '1.21.5', '1.21.8', '1.21.11', '26.1']
const versions = process.argv.slice(2).length ? process.argv.slice(2) : DEFAULT_VERSIONS

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

function startBackend (version, port, entityId, log) {
  const mcData = mcDataLoader(version)
  const server = mc.createServer({ 'online-mode': false, port, host: '127.0.0.1', version, motd: 'backend', maxPlayers: 10, keepAlive: false })
  server.chats = []
  server.on('playerJoin', (client) => {
    // minecraft-data has no join packet template before 1.16, so build one.
    const old = { gameMode: 0, dimension: 0, difficulty: 2, maxPlayers: 20, levelType: 'default', reducedDebugInfo: false }
    const login = { ...(mcData.loginPacket ?? old), entityId }
    client.write('login', login)
    if (mcData.version['>=']('1.13')) {
      // A tiny command tree with one command, like a real server sends.
      const flags = (type, exec) => ({ unused: 0, has_custom_suggestions: 0, has_redirect_node: 0, has_command: exec, command_node_type: type })
      client.write('declare_commands', {
        nodes: [
          { flags: flags(0, 0), children: [1] },
          { flags: flags(1, 1), children: [], extraNodeData: { name: 'spawn' } }
        ],
        rootIndex: 0
      })
    }
    const onChat = (data) => server.chats.push(data.message ?? data.command)
    client.on('chat', onChat)
    client.on('chat_message', onChat)
  })
  server.on('error', (e) => log(`backend ${port} error: ${e.message}`))
  return server
}

function writeConfig (dir) {
  const cfg = `
bind: 127.0.0.1:${PROXY_PORT}
online-mode: false
compression-threshold: 256
forwarding: { mode: none, secret: "" }
servers:
  a: { address: 127.0.0.1:${PORT_A} }
  b: { address: 127.0.0.1:${PORT_B} }
priorities: [a, b]
permissions: { admins: [Tester] }
antibot:
  connections-per-ip-per-second: 50
  max-connections-per-ip: 50
  max-accounts-per-ip: 50
  violations-before-ban: 1000
  fast-chat: { enabled: true, min-ms-after-join: 300 }
  reconnect: { mode: off }
  packets: { enabled: true, max-per-second: 200 }
`
  const path = join(dir, 'lilac.yml')
  writeFileSync(path, cfg)
  return path
}

function startProxy (dir) {
  const proc = spawn(binary, ['--config', join(dir, 'lilac.yml'), '--data', join(dir, 'data')], { env: { ...process.env, RUST_LOG: 'info' } })
  proc.output = ''
  proc.stdout.on('data', (d) => { proc.output += d })
  proc.stderr.on('data', (d) => { proc.output += d })
  return proc
}

function join_ (version, username) {
  return mc.createClient({ host: '127.0.0.1', port: PROXY_PORT, username, version, auth: 'offline', keepAlive: true })
}

function waitFor (client, predicate, what, ms = 8000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cleanup(); reject(new Error(`timed out waiting for ${what}`)) }, ms)
    const onPacket = (data, meta) => { if (predicate(meta.name, data)) { cleanup(); resolve(data) } }
    const onEnd = (reason) => { cleanup(); reject(new Error(`disconnected while waiting for ${what}: ${reason}`)) }
    const cleanup = () => { clearTimeout(timer); client.off('packet', onPacket); client.off('end', onEnd) }
    client.on('packet', onPacket)
    client.on('end', onEnd)
  })
}

function textOf (data) {
  const raw = data.content ?? data.message ?? data.formattedMessage ?? ''
  return typeof raw === 'string' ? raw : JSON.stringify(raw)
}

async function testVersion (version) {
  const dir = mkdtempSync(join(tmpdir(), 'lilac-e2e-'))
  writeConfig(dir)
  const logs = []
  const log = (m) => logs.push(m)
  const a = startBackend(version, PORT_A, 1001, log)
  const b = startBackend(version, PORT_B, 2002, log)
  const proxy = startProxy(dir)
  const clients = []
  try {
    await sleep(700)
    // 1. Join: the first priority server's join game arrives.
    const c = join_(version, 'Tester')
    clients.push(c)
    const commandsSeen = mcDataLoader(version).version['>=']('1.13')
      ? waitFor(c, (n) => n === 'declare_commands', 'command tree')
      : null
    const login1 = await waitFor(c, (n) => n === 'login', 'join game from server a')
    if (login1.entityId !== 1001) throw new Error(`expected server a, got entity ${login1.entityId}`)

    // 1b. The command tree now suggests /server with the server names (1.13+).
    if (commandsSeen) {
      const tree = await commandsSeen
      const names = tree.nodes.map((n) => n.extraNodeData?.name).filter(Boolean)
      const root = tree.nodes[tree.rootIndex]
      const top = root.children.map((i) => tree.nodes[i].extraNodeData?.name)
      for (const want of ['spawn', 'server', 'lilac', 'msg', 'hub']) {
        if (!top.includes(want)) throw new Error(`command tree is missing /${want} (has ${top})`)
      }
      if (!names.includes('a') || !names.includes('b')) throw new Error('command tree is missing the server names')
    }

    // 2. Chat reaches the backend (after the fast-chat window).
    await sleep(500)
    c.chat('hello from the test')
    await sleep(500)
    if (!a.chats.includes('hello from the test')) throw new Error(`backend a did not get the chat (got ${JSON.stringify(a.chats)})`)

    // 3. A proxy command answers without reaching the backend.
    const reply = waitFor(c, (n, d) => (n === 'system_chat' || n === 'chat') && textOf(d).includes('You are on'), 'reply to /server')
    c.chat('/server')
    await reply
    if (a.chats.some((m) => String(m).startsWith('server'))) throw new Error('/server leaked to the backend')

    // 3b. Plugins: /msg (messages.lua) between two players, and chatguard.lua
    // blocking a shouted message before it reaches the backend.
    const f = join_(version, 'Friend')
    clients.push(f)
    await waitFor(f, (n) => n === 'login', 'second player join')
    await sleep(500)
    const dm = waitFor(f, (n, d) => (n === 'system_chat' || n === 'chat') && textOf(d).includes('psst from a plugin'), 'private message')
    c.chat('/msg Friend psst from a plugin')
    await dm
    if (a.chats.some((m) => String(m).includes('psst'))) throw new Error('/msg leaked to the backend')
    const warned = waitFor(f, (n, d) => (n === 'system_chat' || n === 'chat') && textOf(d).includes('shout'), 'chatguard warning')
    f.chat('THIS IS ALL IN CAPITAL LETTERS')
    await warned
    await sleep(200)
    if (a.chats.some((m) => String(m).includes('CAPITAL'))) throw new Error('chatguard let the shouting through')

    // 3c. Argument suggestions after /lilac sub-commands (1.13+ ask the proxy).
    if (commandsSeen) {
      const sug = waitFor(c, (n) => n === 'tab_complete', 'suggestions for /lilac send')
      c.write('tab_complete', { transactionId: 7, text: '/lilac send ' })
      const got = await sug
      const words = got.matches.map((m) => m.match ?? m)
      for (const want of ['all', 'Friend', 'Tester']) {
        if (!words.includes(want)) throw new Error(`suggestions miss ${want}: ${JSON.stringify(words)}`)
      }
    }
    f.end()

    // 4. Switch to server b.
    const login2 = waitFor(c, (n, d) => n === 'login' && d.entityId === 2002, 'join game from server b')
    c.chat('/server b')
    await login2
    await sleep(400)
    c.chat('on b now')
    await sleep(500)
    if (!b.chats.includes('on b now')) throw new Error(`backend b did not get the chat (got ${JSON.stringify(b.chats)})`)

    // 5. Switch back to a.
    const login3 = waitFor(c, (n, d) => n === 'login' && d.entityId === 1001, 'join game back on server a')
    c.chat('/server a')
    await login3
    c.end()

    // 6. Fast chat: a bot that talks right after joining is kicked.
    const bot = join_(version, 'QuickBot')
    clients.push(bot)
    await waitFor(bot, (n) => n === 'login', 'bot join')
    const kicked = new Promise((resolve) => bot.once('end', resolve))
    bot.chat('spam')
    await Promise.race([kicked, sleep(3000).then(() => { throw new Error('fast chat bot was not kicked') })])

    return { version, ok: true }
  } catch (e) {
    return { version, ok: false, error: e.message, proxy: proxy.output.split('\n').slice(-15).join('\n'), logs }
  } finally {
    for (const cl of clients) { try { cl.end() } catch {} }
    proxy.kill('SIGKILL')
    a.close()
    b.close()
    await sleep(300)
  }
}

const results = []
for (const v of versions) {
  const r = await testVersion(v)
  results.push(r)
  console.log(`${r.ok ? 'PASS' : 'FAIL'} ${v}${r.ok ? '' : ': ' + r.error}`)
  if (!r.ok && process.env.VERBOSE) console.log(r.proxy, r.logs)
}
const failed = results.filter((r) => !r.ok)
console.log(`\n${results.length - failed.length}/${results.length} versions passed`)
process.exit(failed.length ? 1 : 0)
