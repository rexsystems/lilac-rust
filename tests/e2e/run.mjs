// End-to-end test: real Minecraft protocol clients and servers (node-minecraft-protocol)
// talking through Lilac. Everything runs on 127.0.0.1 with offline accounts.
//
//   cargo build --release && cd tests/e2e && npm install && node run.mjs [versions...]
//
// For each version it starts two backend servers, starts Lilac in front of them,
// joins, chats, runs /server to switch, and checks the antibot kicks a flood.

import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import mcDataLoader from 'minecraft-data'
import { PORT_A, PORT_B, PROXY_PORT, join_, runAll, sleep, startBackend, startProxy, textOf, waitFor } from './common.mjs'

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

await runAll(testVersion)
