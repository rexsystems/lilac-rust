// What the end-to-end tests share: backend servers, the proxy and players.

import { spawn } from 'node:child_process'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import mc from 'minecraft-protocol'
import mcDataLoader from 'minecraft-data'

const here = dirname(fileURLToPath(import.meta.url))
const binary = process.env.LILAC_BIN ?? join(here, '../../target/release/lilac')
export const PROXY_PORT = 30000
export const PORT_A = 30001
export const PORT_B = 30002

export const DEFAULT_VERSIONS = ['1.7', '1.8.8', '1.12.2', '1.16.5', '1.18.2', '1.19.2', '1.19.4', '1.20.1', '1.20.2', '1.20.4', '1.20.6', '1.21.1', '1.21.4', '1.21.5', '1.21.8', '1.21.11', '26.1']
export const versions = process.argv.slice(2).length ? process.argv.slice(2) : DEFAULT_VERSIONS

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

export function startBackend (version, port, entityId, log) {
  const mcData = mcDataLoader(version)
  // '1.7' is 1.7.10 (protocol 5) in these libraries.
  const server = mc.createServer({ 'online-mode': false, port, host: '127.0.0.1', version, motd: 'backend', maxPlayers: 10, keepAlive: false })
  server.chats = []
  server.payloads = []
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
    client.on('custom_payload', (data) => server.payloads.push(data))
  })
  server.on('error', (e) => log(`backend ${port} error: ${e.message}`))
  return server
}

export function startProxy (dir) {
  const proc = spawn(binary, ['--config', join(dir, 'lilac.yml'), '--data', join(dir, 'data')], { env: { ...process.env, RUST_LOG: 'info' } })
  proc.output = ''
  proc.stdout.on('data', (d) => { proc.output += d })
  proc.stderr.on('data', (d) => { proc.output += d })
  return proc
}

export function join_ (version, username) {
  return mc.createClient({ host: '127.0.0.1', port: PROXY_PORT, username, version, auth: 'offline', keepAlive: true })
}

export function waitFor (client, predicate, what, ms = 8000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { cleanup(); reject(new Error(`timed out waiting for ${what}`)) }, ms)
    const onPacket = (data, meta) => { if (predicate(meta.name, data)) { cleanup(); resolve(data) } }
    const onEnd = (reason) => { cleanup(); reject(new Error(`disconnected while waiting for ${what}: ${reason}`)) }
    const cleanup = () => { clearTimeout(timer); client.off('packet', onPacket); client.off('end', onEnd) }
    client.on('packet', onPacket)
    client.on('end', onEnd)
  })
}

export function textOf (data) {
  const raw = data.content ?? data.message ?? data.formattedMessage ?? ''
  return typeof raw === 'string' ? raw : JSON.stringify(raw)
}

/** Run a test for every version, print the results and exit. */
export async function runAll (testVersion) {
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
}
