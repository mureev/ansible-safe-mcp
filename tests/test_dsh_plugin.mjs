/**
 * The DeepSeek Harness plugin, against a stand-in DSH context and a real Unix socket.
 *
 * These tests cover what the Python bridge tests cannot: which chat a request is bound to, what
 * happens when the request outlives its call, and the refusal to run from an installed copy that
 * is not the one configure.sh wrote. No DSH, hosts or Ansible are needed.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { apply } from '../clients/dsh/index.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const PLUGIN_DIR = path.resolve(HERE, '..', 'clients', 'dsh')
const SLEEP = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

function makeContext() {
  const turned = new Map()
  const executors = []
  const disposers = []
  const ctx = {
    turned,
    executors,
    effect(fn) {
      const dispose = fn()
      if (typeof dispose === 'function') disposers.push(dispose)
      return dispose
    },
    on(event, handler) {
      assert.equal(event, 'tools/execute')
      executors.push(handler)
      return () => {
        const index = executors.indexOf(handler)
        if (index >= 0) executors.splice(index, 1)
      }
    },
    agents: {
      turnBoundaryOf(session) {
        return { openTurnStartSeq: turned.has(session.id) ? turned.get(session.id) : null }
      },
    },
    approval: {
      seen: [],
      request(req) {
        this.seen.push(req)
        return new Promise((resolve) => {
          let settled = false
          const answer = (outcome) => {
            if (settled) return
            settled = true
            resolve(outcome)
          }
          req.signal?.addEventListener('abort', () => answer('cancelled'), { once: true })
          this.answer = answer
        })
      },
    },
    dispose() {
      for (const dispose of disposers.splice(0)) {
        try {
          dispose()
        } catch {
          /* the test reports real failures; a double close is not one */
        }
      }
    },
  }
  return ctx
}

function tempSocket(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'asm-dsh-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  return path.join(dir, 'approval.sock')
}

async function waitForSocket(socketPath) {
  for (let i = 0; i < 100; i += 1) {
    const connected = await new Promise((resolve) => {
      const probe = net.connect({ path: socketPath })
      probe.once('connect', () => {
        probe.destroy()
        resolve(true)
      })
      probe.once('error', () => resolve(false))
    })
    if (connected) return
    await SLEEP(20)
  }
  throw new Error('the plugin did not start listening on ' + socketPath)
}

function ask(socketPath, payload) {
  return new Promise((resolve, reject) => {
    const client = net.connect({ path: socketPath }, () => {
      client.write(JSON.stringify(payload) + '\n')
    })
    let buffer = ''
    client.setEncoding('utf8')
    client.on('data', (chunk) => {
      buffer += chunk
    })
    client.on('end', () => {
      try {
        resolve(JSON.parse(buffer))
      } catch (error) {
        reject(error)
      }
    })
    client.on('error', reject)
  })
}

function startCall(ctx, { agent, callId, name = 'mcp__ansible-safe__apply', arguments: args = {} }) {
  const controller = new AbortController()
  let release
  const held = new Promise((resolve) => {
    release = resolve
  })
  const exec = { agent, callId, name, arguments: args, signal: controller.signal }
  const running = ctx.executors[0](exec, async () => {
    await held
    return { isError: false }
  })
  return {
    exec,
    controller,
    finish() {
      release()
      return running
    },
  }
}

async function setup(t) {
  const socketPath = tempSocket(t)
  const ctx = makeContext()
  apply(ctx, { socketPath, installRoot: PLUGIN_DIR, timeoutMs: 5_000 })
  t.after(() => ctx.dispose())
  await waitForSocket(socketPath)
  return { ctx, socketPath }
}

async function waitFor(condition, timeoutMs = 3_000) {
  const started = Date.now()
  while (Date.now() - started < timeoutMs) {
    if (condition()) return
    await SLEEP(20)
  }
  throw new Error('condition not reached in ' + timeoutMs + 'ms')
}

test('binds the card to the call that is in flight', async (t) => {
  const { ctx, socketPath } = await setup(t)
  const agent = { session: { id: 'session-a' } }
  ctx.turned.set('session-a', 7)
  const call = startCall(ctx, { agent, callId: 'call-1' })

  const answer = ask(socketPath, { title: 'Run site.yml on web?', text: 'version abc\nplan' })
  await waitFor(() => ctx.approval.seen.length === 1)
  const request = ctx.approval.seen[0]
  assert.equal(request.agent, agent)
  assert.equal(request.callId, 'call-1')
  assert.equal(request.toolName, 'mcp__ansible-safe__apply')
  assert.equal(request.reason, 'Run site.yml on web?')

  ctx.approval.answer('allowed-once')
  assert.deepEqual(await answer, { decision: 'approve', outcome: 'allowed-once' })
  await call.finish()
})

test('a request with no ansible-safe call in flight is refused, not shown in another chat', async (t) => {
  const { ctx, socketPath } = await setup(t)
  ctx.turned.set('session-other', 4) // another chat is busy, but this request belongs to a call that ended

  const answer = await ask(socketPath, { title: 'Run site.yml on web?', text: 'version abc' })
  assert.equal(answer.decision, 'deny')
  assert.equal(answer.outcome, 'unavailable')
  assert.match(answer.why, /no ansible-safe call is in flight/)
  assert.equal(ctx.approval.seen.length, 0)
})

test('a plain read in another chat does not make an apply card ambiguous', async (t) => {
  const { ctx, socketPath } = await setup(t)
  const reader = { session: { id: 'session-reader' } }
  const applier = { session: { id: 'session-applier' } }
  ctx.turned.set('session-reader', 1)
  ctx.turned.set('session-applier', 2)
  const read = startCall(ctx, { agent: reader, callId: 'call-read', name: 'mcp__ansible-safe__look' })
  const list = startCall(ctx, {
    agent: reader, callId: 'call-list', name: 'mcp__ansible-safe__hosts', arguments: { action: 'list' },
  })
  const applyCall = startCall(ctx, { agent: applier, callId: 'call-apply' })

  const answer = ask(socketPath, { title: 'Run site.yml on web?', text: 'version abc' })
  await waitFor(() => ctx.approval.seen.length === 1)
  assert.equal(ctx.approval.seen[0].callId, 'call-apply')
  assert.equal(ctx.approval.seen[0].agent, applier)
  ctx.approval.answer('allowed-once')
  assert.equal((await answer).decision, 'approve')
  await read.finish()
  await list.finish()
  await applyCall.finish()
})

test('two sessions with ansible-safe calls in flight are ambiguous and both are refused', async (t) => {
  const { ctx, socketPath } = await setup(t)
  const first = { session: { id: 'session-a' } }
  const second = { session: { id: 'session-b' } }
  ctx.turned.set('session-a', 1)
  ctx.turned.set('session-b', 2)
  const one = startCall(ctx, { agent: first, callId: 'call-a' })
  const two = startCall(ctx, { agent: second, callId: 'call-b' })

  const answer = await ask(socketPath, { title: 'Run site.yml on web?', text: 'version abc' })
  assert.equal(answer.decision, 'deny')
  assert.equal(answer.outcome, 'unavailable')
  assert.match(answer.why, /more than one ansible-safe call/)
  assert.equal(ctx.approval.seen.length, 0)
  await one.finish()
  await two.finish()
})

test('the card is withdrawn when the turn ends before the decision', async (t) => {
  const { ctx, socketPath } = await setup(t)
  const agent = { session: { id: 'session-a' } }
  ctx.turned.set('session-a', 3)
  const call = startCall(ctx, { agent, callId: 'call-1' })

  const answer = ask(socketPath, { title: 'Run site.yml on web?', text: 'version abc' })
  await waitFor(() => ctx.approval.seen.length === 1)
  ctx.turned.set('session-a', null) // the turn ended under the open card
  const reply = await answer
  assert.equal(reply.decision, 'deny')
  assert.equal(reply.outcome, 'cancelled')
  assert.equal(ctx.approval.seen[0].signal.aborted, true)
  await call.finish()
})

test('the card is withdrawn when the tool call is cancelled', async (t) => {
  const { ctx, socketPath } = await setup(t)
  const agent = { session: { id: 'session-a' } }
  ctx.turned.set('session-a', 9)
  const call = startCall(ctx, { agent, callId: 'call-1' })

  const answer = ask(socketPath, { title: 'Run site.yml on web?', text: 'version abc' })
  await waitFor(() => ctx.approval.seen.length === 1)
  call.controller.abort()
  const reply = await answer
  assert.equal(reply.decision, 'deny')
  assert.equal(reply.outcome, 'cancelled')
  await call.finish()
})

test('a copy outside the installed bundle refuses to start', async (t) => {
  const ctx = makeContext()
  t.after(() => ctx.dispose())
  assert.throws(
    () => apply(ctx, { socketPath: tempSocket(t), installRoot: path.join(os.tmpdir(), 'not-the-install') }),
    /installed bundle/,
  )
})

test('a missing installRoot refuses to start', async (t) => {
  const ctx = makeContext()
  t.after(() => ctx.dispose())
  assert.throws(() => apply(ctx, { socketPath: tempSocket(t) }), /installRoot is missing/)
})

for (const state of ['cancelled', 'next turn', 'job returned']) {
  test(`revalidate a decision before the next poll: ${state}`, async (t) => {
    const { ctx, socketPath } = await setup(t)
    const agent = { session: { id: 'session-a' } }
    ctx.turned.set('session-a', 1)
    const call = startCall(ctx, { agent, callId: 'call-1' })
    const answer = ask(socketPath, { title: 'Run site.yml?', text: 'version abc' })
    await waitFor(() => ctx.approval.seen.length === 1)
    // Resolve the promise and invalidate its context before the continuation runs.
    if (state === 'job returned') await call.finish()
    ctx.approval.answer('allowed-once')
    if (state === 'cancelled') call.controller.abort()
    if (state === 'next turn') ctx.turned.set('session-a', 2)
    assert.equal((await answer).decision, state === 'job returned' ? 'approve' : 'deny')
    await call.finish()
  })
}
