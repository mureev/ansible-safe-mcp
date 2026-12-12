/**
 * In-chat approvals for ansible-safe-mcp.
 *
 * The MCP server asks the person before a change. Its default on macOS is a native
 * NSAlert via osascript; instead we point its documented `ASM_APPROVER` hook at
 * `dsh_approver.py` (an installed copy outside this workspace), which hands the
 * request to this plugin over a Unix socket. The plugin raises the same request
 * through the DSH approval seam, so the card is the conversation's own approve/reject
 * card and the decision is audited in the session. The server keeps deciding *when*
 * to ask (an already approved playbook version asks nothing).
 *
 * Attribution: a socket callback has no tool-call identity in its async chain, so the
 * socket cannot say which session asked. DSH's own `tools/execute` event is the trusted
 * channel: this plugin tracks the ansible-safe calls that are in flight and, when a
 * request arrives, binds it to the one call running at that moment (its agent, session
 * and callId). No call is a stale request and two calls are ambiguous: both deny, with
 * an error rather than a card in the wrong chat. The card is attached to that callId
 * and withdrawn when its turn ends, its call is cancelled, or the bridge disconnects.
 *
 * The join is by the one ask-capable call in flight when the request is read. DSH's MCP client
 * does not pass a tool-call id to the MCP server, so a request whose call settles before this
 * event loop reads it could be joined to a later call; the card always names the change, and
 * keeping one ansible-safe change at a time per DSH session closes that window.
 *
 * Fail closed: a malformed request, no single bound call, a broken socket, a withdrawal
 * or a timeout all deny the change.
 */
import net from 'node:net'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export const inject = ['approval', 'agents', 'tools']

const DEFAULT_SOCKET = path.join(process.env.DSH_HOME || path.join(os.homedir(), '.dsh'), 'ansible-safe-approval.sock')
const DEFAULT_TIMEOUT_MS = 570_000
const MAX_PENDING = 4
const TURN_POLL_MS = 500

/** Write one JSON line to the caller and close the connection. */
function reply(socket, payload) {
  try {
    socket.end(JSON.stringify(payload) + '\n')
  } catch {
    /* the caller is gone; the denial it gets on a closed socket is the same outcome */
  }
}

/** Only a complete object with a title and a text is a real approval request. */
function validRequest(request) {
  return request !== null && typeof request === 'object' && !Array.isArray(request)
    && typeof request.title === 'string' && request.title.trim() !== ''
    && typeof request.text === 'string'
}

export function apply(ctx, config = {}) {
  if (config.socketPath !== undefined && (typeof config.socketPath !== 'string' || config.socketPath === '')) {
    throw new Error('ansible-safe-approver: socketPath must be a non-empty string')
  }
  if (config.timeoutMs !== undefined && !Number.isFinite(Number(config.timeoutMs))) {
    throw new Error('ansible-safe-approver: timeoutMs must be a number')
  }
  if (typeof config.installRoot !== 'string' || config.installRoot === '') {
    throw new Error('ansible-safe-approver: installRoot is missing; run configure.sh and add the installed bundle, '
      + 'not this checkout')
  }
  let here
  let root
  try {
    here = fs.realpathSync(path.dirname(fileURLToPath(import.meta.url)))
    root = fs.realpathSync(config.installRoot)
  } catch (error) {
    throw new Error('ansible-safe-approver: cannot verify the installed bundle at ' + config.installRoot + ': '
      + (error instanceof Error ? error.message : String(error)))
  }
  if (here !== root) {
    throw new Error('ansible-safe-approver: this copy lives in ' + here + ', not in the installed bundle ' + root
      + '; remove the checkout bundle from DSH, rerun configure.sh and add the installed copy')
  }

  const socketPath = config.socketPath || DEFAULT_SOCKET
  const timeoutMs = Math.max(1_000, Number(config.timeoutMs) || DEFAULT_TIMEOUT_MS)
  const toolName = config.toolName || 'mcp__ansible-safe__approval'
  const toolPrefix = config.toolPrefix || 'mcp__ansible-safe__'

  const sockets = new Set()
  const controllers = new Set()
  /** Ansible-safe tool calls currently executing in DSH: {agent, callId, name, signal, turnSeq}. */
  const calls = new Set()
  let pending = 0

  /** The turn start the call belongs to, or null once that turn has ended. */
  function openTurn(agent) {
    try {
      return ctx.agents.turnBoundaryOf(agent.session).openTurnStartSeq
    } catch {
      return null
    }
  }

  /** The one call running when the request arrives; none means stale, more than one is ambiguous. */
  function bindCall() {
    const live = [...calls].filter((call) => !call.cancelled && call.signal?.aborted !== true)
    if (live.length === 1) return { call: live[0] }
    if (live.length > 1) {
      return { error: 'more than one ansible-safe call is in flight; the approval cannot be attributed to one chat' }
    }
    return { error: 'no ansible-safe call is in flight; this approval request is stale and was not shown' }
  }

  async function decide(socket, request) {
    const title = request.title.trim()
    const text = request.text.trim()
    const bound = bindCall()
    if (bound.error) {
      return reply(socket, { decision: 'deny', outcome: 'unavailable', why: bound.error })
    }
    const call = bound.call
    // The turn projection may not have been visible when the tool event fired; read it once now.
    const turnSeq = call.turnSeq ?? openTurn(call.agent)
    if (turnSeq == null || openTurn(call.agent) !== turnSeq) {
      return reply(socket, { decision: 'deny', outcome: 'cancelled', why: 'the call\'s turn has ended' })
    }
    call.turnSeq = turnSeq
    const controller = new AbortController()
    controllers.add(controller)
    const timer = setTimeout(() => controller.abort(), timeoutMs)
    const onClose = () => controller.abort()
    socket.once('close', onClose)
    const expired = () => controller.signal.aborted || call.signal?.aborted || openTurn(call.agent) !== turnSeq
    const onCancel = () => controller.abort()
    call.signal?.addEventListener('abort', onCancel, { once: true })
    const watch = setInterval(() => {
      if (expired()) controller.abort()
    }, TURN_POLL_MS)
    watch.unref?.()
    try {
      const outcome = await ctx.approval.request({
        agent: call.agent,
        callId: call.callId,
        toolName: call.name || toolName,
        reason: title,
        // The client renders displayReason instead of reason, as the card's headline.
        displayReason: { en: text ? `${title}\n\n${text}` : title },
        signal: controller.signal,
      })
      // A decision can race cancellation or arrive between turn polls. An async job
      // may already have returned its id, so only check the bound turn and signals.
      if (expired()) {
        return reply(socket, { decision: 'deny', outcome: 'cancelled', why: 'the approval is no longer active' })
      }
      if (outcome === 'allowed-once') {
        return reply(socket, { decision: 'approve', outcome })
      }
      return reply(socket, {
        decision: 'deny',
        outcome,
      })
    } catch (error) {
      return reply(socket, {
        decision: 'deny',
        outcome: controller.signal.aborted ? 'cancelled' : 'unavailable',
        why: controller.signal.aborted
          ? 'the call or its turn ended before a decision'
          : (error instanceof Error ? error.message : String(error)),
      })
    } finally {
      clearTimeout(timer)
      clearInterval(watch)
      call.signal?.removeEventListener('abort', onCancel)
      socket.off('close', onClose)
      controllers.delete(controller)
    }
  }

  const server = net.createServer((socket) => {
    if (pending >= MAX_PENDING) {
      return reply(socket, { decision: 'deny', outcome: 'busy', why: 'too many pending approvals' })
    }
    pending += 1
    sockets.add(socket)
    const finish = () => {
      pending = Math.max(0, pending - 1)
      sockets.delete(socket)
    }
    socket.once('close', finish)
    socket.on('error', finish)
    socket.setEncoding('utf8')

    let buffer = ''
    let handled = false
    const onData = (chunk) => {
      if (handled) return
      buffer += chunk
      const newline = buffer.indexOf('\n')
      if (newline === -1) {
        if (buffer.length > 64 * 1024) {
          handled = true
          socket.off('data', onData)
          reply(socket, { decision: 'deny', outcome: 'invalid', why: 'oversized approval request' })
        }
        return
      }
      handled = true
      socket.off('data', onData)
      let request
      try {
        request = JSON.parse(buffer.slice(0, newline))
      } catch {
        request = undefined
      }
      if (!validRequest(request)) {
        return reply(socket, { decision: 'deny', outcome: 'invalid', why: 'malformed approval request' })
      }
      decide(socket, request).catch((error) => {
        reply(socket, { decision: 'deny', outcome: 'error', why: error instanceof Error ? error.message : String(error) })
      })
    }
    socket.on('data', onData)
  })

  server.on('error', (error) => {
    console.error('[ansible-safe-approver] approval socket:', error instanceof Error ? error.message : error)
  })

  /** Refuse to clobber a live bridge; only remove a dead socket of our own kind. */
  function clearStaleSocket() {
    return new Promise((resolve) => {
      let stat
      try {
        stat = fs.statSync(socketPath)
      } catch {
        return resolve(true)
      }
      if (!stat.isSocket()) {
        console.error('[ansible-safe-approver] refusing to replace a non-socket at', socketPath)
        return resolve(false)
      }
      const probe = net.connect({ path: socketPath })
      let settled = false
      const finish = (live) => {
        if (settled) return
        settled = true
        probe.destroy()
        if (live) {
          console.error('[ansible-safe-approver] another bridge is already listening on', socketPath)
          return resolve(false)
        }
        try {
          fs.unlinkSync(socketPath)
        } catch {
          /* the bind below reports the real failure */
        }
        resolve(true)
      }
      probe.once('connect', () => finish(true))
      probe.once('error', () => finish(false))
      setTimeout(() => finish(false), 500)
    })
  }

  ctx.effect(() => {
    let closed = false
    let inode = null
    const start = async () => {
      if (!(await clearStaleSocket())) return
      if (closed) return
      server.listen({ path: socketPath }, () => {
        if (closed) return
        try {
          fs.chmodSync(socketPath, 0o600)
          inode = fs.statSync(socketPath).ino
        } catch {
          /* the parent directory is private; a mode failure is not fatal */
        }
        console.log('[ansible-safe-approver] asking for approvals over', socketPath)
      })
    }
    void start()
    return () => {
      closed = true
      for (const controller of controllers) controller.abort()
      for (const socket of sockets) socket.destroy()
      server.close()
      try {
        if (inode !== null && fs.statSync(socketPath).ino === inode) fs.unlinkSync(socketPath)
      } catch {
        /* already gone */
      }
    }
  })

  // Only calls that can raise an approval take part: a long read in another chat must not make an
  // apply's card ambiguous. `look` asks only for a named check, and `hosts` only for add/setup.
  function mayAsk(exec) {
    if (typeof exec?.name !== 'string' || !exec.name.startsWith(toolPrefix)) return false
    const tool = exec.name.slice(toolPrefix.length)
    if (tool === 'apply' || tool === 'hands') return true
    if (tool === 'hosts') return ['add', 'setup'].includes(exec.arguments?.action)
    if (tool === 'look') {
      return typeof exec.arguments?.check === 'string' && exec.arguments.check !== ''
    }
    return false
  }

  // The trusted identity channel: DSH reports every tool call here, with its agent, session and
  // callId. Tracking the ansible-safe calls is what lets a socket request name the exact call it
  // belongs to, instead of guessing from whichever chat happens to have an open turn.
  ctx.effect(() => ctx.on('tools/execute', async (exec, next) => {
    if (!mayAsk(exec) || exec.agent === undefined) {
      return next()
    }
    const call = {
      agent: exec.agent,
      callId: exec.callId,
      name: exec.name,
      signal: exec.signal,
      turnSeq: openTurn(exec.agent),
      cancelled: false,
    }
    const onAbort = () => {
      call.cancelled = true
    }
    calls.add(call)
    exec.signal?.addEventListener('abort', onAbort, { once: true })
    try {
      return await next()
    } finally {
      calls.delete(call)
      exec.signal?.removeEventListener('abort', onAbort)
    }
  }))
}
