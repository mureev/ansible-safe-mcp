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
 * Attribution: the request carries no session identity, and a socket callback is not in
 * the tool call's async chain (AsyncLocalStorage does not survive it), so the plugin
 * cannot learn which agent called. It therefore asks only when exactly one live agent
 * has an open turn — the caller — and denies otherwise. A delegated session is pinned to
 * `never` by DSH, so it can never be approved through the parent's card.
 *
 * Fail closed: a malformed request, no single open turn, a broken socket, a withdrawal
 * or a timeout all deny the change.
 */
import net from 'node:net'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

export const inject = ['approval', 'agents']

const DEFAULT_SOCKET = path.join(process.env.DSH_HOME || path.join(os.homedir(), '.dsh'), 'ansible-safe-approval.sock')
const DEFAULT_TIMEOUT_MS = 570_000
/** The MCP server raises apply's question just after the tool call returns; give the turn a moment. */
const TURN_WAIT_MS = 20_000
const MAX_PENDING = 4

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
  const socketPath = config.socketPath || DEFAULT_SOCKET
  const timeoutMs = Math.max(1_000, Number(config.timeoutMs) || DEFAULT_TIMEOUT_MS)
  const toolName = config.toolName || 'mcp__ansible-safe__approval'

  const sockets = new Set()
  const controllers = new Set()
  let pending = 0

  /** Agents whose session has a turn in flight; DSH pins delegated sessions to `never`. */
  function openTurnAgents() {
    return (ctx.agents.list?.() || []).filter((agent) => {
      try {
        return ctx.agents.turnBoundaryOf(agent.session).openTurnStartSeq !== null
      } catch {
        return false
      }
    })
  }

  /** Wait for the one caller turn; more than one is ambiguous and denies. */
  async function singleOpenTurn(deadline) {
    for (;;) {
      const open = openTurnAgents()
      if (open.length === 1) return { agent: open[0] }
      if (open.length > 1) return { error: 'more than one agent has an open turn' }
      if (Date.now() >= deadline) return { error: 'no agent with an open turn' }
      await new Promise((resolve) => setTimeout(resolve, 250))
    }
  }

  async function decide(socket, request) {
    const title = request.title.trim()
    const text = request.text.trim()
    const chosen = await singleOpenTurn(Date.now() + TURN_WAIT_MS)
    if (chosen.error) {
      return reply(socket, { decision: 'deny', outcome: 'unavailable', why: chosen.error })
    }

    const controller = new AbortController()
    controllers.add(controller)
    const timer = setTimeout(() => controller.abort(), timeoutMs)
    const onClose = () => controller.abort()
    socket.once('close', onClose)
    try {
      const outcome = await ctx.approval.request({
        agent: chosen.agent,
        toolName,
        reason: title,
        // The client renders displayReason instead of reason, as the card's headline.
        displayReason: { en: text ? `${title}\n\n${text}` : title },
        signal: controller.signal,
      })
      return reply(socket, { decision: outcome === 'allowed-once' ? 'approve' : 'deny', outcome })
    } catch (error) {
      return reply(socket, {
        decision: 'deny',
        outcome: 'unavailable',
        why: error instanceof Error ? error.message : String(error),
      })
    } finally {
      clearTimeout(timer)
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
}
