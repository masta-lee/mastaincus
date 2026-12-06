/**
 * 终端代理模块
 * 
 * 负责在客户端 WebSocket 和 Incus Console API 之间建立双向数据转发
 */

import type { WebSocket as WsWebSocket } from 'ws'
import { Agent, request } from 'undici'
import { readFileSync } from 'fs'
import { setTimeout as waitForReconnect } from 'node:timers/promises'
import { X509Certificate } from 'node:crypto'
import type { ConnectionOptions } from 'node:tls'
import { readBoundedResponse } from './bounded-response.js'
import { createTerminalRelay, type TerminalRelay } from './terminal-flow-control.js'
import type { Host } from '../types/database.js'
import { resolveCertificatePair } from './incus/certificate-paths.js'

// 证书缓存（避免每次连接都读取文件）
interface CertCache {
    cert: Buffer
    key: Buffer
    lastModified: number
}
const certCache = new Map<string, CertCache>()
const CERT_CACHE_TTL = 60 * 60 * 1000 // 1小时

/**
 * 获取缓存的证书（避免重复 I/O 读取）
 */
function getCachedCertificates(certPath: string, keyPath: string): { cert: Buffer; key: Buffer } {
    const resolvedPair = resolveCertificatePair(certPath, keyPath)
    if (!resolvedPair.certPath || !resolvedPair.keyPath) {
        throw new Error('Failed to read certificate files: certificate or key path is missing')
    }

    const cacheKey = `${resolvedPair.certPath}:${resolvedPair.keyPath}`
    const cached = certCache.get(cacheKey)
    const now = Date.now()

    // 缓存有效
    if (cached && (now - cached.lastModified) < CERT_CACHE_TTL) {
        return { cert: cached.cert, key: cached.key }
    }

    // 读取并缓存（添加异常保护）
    try {
        const cert = readFileSync(resolvedPair.certPath)
        const key = readFileSync(resolvedPair.keyPath)
        certCache.set(cacheKey, { cert, key, lastModified: now })
        return { cert, key }
    } catch (err) {
        const errorMessage = err instanceof Error ? err.message : String(err)
        throw new Error(`Failed to read certificate files: ${errorMessage}`)
    }
}

// 终端会话配置
// 保活策略：只要 WebSocket 通道正常就不断开
export const TERMINAL_CONFIG = {
    heartbeatInterval: 25 * 1000,      // 心跳间隔 25 秒（避免代理层空闲断开）
    heartbeatTimeout: 30000,           // 心跳超时 30秒（给足够时间响应）
    idleTimeout: 12 * 60 * 60 * 1000,  // 空闲超时 12 小时（SSH 风格长连接）
    maxMessageSize: 1048576,           // 最大消息 1MB
    highWatermarkBytes: 1024 * 1024,   // 1MB 暂停上游读取（背压高水位）
    lowWatermarkBytes: 256 * 1024,     // 256KB 恢复上游读取（背压低水位）
    maxBufferedBytes: 16 * 1024 * 1024,// 16MB 单向缓冲硬上限，防止单慢连接拖垮唯一后端内存
    reconnectDelay: 1000,              // 重连延迟
    maxReconnectAttempts: 10,          // 最大重连次数
}

// 终端会话状态
export interface TerminalSession {
    id: string
    instanceId: number
    userId: number
    sessionId?: string
    connectionMode: 'exec' | 'console'
    host: Host
    instanceName: string
    instanceType: 'container' | 'vm'
    incusWebSocket: WsWebSocket | null
    controlWebSocket: WsWebSocket | null  // 控制 WebSocket（用于调整终端大小）
    clientWebSocket: WsWebSocket
    heartbeatTimer: NodeJS.Timeout | null
    createdAt: number
    lastActivity: number
    reconnectingIncus: boolean
    incusReconnectAttempts: number
    reconnectGeneration: number
    reconnectCancellation: AbortController | null
    clientToIncusRelay?: TerminalRelay
    incusToClientRelay?: TerminalRelay
    clientToControlRelay?: TerminalRelay
    authorizeConnection?: <T>(open: () => Promise<T>) => Promise<T>
}

// 活跃终端会话存储
const activeSessions = new Map<string, TerminalSession>()
interface OpeningTerminalSession {
    userId: number
    instanceId: number
    sessionId?: string
    client: WsWebSocket
    cancellation: AbortController
}
const openingSessions = new Map<string, OpeningTerminalSession>()

/**
 * 生成会话 ID
 */
export function generateSessionId(): string {
    return `term_${Date.now()}_${Math.random().toString(36).substring(2, 11)}`
}

function buildExecPayload(): Record<string, unknown> {
    return {
        command: [
            '/bin/sh', '-c',
            'setup_term() { ' +
            '  if [ -e /usr/share/terminfo/x/xterm-256color ] || [ -e /lib/terminfo/x/xterm-256color ] || ' +
            '     [ -e /etc/terminfo/x/xterm-256color ] || infocmp xterm-256color >/dev/null 2>&1; then ' +
            '    export TERM=xterm-256color; ' +
            '  elif [ -e /usr/share/terminfo/x/xterm ] || [ -e /lib/terminfo/x/xterm ] || ' +
            '       [ -e /etc/terminfo/x/xterm ] || infocmp xterm >/dev/null 2>&1; then ' +
            '    export TERM=xterm; ' +
            '  else ' +
            '    export TERM=linux; ' +
            '  fi; ' +
            '}; ' +
            'setup_term; ' +
            'export LANG=en_US.UTF-8; export LC_ALL=en_US.UTF-8; ' +
            'if [ -x /bin/bash ]; then exec /bin/bash -l; ' +
            'elif [ -x /usr/bin/bash ]; then exec /usr/bin/bash -l; ' +
            'else exec /bin/sh -l; fi'
        ],
        'wait-for-websocket': true,
        interactive: true,
        environment: {
            TERM: 'xterm',
            LANG: 'en_US.UTF-8',
            LC_ALL: 'en_US.UTF-8',
            HOME: '/root',
            USER: 'root',
            SHELL: '/bin/bash'
        },
        width: 120,
        height: 40
    }
}

function buildConsolePayload(): Record<string, unknown> {
    return {
        'wait-for-websocket': true,
        type: 'console'
    }
}

async function requestTerminalOperation(
    baseUrl: string,
    agent: Agent,
    endpoint: string,
    payload: Record<string, unknown>,
    signal?: AbortSignal
): Promise<{ operationId: string; fds: Record<string, string> }> {
    const response = await request(`${baseUrl}${endpoint}`, {
        method: 'POST',
        dispatcher: agent,
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify(payload),
        signal
    })

    const data = JSON.parse(await readBoundedResponse(response.body, 1024 * 1024)) as {
        type: string
        operation: string
        error_code: number
        error: string
        metadata: {
            id: string
            metadata: {
                fds: Record<string, string>
            }
        }
    }

    if (data.type === 'error' || (data.error_code !== undefined && data.error_code !== 0)) {
        throw new Error(data.error || 'Failed to create terminal session')
    }

    const operationId = data.operation?.split('/').pop() || data.metadata?.id
    if (!operationId) {
        throw new Error('No operation ID returned from terminal request')
    }

    const fds = data.metadata?.metadata?.fds
    if (!fds) {
        throw new Error('No file descriptors returned from terminal operation')
    }

    return { operationId, fds }
}

function safeSendClientMessage(clientWs: WsWebSocket, message: Record<string, unknown>): void {
    if (clientWs.readyState !== clientWs.OPEN) {
        return
    }

    try {
        clientWs.send(JSON.stringify(message))
    } catch (err) {
        console.debug('[Terminal] Failed to send control message to client:', err)
    }
}

function closeIncusConnectionPair(dataWs: WsWebSocket, controlWs: WsWebSocket | null): void {
    for (const socket of [dataWs, controlWs]) {
        if (!socket) continue
        socket.removeAllListeners()
        socket.once('error', () => {})
        try {
            if (socket.readyState === socket.OPEN || socket.readyState === socket.CONNECTING) {
                socket.close()
            }
        } catch (err) {
            console.debug('[Terminal] Failed to close stale Incus WebSocket:', err)
        }
    }
}

function waitForTerminalSocket(socket: WsWebSocket, signal?: AbortSignal): Promise<void> {
    return new Promise((resolve, reject) => {
        let settled = false
        const timeout = setTimeout(() => finish(new Error('Terminal WebSocket connection timeout')), 10000)
        const finish = (error?: Error) => {
            if (settled) return
            settled = true
            clearTimeout(timeout)
            socket.off('open', opened); socket.off('error', failed); socket.off('close', closed)
            signal?.removeEventListener('abort', aborted)
            if (error) reject(error); else resolve()
        }
        const opened = () => finish()
        const failed = (error: Error) => finish(error)
        const closed = () => finish(new Error('Terminal WebSocket closed while opening'))
        const aborted = () => finish(new Error('Terminal connection cancelled'))
        socket.once('open', opened); socket.once('error', failed); socket.once('close', closed)
        signal?.addEventListener('abort', aborted, { once: true })
        if (signal?.aborted) aborted()
    })
}

function cleanupIncusSockets(session: TerminalSession): void {
    session.incusWebSocket?.removeAllListeners()
    session.controlWebSocket?.removeAllListeners()
    session.clientToIncusRelay?.dispose()
    session.incusToClientRelay?.dispose()
    session.clientToControlRelay?.dispose()
    session.clientToIncusRelay = undefined
    session.incusToClientRelay = undefined
    session.clientToControlRelay = undefined
    if (session.incusWebSocket) {
        try {
            if (session.incusWebSocket.readyState === session.incusWebSocket.OPEN || session.incusWebSocket.readyState === session.incusWebSocket.CONNECTING) {
                session.incusWebSocket.close()
            }
        } catch (err) {
            console.debug('[Terminal] Failed to close Incus data WebSocket:', err)
        }
        session.incusWebSocket = null
    }

    if (session.controlWebSocket) {
        try {
            if (session.controlWebSocket.readyState === session.controlWebSocket.OPEN || session.controlWebSocket.readyState === session.controlWebSocket.CONNECTING) {
                session.controlWebSocket.close()
            }
        } catch (err) {
            console.debug('[Terminal] Failed to close Incus control WebSocket:', err)
        }
        session.controlWebSocket = null
    }
}

function bindIncusSocketHandlers(session: TerminalSession, dataWs: WsWebSocket, controlWs: WsWebSocket | null): void {
    const limits = { highWatermarkBytes: TERMINAL_CONFIG.highWatermarkBytes, lowWatermarkBytes: TERMINAL_CONFIG.lowWatermarkBytes, maxBufferedBytes: TERMINAL_CONFIG.maxBufferedBytes }
    const fail = (reason: string) => closeTerminalSession(session.id, reason)
    session.clientToIncusRelay = createTerminalRelay(session.clientWebSocket, dataWs, reason => {
        if (reason === 'Terminal data send failed') void reconnectIncusConnection(session.id, reason)
        else fail(reason)
    }, limits)
    session.incusToClientRelay = createTerminalRelay(dataWs, session.clientWebSocket, fail, limits)
    if (controlWs) session.clientToControlRelay = createTerminalRelay(session.clientWebSocket, controlWs, reason => {
        if (reason === 'Terminal data send failed') void reconnectIncusConnection(session.id, reason)
        else fail(reason)
    }, limits)
    dataWs.on('message', (data: Buffer) => {
        session.lastActivity = Date.now()
        session.incusToClientRelay?.forward(data)
    })

    dataWs.on('pong', () => {
        session.lastActivity = Date.now()
    })

    dataWs.on('error', (err) => {
        console.error(`[Terminal] Incus WebSocket error for session ${session.id}:`, err.message)
        void reconnectIncusConnection(session.id, 'Incus connection error')
    })

    dataWs.on('close', () => {
        console.log(`[Terminal] Incus WebSocket closed for session ${session.id}`)
        void reconnectIncusConnection(session.id, 'Incus connection closed')
    })

    if (controlWs) {
        controlWs.on('pong', () => {
            session.lastActivity = Date.now()
        })

        controlWs.on('error', (err) => {
            console.error(`[Terminal] Control WebSocket error for session ${session.id}:`, err.message)
        })
    }
}

async function reconnectIncusConnection(sessionId: string, reason: string): Promise<void> {
    const session = activeSessions.get(sessionId)
    if (!session) return
    if (session.clientWebSocket.readyState !== session.clientWebSocket.OPEN) {
        closeTerminalSession(sessionId, reason)
        return
    }
    if (session.reconnectingIncus) {
        return
    }

    session.reconnectingIncus = true
    session.incusReconnectAttempts += 1
    const reconnectGeneration = ++session.reconnectGeneration

    if (session.incusReconnectAttempts > TERMINAL_CONFIG.maxReconnectAttempts) {
        closeTerminalSession(sessionId, 'Terminal backend reconnection limit exceeded')
        return
    }

    safeSendClientMessage(session.clientWebSocket, {
        type: 'reconnecting',
        reason,
        mode: session.connectionMode
    })

    cleanupIncusSockets(session)

    const delay = Math.min(TERMINAL_CONFIG.reconnectDelay + (session.incusReconnectAttempts - 1) * 2000, 15000)
    const cancellation = new AbortController()
    session.reconnectCancellation = cancellation
    const deadline = setTimeout(() => cancellation.abort(new Error('Terminal reconnection deadline exceeded')), 20000)
    let retry = false
    let openedConnection: Awaited<ReturnType<typeof createIncusConsoleConnection>> | undefined
    let backendFailed = false
    const closePendingConnection = () => {
        if (openedConnection) closeIncusConnectionPair(openedConnection.dataWs, openedConnection.controlWs)
    }
    cancellation.signal.addEventListener('abort', closePendingConnection, { once: true })
    try {
        await waitForReconnect(delay, undefined, { signal: cancellation.signal })
        if (activeSessions.get(sessionId) !== session || session.reconnectGeneration !== reconnectGeneration) return
        if (session.clientWebSocket.readyState !== session.clientWebSocket.OPEN) {
            closeTerminalSession(sessionId, reason)
            return
        }
        const open = async () => {
            cancellation.signal.throwIfAborted()
            try {
                openedConnection = await createIncusConsoleConnection(
                    session.host,
                    session.instanceName,
                    session.instanceType,
                    cancellation.signal
                )
                if (cancellation.signal.aborted) {
                    closePendingConnection()
                    cancellation.signal.throwIfAborted()
                }
                return openedConnection
            } catch (error) {
                backendFailed = true
                throw error
            }
        }
        const { controlWs, dataWs, mode } = session.authorizeConnection
            ? await session.authorizeConnection(open)
            : await open()

        if (
            activeSessions.get(sessionId) !== session ||
            session.reconnectGeneration !== reconnectGeneration ||
            session.clientWebSocket.readyState !== session.clientWebSocket.OPEN ||
            cancellation.signal.aborted
        ) {
            closeIncusConnectionPair(dataWs, controlWs)
            if (
                activeSessions.get(sessionId) === session &&
                session.reconnectGeneration === reconnectGeneration
            ) {
                closeTerminalSession(sessionId, reason)
            }
            return
        }

        session.connectionMode = mode
        session.incusWebSocket = dataWs
        session.controlWebSocket = controlWs
        session.lastActivity = Date.now()
        session.reconnectingIncus = false
        session.incusReconnectAttempts = 0

        bindIncusSocketHandlers(session, dataWs, controlWs)

        safeSendClientMessage(session.clientWebSocket, {
            type: 'connected',
            sessionId: session.id,
            message: 'Terminal backend reconnected',
            mode
        })
    } catch (error) {
        if (openedConnection) closeIncusConnectionPair(openedConnection.dataWs, openedConnection.controlWs)
        if (activeSessions.get(sessionId) !== session || session.reconnectGeneration !== reconnectGeneration) return
        if (session.authorizeConnection && !backendFailed) {
            console.error(`[Terminal] Reconnection authorization failed for session ${session.id}:`, error)
            closeTerminalSession(sessionId, 'Terminal reconnection authorization failed')
            return
        }
        if (session.clientWebSocket.readyState !== session.clientWebSocket.OPEN) {
            closeTerminalSession(sessionId, reason)
            return
        }
        session.reconnectingIncus = false
        console.error(`[Terminal] Failed to reconnect Incus backend for session ${session.id}:`, error)
        retry = true
    } finally {
        clearTimeout(deadline)
        cancellation.signal.removeEventListener('abort', closePendingConnection)
        if (session.reconnectCancellation === cancellation) session.reconnectCancellation = null
    }
    if (retry) await reconnectIncusConnection(sessionId, 'Incus reconnection failed')
}

/**
 * 获取活跃会话统计
 */
export function getActiveSessionStats(): {
    total: number
    byInstance: Map<number, number>
    byUser: Map<number, number>
} {
    const byInstance = new Map<number, number>()
    const byUser = new Map<number, number>()

    for (const session of activeSessions.values()) {
        byInstance.set(session.instanceId, (byInstance.get(session.instanceId) || 0) + 1)
        byUser.set(session.userId, (byUser.get(session.userId) || 0) + 1)
    }

    return {
        total: activeSessions.size,
        byInstance,
        byUser
    }
}

/**
 * 创建 Incus Console WebSocket 连接
 */
export async function createIncusConsoleConnection(
    host: Host,
    instanceName: string,
    instanceType: 'container' | 'vm' = 'container',
    signal?: AbortSignal
): Promise<{ controlWs: WsWebSocket | null; dataWs: WsWebSocket; operationId: string; mode: 'exec' | 'console' }> {
    signal?.throwIfAborted()
    // 构建 Incus API URL
    const baseUrl = host.url

    // 创建 mTLS Agent
    if (!host.cert_path || !host.key_path) {
        throw new Error('Host certificate configuration missing')
    }

    // 使用缓存的证书（避免每次连接都读取文件）
    const { cert, key } = getCachedCertificates(host.cert_path, host.key_path)
    if (!host.server_certificate || !host.server_fingerprint || !baseUrl.startsWith('https://') ||
        new X509Certificate(host.server_certificate).fingerprint256 !== host.server_fingerprint) {
        throw new Error('TERMINAL_SERVER_IDENTITY_REQUIRED')
    }
    const tlsIdentity = { ca: host.server_certificate, rejectUnauthorized: true,
        checkServerIdentity: (_hostname: string, peer: { fingerprint256: string }) => peer.fingerprint256 === host.server_fingerprint
            ? undefined : new Error('TERMINAL_SERVER_IDENTITY_CHANGED') }

    const agent = new Agent({
        connect: {
            cert,
            key,
            ...tlsIdentity
        }
    })

    // 对于容器始终使用 exec。
    // 对于 VM 优先使用 exec（依赖 qemu-guest-agent，更接近 SSH 体验），失败时回退到 console。
    const encodedInstanceName = encodeURIComponent(instanceName)
    let operationId = ''
    let fds: Record<string, string> = {}
    let mode: 'exec' | 'console' = 'exec'

    try {
        if (instanceType === 'vm') {
            try {
                const execResult = await requestTerminalOperation(
                    baseUrl,
                    agent,
                    `/1.0/instances/${encodedInstanceName}/exec`,
                    buildExecPayload(),
                    signal
                )
                operationId = execResult.operationId
                fds = execResult.fds
                mode = 'exec'
            } catch (execError) {
                signal?.throwIfAborted()
                console.warn(`[Terminal] VM exec unavailable for ${instanceName}, falling back to console:`, execError)
                const consoleResult = await requestTerminalOperation(
                    baseUrl,
                    agent,
                    `/1.0/instances/${encodedInstanceName}/console`,
                    buildConsolePayload(),
                    signal
                )
                operationId = consoleResult.operationId
                fds = consoleResult.fds
                mode = 'console'
            }
        } else {
            const execResult = await requestTerminalOperation(
                baseUrl,
                agent,
                `/1.0/instances/${encodedInstanceName}/exec`,
                buildExecPayload(),
                signal
            )
            operationId = execResult.operationId
            fds = execResult.fds
            mode = 'exec'
        }
    } finally {
        await agent.close()
    }

    signal?.throwIfAborted()

    // 检查数据 WebSocket fd 是否存在
    const dataSecret = fds['0']
    if (!dataSecret) {
        throw new Error('No data file descriptor (fd 0) returned from console operation')
    }

    // 构建 WebSocket URL
    const wsBaseUrl = baseUrl.replace('https://', 'wss://').replace('http://', 'ws://')

    // 创建数据 WebSocket（fd 0 是标准输入输出，已在上面检查过）
    const dataWsUrl = `${wsBaseUrl}/1.0/operations/${operationId}/websocket?secret=${dataSecret}`

    // 创建控制 WebSocket（用于调整终端大小等）
    const controlSecret = fds['control']
    const controlWsUrl = controlSecret 
        ? `${wsBaseUrl}/1.0/operations/${operationId}/websocket?secret=${controlSecret}`
        : null

    // 使用原生 WebSocket（需要 mTLS）
    const WebSocket = (await import('ws')).default
    signal?.throwIfAborted()

    const dataWs = new WebSocket(dataWsUrl, {
        cert,
        key,
        ...tlsIdentity
    } as ConnectionOptions)

    let controlWs: WsWebSocket | null = null
    if (controlWsUrl) {
        controlWs = new WebSocket(controlWsUrl, {
            cert,
            key,
            ...tlsIdentity
        } as ConnectionOptions) as WsWebSocket
    }

    // 等待连接建立（带资源清理）
    const socketCancellation = new AbortController()
    const socketSignal = signal ? AbortSignal.any([signal, socketCancellation.signal]) : socketCancellation.signal
    try {
        await Promise.all([
            waitForTerminalSocket(dataWs, socketSignal),
            controlWs ? waitForTerminalSocket(controlWs, socketSignal) : Promise.resolve()
        ])
    } catch (error) {
        // 连接失败时，关闭已成功的连接，避免资源泄漏
        socketCancellation.abort()
        closeIncusConnectionPair(dataWs, controlWs)
        throw error
    }

    return { controlWs, dataWs: dataWs as WsWebSocket, operationId, mode }
}

/**
 * 创建终端会话
 */
export async function createTerminalSession(
    clientWs: WsWebSocket,
    host: Host,
    instanceId: number,
    instanceName: string,
    userId: number,
    instanceType: 'container' | 'vm' = 'container',
    authSessionId?: string,
    authorizeOpening?: <T>(open: () => Promise<T>) => Promise<T>
): Promise<TerminalSession> {
    const sessionId = generateSessionId()
    let clientDisconnected = clientWs.readyState !== clientWs.OPEN
    if (clientDisconnected) throw new Error('Client disconnected before terminal connection started')
    const cancellation = new AbortController()
    openingSessions.set(sessionId, { userId, instanceId, sessionId: authSessionId, client: clientWs, cancellation })

    // Install lifecycle handlers before any asynchronous Incus work so an early
    // browser disconnect cannot be missed while the backend connection is opening.
    const clientClosed = () => {
        clientDisconnected = true
        console.log(`[Terminal] Client WebSocket closed for session ${sessionId}`)
        closeTerminalSession(sessionId, 'Client disconnected')
    }

    const clientFailed = (err: Error) => {
        clientDisconnected = true
        console.error(`[Terminal] Client WebSocket error for session ${sessionId}:`, err.message)
        closeTerminalSession(sessionId, 'Client connection error')
    }
    clientWs.on('close', clientClosed)
    clientWs.on('error', clientFailed)

    // 创建 Incus 控制台连接
    let connection: Awaited<ReturnType<typeof createIncusConsoleConnection>>
    let openedConnection: typeof connection | undefined
    const signal = AbortSignal.any([cancellation.signal, AbortSignal.timeout(20000)])
    const closePendingConnection = () => {
        if (openedConnection) closeIncusConnectionPair(openedConnection.dataWs, openedConnection.controlWs)
    }
    signal.addEventListener('abort', closePendingConnection, { once: true })
    try {
        const open = async () => {
            signal.throwIfAborted()
            openedConnection = await createIncusConsoleConnection(host, instanceName, instanceType, signal)
            if (signal.aborted) {
                closePendingConnection()
                signal.throwIfAborted()
            }
            return openedConnection
        }
        connection = authorizeOpening ? await authorizeOpening(open) : await open()
        signal.throwIfAborted()
    } catch (error) {
        openingSessions.delete(sessionId)
        clientWs.off('close', clientClosed); clientWs.off('error', clientFailed)
        if (openedConnection) closeIncusConnectionPair(openedConnection.dataWs, openedConnection.controlWs)
        throw error
    } finally {
        signal.removeEventListener('abort', closePendingConnection)
    }
    const { controlWs, dataWs, operationId, mode } = connection
    if (cancellation.signal.aborted) clientDisconnected = true

    if (clientDisconnected || clientWs.readyState !== clientWs.OPEN) {
        openingSessions.delete(sessionId)
        clientWs.off('close', clientClosed); clientWs.off('error', clientFailed)
        closeIncusConnectionPair(dataWs, controlWs)
        throw new Error('Client disconnected while terminal backend connection was opening')
    }

    console.log(`[Terminal] Session ${sessionId} created for instance ${instanceName} (operation: ${operationId}, mode: ${mode})`)

    const session: TerminalSession = {
        id: sessionId,
        instanceId,
        userId,
        sessionId: authSessionId,
        connectionMode: mode,
        host,
        instanceName,
        instanceType,
        incusWebSocket: dataWs,
        controlWebSocket: controlWs,  // 保存 controlWs 引用
        clientWebSocket: clientWs,
        heartbeatTimer: null,
        createdAt: Date.now(),
        lastActivity: Date.now(),
        reconnectingIncus: false,
        incusReconnectAttempts: 0,
        reconnectGeneration: 0,
        reconnectCancellation: null,
        authorizeConnection: authorizeOpening
    }

    bindIncusSocketHandlers(session, dataWs, controlWs)

    // Client -> Incus
    clientWs.on('message', (data: Buffer | string) => {
        session.lastActivity = Date.now()
        
        // 检查消息大小（防止过大消息攻击）
        const dataSize = typeof data === 'string' ? data.length : data.length
        if (dataSize > TERMINAL_CONFIG.maxMessageSize) {
            console.warn(`[Terminal] Message too large (${dataSize} bytes), dropping`)
            return
        }
        
        // 检查是否是控制消息（JSON 格式）
        // 更健壮的 JSON 检测：检查数据是否以 "{" 开头并以 "}" 结尾
        let isJsonMessage = false
        let jsonStr = ''
        
        if (typeof data === 'string') {
            jsonStr = data.trim()
            isJsonMessage = jsonStr.startsWith('{') && jsonStr.endsWith('}')
        } else if (Buffer.isBuffer(data) && data.length >= 2) {
            // 检查第一个字节是 '{' (0x7b) 且最后一个字节是 '}' (0x7d)
            if (data[0] === 0x7b && data[data.length - 1] === 0x7d) {
                jsonStr = data.toString('utf8').trim()
                isJsonMessage = true
            }
        }
        
        if (isJsonMessage && jsonStr) {
            try {
                const message = JSON.parse(jsonStr)
                if (message.type === 'resize' && session.controlWebSocket) {
                    const currentControlWs = session.controlWebSocket
                    // 验证 cols 和 rows 的范围（防止恶意输入）
                    const cols = Math.max(1, Math.min(500, Number(message.cols) || 80))
                    const rows = Math.max(1, Math.min(200, Number(message.rows) || 24))
                    
                    // 发送调整大小命令
                    const resizeCmd = JSON.stringify({
                        command: 'window-resize',
                        args: {
                            width: cols,
                            height: rows
                        }
                    })
                    if (currentControlWs && currentControlWs.readyState === currentControlWs.OPEN) {
                        session.clientToControlRelay?.forward(resizeCmd)
                    }
                    return
                }
            } catch {
                // JSON 解析失败，作为普通数据处理
            }
        }

        // 转发到 Incus
        const currentDataWs = session.incusWebSocket
        if (currentDataWs && currentDataWs.readyState === currentDataWs.OPEN) {
            session.clientToIncusRelay?.forward(data)
        }
    })

    // 设置心跳保活
    // 关键：通过 ping/pong 机制保持连接，只要 WebSocket 通道正常就不断开
    let pongReceived = true  // 标记是否收到 pong 响应
    
    clientWs.on('pong', () => {
        // 收到 pong 响应，说明连接正常，更新活动时间
        pongReceived = true
        session.lastActivity = Date.now()
    })
    
    session.heartbeatTimer = setInterval(() => {
        if (clientWs.readyState !== clientWs.OPEN) {
            return
        }
        
        // 检查上一次 ping 是否收到了 pong
        if (!pongReceived) {
            // 连续两次心跳没有收到 pong，认为连接已死
            console.log(`[Terminal] Session ${sessionId} timeout: no pong response`)
            closeTerminalSession(sessionId, 'Connection timeout')
            return
        }
        
        // 发送新的 ping
        pongReceived = false
        try {
            clientWs.ping()
        } catch (err) {
            console.debug(`[Terminal] Failed to send ping:`, err)
        }

        if (session.incusWebSocket && session.incusWebSocket.readyState === session.incusWebSocket.OPEN) {
            try {
                session.incusWebSocket.ping()
            } catch (err) {
                console.debug('[Terminal] Failed to send ping to Incus data websocket:', err)
            }
        }

        if (session.controlWebSocket && session.controlWebSocket.readyState === session.controlWebSocket.OPEN) {
            try {
                session.controlWebSocket.ping()
            } catch (err) {
                console.debug('[Terminal] Failed to send ping to Incus control websocket:', err)
            }
        }
        
        // 检查空闲超时（可选的安全机制：非常长时间无任何数据传输）
        const now = Date.now()
        if (now - session.lastActivity > TERMINAL_CONFIG.idleTimeout) {
            console.log(`[Terminal] Session ${sessionId} idle timeout (${TERMINAL_CONFIG.idleTimeout / 1000}s)`)
            closeTerminalSession(sessionId, 'Idle timeout')
        }
    }, TERMINAL_CONFIG.heartbeatInterval)

    // 存储会话
    openingSessions.delete(sessionId)
    activeSessions.set(sessionId, session)

    // 发送连接成功消息
    try {
        clientWs.send(JSON.stringify({
            type: 'connected',
            sessionId,
            message: `Terminal session established (${mode})`,
            mode
        }))
    } catch (err) {
        // 发送失败（可能连接已关闭），静默忽略
        console.debug(`[Terminal] Failed to send connected message:`, err)
    }

    return session
}

/**
 * 关闭终端会话
 */
export function closeTerminalSession(sessionId: string, reason: string = 'Session closed'): void {
    const opening = openingSessions.get(sessionId)
    if (opening) {
        openingSessions.delete(sessionId)
        opening.cancellation.abort()
        if (opening.client.readyState === opening.client.OPEN) {
            safeSendClientMessage(opening.client, { type: 'disconnected', reason })
            try { opening.client.close() } catch { /* Abort still fences backend creation. */ }
        }
    }
    const session = activeSessions.get(sessionId)
    if (!session) return

    console.log(`[Terminal] Closing session ${sessionId}: ${reason}`)

    // Invalidate reconnect work that may currently be sleeping or opening sockets.
    session.reconnectGeneration += 1
    session.reconnectCancellation?.abort()
    session.reconnectCancellation = null
    activeSessions.delete(sessionId)

    // 清除心跳定时器
    if (session.heartbeatTimer) {
        clearInterval(session.heartbeatTimer)
        session.heartbeatTimer = null
    }

    cleanupIncusSockets(session)

    // 通知客户端并关闭
    if (session.clientWebSocket.readyState === session.clientWebSocket.OPEN) {
        try {
            session.clientWebSocket.send(JSON.stringify({
                type: 'disconnected',
                reason
            }))
        } catch (err) {
            // 发送失败（可能连接已关闭），静默忽略
            console.debug(`[Terminal] Failed to send disconnected message:`, err)
        }
        try {
            session.clientWebSocket.close()
        } catch (err) {
            console.debug(`[Terminal] Failed to close client WebSocket:`, err)
        }
    }

}

/**
 * 关闭实例的所有终端会话
 */
export function closeInstanceSessions(instanceId: number, reason: string = 'Instance session closed'): number {
    // 先收集要关闭的会话 ID，避免在遍历时修改 Map
    const sessionsToClose: string[] = []
    for (const [sessionId, session] of openingSessions) {
        if (session.instanceId === instanceId) sessionsToClose.push(sessionId)
    }
    for (const [sessionId, session] of activeSessions) {
        if (session.instanceId === instanceId) {
            sessionsToClose.push(sessionId)
        }
    }
    
    for (const sessionId of sessionsToClose) {
        closeTerminalSession(sessionId, reason)
    }
    return sessionsToClose.length
}

/** Revoke only the former owner's channels, including in-flight openings.
 * A duplicate transfer receipt must not disconnect the new owner's session.
 */
export function instanceUserSessionIds(instanceId: number, userId: number, ...collections: Iterable<[string, { instanceId: number; userId: number }]>[]): string[] {
    const ids = new Set<string>()
    for (const sessions of collections) for (const [id, session] of sessions) {
        if (session.instanceId === instanceId && session.userId === userId) ids.add(id)
    }
    return [...ids]
}

export function closeInstanceUserSessions(instanceId: number, userId: number, reason = 'Instance ownership transferred'): number {
    const ids = instanceUserSessionIds(instanceId, userId, openingSessions, activeSessions)
    for (const id of ids) closeTerminalSession(id, reason)
    return ids.length
}

/**
 * 清理僵尸会话（超时未活动的会话）
 * 注意：使用与心跳检查一致的超时时间，避免正常连接被误清理
 */
export function cleanupStaleSessions(): number {
    const now = Date.now()
    const sessionsToClose: string[] = []
    
    // 使用与心跳检查一致的超时时间
    // 加上额外 buffer 避免竞态条件（心跳检查会先处理正常超时）
    const cleanupThreshold = TERMINAL_CONFIG.idleTimeout + TERMINAL_CONFIG.heartbeatInterval * 2
    
    for (const [sessionId, session] of activeSessions) {
        if (now - session.lastActivity > cleanupThreshold) {
            sessionsToClose.push(sessionId)
        }
    }
    
    for (const sessionId of sessionsToClose) {
        closeTerminalSession(sessionId, 'Session stale cleanup')
    }
    
    if (sessionsToClose.length > 0) {
        console.log(`[Terminal] Cleaned up ${sessionsToClose.length} stale session(s)`)
    }
    
    return sessionsToClose.length
}

// 启动定时清理任务（每分钟检查一次，但使用正确的超时阈值）
let cleanupInterval: NodeJS.Timeout | null = null

export function startSessionCleanup(): void {
    if (cleanupInterval) return
    // 每分钟检查一次，清理那些心跳检查可能遗漏的僵尸会话
    cleanupInterval = setInterval(() => {
        cleanupStaleSessions()
    }, 60 * 1000)
    cleanupInterval.unref()
    console.log(`[Terminal] Session cleanup task started (threshold: ${(TERMINAL_CONFIG.idleTimeout + TERMINAL_CONFIG.heartbeatInterval * 2) / 1000}s)`)
}

export function stopSessionCleanup(): void {
    if (cleanupInterval) {
        clearInterval(cleanupInterval)
        cleanupInterval = null
        console.log('[Terminal] Session cleanup task stopped')
    }
}

/**
 * 关闭用户的所有终端会话
 */
export function closeUserSessions(userId: number, reason: string = 'User session closed'): number {
    // 先收集要关闭的会话 ID，避免在遍历时修改 Map
    const sessionsToClose: string[] = []
    for (const [sessionId, session] of openingSessions) {
        if (session.userId === userId) sessionsToClose.push(sessionId)
    }
    for (const [sessionId, session] of activeSessions) {
        if (session.userId === userId) {
            sessionsToClose.push(sessionId)
        }
    }
    
    for (const sessionId of sessionsToClose) {
        closeTerminalSession(sessionId, reason)
    }
    return sessionsToClose.length
}

export function closeSessionTerminalSessions(sessionId: string, reason: string = 'Session closed'): number {
    const sessionsToClose: string[] = []
    for (const [currentSessionId, session] of openingSessions) {
        if (session.sessionId === sessionId) sessionsToClose.push(currentSessionId)
    }

    for (const [currentSessionId, session] of activeSessions) {
        if (session.sessionId === sessionId) {
            sessionsToClose.push(currentSessionId)
        }
    }

    for (const currentSessionId of sessionsToClose) {
        closeTerminalSession(currentSessionId, reason)
    }

    return sessionsToClose.length
}

/**
 * 关闭所有终端会话（用于服务器优雅关闭）
 */
export function closeAllSessions(reason: string = 'Server shutdown'): number {
    const sessionIds = [...openingSessions.keys(), ...activeSessions.keys()]
    for (const sessionId of sessionIds) {
        closeTerminalSession(sessionId, reason)
    }
    return sessionIds.length
}
