import { deliver } from './apns.js'
import { lookup } from './devices.js'
import { deviceKey, HttpError, isObject, jsonBody, methods, normalize, now, rateLimit } from './http.js'

const textFields = [
    'title', 'subtitle', 'body', 'markdown', 'group', 'icon', 'image', 'sound', 'soundUrl',
    'copy', 'url', 'action', 'ciphertext', 'iv', 'id',
]
function notifyTool(key) {
    /** @type {Record<string, {type: string, enum?: string[], minimum?: number, maximum?: number, description?: string}>} */
    const properties = Object.fromEntries(textFields.map(name => [name, { type: 'string' }]))
    Object.assign(properties, {
        badge: { type: 'integer', minimum: 0 },
        volume: { type: 'number', minimum: 0, maximum: 10 },
        level: { type: 'string', enum: ['critical', 'active', 'timeSensitive', 'passive'] },
        call: { type: 'string', enum: ['0', '1'], description: '1 repeats the ringtone' },
        isArchive: { type: 'string', enum: ['0', '1'] },
        ttl: { type: 'number', description: 'Archive lifetime in seconds' },
        delete: { type: 'string', enum: ['0', '1'], description: '1 deletes the notification matching id' },
    })
    if (!key) properties.device_key = { type: 'string' }
    return {
        name: 'notify', description: 'Send a Bark notification to one device',
        inputSchema: { type: 'object', properties, required: key ? [] : ['device_key'], additionalProperties: false },
        annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    }
}

function rpcError(id, code, message) {
    return Response.json({ jsonrpc: '2.0', id, error: { code, message } })
}

async function initialize(env, key, id) {
    if (key && !(await lookup(env.database, key))?.token) throw new HttpError(404, 'Unknown device')
    const session = crypto.randomUUID()
    const timestamp = now()
    await env.database.prepare(
        'INSERT INTO sessions (id, device_key, initialized, created_at, last_seen) VALUES (?, ?, 0, ?, ?)'
    ).bind(session, key, timestamp, timestamp).run()
    return Response.json({
        jsonrpc: '2.0', id,
        result: {
            protocolVersion: '2025-03-26', capabilities: { tools: {} },
            serverInfo: { name: 'Bark', version: env.VERSION?.tag || env.VERSION?.id || 'local' },
        },
    }, { headers: { 'Mcp-Session-Id': session } })
}

async function useSession(db, request, key, method) {
    const session = request.headers.get('Mcp-Session-Id')
    if (!session) throw new HttpError(400, 'Missing session')
    const timestamp = now()
    const condition = 'WHERE id = ? AND device_key IS ? AND last_seen > ? AND created_at > ?'
    const args = [session, key, timestamp - 3600, timestamp - 86400]
    if (request.method === 'DELETE') {
        const deleted = await db.prepare('DELETE FROM sessions ' + condition).bind(...args).run()
        if (!deleted.meta.changes) throw new HttpError(404, 'Session not found')
        return
    }
    const ready = method === 'notifications/initialized'
    const row = await db.prepare(`
        UPDATE sessions SET last_seen = ?, initialized = MAX(initialized, ?)
        ${condition} RETURNING initialized
    `).bind(timestamp, ready ? 1 : 0, ...args).first()
    if (!row) throw new HttpError(404, 'Session not found')
    if (!row.initialized && method !== 'ping') throw new HttpError(400, 'Session not initialized')
}

export async function mcp(request, env, key) {
    const origin = request.headers.get('Origin')
    if (origin !== null && origin !== new URL(request.url).origin) throw new HttpError(403, 'Invalid origin')
    methods(request, 'POST', 'DELETE')
    if (request.method === 'DELETE') {
        await useSession(env.database, request, key)
        return new Response(null, { status: 204 })
    }
    let body
    try {
        body = await jsonBody(request)
    } catch (error) {
        if (error.status !== 400) throw error
        return rpcError(null, -32700, 'Parse error')
    }
    if (!isObject(body) || body.jsonrpc !== '2.0' || typeof body.method !== 'string' ||
        (body.id !== undefined && typeof body.id !== 'string' && !Number.isSafeInteger(body.id))) {
        return rpcError(null, -32600, 'Invalid Request')
    }
    const { id, method, params } = body
    if (method === 'initialize') {
        if (id === undefined || request.headers.has('Mcp-Session-Id')) return rpcError(id ?? null, -32600, 'Invalid initialization')
        return initialize(env, key, id)
    }
    if (method === 'notifications/initialized' && id !== undefined) return rpcError(id, -32600, 'Expected notification')
    await useSession(env.database, request, key, method)
    if (id === undefined) return new Response(null, { status: 202 })
    const reply = result => Response.json({ jsonrpc: '2.0', id, result })
    if (method === 'ping') return reply({})
    if (method === 'tools/list') return reply({ tools: [notifyTool(key)] })
    if (method !== 'tools/call') return rpcError(id, -32601, 'Method not found')
    const args = params?.arguments ?? {}
    if (params?.name !== 'notify' || !isObject(args)) return rpcError(id, -32602, 'Invalid tool call')
    const { properties } = notifyTool(key).inputSchema
    for (const [name, value] of Object.entries(args)) {
        if (!Object.hasOwn(properties, name)) return rpcError(id, -32602, 'Unknown argument')
        const field = properties[name]
        if ((field.type === 'integer' ? !Number.isInteger(value) : typeof value !== field.type) ||
            (field.enum && !field.enum.includes(value)) || value < field.minimum || value > field.maximum) {
            return rpcError(id, -32602, 'Invalid argument')
        }
    }
    try {
        const target = deviceKey(key || args.device_key)
        await rateLimit(env.DELIVERY_LIMIT, request)
        const [response] = await deliver(env, [target], normalize(Object.entries(args)))
        const isError = response.code !== 200
        const text = isError ? response.message : 'Notification sent successfully'
        return reply({ isError, content: [{ type: 'text', text }] })
    } catch (error) {
        if (error.status === 400 || error.status === 413) return rpcError(id, -32602, error.message)
        throw error
    }
}
