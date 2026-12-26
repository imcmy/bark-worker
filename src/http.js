import { Buffer } from 'node:buffer'
import { timingSafeEqual } from 'node:crypto'

export const now = () => Math.floor(Date.now() / 1000)
export const enabled = value => value === true || value === 'true'
export const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value)

export class HttpError extends Error {
    constructor(status, message, headers = {}) {
        super(message)
        this.status = status
        this.headers = headers
    }
}

export function result(code = 200, message = 'success', data, headers) {
    return Response.json({ code, message, timestamp: now(), data }, { status: code, headers })
}

export function methods(request, ...allowed) {
    if (!allowed.includes(request.method)) {
        throw new HttpError(405, 'Method not allowed', { Allow: allowed.join(', ') })
    }
}

export function authorize(request, credential) {
    if (credential === undefined) return
    if (typeof credential !== 'string' || !/^[^:\r\n]+:[^\r\n]+$/.test(credential)) {
        throw new HttpError(503, 'Authentication unavailable')
    }
    const supplied = request.headers.get('Authorization')?.match(/^Basic +([a-z0-9+/]+=*)$/i)?.[1]
    const expected = Buffer.from(credential, 'utf8').toString('base64')
    if (supplied?.length !== expected.length || !timingSafeEqual(Buffer.from(supplied), Buffer.from(expected))) {
        throw new HttpError(401, 'Unauthorized', { 'WWW-Authenticate': 'Basic realm="Bark", charset="UTF-8"' })
    }
}

export async function rateLimit(binding, request, delta = 1) {
    if (!binding) return // Local tests and deployments without the optional binding.
    const key = request.headers.get('CF-Connecting-IP') || 'local'
    if (!(await binding.limit({ key, delta })).success) {
        throw new HttpError(429, 'Too many requests', { 'Retry-After': '60' })
    }
}

export function deviceKey(key) {
    if (typeof key !== 'string' || !/^[a-zA-Z0-9_-]{1,255}$/.test(key)) {
        throw new HttpError(400, 'Invalid device key')
    }
    return key
}

export function decodePath(value) {
    try {
        return decodeURIComponent(value.replaceAll('+', ' '))
    } catch {
        throw new HttpError(400, 'Invalid URL encoding')
    }
}

const MAX_BODY = 64 * 1024
async function readBody(request) {
    const tooLarge = new HttpError(413, 'Request body too large')
    if (Number(request.headers.get('content-length')) > MAX_BODY) throw tooLarge
    const reader = request.body.getReader()
    const chunks = []
    let size = 0
    for (;;) {
        const { done, value } = await reader.read()
        if (done) break
        size += value.byteLength
        if (size > MAX_BODY) {
            await reader.cancel()
            throw tooLarge
        }
        chunks.push(value)
    }
    return new Response(new Blob(chunks), { headers: { 'Content-Type': request.headers.get('content-type') || '' } })
}

export async function jsonBody(request) {
    if (!request.body) throw new HttpError(400, 'Missing JSON body')
    const body = await readBody(request)
    try {
        return await body.json()
    } catch {
        throw new HttpError(400, 'Invalid JSON')
    }
}

export function normalize(entries) {
    const params = Object.create(null)
    for (const [name, value] of entries) {
        const key = name.toLowerCase()
        if (key === 'device_keys' && Array.isArray(value)) {
            params[key] = value
        } else if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
            params[key] = value
        } else {
            throw new HttpError(400, 'Expected scalar request parameters')
        }
    }
    return params
}

export async function parameters(request, url, path = []) {
    const query = normalize(url.searchParams)
    let params = query
    if (request.body && request.headers.get('content-length') !== '0') {
        const type = request.headers.get('content-type')?.split(';')[0].trim().toLowerCase()
        if (type === 'application/json') {
            const json = await jsonBody(request)
            if (!isObject(json)) throw new HttpError(400, 'Expected JSON object')
            params = Object.assign(normalize(Object.entries(json)), query)
        } else if (type === 'application/x-www-form-urlencoded' || type === 'multipart/form-data') {
            const body = await readBody(request)
            const form = await body.formData().catch(() => { throw new HttpError(400, 'Invalid form') })
            Object.assign(params, normalize(form))
        } else {
            throw new HttpError(415, 'Unsupported content type')
        }
    }
    const names = [[], ['body'], ['title', 'body'], ['title', 'subtitle', 'body']][path.length]
    path.forEach((segment, i) => {
        if (segment) params[names[i]] = decodePath(segment)
    })
    return params
}
