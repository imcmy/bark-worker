import { authorize, decodePath, deviceKey, enabled, HttpError, methods, now, parameters, rateLimit, result } from './src/http.js'
import { checkRegistration, register } from './src/devices.js'
import { deliver } from './src/apns.js'
import { mcp } from './src/mcp.js'

function batchKeys(value) {
    if (value === undefined || value === '') return []
    if (typeof value === 'string') {
        try {
            value = value.trim().startsWith('[') ? JSON.parse(value) : value.split(',').map(key => key.trim())
        } catch {
            throw new HttpError(400, 'Invalid device_keys')
        }
    }
    if (!Array.isArray(value) || value.some(key => typeof key !== 'string')) {
        throw new HttpError(400, 'Invalid device_keys')
    }
    if (value.length > 40) throw new HttpError(413, 'Maximum batch size is 40')
    return value
}

async function route(request, env) {
    const url = new URL(request.url)
    const prefix = (env.ROOT_PATH || '/').replace(/\/+$/, '')
    if (url.pathname !== prefix && !url.pathname.startsWith(prefix + '/')) throw new HttpError(404, 'Not found')
    const path = url.pathname.slice(prefix.length) || '/'
    const [route, ...rest] = path.slice(1).split('/')
    if (['/', '/ping', '/healthz'].includes(path)) {
        methods(request, 'GET', 'HEAD')
        return path === '/ping' ? result(200, 'pong') : new Response('ok')
    }
    if (!route || rest.length > 3) throw new HttpError(404, 'Not found')

    const registration = route === 'register'
    const limiter = registration ? env.REGISTER_LIMIT : route === 'mcp' ? env.MCP_LIMIT : env.REQUEST_LIMIT
    await rateLimit(limiter, request)
    const credential = registration ? env.REGISTRATION_AUTH ?? env.BASIC_AUTH : env.BASIC_AUTH
    authorize(request, credential)

    if (registration) {
        if (rest.length > 1) throw new HttpError(404, 'Not found')
        if (rest.length) {
            methods(request, 'GET')
            return checkRegistration(env.database, decodePath(rest[0]))
        }
        methods(request, 'GET', 'POST')
        return register(env, await parameters(request, url), credential !== undefined)
    }
    if (path === '/info') {
        methods(request, 'GET')
        const version = env.VERSION
        const devices = enabled(env.ALLOW_QUERY_NUMS)
            ? await env.database.prepare('SELECT COUNT(*) AS count FROM devices').first('count') : undefined
        return Response.json({
            version: version?.tag || version?.id || 'local', build: version?.timestamp,
            arch: 'js', commit: env.BUILD_COMMIT, devices,
        })
    }
    if (route === 'mcp') {
        if (rest.length > 1) throw new HttpError(404, 'Not found')
        return mcp(request, env, rest.length ? deviceKey(decodePath(rest[0])) : null)
    }
    methods(request, 'GET', 'POST')
    const params = await parameters(request, url, rest)
    const keys = batchKeys(params.device_keys)
    if (keys.length) {
        await rateLimit(env.DELIVERY_LIMIT, request, keys.length)
        const responses = await deliver(env, keys, params)
        return result(200, 'success', responses.map((response, i) => ({ ...response, device_key: keys[i] })))
    }
    const key = deviceKey(path === '/push' ? params.device_key : decodePath(route))
    await rateLimit(env.DELIVERY_LIMIT, request)
    const [response] = await deliver(env, [key], params)
    return result(response.code, response.message)
}

export default {
    async fetch(request, env) {
        let response
        try {
            response = await route(request, env)
        } catch (error) {
            if (error instanceof HttpError) {
                response = result(error.status, error.message, undefined, error.headers)
            } else {
                console.error({ event: 'worker_error' })
                response = result(500, 'Internal error')
            }
        }
        response.headers.set('Cache-Control', 'private, no-store')
        response.headers.set('Referrer-Policy', 'no-referrer')
        response.headers.set('X-Content-Type-Options', 'nosniff')
        return response
    },

    async scheduled(_event, env) {
        const timestamp = now()
        await env.database.prepare('DELETE FROM sessions WHERE last_seen <= ? OR created_at <= ?')
            .bind(timestamp - 3600, timestamp - 86400).run()
    },
}
