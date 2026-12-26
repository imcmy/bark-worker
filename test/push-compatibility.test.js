import assert from 'node:assert/strict'
import { after, before, beforeEach, test } from 'node:test'
import { generateKeyPairSync, verify } from 'node:crypto'
import { readFileSync, readdirSync } from 'node:fs'
import { Miniflare, convertV4MiniflareOptions } from 'miniflare'

const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' })
const credentials = {
    APNS_PRIVATE_KEY: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    ALLOW_NEW_DEVICE: 'true',
}
const calls = []
let apple
const options = bindings => convertV4MiniflareOptions({
    modules: ['main.js', ...readdirSync('src').filter(f => f.endsWith('.js')).map(f => 'src/' + f)]
        .map(path => ({ type: 'ESModule', path })),
    compatibilityDate: '2026-12-17', compatibilityFlags: ['nodejs_compat'],
    cf: false, d1Databases: ['database'], bindings,
    outboundService: async request => {
        const call = { url: request.url, headers: request.headers, payload: await request.json() }
        calls.push(call)
        return apple(call)
    },
})
let mf, db, iphone, watch
const token = 'AB'.repeat(32)
const basic = value => ({ Authorization: 'Basic ' + Buffer.from(value).toString('base64') })

async function request(path, data, headers = {}, method = data === undefined ? 'GET' : 'POST') {
    const json = data !== undefined && !(data instanceof FormData || data instanceof URLSearchParams || typeof data === 'string')
    if (data instanceof FormData) {
        const encoded = new Response(data)
        headers = { ...headers, 'Content-Type': encoded.headers.get('Content-Type') }
        data = await encoded.arrayBuffer()
    }
    return mf.dispatchFetch('https://bark.test' + path, {
        method, headers: json ? { 'Content-Type': 'application/json', ...headers } : headers,
        body: json ? JSON.stringify(data) : data,
    })
}

async function push(data, path = '/push') {
    const previous = calls.length
    const response = await request(path, data)
    assert.equal(response.status, 200, await response.text())
    assert.equal(calls.length, previous + 1)
    return calls.at(-1)
}

before(async () => {
    mf = new Miniflare(options(credentials))
    db = await mf.getD1Database('database')
    for (const file of readdirSync('migrations').filter(f => f.endsWith('.sql')).sort()) {
        const sql = readFileSync('migrations/' + file, 'utf8').replace(/^--.*$/gm, '')
        for (const statement of sql.split(';').filter(s => s.trim())) await db.prepare(statement).run()
    }
    const ios = await request('/register?devicetoken=' + token)
    assert.equal(ios.status, 200, await ios.clone().text())
    iphone = (await ios.json()).data.key
    watch = (await (await request('/register', { device_token: 'cd'.repeat(32), device_type: 'watchos' })).json()).data.device_key
})
after(async () => mf?.dispose())
beforeEach(() => {
    calls.length = 0
    apple = () => new Response(null, { status: 200 })
})

test('health checks and registration check', async () => {
    const pong = await (await request('/ping')).json()
    assert.equal(pong.code, 200)
    assert.equal(pong.message, 'pong')
    assert.equal(typeof pong.timestamp, 'number')
    assert.equal(await (await request('/healthz')).text(), 'ok')
    assert.equal((await request('/register/' + iphone)).status, 200)
    assert.equal((await (await request('/info')).json()).devices, undefined)
})

test('all GET shapes and APNs token encoding, signature and reuse', async () => {
    const first = await push(undefined, '/' + iphone + '/Body%2Ftext')
    assert.equal(first.url, 'https://api.push.apple.com/3/device/' + token)
    assert.deepEqual(first.payload.aps.alert, { body: 'Body/text' })
    const short = await push(undefined, '/' + iphone + '/Title/Body')
    assert.deepEqual(short.payload.aps.alert, { title: 'Title', body: 'Body' })
    const full = await push(undefined, '/' + iphone + '/T/S/B?group=G')
    assert.deepEqual(full.payload.aps.alert, { title: 'T', subtitle: 'S', body: 'B' })
    assert.equal(full.payload.aps['thread-id'], 'G')
    const bearer = first.headers.get('authorization')
    assert.match(bearer, /^bearer [\w-]+\.[\w-]+\.[\w-]+$/)
    assert.equal(full.headers.get('authorization'), bearer)
    const [header, claims, signature] = bearer.slice(7).split('.')
    assert.ok(verify('sha256', Buffer.from(header + '.' + claims),
        { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(signature, 'base64url')))
})

test('JSON scalar fields match Bark client types, including numeric zero', async () => {
    for (const level of ['passive', 'active', 'timeSensitive', 'critical']) {
        for (const n of [0, 1]) {
            const { payload } = await push({
                device_key: iphone, title: 'Build', body: 'message', markdown: '**body**',
                group: 'test', icon: 'https://example.org/icon', image: 'https://example.org/image',
                level, volume: n, badge: n, ttl: n, isArchive: n, call: n, sound: 'bell',
                soundUrl: 'https://example.org/test.caf', copy: 'copy', url: 'bark://test', action: 'alert',
            })
            assert.deepEqual(payload, {
                aps: { alert: { title: 'Build', body: 'message' }, sound: 'bell.caf', 'thread-id': 'test',
                    category: 'myNotificationCategory', 'mutable-content': 1 },
                markdown: '**body**', group: 'test', icon: 'https://example.org/icon', image: 'https://example.org/image',
                level, volume: String(n), badge: String(n), ttl: String(n), isarchive: String(n), call: String(n),
                soundurl: 'https://example.org/test.caf', copy: 'copy', url: 'bark://test', action: 'alert',
            })
        }
    }
})

test('decode once, preserve encrypted text and merge query, JSON, multipart and path', async () => {
    const path = '/' + iphone
    assert.equal((await push(undefined, path + '?body=100%25')).payload.aps.alert.body, '100%')
    const form = new URLSearchParams({ body: 'C++ 100%', ciphertext: 'a+b/==', iv: '+%' })
    const { payload } = await push(form, path + '?isArchive=0')
    assert.equal(payload.aps.alert.body, 'C++ 100%')
    assert.equal(payload.isarchive, '0')
    assert.equal(payload.ciphertext, 'a+b/==')
    assert.equal(payload.iv, '+%')
    const multipart = new FormData()
    multipart.set('body', 'hello')
    assert.equal((await push(multipart, path)).payload.aps.alert.body, 'hello')
    const mixed = await push({ title: 'ignored', group: 'ignored', sound: 'bell.caf' }, path + '/T/B?group=G')
    assert.deepEqual(mixed.payload.aps.alert, { title: 'T', body: 'B' })
    assert.equal(mixed.payload.group, 'G')
    assert.equal(mixed.payload.aps.sound, 'bell.caf')
})

test('silent delete needs an ID and priority 5, delete zero keeps an alert', async () => {
    const { headers, payload } = await push({ device_key: iphone, delete: '1', id: 'update' })
    assert.equal(headers.get('apns-collapse-id'), 'update')
    assert.equal(headers.get('apns-push-type'), 'background')
    assert.equal(headers.get('apns-priority'), '5')
    assert.deepEqual(payload, { aps: { 'content-available': 1 }, delete: '1', id: 'update' })
    const alert = await push({ device_key: iphone, delete: '0', body: 'visible', id: 'update' })
    assert.equal(alert.headers.get('apns-push-type'), 'alert')
    assert.equal(alert.headers.get('apns-collapse-id'), 'update')
    assert.equal(alert.payload.delete, undefined)
})

test('invalid input is rejected before APNs', async () => {
    for (const [data, status] of [
        [{ id: 3 }, 400], [{ id: 'i'.repeat(65) }, 400], [{ delete: '1' }, 400],
        [{ body: '界'.repeat(1400) }, 413], [{ body: 'a'.repeat(65536) }, 413],
        [{ sound: {} }, 400], [{ device_keys: [1] }, 400], [{ device_keys: Array(41).fill(iphone) }, 413],
    ]) assert.equal((await request('/push', { device_key: iphone, ...data })).status, status)
    assert.equal((await request('/' + iphone + '/%ZZ')).status, 400)
    assert.equal((await request('/' + iphone, undefined, {}, 'DELETE')).status, 405)
    assert.equal((await request('/register', { device_token: 'not a token' })).status, 400)
    assert.equal(calls.length, 0)
})

test('mixed batch isolates errors and uses the watchOS topic', async () => {
    apple = call => call.headers.get('apns-topic') === 'me.fin.bark.watch'
        ? Response.json({ reason: 'TooManyRequests' }, { status: 429 }) : new Response(null)
    const res = await request('/push', { device_keys: [watch, 'unknown', iphone], device_key: iphone, body: 'batch' })
    assert.deepEqual((await res.json()).data.map(x => x.code), [429, 400, 200])
    assert.equal(calls.length, 2)
})

test('anonymous registration is idempotent and cannot reroute a key', async () => {
    assert.equal((await request('/register', { key: iphone, device_token: token })).status, 200)
    assert.equal((await request('/register', { key: iphone, device_token: 'ee'.repeat(32) })).status, 403)
    assert.equal((await request('/register', { key: iphone, device_token: token, device_type: 'watchos' })).status, 403)
    assert.equal((await push({ device_key: iphone, body: 'test' })).url.split('/').pop(), token)
})

test('exact aliases, no stale routing and conditional APNs error invalidation', async () => {
    await db.prepare("INSERT INTO devices (key, token) VALUES ('test_key', 'ab12')").run()
    assert.equal((await request('/register/testkey')).status, 400)
    apple = async () => {
        await db.prepare("UPDATE devices SET token = 'cd34' WHERE key = 'test_key'").run()
        return Response.json({ reason: 'Unregistered' }, { status: 410 })
    }
    assert.equal((await request('/test_key/first')).status, 410)
    apple = () => Response.json({ reason: 'BadDeviceToken' }, { status: 400 })
    assert.equal((await request('/test_key/second')).status, 400)
    assert.ok(calls.at(-1).url.endsWith('/cd34'))
    assert.equal((await request('/register/test_key')).status, 400)
})

test('APNs authorization failures invalidate the cached token', async () => {
    apple = () => Response.json({ reason: 'ExpiredProviderToken' }, { status: 403 })
    assert.equal((await request('/' + iphone + '/test')).status, 403)
    assert.equal(await db.prepare('SELECT token FROM authorization').first(), null)
})

const rpc = (method, params = {}, id = 0) => ({ jsonrpc: '2.0', method, params, id })
test('MCP enforces origin, initialization, device scope and session deletion', async () => {
    const path = '/mcp/' + iphone
    assert.equal((await request(path)).status, 405)
    assert.equal((await request(path, rpc('initialize'), { Origin: 'https://other.test' })).status, 403)
    const start = await request(path, rpc('initialize'))
    assert.equal((await start.json()).id, 0)
    const headers = { 'Mcp-Session-Id': start.headers.get('Mcp-Session-Id') }
    const list = rpc('tools/list')
    assert.equal((await request(path, list, headers)).status, 400)
    assert.equal((await request(path, { jsonrpc: '2.0', method: 'notifications/initialized' }, headers)).status, 202)
    assert.equal((await request('/mcp', list, headers)).status, 404)
    assert.equal((await request('/mcp/' + watch, undefined, headers, 'DELETE')).status, 404)
    const tool = (await (await request(path, list, headers)).json()).result.tools[0]
    assert.equal(tool.inputSchema.properties.device_key, undefined)
    const notify = args => request(path, rpc('tools/call', { name: 'notify', arguments: args }), headers)
    assert.equal((await (await notify({ device_key: watch })).json()).error.code, -32602)
    assert.equal((await (await notify({ body: 'hello', volume: 0 })).json()).result.isError, false)
    assert.equal(calls[0].payload.volume, '0')
    assert.equal(calls[0].headers.get('apns-topic'), 'me.fin.bark')
    assert.equal((await request(path, undefined, headers, 'DELETE')).status, 204)
    assert.equal((await notify({ body: 'hello' })).status, 404)
    assert.equal(calls.length, 1)
})

test('unbound MCP accepts a device argument and expired sessions stay expired', async () => {
    const init = await request('/mcp', rpc('initialize'))
    const session = init.headers.get('Mcp-Session-Id')
    const headers = { 'Mcp-Session-Id': session }
    await request('/mcp', { jsonrpc: '2.0', method: 'notifications/initialized' }, headers)
    const call = rpc('tools/call', { name: 'notify', arguments: { device_key: watch, body: 'hello' } })
    assert.equal((await (await request('/mcp', call, headers)).json()).result.isError, false)
    assert.equal(calls[0].headers.get('apns-topic'), 'me.fin.bark.watch')
    await db.prepare('UPDATE sessions SET last_seen = 0 WHERE id = ?').bind(session).run()
    assert.equal((await request('/mcp', call, headers)).status, 404)
    await (await mf.getWorker()).scheduled()
    assert.equal(await db.prepare('SELECT id FROM sessions WHERE id = ?').bind(session).first(), null)
})

test('private configuration protects all sensitive routes, including enrollment and changes', async t => {
    t.after(async () => mf.setOptions(options(credentials)))
    const auth = basic('user:pass')
    const prefix = '/bark'
    await mf.setOptions(options({ ...credentials, ROOT_PATH: prefix + '/', BASIC_AUTH: 'user:pass', ALLOW_NEW_DEVICE: 'false' }))
    assert.equal((await request('/ping')).status, 404)
    assert.equal((await request('/bark2/ping')).status, 404)
    assert.equal((await request(prefix + '/healthz')).status, 200)
    for (const path of ['/register', '/register/' + iphone, '/info', '/mcp', '/push', '/' + iphone + '/x']) {
        assert.equal((await request(prefix + path)).status, 401)
    }
    assert.equal((await request(prefix + '/info', undefined, basic('user:fail'))).status, 401)
    const info = await request(prefix + '/info', undefined, auth)
    assert.equal(info.status, 200)
    assert.match(info.headers.get('Cache-Control'), /no-store/)
    assert.equal((await request(prefix + '/register', { device_token: token }, auth)).status, 403)
    const change = { key: iphone, device_token: 'ef'.repeat(32) }
    await mf.setOptions(options({ ...credentials, BASIC_AUTH: 'user:pass', REGISTRATION_AUTH: 'admin:pass' }))
    assert.equal((await request('/register', change, auth)).status, 401)
    assert.equal((await request('/register', change, basic('admin:pass'))).status, 200)
    assert.equal((await request('/push', { device_key: iphone, body: 'changed' }, auth)).status, 200)
    assert.ok(calls[0].url.endsWith(change.device_token))
    assert.equal((await request('/register', { key: iphone, device_token: token }, basic('admin:pass'))).status, 200)
})

test('default deny for new devices, missing signer and rate limits', async t => {
    t.after(async () => mf.setOptions(options(credentials)))
    await mf.setOptions(options({}))
    assert.equal((await request('/register', { device_token: token })).status, 403)
    assert.equal((await request('/' + iphone + '/message')).status, 503)
    const limited = options(credentials)
    limited.workers[0].config.env.REQUEST_LIMIT = { type: 'rate-limit', namespace: '24803', simple: { limit: 1, period: 60 } }
    await mf.setOptions(limited)
    assert.equal((await request('/info')).status, 200)
    assert.equal((await request('/info')).status, 429)
})

test('unsupported redirects and non-JSON provider errors never expose an upstream response', async () => {
    apple = () => new Response('private diagnostic', { status: 307, headers: { Location: 'https://example.invalid' } })
    const response = await request('/push', { device_key: iphone, body: 'hello' })
    assert.equal(response.status, 502)
    assert.equal(calls.length, 1)
    assert.equal((await response.json()).message, 'push failed: APNs error')
})

test('notification IDs obey the APNs limit in UTF-8 bytes', async () => {
    const id = '状态更新'
    const call = await push({ device_key: iphone, id, body: 'update' })
    assert.equal(call.payload.id, id)
    assert.equal(Buffer.from(call.headers.get('apns-collapse-id'), 'latin1').toString(), id)
    assert.equal((await request('/push', { device_key: iphone, id: '界'.repeat(22) })).status, 400)
})

test('legacy query batches and empty-body POST path parameters', async () => {
    const response = await request('/push/Body?device_keys=' + iphone + ',' + watch, undefined, {}, 'POST')
    assert.equal(response.status, 200)
    assert.deepEqual((await response.json()).data.map(x => x.code), [200, 200])
    assert.equal(calls.length, 2)
    assert.equal(calls[0].payload.aps.alert.body, 'Body')
})
