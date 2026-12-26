import { Buffer } from 'node:buffer'
import { HttpError, now } from './http.js'
import { lookup } from './devices.js'

const encode = object => Buffer.from(JSON.stringify(object)).toString('base64url')
const extensions = [
    'group', 'call', 'isarchive', 'icon', 'ciphertext', 'level', 'volume', 'url',
    'copy', 'badge', 'autocopy', 'action', 'iv', 'image', 'id', 'markdown', 'ttl', 'soundurl',
]

export function notification(params) {
    const { title, subtitle, body, group, id, sound } = params
    for (const name of ['title', 'subtitle', 'body', 'group', 'sound', 'markdown', 'soundurl']) {
        if (params[name] !== undefined && typeof params[name] !== 'string') throw new HttpError(400, 'Expected text')
    }
    if (id !== undefined && (typeof id !== 'string' || !id || /[\x00-\x1f\x7f]/.test(id) ||
        id !== id.trim() || Buffer.byteLength(id) > 64)) {
        throw new HttpError(400, 'Invalid notification id')
    }
    const deleting = params.delete === '1' || params.delete === 1
    if (deleting && !id) throw new HttpError(400, 'Delete requires a notification id')
    const headers = { 'apns-push-type': deleting ? 'background' : 'alert' }
    if (id) headers['apns-collapse-id'] = id
    if (deleting) headers['apns-priority'] = '5'
    const payload = {
        aps: deleting ? { 'content-available': 1 } : {
            alert: {
                title, subtitle,
                body: title || subtitle || body ? body : 'Empty Message',
            },
            sound: sound ? (sound.endsWith('.caf') ? sound : sound + '.caf') : '1107',
            'thread-id': group,
            category: 'myNotificationCategory',
            'mutable-content': 1,
        },
    }
    if (deleting) payload.delete = '1'
    for (const key of extensions) {
        if (params[key] !== undefined) payload[key] = String(params[key])
    }
    const json = JSON.stringify(payload)
    if (Buffer.byteLength(json) > 4096) throw new HttpError(413, 'APNs payload exceeds 4096 bytes')
    return { headers, json }
}

async function providerToken(env) {
    const pem = env.APNS_PRIVATE_KEY
    if (!pem) throw new HttpError(503, 'APNs signing key not configured')
    const kid = env.APNS_KEY_ID || 'LH4T9V5U4R'
    const iss = env.APNS_TEAM_ID || '5U8LBRXG3A'
    const der = Buffer.from(pem.replace(/-----[^-]*-----/g, '').replace(/\s/g, ''), 'base64')
    const fingerprint = await crypto.subtle.digest('SHA-256', der)
    const signer = [iss, kid, Buffer.from(fingerprint).toString('base64url')].join('.')
    const iat = now()
    const db = env.database
    const cached = await db.prepare('SELECT token, time, signer FROM authorization WHERE id = 1').first()
    if (cached?.signer === signer && cached.time <= iat && iat - cached.time < 3000) return cached.token

    const key = await crypto.subtle.importKey('pkcs8', der, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'])
    const data = encode({ alg: 'ES256', kid }) + '.' + encode({ iss, iat })
    const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, Buffer.from(data))
    const token = data + '.' + Buffer.from(signature).toString('base64url')

    // Concurrent isolates adopt the first fresh token committed by this signer.
    const row = await db.prepare(`
        INSERT INTO authorization (id, token, time, signer) VALUES (1, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET token = excluded.token, time = excluded.time, signer = excluded.signer
        WHERE signer IS NOT excluded.signer OR CAST(time AS INTEGER) <= ? OR CAST(time AS INTEGER) > ?
        RETURNING token
    `).bind(token, iat, signer, iat - 3000, iat).first()
    return row?.token ?? (await db.prepare('SELECT token FROM authorization WHERE id = 1 AND signer = ?').bind(signer).first()).token
}

async function send(env, key, device, message, bearer) {
    const { token, device_type: type } = device
    const response = await fetch('https://api.push.apple.com/3/device/' + encodeURIComponent(token), {
        method: 'POST',
        redirect: 'manual',
        signal: AbortSignal.timeout(10000),
        headers: {
            ...message.headers,
            'apns-topic': type === 'watchos' ? 'me.fin.bark.watch' : 'me.fin.bark',
            'apns-expiration': String(now() + 86400),
            'authorization': 'bearer ' + bearer,
            'content-type': 'application/json',
        },
        body: message.json,
    })
    if (response.status === 200) return { code: 200, message: 'success' }

    const failure = await response.json().catch(() => null)
    const reason = failure?.reason
    if (response.status === 410 || (response.status === 400 && reason === 'BadDeviceToken')) {
        await env.database.prepare("UPDATE devices SET token = '', updated_at = ? WHERE key = ? AND token = ? AND device_type = ?")
            .bind(now(), key, token, type).run()
    }
    if (response.status === 403 && ['InvalidProviderToken', 'ExpiredProviderToken'].includes(reason)) {
        await env.database.prepare('DELETE FROM authorization WHERE id = 1 AND token = ?').bind(bearer).run()
    }
    const error = typeof reason === 'string' && /^[a-zA-Z]{1,80}$/.test(reason) ? reason : 'APNs error'
    return { code: response.status >= 400 ? response.status : 502, message: 'push failed: ' + error }
}

export async function deliver(env, keys, params) {
    const message = notification(params)
    const results = new Array(keys.length)
    let authorization
    let next = 0
    async function consume() {
        while (next < keys.length) {
            const index = next++
            const key = keys[index]
            try {
                const device = await lookup(env.database, key)
                if (!device?.token) throw new HttpError(400, 'Device is not registered')
                // Only share the in-flight operation within this request.
                authorization ??= providerToken(env)
                results[index] = await send(env, key, device, message, await authorization)
            } catch (error) {
                results[index] = error instanceof HttpError
                    ? { code: error.status, message: error.message }
                    : { code: 502, message: 'Delivery unavailable' }
            }
        }
    }
    await Promise.all(Array.from({ length: Math.min(keys.length, 5) }, consume))
    return results
}
