import { Buffer } from 'node:buffer'
import { deviceKey, enabled, HttpError, now, result } from './http.js'

export function lookup(db, key) {
    return db.prepare('SELECT token, device_type FROM devices WHERE key = ?').bind(deviceKey(key)).first()
}

export async function checkRegistration(db, key) {
    if (!(await lookup(db, key))?.token) throw new HttpError(400, 'Device is not registered')
    return result()
}

export async function register(env, params, authenticated) {
    const db = env.database
    const token = params.device_token || params.devicetoken
    if (typeof token !== 'string' || !/^(?:[A-Fa-f0-9]{2}){1,80}$/.test(token)) {
        throw new HttpError(400, 'Invalid device token')
    }
    const type = params.device_type?.toString().toLowerCase() || 'ios'
    if (!['ios', 'watchos'].includes(type)) throw new HttpError(400, 'Invalid device type')

    let key = params.device_key || params.key
    const previous = key ? await lookup(db, key) : null
    if (!previous) {
        if (!enabled(env.ALLOW_NEW_DEVICE)) throw new HttpError(403, 'Registration disabled')
        // Never let an untrusted caller choose or overwrite a new key.
        key = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString('base64url')
        await db.prepare('INSERT INTO devices (key, token, device_type, updated_at) VALUES (?, ?, ?, ?)')
            .bind(key, token, type, now()).run()
    } else if (previous.token.toLowerCase() !== token.toLowerCase() || previous.device_type !== type) {
        if (!authenticated) throw new HttpError(403, 'Registration credentials required for device changes')
        const change = await db.prepare(
            'UPDATE devices SET token = ?, device_type = ?, updated_at = ? WHERE key = ? AND token = ? AND device_type = ?'
        ).bind(token, type, now(), key, previous.token, previous.device_type).run()
        if (!change.meta.changes) throw new HttpError(409, 'Registration changed, please retry')
    }
    return result(200, 'success', { key, device_key: key, device_token: token, device_type: type })
}
