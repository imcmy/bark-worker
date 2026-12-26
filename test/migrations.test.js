import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'

function apply(db, file) {
    db.exec(readFileSync('migrations/' + file, 'utf8'))
}

const files = readdirSync('migrations').filter(f => f.endsWith('.sql')).sort()

test('fresh D1 has the device defaults and scheduled cleanup indexes', t => {
    const db = new DatabaseSync(':memory:')
    t.after(() => db.close())
    for (const file of files) apply(db, file)
    db.exec("INSERT INTO devices (key, token) VALUES ('alias_key', 'ab12')")
    assert.deepEqual({ ...db.prepare('SELECT device_type, updated_at FROM devices').get() },
        { device_type: 'ios', updated_at: 0 })
    const indexes = db.prepare("PRAGMA index_list('sessions')").all().map(row => row.name)
    assert.ok(indexes.includes('sessions_last_seen'))
    assert.ok(indexes.includes('sessions_created_at'))
})

test('adding provider metadata preserves devices and marks old bearers for refresh', t => {
    const db = new DatabaseSync(':memory:')
    t.after(() => db.close())
    for (const file of files) {
        if (file.startsWith('004_')) {
            db.exec("INSERT INTO devices VALUES (42, 'alias_key', 'ab12', 'watchos', 100)")
            db.exec("INSERT INTO authorization VALUES (1, 'old', '100')")
        }
        apply(db, file)
    }
    assert.deepEqual({ ...db.prepare('SELECT * FROM devices').get() }, {
        id: 42, key: 'alias_key', token: 'ab12', device_type: 'watchos', updated_at: 100,
    })
    assert.equal(db.prepare('SELECT signer FROM authorization WHERE id = 1').get().signer, null)
})
