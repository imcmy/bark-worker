import assert from 'node:assert/strict'
import test from 'node:test'
import { jsonBody } from '../src/http.js'

test('stop reading an oversized streaming body without a content length', async () => {
    let cancelled = false
    const body = new ReadableStream({
        pull(controller) { controller.enqueue(new Uint8Array(8192)) },
        cancel() { cancelled = true },
    })
    const request = new Request('https://worker.test/push', { method: 'POST', body, duplex: 'half' })
    await assert.rejects(jsonBody(request), { status: 413 })
    assert.ok(cancelled)
})
