/**
 * Copyright (c) 2026, Circle Internet Group, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { MAX_CONSECUTIVE_ERRORS, MAX_POLL_INTERVAL_MS, POLL_INTERVAL_MS } from '../api/deviceStatus'
import { DEVICE_KEY_POLICY } from '../config'
import { DaaClient } from '../DaaClient'
import { DaaError, isDaaError, type DaaSdkError } from '../errors'
import type { DeviceStatus } from '../models/DeviceStatus'
import type { DaaHttpRequest, DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'

/**
 * DAE-4991: a new device follows its add-a-device request on the status route.
 */

type Scripted = DaaHttpResponse | Error | Promise<DaaHttpResponse>

class ScriptedTransport implements DaaTransport {
  readonly sent: DaaHttpRequest[] = []
  readonly sentAt: number[] = []

  constructor(private readonly responses: Scripted[]) {}

  async send(request: DaaHttpRequest): Promise<DaaHttpResponse> {
    this.sent.push(request)
    this.sentAt.push(Date.now())
    const response = this.responses[this.sent.length - 1]
    if (response === undefined) {
      throw new Error(`unexpected request ${request.method} ${request.path}`)
    }
    if (response instanceof Error) {
      throw response
    }
    return await response
  }

  push(...responses: Scripted[]): void {
    this.responses.push(...responses)
  }
}

const OWNER_BINDING_ID = '11111111-2222-4333-8444-555555555555'
const AUTH_KEY_ID = '99999999-8888-4777-8666-555555555555'
const REQUEST_ID = 'c91e4b2a-7d3f-4e1a-8b6c-2f9d0e1a3b4c'
const NOW = Date.parse('2026-11-23T12:00:00Z')
const EXPIRES_AT = '2026-11-23T12:10:00Z'
const READY_AT = '2026-11-24T12:00:00Z'
const STATUS_PATH = `/v1/accounts/auth/devices/${AUTH_KEY_ID}`

function json(status: number, payload: string): DaaHttpResponse {
  return {
    status,
    headers: { 'X-Request-Id': 'req-1' },
    bodyBytes: new TextEncoder().encode(`{"data":${payload}}`),
  }
}

function failure(status: number, code: number): DaaHttpResponse {
  return {
    status,
    headers: { 'X-Request-Id': 'req-1' },
    bodyBytes: new TextEncoder().encode(`{"code":${code},"message":"refused"}`),
  }
}

/** The status route's response, as DAO's DeviceStatusResponse serialises it. */
function status(fields: Record<string, unknown>): DaaHttpResponse {
  return json(200, JSON.stringify({ authKeyId: AUTH_KEY_ID, ...fields }))
}

const PENDING = status({ requestId: REQUEST_ID, status: 'pending_approval', expiresAt: EXPIRES_AT })
const ACTIVE = status({ requestId: REQUEST_ID, status: 'active' })

function client(transport: DaaTransport): DaaClient {
  return new DaaClient({
    appId: 'app-123',
    environment: 'sandbox',
    transport,
    keyPolicy: DEVICE_KEY_POLICY,
  })
}

async function failureDetail(operation: Promise<unknown>): Promise<DaaSdkError> {
  try {
    await operation
  } catch (err) {
    if (isDaaError(err)) return err.detail
    throw err
  }
  throw new Error('expected the operation to fail')
}

afterEach(() => {
  jest.useRealTimers()
  jest.restoreAllMocks()
})

describe('getDeviceStatus', () => {
  it.each<[string, Record<string, unknown>, DeviceStatus]>([
    [
      'pending_approval',
      { requestId: REQUEST_ID, status: 'pending_approval', expiresAt: EXPIRES_AT },
      {
        status: 'pending_approval',
        authKeyId: AUTH_KEY_ID,
        requestId: REQUEST_ID,
        expiresAt: EXPIRES_AT,
      },
    ],
    [
      'pending_activation (approved, in cool-down)',
      { requestId: REQUEST_ID, status: 'pending_activation', readyAt: READY_AT },
      {
        status: 'pending_activation',
        authKeyId: AUTH_KEY_ID,
        requestId: REQUEST_ID,
        readyAt: READY_AT,
      },
    ],
    [
      'active',
      { requestId: REQUEST_ID, status: 'active' },
      { status: 'active', authKeyId: AUTH_KEY_ID, requestId: REQUEST_ID },
    ],
    [
      'active without a request (a first device)',
      { status: 'active' },
      { status: 'active', authKeyId: AUTH_KEY_ID },
    ],
    [
      'denied',
      { requestId: REQUEST_ID, status: 'denied' },
      { status: 'denied', authKeyId: AUTH_KEY_ID, requestId: REQUEST_ID },
    ],
    [
      'expired',
      { requestId: REQUEST_ID, status: 'expired', expiresAt: EXPIRES_AT },
      { status: 'expired', authKeyId: AUTH_KEY_ID, requestId: REQUEST_ID, expiresAt: EXPIRES_AT },
    ],
    [
      'cancelled',
      { requestId: REQUEST_ID, status: 'cancelled' },
      { status: 'cancelled', authKeyId: AUTH_KEY_ID, requestId: REQUEST_ID },
    ],
    [
      'a status this SDK does not know, as unrecognized',
      { requestId: REQUEST_ID, status: 'revoked' },
      { status: 'unrecognized', authKeyId: AUTH_KEY_ID, rawValue: 'revoked' },
    ],
  ])('decodes %s', async (_name, fields, expected) => {
    const transport = new ScriptedTransport([status(fields)])

    const result = await client(transport).getDeviceStatus({ authKeyId: AUTH_KEY_ID })

    expect(result).toEqual(expected)
    expect(Object.isFrozen(result)).toBe(true)
    expect(transport.sent).toEqual([
      { method: 'GET', path: STATUS_PATH, query: null, headers: {}, bodyBytes: null },
    ])
  })

  it.each<[string, Record<string, unknown>]>([
    ['a status that is not a string', { requestId: REQUEST_ID, status: 7 }],
    ['pending_approval without expiresAt', { requestId: REQUEST_ID, status: 'pending_approval' }],
    ['pending_activation without readyAt', { requestId: REQUEST_ID, status: 'pending_activation' }],
    ['denied without a requestId', { status: 'denied' }],
    ['active with a requestId that is not a UUID', { requestId: 'r-1', status: 'active' }],
    [
      'expired with an expiresAt that is not a date',
      { requestId: REQUEST_ID, status: 'expired', expiresAt: 'soon' },
    ],
    ['another AuthKey', { authKeyId: OWNER_BINDING_ID, requestId: REQUEST_ID, status: 'active' }],
  ])('refuses %s as contract_violation', async (_name, fields) => {
    const transport = new ScriptedTransport([status(fields)])

    const detail = await failureDetail(
      client(transport).getDeviceStatus({ authKeyId: AUTH_KEY_ID }),
    )

    expect(detail.kind).toBe('contract_violation')
  })

  it('refuses an empty payload as contract_violation', async () => {
    const transport = new ScriptedTransport([json(200, '{}')])

    const detail = await failureDetail(
      client(transport).getDeviceStatus({ authKeyId: AUTH_KEY_ID }),
    )

    expect(detail.kind).toBe('contract_violation')
  })

  it('accepts an uppercase authKeyId, sends it lowercase, and matches the lowercase echo', async () => {
    // DAA writes UUIDs lowercase; Swift's uuidString is uppercase.
    const authKeyId = 'c91e4b2a-7d3f-4e1a-8b6c-2f9d0e1a3b4c'
    const transport = new ScriptedTransport([
      json(200, JSON.stringify({ authKeyId, status: 'active' })),
    ])

    const result = await client(transport).getDeviceStatus({ authKeyId: authKeyId.toUpperCase() })

    expect(result).toEqual({ status: 'active', authKeyId })
    expect(transport.sent[0]?.path).toBe(`/v1/accounts/auth/devices/${authKeyId}`)
  })

  it.each<[string, unknown]>([
    ['no arguments', undefined],
    ['a non-string authKeyId', { authKeyId: 7 }],
  ])('refuses %s as contract_violation without sending anything', async (_name, args) => {
    const transport = new ScriptedTransport([])

    const detail = await failureDetail(client(transport).getDeviceStatus(args as never))

    expect(detail.kind).toBe('contract_violation')
    expect(transport.sent).toHaveLength(0)
  })

  it('refuses an authKeyId that is not a UUID without sending anything', async () => {
    const transport = new ScriptedTransport([])

    const detail = await failureDetail(
      client(transport).getDeviceStatus({ authKeyId: '../context' }),
    )

    expect(detail.kind).toBe('contract_violation')
    expect(transport.sent).toHaveLength(0)
  })

  it('reports a 404 as a non-retryable api error and a transport throw as transport', async () => {
    const transport = new ScriptedTransport([failure(404, -1), new Error('offline')])
    const daa = client(transport)

    expect(await failureDetail(daa.getDeviceStatus({ authKeyId: AUTH_KEY_ID }))).toMatchObject({
      kind: 'api',
      httpStatus: 404,
      retryable: false,
    })
    expect(await failureDetail(daa.getDeviceStatus({ authKeyId: AUTH_KEY_ID }))).toEqual({
      kind: 'transport',
      retryable: true,
    })
  })
})

describe('watchDeviceStatus', () => {
  beforeEach(() => {
    jest.useFakeTimers({ now: NOW })
    // The top of the jitter range: each wait after a failure is the full one.
    jest.spyOn(Math, 'random').mockReturnValue(1)
  })

  /** Runs the watch to the end with fake timers; offsets are ms after the start. */
  async function watch(
    responses: Scripted[],
    args: { onStatus?: (status: DeviceStatus) => void; signal?: AbortSignal } = {},
  ): Promise<{ outcome: DeviceStatus | DaaSdkError | unknown; offsets: number[] }> {
    const transport = new ScriptedTransport(responses)
    let outcome: unknown = undefined
    let settled = false
    client(transport)
      .watchDeviceStatus({ authKeyId: AUTH_KEY_ID, ...args })
      .then(
        (value) => (outcome = value),
        (err: unknown) => (outcome = isDaaError(err) ? err.detail : err),
      )
      .finally(() => (settled = true))
    for (let i = 0; i < 1_000 && !settled; i++) {
      await jest.advanceTimersByTimeAsync(1_000)
    }
    if (!settled) throw new Error('the watch did not end')
    return { outcome, offsets: transport.sentAt.map((at) => at - NOW) }
  }

  it.each(['active', 'denied', 'expired', 'cancelled'])(
    'polls every 5 s while pending_approval and stops at %s',
    async (final) => {
      const finalStatus = status({ requestId: REQUEST_ID, status: final, expiresAt: EXPIRES_AT })

      const { outcome, offsets } = await watch([PENDING, PENDING, finalStatus])

      expect(outcome).toMatchObject({ status: final })
      expect(offsets).toEqual([0, POLL_INTERVAL_MS, 2 * POLL_INTERVAL_MS])
    },
  )

  it('stops at a status this SDK does not know, rather than polling on', async () => {
    const { outcome, offsets } = await watch([
      PENDING,
      status({ requestId: REQUEST_ID, status: 'revoked' }),
    ])

    expect(outcome).toEqual({ status: 'unrecognized', authKeyId: AUTH_KEY_ID, rawValue: 'revoked' })
    expect(offsets).toEqual([0, POLL_INTERVAL_MS])
  })

  it('calls onStatus with the first status and each change only', async () => {
    const seen: string[] = []

    await watch([PENDING, PENDING, PENDING, ACTIVE], { onStatus: (s) => seen.push(s.status) })

    expect(seen).toEqual(['pending_approval', 'active'])
  })

  it('backs off after retryable errors, doubling up to 30 s, and resets after a success', async () => {
    const { outcome, offsets } = await watch([
      failure(503, -1),
      new Error('offline'),
      failure(429, -1),
      failure(500, -1),
      PENDING,
      ACTIVE,
    ])

    expect(outcome).toMatchObject({ status: 'active' })
    const waits = offsets.slice(1).map((at, i) => at - (offsets[i] ?? 0))
    expect(waits).toEqual([
      10_000,
      20_000,
      MAX_POLL_INTERVAL_MS,
      MAX_POLL_INTERVAL_MS,
      POLL_INTERVAL_MS,
    ])
  })

  it('waits a random time between half the backoff and all of it after a failure', async () => {
    jest.spyOn(Math, 'random').mockReturnValue(0)
    const { offsets } = await watch([failure(503, -1), failure(503, -1), ACTIVE])

    const waits = offsets.slice(1).map((at, i) => at - (offsets[i] ?? 0))
    expect(waits).toEqual([5_000, 10_000])
  })

  it('rejects at once on an error a retry cannot fix', async () => {
    const { outcome, offsets } = await watch([PENDING, failure(404, -1)])

    expect(outcome).toMatchObject({ kind: 'api', httpStatus: 404 })
    expect(offsets).toEqual([0, POLL_INTERVAL_MS])
  })

  it('rejects at once when the transport throws its own non-retryable transport error', async () => {
    const permanent = new DaaError(
      { kind: 'transport', retryable: false },
      'certificate pinning failed',
    )

    const { outcome, offsets } = await watch([PENDING, permanent])

    expect(outcome).toEqual({ kind: 'transport', retryable: false })
    expect(offsets).toEqual([0, POLL_INTERVAL_MS])
  })

  it("keeps polling past this device's expiresAt until DAA itself says expired", async () => {
    // This device's clock is ahead: by its clock the request expired a minute ago.
    const past = new Date(NOW - 60_000).toISOString()
    const waiting = status({ requestId: REQUEST_ID, status: 'pending_approval', expiresAt: past })
    const expired = status({ requestId: REQUEST_ID, status: 'expired', expiresAt: past })

    const { outcome, offsets } = await watch([waiting, waiting, expired])

    expect(outcome).toMatchObject({ status: 'expired' })
    expect(offsets).toEqual([0, POLL_INTERVAL_MS, 2 * POLL_INTERVAL_MS])
  })

  it('gives up after 10 retryable errors in a row, with the last one', async () => {
    const errors = Array.from({ length: MAX_CONSECUTIVE_ERRORS }, (_, i) =>
      failure(i === MAX_CONSECUTIVE_ERRORS - 1 ? 502 : 503, -1),
    )

    const { outcome, offsets } = await watch([PENDING, ...errors])

    expect(outcome).toMatchObject({ kind: 'api', httpStatus: 502 })
    expect(offsets).toHaveLength(1 + MAX_CONSECUTIVE_ERRORS)
  })

  it('rejects with the error onStatus throws', async () => {
    const thrown = new Error('render failed')

    const { outcome, offsets } = await watch([PENDING, ACTIVE], {
      onStatus: () => {
        throw thrown
      },
    })

    expect(outcome).toBe(thrown)
    expect(offsets).toEqual([0])
  })

  it('during the cool-down reads at readyAt when it is near, else every 30 s', async () => {
    const near = new Date(NOW + 12_000).toISOString()
    const nearResult = await watch([
      status({ requestId: REQUEST_ID, status: 'pending_activation', readyAt: near }),
      ACTIVE,
    ])
    expect(nearResult.offsets).toEqual([0, 12_000])

    const far = status({ requestId: REQUEST_ID, status: 'pending_activation', readyAt: READY_AT })
    const farResult = await watch([far, far, ACTIVE])
    expect(farResult.offsets.map((at) => at - (farResult.offsets[0] ?? 0))).toEqual([
      0,
      MAX_POLL_INTERVAL_MS,
      2 * MAX_POLL_INTERVAL_MS,
    ])
  })

  it('stops and rejects with the reason when the signal aborts', async () => {
    const controller = new AbortController()
    const reason = new Error('screen closed')
    setTimeout(() => controller.abort(reason), 7_000)

    const { outcome, offsets } = await watch([PENDING, PENDING, PENDING], {
      signal: controller.signal,
    })

    expect(outcome).toBe(reason)
    expect(offsets).toEqual([0, 5_000])
  })

  it.each<[string, Record<string, unknown>]>([
    ['an onStatus that is not a function', { onStatus: 1 }],
    ['a signal that is not an AbortSignal', { signal: {} }],
    [
      'a signal without removeEventListener',
      { signal: { aborted: false, addEventListener: () => undefined } },
    ],
    [
      'a signal without aborted',
      { signal: { addEventListener: () => undefined, removeEventListener: () => undefined } },
    ],
  ])('refuses %s as contract_violation without sending anything', async (_name, extra) => {
    const transport = new ScriptedTransport([])

    const detail = await failureDetail(
      client(transport).watchDeviceStatus({ authKeyId: AUTH_KEY_ID, ...extra } as never),
    )

    expect(detail.kind).toBe('contract_violation')
    expect(transport.sent).toHaveLength(0)
  })

  it('reads every 30 s, not without pause, when readyAt does not parse as a date', async () => {
    const invalid = status({
      requestId: REQUEST_ID,
      status: 'pending_activation',
      readyAt: '2026-13-24T12:00:00Z',
    })
    const result = await watch([invalid, invalid, ACTIVE])

    expect(result.offsets).toEqual([0, MAX_POLL_INTERVAL_MS, 2 * MAX_POLL_INTERVAL_MS])
  })

  it('reads again after 5 s when readyAt has already passed on this device', async () => {
    const passed = new Date(NOW - 60_000).toISOString()
    const result = await watch([
      status({ requestId: REQUEST_ID, status: 'pending_activation', readyAt: passed }),
      ACTIVE,
    ])

    expect(result.offsets).toEqual([0, POLL_INTERVAL_MS])
  })

  it('rejects when the signal aborts inside the transport send, even if the send never settles', async () => {
    const controller = new AbortController()
    const reason = new Error('screen closed')
    const transport: DaaTransport = {
      send: () => {
        controller.abort(reason)
        return new Promise<DaaHttpResponse>(() => undefined)
      },
    }

    await expect(
      client(transport).watchDeviceStatus({ authKeyId: AUTH_KEY_ID, signal: controller.signal }),
    ).rejects.toBe(reason)
  })

  it('sends no read when the signal has already aborted', async () => {
    const controller = new AbortController()
    const reason = new Error('screen closed')
    controller.abort(reason)

    const { outcome, offsets } = await watch([new Error('offline')], {
      signal: controller.signal,
    })

    expect(outcome).toBe(reason)
    expect(offsets).toEqual([])
  })

  it('does not report a status when the signal aborts after the read settled', async () => {
    const controller = new AbortController()
    const reason = new Error('screen closed')
    // The abort lands just after the settled read let go of its listener and
    // saw `aborted` still false, before the watch resumes.
    let released = false
    let landed = false
    const signal = new Proxy(controller.signal, {
      get(target, prop) {
        const value: unknown = Reflect.get(target, prop, target)
        if (prop === 'aborted' && released && !landed) {
          landed = true
          controller.abort(reason)
        }
        if (prop === 'removeEventListener') {
          return (...args: Parameters<AbortSignal['removeEventListener']>) => {
            released = true
            target.removeEventListener(...args)
          }
        }
        return typeof value === 'function'
          ? (value as (...args: unknown[]) => unknown).bind(target)
          : value
      },
    })
    const seen: string[] = []

    const { outcome, offsets } = await watch([ACTIVE], {
      signal,
      onStatus: (s) => seen.push(s.status),
    })

    expect(outcome).toBe(reason)
    expect(offsets).toEqual([0])
    expect(seen).toEqual([])
  })

  it('stops at once when the signal aborts during a read, and ignores the late answer', async () => {
    const controller = new AbortController()
    const reason = new Error('screen closed')
    let answer: (response: DaaHttpResponse) => void = () => undefined
    const stalled = new Promise<DaaHttpResponse>((resolve) => (answer = resolve))
    const seen: string[] = []
    setTimeout(() => controller.abort(reason), 7_000)
    setTimeout(() => answer(ACTIVE), 9_000)

    const { outcome, offsets } = await watch([PENDING, stalled], {
      signal: controller.signal,
      onStatus: (s) => seen.push(s.status),
    })

    expect(outcome).toBe(reason)
    expect(offsets).toEqual([0, 5_000])
    await jest.advanceTimersByTimeAsync(5_000)
    expect(seen).toEqual(['pending_approval'])
  })
})
