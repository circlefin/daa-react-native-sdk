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

import {
  authorizeSignedPost,
  getSignedResource,
  postAuthorizedResource,
  postSignedResource,
} from '../api/signedResource'
import { DEVICE_AUTHORIZATION_HEADER } from '../auth/deviceAuthorization'
import { fromBase64Url, toBase64Url } from '../crypto/base64url'
import { serializeBody } from '../crypto/serialization'
import { sha256 } from '../crypto/sha256'
import { isDaaError } from '../errors'
import type { DaaSdkError } from '../errors'
import type { NativeSecureKeyBridge } from '../securekey/NativeSecureKeyBridge'
import { NativeSecureKeyStore } from '../securekey/NativeSecureKey'
import type { OwnerAuthKey } from '../securekey/SecureKey'
import { InMemorySecureKeyStore } from '../testing'
import { httpDateMillis } from '../transport/headers'
import { TEST_REGISTRATION } from './userClientSigning'
import type { DaaHttpRequest, DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'

const AUTH_KEY_ID = '11111111-1111-4111-8111-111111111111'
const IDEMPOTENCY_KEY = '22222222-2222-4222-a222-222222222222'
const PATH = '/v1/accounts/transfers'

class SequenceTransport implements DaaTransport {
  readonly sent: DaaHttpRequest[] = []

  constructor(private readonly responses: DaaHttpResponse[]) {}

  async send(request: DaaHttpRequest): Promise<DaaHttpResponse> {
    this.sent.push(request)
    const next = this.responses.shift()
    if (next === undefined) {
      throw new Error('transport has no more responses')
    }
    return next
  }
}

function bytes(text: string): Uint8Array {
  return new TextEncoder().encode(text)
}

function envelope(payload: string): Uint8Array {
  return bytes(`{"data":${payload}}`)
}

function errorBody(code: string | number): Uint8Array {
  return bytes(`{"status":{"code":${JSON.stringify(code)}}}`)
}

async function registeredKey(): Promise<OwnerAuthKey> {
  const key = await new InMemorySecureKeyStore().resolveOrCreate({
    appId: 'app-123',
    environment: 'sandbox',
    clientEntityId: '00000000-0000-4000-8000-000000000001',
  })
  await key.acknowledgeRegistration(TEST_REGISTRATION)
  return key
}

async function detailOf(operation: Promise<unknown>): Promise<DaaSdkError> {
  try {
    await operation
  } catch (err) {
    if (isDaaError(err)) {
      return err.detail
    }
    throw err
  }
  throw new Error('expected the operation to fail')
}

async function post(
  transport: DaaTransport,
  bodyBytes: Uint8Array,
  authKey: OwnerAuthKey,
): Promise<string> {
  return postSignedResource({
    transport,
    operation: 'transfer',
    authKey,
    authKeyId: AUTH_KEY_ID,
    bodyBytes,
    expectedStatus: 201,
    decode: (value) => {
      if (typeof value !== 'object' || value === null || !('id' in value)) {
        throw new Error('missing id')
      }
      const id = value.id
      if (typeof id !== 'string') {
        throw new Error('id is not a string')
      }
      return id
    },
  })
}

describe('postSignedResource', () => {
  it('sends the exact body bytes with a compact X-Device-Authorization JWS and query=null', async () => {
    const authKey = await registeredKey()
    const bodyBytes = serializeBody({ idempotencyKey: IDEMPOTENCY_KEY, amount: '1.00' })
    const transport = new SequenceTransport([
      { status: 201, headers: {}, bodyBytes: envelope('{"id":"transfer-1"}') },
    ])

    await expect(post(transport, bodyBytes, authKey)).resolves.toBe('transfer-1')
    expect(transport.sent).toHaveLength(1)
    const request = transport.sent[0]
    expect(request?.method).toBe('POST')
    expect(request?.path).toBe(PATH)
    expect(request?.query).toBeNull()
    expect(request?.bodyBytes).toBe(bodyBytes)
    expect(request?.headers['Content-Type']).toBe('application/json')
    const compact = request?.headers[DEVICE_AUTHORIZATION_HEADER]
    expect(compact).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/)

    if (compact === undefined) {
      throw new Error('missing device authorization')
    }
    const payloadJson = new TextDecoder().decode(fromBase64Url(compact.split('.')[1] ?? ''))
    const payload: unknown = JSON.parse(payloadJson)
    expect(payload).toMatchObject({
      canonical_path: PATH,
      method: 'POST',
      discriminator: 'transfer',
      schema_version: 1,
      idempotency_key: IDEMPOTENCY_KEY,
    })
  })

  it('rejects a GET registry operation', async () => {
    const authKey = await registeredKey()
    const transport = new SequenceTransport([])
    expect(
      await detailOf(
        postSignedResource({
          transport,
          operation: 'get_device_context',
          authKey,
          authKeyId: AUTH_KEY_ID,
          bodyBytes: serializeBody({}),
          expectedStatus: 200,
          decode: (value) => value,
        }),
      ),
    ).toEqual({ kind: 'contract_violation' })
    expect(transport.sent).toHaveLength(0)
  })

  it('does not retry DEVICE_AUTHORIZATION_REPLAYED (420043) and maps it to contract_violation', async () => {
    const authKey = await registeredKey()
    const bodyBytes = serializeBody({ idempotencyKey: IDEMPOTENCY_KEY })
    const transport = new SequenceTransport([
      {
        status: 401,
        headers: { 'X-Request-Id': 'req-replayed' },
        bodyBytes: errorBody(420043),
      },
    ])

    expect(await detailOf(post(transport, bodyBytes, authKey))).toEqual({
      kind: 'contract_violation',
      correlationId: 'req-replayed',
    })
    expect(transport.sent).toHaveLength(1)
  })

  it('maps a 409 DEVICE_PENDING (420118) to device_pending, sending once', async () => {
    // A signed write from a key in its cool-down (or still waiting for
    // approval): DAO's DeviceAuthorizationStatusResolver refuses it with 409.
    const authKey = await registeredKey()
    const bodyBytes = serializeBody({ idempotencyKey: IDEMPOTENCY_KEY })
    const transport = new SequenceTransport([
      { status: 409, headers: { 'X-Request-Id': 'req-pending' }, bodyBytes: errorBody(420118) },
    ])

    expect(await detailOf(post(transport, bodyBytes, authKey))).toEqual({
      kind: 'device_pending',
      correlationId: 'req-pending',
    })
    expect(transport.sent).toHaveLength(1)
  })

  it('keeps DEVICE_PENDING (420118) on a status other than 409 an api failure', async () => {
    const authKey = await registeredKey()
    const bodyBytes = serializeBody({ idempotencyKey: IDEMPOTENCY_KEY })
    const transport = new SequenceTransport([
      { status: 400, headers: {}, bodyBytes: errorBody(420118) },
    ])

    expect((await detailOf(post(transport, bodyBytes, authKey))).kind).toBe('api')
  })

  it('keeps a 409 with the name string DEVICE_PENDING an api failure', async () => {
    const authKey = await registeredKey()
    const bodyBytes = serializeBody({ idempotencyKey: IDEMPOTENCY_KEY })
    const transport = new SequenceTransport([
      { status: 409, headers: {}, bodyBytes: errorBody('DEVICE_PENDING') },
    ])

    expect((await detailOf(post(transport, bodyBytes, authKey))).kind).toBe('api')
  })

  it('maps DEVICE_AUTHORIZATION_REQUEST_MISMATCH (420036) to contract_violation without retrying', async () => {
    const authKey = await registeredKey()
    const bodyBytes = serializeBody({ idempotencyKey: IDEMPOTENCY_KEY })
    const transport = new SequenceTransport([
      {
        status: 403,
        headers: { 'X-Request-Id': 'req-mismatch' },
        bodyBytes: errorBody(420036),
      },
    ])

    expect(await detailOf(post(transport, bodyBytes, authKey))).toEqual({
      kind: 'contract_violation',
      correlationId: 'req-mismatch',
    })
    expect(transport.sent).toHaveLength(1)
  })

  it('maps DEVICE_AUTHORIZATION_INVALID (420031) to contract_violation without a JWS in the message', async () => {
    const authKey = await registeredKey()
    const bodyBytes = serializeBody({ idempotencyKey: IDEMPOTENCY_KEY })
    const transport = new SequenceTransport([
      {
        status: 400,
        headers: { 'X-Request-Id': 'req-invalid' },
        bodyBytes: errorBody(420031),
      },
    ])

    const err = await post(transport, bodyBytes, authKey).catch((e: unknown) => e)
    expect(isDaaError(err)).toBe(true)
    if (!isDaaError(err)) return
    expect(err.detail).toEqual({ kind: 'contract_violation', correlationId: 'req-invalid' })
    expect(err.message).not.toMatch(/[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/)
    expect(err.message).not.toMatch(/eyJ/)
    expect(transport.sent).toHaveLength(1)
  })

  // A non-numeric string code classifies as `api`, even when it spells a known
  // error name. Sent once: there is no fresh-JWS
  // retry, because DAA has no expiry code that could trigger one.
  it.each(['DEVICE_AUTHORIZATION_INVALID', 'DEVICE_AUTHORIZATION_EXPIRED'])(
    'classifies the name string %s as api and sends once',
    async (name) => {
      const authKey = await registeredKey()
      const bodyBytes = serializeBody({ idempotencyKey: IDEMPOTENCY_KEY })
      const transport = new SequenceTransport([
        { status: 401, headers: {}, bodyBytes: errorBody(name) },
        { status: 201, headers: {}, bodyBytes: envelope('{"id":"transfer-2"}') },
      ])

      expect(await detailOf(post(transport, bodyBytes, authKey))).toEqual({
        kind: 'api',
        httpStatus: 401,
        daaStatusCode: name,
        retryable: false,
      })
      expect(transport.sent).toHaveLength(1)
    },
  )

  it('maps a 409 IDEMPOTENCY_KEY_REUSED (420034) to idempotency_conflict with the signed request’s own key', async () => {
    const authKey = await registeredKey()
    const bodyBytes = serializeBody({ idempotencyKey: IDEMPOTENCY_KEY, amount: '1.00' })
    const transport = new SequenceTransport([
      {
        status: 409,
        headers: { 'X-Request-Id': 'req-conflict' },
        bodyBytes: errorBody(420034),
      },
    ])

    expect(await detailOf(post(transport, bodyBytes, authKey))).toEqual({
      kind: 'idempotency_conflict',
      idempotencyKey: IDEMPOTENCY_KEY,
      correlationId: 'req-conflict',
    })
    expect(transport.sent).toHaveLength(1)
  })

  it('keeps a 409 with the name string IDEMPOTENCY_KEY_REUSED an api failure and sends once', async () => {
    const authKey = await registeredKey()
    const bodyBytes = serializeBody({ idempotencyKey: IDEMPOTENCY_KEY, amount: '1.00' })
    const transport = new SequenceTransport([
      {
        status: 409,
        headers: { 'X-Request-Id': 'req-conflict-name' },
        bodyBytes: errorBody('IDEMPOTENCY_KEY_REUSED'),
      },
      { status: 201, headers: {}, bodyBytes: envelope('{"id":"transfer-2"}') },
    ])

    expect(await detailOf(post(transport, bodyBytes, authKey))).toEqual({
      kind: 'api',
      httpStatus: 409,
      daaStatusCode: 'IDEMPOTENCY_KEY_REUSED',
      retryable: false,
    })
    expect(transport.sent).toHaveLength(1)
  })

  it('does not map a 409 for a different reason to idempotency_conflict even with a recoverable idempotency key', async () => {
    const authKey = await registeredKey()
    const bodyBytes = serializeBody({ idempotencyKey: IDEMPOTENCY_KEY, amount: '1.00' })
    const transport = new SequenceTransport([
      {
        status: 409,
        headers: { 'X-Request-Id': 'req-conflict-other' },
        // A 409 whose body carries some other status code entirely — not the
        // one that means "safe to retry with the same key and bytes". A body
        // that merely has the right HTTP status must not be trusted into
        // `idempotency_conflict` on that basis alone.
        bodyBytes: errorBody('SOME_OTHER_CONFLICT'),
      },
    ])

    const detail = await detailOf(post(transport, bodyBytes, authKey))
    expect(detail.kind).not.toBe('idempotency_conflict')
    expect(detail).toEqual({
      kind: 'api',
      httpStatus: 409,
      daaStatusCode: 'SOME_OTHER_CONFLICT',
      retryable: false,
    })
    expect(transport.sent).toHaveLength(1)
  })
})

const CONTEXT_PATH = '/v1/accounts/auth/context'

async function get(transport: DaaTransport, authKey: OwnerAuthKey): Promise<string> {
  return getSignedResource({
    transport,
    operation: 'get_device_context',
    authKey,
    authKeyId: AUTH_KEY_ID,
    expectedStatus: 200,
    decode: (value) => {
      if (typeof value !== 'object' || value === null || !('authKeyId' in value)) {
        throw new Error('missing authKeyId')
      }
      const authKeyId = value.authKeyId
      if (typeof authKeyId !== 'string') {
        throw new Error('authKeyId is not a string')
      }
      return authKeyId
    },
  })
}

describe('getSignedResource', () => {
  it('sends a bodyless GET with a compact X-Device-Authorization JWS and query=null', async () => {
    const authKey = await registeredKey()
    const transport = new SequenceTransport([
      { status: 200, headers: {}, bodyBytes: envelope(`{"authKeyId":"${AUTH_KEY_ID}"}`) },
    ])

    await expect(get(transport, authKey)).resolves.toBe(AUTH_KEY_ID)
    expect(transport.sent).toHaveLength(1)
    const request = transport.sent[0]
    expect(request?.method).toBe('GET')
    expect(request?.path).toBe(CONTEXT_PATH)
    expect(request?.query).toBeNull()
    // No body to describe, so no Content-Type — the same bodyless shape
    // `resourceRequest.ts`'s unsigned `readResource` sends.
    expect(request?.bodyBytes).toBeNull()
    // No Content-Type either: the only header a bodyless signed GET carries is
    // the authorization JWS.
    expect(Object.keys(request?.headers ?? {})).toEqual([DEVICE_AUTHORIZATION_HEADER])
    const compact = request?.headers[DEVICE_AUTHORIZATION_HEADER]
    expect(compact).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/)

    if (compact === undefined) {
      throw new Error('missing device authorization')
    }
    const payloadJson = new TextDecoder().decode(fromBase64Url(compact.split('.')[1] ?? ''))
    const payload: unknown = JSON.parse(payloadJson)
    expect(payload).toMatchObject({
      canonical_path: CONTEXT_PATH,
      method: 'GET',
      discriminator: 'get_device_context',
      schema_version: 1,
      aud: 'circle-digital-asset-accounts',
    })
    // The bodyless rule: hash the empty byte array and omit idempotency_key.
    expect(payload).not.toHaveProperty('idempotency_key')
    expect((payload as { body_sha256: string }).body_sha256).toBe(
      toBase64Url(sha256(new Uint8Array(0))),
    )
  })

  it('rejects a POST registry operation', async () => {
    const authKey = await registeredKey()
    const transport = new SequenceTransport([])
    expect(
      await detailOf(
        getSignedResource({
          transport,
          operation: 'transfer',
          authKey,
          authKeyId: AUTH_KEY_ID,
          expectedStatus: 201,
          decode: (value) => value,
        }),
      ),
    ).toEqual({ kind: 'contract_violation' })
    expect(transport.sent).toHaveLength(0)
  })

  it.each(['DEVICE_AUTHORIZATION_INVALID', 'DEVICE_AUTHORIZATION_EXPIRED'])(
    'classifies the name string %s as api and sends once',
    async (name) => {
      const authKey = await registeredKey()
      const transport = new SequenceTransport([
        { status: 403, headers: {}, bodyBytes: errorBody(name) },
        { status: 200, headers: {}, bodyBytes: envelope(`{"authKeyId":"${AUTH_KEY_ID}"}`) },
      ])

      expect(await detailOf(get(transport, authKey))).toEqual({
        kind: 'api',
        httpStatus: 403,
        daaStatusCode: name,
        retryable: false,
      })
      expect(transport.sent).toHaveLength(1)
    },
  )

  it('maps DEVICE_AUTHORIZATION_REPLAYED (420043) to contract_violation without retrying', async () => {
    const authKey = await registeredKey()
    const transport = new SequenceTransport([
      {
        status: 401,
        headers: { 'X-Request-Id': 'req-replayed' },
        bodyBytes: errorBody(420043),
      },
    ])

    expect(await detailOf(get(transport, authKey))).toEqual({
      kind: 'contract_violation',
      correlationId: 'req-replayed',
    })
    expect(transport.sent).toHaveLength(1)
  })

  it('accepts only the documented 200', async () => {
    const authKey = await registeredKey()
    for (const status of [201, 204, 299]) {
      const transport = new SequenceTransport([
        { status, headers: {}, bodyBytes: envelope(`{"authKeyId":"${AUTH_KEY_ID}"}`) },
      ])
      const detail = await detailOf(get(transport, authKey))
      expect(detail).toEqual({ kind: 'api', httpStatus: status, retryable: false })
    }
  })

  it('has no idempotency key to recover from a bodyless GET, so a 409 stays an api failure', async () => {
    const authKey = await registeredKey()
    const transport = new SequenceTransport([
      {
        status: 409,
        headers: { 'X-Request-Id': 'req-409' },
        bodyBytes: errorBody(420034),
      },
    ])

    expect(await detailOf(get(transport, authKey))).toEqual({
      kind: 'api',
      httpStatus: 409,
      daaStatusCode: 420034,
      retryable: false,
    })
  })
})

describe('clock skew on a rejected device authorization', () => {
  // DAA's clock. The half second models a whole-second `Date` header that is
  // up to a second earlier than the instant DAA checked the authorization.
  const SERVER_MS = Date.UTC(2026, 10, 13, 12, 0, 0, 500)
  const SECOND = 1_000

  afterEach(() => {
    jest.restoreAllMocks()
  })

  function deviceClockAt(millis: number): void {
    jest.spyOn(Date, 'now').mockReturnValue(millis)
  }

  function refused(
    options: { status?: number; code?: number | null; date?: string | null } = {},
  ): DaaHttpResponse {
    const { status = 400, code = 420031, date = new Date(SERVER_MS).toUTCString() } = options
    const headers: Record<string, string> = { 'X-Request-Id': 'req-skew' }
    if (date !== null) {
      // Lower-case on purpose: a fetch-based transport surfaces HTTP/2 names so.
      headers['date'] = date
    }
    return { status, headers, bodyBytes: code === null ? bytes('{}') : errorBody(code) }
  }

  async function postWithDeviceClock(offsetMs: number, response: DaaHttpResponse) {
    const authKey = await registeredKey()
    deviceClockAt(SERVER_MS + offsetMs)
    const transport = new SequenceTransport([response])
    const err = await post(
      transport,
      serializeBody({ idempotencyKey: IDEMPOTENCY_KEY }),
      authKey,
    ).catch((e: unknown) => e)
    if (!isDaaError(err)) {
      throw new Error('expected a DaaError')
    }
    return { err, transport }
  }

  it.each([400, 401])(
    'reports clock_skew for a %i DEVICE_AUTHORIZATION_INVALID signed more than 60 s ahead',
    async (status) => {
      const { err, transport } = await postWithDeviceClock(61 * SECOND, refused({ status }))
      expect(err.detail).toEqual({ kind: 'clock_skew', correlationId: 'req-skew' })
      // The unsigned Date value is used to classify, never echoed back.
      expect(err.message).not.toMatch(/GMT/)
      expect(transport.sent).toHaveLength(1)
    },
  )

  // DAA checked at 12:00:00.500 and the header says 12:00:00. A device 59.75 s
  // ahead signs iat 12:01:00, which DAA accepts; a comparison of Date.now()
  // with the truncated header would read 60.25 s.
  it('keeps contract_violation for a device just inside 60 s ahead', async () => {
    const { err } = await postWithDeviceClock(59_750, refused())
    expect(err.detail).toEqual({ kind: 'contract_violation', correlationId: 'req-skew' })
  })

  it('reports clock_skew for a device just past 60 s ahead', async () => {
    const { err } = await postWithDeviceClock(60_500, refused())
    expect(err.detail.kind).toBe('clock_skew')
  })

  // exp is iat + 300, so DAA still accepts a JWS from a clock up to 360 s
  // behind: a rejection there is about the credential, not the clock.
  it('keeps contract_violation for a device behind by less than the authorization lifetime', async () => {
    const { err } = await postWithDeviceClock(-120 * SECOND, refused())
    expect(err.detail).toEqual({ kind: 'contract_violation', correlationId: 'req-skew' })
  })

  it('reports clock_skew for a device behind by more than the lifetime plus 60 s', async () => {
    const { err } = await postWithDeviceClock(-400 * SECOND, refused())
    expect(err.detail).toEqual({ kind: 'clock_skew', correlationId: 'req-skew' })
  })

  it('does not refine a replayed authorization, which is never a clock problem', async () => {
    const { err } = await postWithDeviceClock(600 * SECOND, refused({ code: 420043 }))
    expect(err.detail).toEqual({ kind: 'contract_violation', correlationId: 'req-skew' })
  })

  it('does not refine a 401 that carries no DAA code', async () => {
    const { err } = await postWithDeviceClock(600 * SECOND, refused({ status: 401, code: null }))
    expect(err.detail.kind).toBe('api')
  })

  it.each([
    ['no', null],
    ['an unreadable', 'yesterday'],
  ])('keeps contract_violation with %s Date header', async (_l, date) => {
    const { err } = await postWithDeviceClock(600 * SECOND, refused({ date }))
    expect(err.detail).toEqual({ kind: 'contract_violation', correlationId: 'req-skew' })
  })

  it('applies to signed GETs too', async () => {
    const authKey = await registeredKey()
    deviceClockAt(SERVER_MS + 600 * SECOND)
    const detail = await detailOf(
      getSignedResource({
        transport: new SequenceTransport([refused()]),
        operation: 'get_device_context',
        authKey,
        authKeyId: AUTH_KEY_ID,
        expectedStatus: 200,
        decode: () => 'unused',
      }),
    )
    expect(detail.kind).toBe('clock_skew')
  })

  describe('an authorization signed earlier (contractExecutions.submit)', () => {
    async function submitLater(signedAtMs: number, sentAtMs: number): Promise<DaaSdkError> {
      const authKey = await registeredKey()
      const bodyBytes = serializeBody({ idempotencyKey: IDEMPOTENCY_KEY })
      deviceClockAt(signedAtMs)
      const authorization = await authorizeSignedPost({
        operation: 'contract_execution',
        authKey,
        authKeyId: AUTH_KEY_ID,
        bodyBytes,
      })
      deviceClockAt(sentAtMs)
      return detailOf(
        postAuthorizedResource({
          transport: new SequenceTransport([refused()]),
          operation: 'contract_execution',
          bodyBytes,
          authorization,
          expectedStatuses: [200, 201],
          decode: () => 'unused',
        }),
      )
    }

    it('keeps contract_violation for an old authorization from a correct clock', async () => {
      expect(await submitLater(SERVER_MS - 600 * SECOND, SERVER_MS)).toEqual({
        kind: 'contract_violation',
        correlationId: 'req-skew',
      })
    })

    // An expiry with a clock less than lifetime + 60 s behind is the
    // authorization's age: DAA would accept a fresh one from this clock.
    it.each([
      ['prepared on a correct clock, then set 120 s back', SERVER_MS - 600 * SECOND, -120],
      ['120 s behind throughout, submitted 300 s later', SERVER_MS - 420 * SECOND, -120],
    ])(
      'keeps contract_violation for an aged authorization: %s',
      async (_l, signedAt, nowOffset) => {
        expect(await submitLater(signedAt, SERVER_MS + nowOffset * SECOND)).toEqual({
          kind: 'contract_violation',
          correlationId: 'req-skew',
        })
      },
    )

    it('reports clock_skew when the clock was and still is far behind', async () => {
      expect((await submitLater(SERVER_MS - 600 * SECOND, SERVER_MS - 590 * SECOND)).kind).toBe(
        'clock_skew',
      )
    })

    it('reports clock_skew when the clock was ahead at prepare, even if fixed since', async () => {
      expect((await submitLater(SERVER_MS + 120 * SECOND, SERVER_MS)).kind).toBe('clock_skew')
    })
  })
})

describe('httpDateMillis', () => {
  it('parses an IMF-fixdate', () => {
    expect(httpDateMillis('Sun, 06 Nov 1994 08:49:37 GMT')).toBe(Date.UTC(1994, 10, 6, 8, 49, 37))
  })

  it.each([
    null,
    '',
    'Sunday, 06-Nov-94 08:49:37 GMT',
    'Sun Nov  6 08:49:37 1994',
    'Mon, 31 Feb 2026 00:00:00 GMT',
    'Sun, 06 Nov 1994 25:49:37 GMT',
    '2026-10-30T12:00:00Z',
  ])('returns null for %p', (value) => {
    expect(httpDateMillis(value)).toBeNull()
  })
})

describe('a dismissed authentication prompt', () => {
  // A stand-in for the Expo DaaSecureKey module, backed by one in-memory key.
  // Its `sign` rejects the way the Expo module does when the user dismisses the
  // prompt (a coded error with code `USER_CANCELLED`) while `cancelNextSign` is
  // set, so the native error crosses the real NativeSecureKeyStore mapping.
  class CancellingBridge implements NativeSecureKeyBridge {
    cancelNextSign = false
    signCalls = 0

    constructor(private readonly key: OwnerAuthKey) {}

    async resolveOrCreate(): Promise<'existing'> {
      return 'existing'
    }

    async publicKeySpkiBase64Url(): Promise<string> {
      return this.key.publicKeySpkiBase64Url()
    }

    async acknowledgeRegistration(): Promise<void> {}

    async resolveExisting(): Promise<null> {
      return null
    }

    async forgetLocalKey(): Promise<void> {}

    async sign(_alias: string, messageBase64Url: string): Promise<string> {
      this.signCalls += 1
      if (this.cancelNextSign) {
        this.cancelNextSign = false
        throw Object.assign(new Error('LAErrorUserCancel -2'), { code: 'USER_CANCELLED' })
      }
      return toBase64Url(await this.key.signExactBytes(fromBase64Url(messageBase64Url)))
    }

    async signRegistrationDeviceAuthorization(alias: string, message: string): Promise<string> {
      return this.sign(alias, message)
    }
  }

  it('reports user_cancelled, sends nothing, and the same key signs the retry', async () => {
    const bridge = new CancellingBridge(await registeredKey())
    const authKey = await new NativeSecureKeyStore(bridge).resolveOrCreate({
      appId: 'app-123',
      environment: 'sandbox',
      clientEntityId: '00000000-0000-4000-8000-000000000001',
    })
    const thumbprint = await authKey.thumbprint()
    const bodyBytes = serializeBody({ idempotencyKey: IDEMPOTENCY_KEY, amount: '1.00' })
    const transport = new SequenceTransport([
      { status: 201, headers: {}, bodyBytes: envelope('{"id":"transfer-1"}') },
    ])

    bridge.cancelNextSign = true
    const err = await post(transport, bodyBytes, authKey).catch((e: unknown) => e)
    expect(isDaaError(err) && err.detail).toEqual({ kind: 'user_cancelled' })
    expect(isDaaError(err) && err.message).not.toMatch(/LAError/)
    // Nothing reached the service, so there is nothing to reconcile.
    expect(transport.sent).toHaveLength(0)

    // The key is untouched: the retry signs with it and goes out once.
    await expect(post(transport, bodyBytes, authKey)).resolves.toBe('transfer-1')
    expect(transport.sent).toHaveLength(1)
    expect(bridge.signCalls).toBe(2)
    expect(await authKey.thumbprint()).toBe(thumbprint)
  })
})
