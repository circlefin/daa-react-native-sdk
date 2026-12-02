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

import { AuthClient } from '../api/AuthClient'
import { webCryptoRegistrationFlowKeyProvider } from '../auth/RegistrationFlowKey'
import { fromBase64Url, toBase64Url } from '../crypto/base64url'
import { codeSeal, matchingCode } from '../crypto/matchingCode'
import * as random from '../crypto/random'
import { isDaaError, type DaaSdkError } from '../errors'
import type { DeviceRegistrationResult } from '../models/DaaUserContext'
import { InMemorySecureKeyStore } from '../securekey/InMemorySecureKey'
import type { DaaHttpRequest, DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'

/**
 * DAE-4886: a new device's registration on an account that already has one
 * comes back pending_approval, and the device shows the matching code.
 */

class ScriptedTransport implements DaaTransport {
  readonly sent: DaaHttpRequest[] = []

  constructor(private readonly responses: (DaaHttpResponse | Promise<DaaHttpResponse>)[]) {}

  async send(request: DaaHttpRequest): Promise<DaaHttpResponse> {
    this.sent.push(request)
    const response = this.responses[this.sent.length - 1]
    if (response === undefined) {
      throw new Error(`unexpected request ${request.method} ${request.path}`)
    }
    return await response
  }
}

const LOGIN_REQUEST_ID = '3f1a2b4c-5d6e-4f70-8192-a3b4c5d6e7f8'
const CLIENT_ENTITY_ID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
const OWNER_BINDING_ID = '11111111-2222-4333-8444-555555555555'
const AUTH_KEY_ID = '99999999-8888-4777-8666-555555555555'
const REQUEST_ID = 'c91e4b2a-7d3f-4e1a-8b6c-2f9d0e1a3b4c'
const EXPIRES_AT = '2026-08-26T12:00:00Z'
// A request still waiting when the test runs, so its secret is kept.
const WAITING_UNTIL = '2099-01-01T00:00:00Z'
const HANDLE = 'h'.repeat(32)
const CODE_NONCE = toBase64Url(new Uint8Array(32).fill(2))
const SECRET = new Uint8Array(32).fill(3)

const PREPARED = `{"loginRequestId":"${LOGIN_REQUEST_ID}","oidcNonce":"${'n'.repeat(48)}","oidcState":"${'s'.repeat(48)}","expiresAt":"${EXPIRES_AT}"}`
const ACTIVE = `{"type":"deviceKey","credentialStatus":"active","ownerBindingId":"${OWNER_BINDING_ID}","credentialId":"${AUTH_KEY_ID}","resolvedAt":"${EXPIRES_AT}"}`
const SESSION = `{"registrationHandle":"${HANDLE}","clientEntityId":"${CLIENT_ENTITY_ID}","expiresAt":"${EXPIRES_AT}"}`

function pendingPayload(overrides: Record<string, unknown> = {}): string {
  return JSON.stringify({
    type: 'deviceKey',
    credentialStatus: 'pending_approval',
    ownerBindingId: OWNER_BINDING_ID,
    credentialId: AUTH_KEY_ID,
    resolvedAt: EXPIRES_AT,
    requestId: REQUEST_ID,
    expiresAt: EXPIRES_AT,
    codeNonce: CODE_NONCE,
    ...overrides,
  })
}

function daaFailure(status: number, code: number): DaaHttpResponse {
  return {
    status,
    headers: { 'X-Request-Id': 'req-1' },
    bodyBytes: new TextEncoder().encode(`{"code":${code},"message":"refused"}`),
  }
}

function jsonResponse(status: number, payload: string): DaaHttpResponse {
  return {
    status,
    headers: { 'X-Request-Id': 'req-1' },
    bodyBytes: new TextEncoder().encode(`{"data":${payload}}`),
  }
}

async function register(completeResponse: string): Promise<{
  result: DeviceRegistrationResult
  transport: ScriptedTransport
  store: InMemorySecureKeyStore
}> {
  const { pending, transport, store } = await pendingRegistration(completeResponse)
  return { result: await pending.complete(), transport, store }
}

async function pendingRegistration(
  completeResponse: string | DaaHttpResponse | Promise<DaaHttpResponse> | null,
  store = new InMemorySecureKeyStore(),
  addDeviceApproval = true,
) {
  // `null`: the Complete response is lost (the transport throws).
  const transport = new ScriptedTransport([
    jsonResponse(201, PREPARED),
    jsonResponse(200, SESSION),
    ...(completeResponse === null
      ? []
      : [
          typeof completeResponse === 'string'
            ? jsonResponse(200, completeResponse)
            : completeResponse,
        ]),
  ])
  const auth = new AuthClient({
    transport,
    registrationFlowKeys: webCryptoRegistrationFlowKeyProvider(),
    secureKeys: store,
    identity: { appId: 'app-123', environment: 'sandbox' },
    addDeviceApproval,
  })
  const prepared = await auth.prepareSocialLogin({ provider: 'GOOGLE' })
  const pending = await prepared.completeSocialSession({
    idToken: 'ID_TOKEN_MARKER',
    clientEntityId: CLIENT_ENTITY_ID,
  })
  return { pending, transport, store }
}

function sentBody(transport: ScriptedTransport): Record<string, unknown> {
  const request = transport.sent[2]
  if (request === undefined || request.bodyBytes === null) {
    throw new Error('expected a Device Registration Complete request')
  }
  return JSON.parse(new TextDecoder().decode(request.bodyBytes)) as Record<string, unknown>
}

/** The `auth_key_thumbprint` claim of the sent flow proof: the new AuthKey's. */
function flowProofThumbprint(transport: ScriptedTransport): string {
  const flowJws = transport.sent[2]?.headers['X-Registration-Flow-Authorization']
  const payload = flowJws?.split('.')[1]
  if (payload === undefined) {
    throw new Error('expected a flow proof')
  }
  const claims = JSON.parse(new TextDecoder().decode(fromBase64Url(payload))) as {
    auth_key_thumbprint: string
  }
  return claims.auth_key_thumbprint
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

async function failureKind(operation: Promise<unknown>): Promise<string> {
  return (await failureDetail(operation)).kind
}

/** Registers with `store`'s key and returns the codeSeal it sent. */
async function sealSent(
  store: InMemorySecureKeyStore,
  completeResponse: string | DaaHttpResponse | null,
): Promise<{ seal: unknown; result: DeviceRegistrationResult | null }> {
  const { pending, transport } = await pendingRegistration(completeResponse, store)
  let result: DeviceRegistrationResult | null = null
  try {
    result = await pending.complete()
  } catch {
    // A refusal or a lost response: the body was still sent.
  }
  return { seal: sentBody(transport).codeSeal, result }
}

function codeOf(result: DeviceRegistrationResult | null): string {
  if (result?.status !== 'PENDING_APPROVAL') throw new Error('expected PENDING_APPROVAL')
  return result.pendingApproval.getMatchingCode()
}

afterEach(() => {
  jest.restoreAllMocks()
})

describe('matching code', () => {
  // The known-answer vector daa-ios-sdk's DeviceApprovalTests and
  // daa-android-sdk pin, so all three SDKs show and check the same digits.
  const thumbprint = new Uint8Array(32).fill(1)
  const nonce = new Uint8Array(32).fill(2)

  it('matches the native SDKs seal and code vector', () => {
    expect(toBase64Url(codeSeal(thumbprint, SECRET))).toBe(
      'jZT-TzOnRkZ4dk1uj_uELeABX5i9Ceu4KOFwfQbZpZ4',
    )
    expect(matchingCode(thumbprint, nonce, SECRET)).toBe('032286')
  })

  it('refuses an input that is not 32 bytes', () => {
    expect(() => codeSeal(new Uint8Array(31), SECRET)).toThrow(/thumbprint must be 32 bytes/)
    expect(() => matchingCode(thumbprint, new Uint8Array(33), SECRET)).toThrow(
      /codeNonce must be 32 bytes/,
    )
  })
})

describe('without addDeviceApproval (the default)', () => {
  it('sends no codeSeal, so an enclave older than 0.1.93 accepts the body', async () => {
    const { pending, transport } = await pendingRegistration(
      ACTIVE,
      new InMemorySecureKeyStore(),
      false,
    )

    const result = await pending.complete()

    expect(result.status).toBe('ACTIVE')
    expect(sentBody(transport)).not.toHaveProperty('codeSeal')
  })

  it('refuses a pending_approval answer as contract_violation and does not acknowledge the key', async () => {
    // Only a key already waiting from a registration sent with the switch on.
    const store = new InMemorySecureKeyStore()
    const { pending } = await pendingRegistration(pendingPayload(), store, false)

    expect(await failureKind(pending.complete())).toBe('contract_violation')
    expect(
      await store.resolveExisting({
        appId: 'app-123',
        environment: 'sandbox',
        clientEntityId: CLIENT_ENTITY_ID,
      }),
    ).toBeNull()
  })
})

describe('pending_approval registration', () => {
  it('signs a codeSeal over a fresh secret and shows the code that secret and the enclave nonce produce', async () => {
    const realRandomBytes = random.randomBytes
    jest
      .spyOn(random, 'randomBytes')
      .mockImplementation((length) => (length === 32 ? SECRET.slice() : realRandomBytes(length)))

    const { pending, transport } = await pendingRegistration(pendingPayload())
    const result = await pending.complete()

    expect(result.status).toBe('PENDING_APPROVAL')
    if (result.status !== 'PENDING_APPROVAL') throw new Error('expected PENDING_APPROVAL')
    const approval = result.pendingApproval
    expect(approval.requestId).toBe(REQUEST_ID)
    expect(approval.authKeyId).toBe(AUTH_KEY_ID)
    expect(approval.expiresAt).toBe(EXPIRES_AT)

    // The seal in the signed body and the code shown are bound to the same
    // secret and to the AuthKey thumbprint the flow proof carries.
    const body = sentBody(transport)
    const keyThumbprint = fromBase64Url(flowProofThumbprint(transport))
    expect(body.codeSeal).toBe(toBase64Url(codeSeal(keyThumbprint, SECRET)))
    expect(approval.getMatchingCode()).toBe(
      matchingCode(keyThumbprint, fromBase64Url(CODE_NONCE), SECRET),
    )
    expect(approval.getMatchingCode()).toMatch(/^\d{6}$/)
  })

  it('does not acknowledge the AuthKey, which cannot sign until an existing device approves it', async () => {
    const { result, store } = await register(pendingPayload())

    expect(result.status).toBe('PENDING_APPROVAL')
    expect(
      await store.resolveExisting({
        appId: 'app-123',
        environment: 'sandbox',
        clientEntityId: CLIENT_ENTITY_ID,
      }),
    ).toBeNull()
  })

  it('keeps the code inputs out of JSON', async () => {
    const { result } = await register(pendingPayload())
    if (result.status !== 'PENDING_APPROVAL') throw new Error('expected PENDING_APPROVAL')

    const json = JSON.stringify(result)
    expect(json).not.toContain(CODE_NONCE)
    expect(json).not.toContain(result.pendingApproval.getMatchingCode())
  })

  it.each([
    ['a short codeNonce', { codeNonce: CODE_NONCE.slice(1) }],
    ['a padded codeNonce', { codeNonce: `${CODE_NONCE}=` }],
    // 43 characters, but the last one has non-zero trailing bits.
    ['a non-canonical codeNonce', { codeNonce: `${CODE_NONCE.slice(0, 42)}B` }],
    ['a credentialId that is not a UUID', { credentialId: 'key-1' }],
    ['a malformed expiresAt', { expiresAt: 'tomorrow' }],
    ['a missing codeNonce', { codeNonce: null }],
    ['a requestId that is not a UUID', { requestId: 'req-1' }],
    ['a missing credentialId', { credentialId: null }],
    ['a missing expiresAt', { expiresAt: null }],
    ['a codeSeal that is not 32 bytes', { codeSeal: 'A'.repeat(42) }],
    ['a non-canonical codeSeal', { codeSeal: `${'A'.repeat(42)}B` }],
    ['a codeSeal that is not a string', { codeSeal: 7 }],
  ])('refuses a pending_approval payload with %s', async (_name, overrides) => {
    const { pending } = await pendingRegistration(pendingPayload(overrides))

    expect(await failureKind(pending.complete())).toBe('contract_violation')
  })

  it('refuses a non-canonical codeNonce as contract_violation with the correlation id', async () => {
    const { pending } = await pendingRegistration(
      pendingPayload({ codeNonce: `${CODE_NONCE.slice(0, 42)}B` }),
    )

    expect(await failureDetail(pending.complete())).toEqual({
      kind: 'contract_violation',
      correlationId: 'req-1',
    })
  })

  it('refuses a non-canonical native thumbprint before sending anything', async () => {
    const realResolve = InMemorySecureKeyStore.prototype.resolveOrCreate
    jest
      .spyOn(InMemorySecureKeyStore.prototype, 'resolveOrCreate')
      .mockImplementation(async function (this: InMemorySecureKeyStore, identity) {
        const key = await realResolve.call(this, identity)
        jest.spyOn(key, 'thumbprint').mockResolvedValue(`${'A'.repeat(42)}B`)
        return key
      })
    const { pending, transport } = await pendingRegistration(pendingPayload())

    expect(await failureKind(pending.complete())).toBe('contract_violation')
    expect(transport.sent).toHaveLength(2)
  })
})

describe('a key that registers again while its request may be waiting', () => {
  // DAA returns a waiting key's earlier request, and the enclave keeps that
  // request's first codeSeal, so the key must send the same secret again.
  const waiting = pendingPayload({ expiresAt: WAITING_UNTIL })

  it('sends the same codeSeal and shows the same code on a second login with the same key', async () => {
    const store = new InMemorySecureKeyStore()

    const first = await sealSent(store, waiting)
    const second = await sealSent(store, waiting)

    expect(second.seal).toBe(first.seal)
    expect(codeOf(second.result)).toBe(codeOf(first.result))
  })

  it('sends the same codeSeal after the Complete response was lost', async () => {
    const store = new InMemorySecureKeyStore()

    const lost = await sealSent(store, null)
    const retried = await sealSent(store, waiting)

    expect(lost.result).toBeNull()
    expect(retried.seal).toBe(lost.seal)
  })

  it.each([
    ['the transport throws (no answer)', null],
    [
      'a relay answers 504',
      {
        status: 504,
        headers: {},
        bodyBytes: new TextEncoder().encode('upstream request timeout'),
      } satisfies DaaHttpResponse,
    ],
  ])(
    'keeps the secret when %s and a retry is then refused, since DAA may still add the first request',
    async (_name, unanswered) => {
      const store = new InMemorySecureKeyStore()

      const first = await sealSent(store, unanswered)
      // The retry reaches DAA while it still processes the first request.
      const refused = await sealSent(store, daaFailure(409, 420112))
      // DAA then adds the first request as waiting with the seal it sent.
      const again = await sealSent(store, waiting)

      expect(refused.seal).toBe(first.seal)
      expect(again.seal).toBe(first.seal)
    },
  )

  it("keeps the secret after expiresAt passes on this device's clock, which may run ahead of DAA's", async () => {
    const store = new InMemorySecureKeyStore()

    // EXPIRES_AT is already in the past here.
    const first = await sealSent(store, pendingPayload({ expiresAt: EXPIRES_AT }))
    const second = await sealSent(store, waiting)

    expect(second.seal).toBe(first.seal)
  })

  it('runs overlapping complete() calls for one key one at a time, so a late refusal cannot drop the secret a waiting request was added with', async () => {
    const store = new InMemorySecureKeyStore()
    let answerFirst: (response: DaaHttpResponse) => void = () => undefined
    const firstResponse = new Promise<DaaHttpResponse>((resolve) => {
      answerFirst = resolve
    })
    const first = await pendingRegistration(firstResponse, store)
    const second = await pendingRegistration(waiting, store)

    const firstCall = first.pending.complete().catch(() => undefined)
    // Start the second Complete only once the first has sent, so the first
    // holds the key's queue: each call reads the AuthKey (async) before it
    // queues, and the second could otherwise queue first.
    while (first.transport.sent.length < 3) {
      await new Promise<void>((resolve) => setImmediate(resolve))
    }
    const secondCall = second.pending.complete()
    // Give the second Complete time to read the AuthKey and reach the queue.
    await new Promise<void>((resolve) => setTimeout(resolve, 50))
    // The second Complete waits for the first one's answer before it sends.
    expect(second.transport.sent).toHaveLength(2)
    // DAA cancels the first request (another device was waiting), then adds
    // the second as waiting with the seal it sent.
    answerFirst(daaFailure(409, 420112))
    await firstCall
    await secondCall
    const again = await sealSent(store, waiting)

    expect(again.seal).toBe(sentBody(second.transport).codeSeal)
  })

  it('lets the next complete() run when a send never settles, and keeps the secret that send may still add', async () => {
    jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask'] })
    try {
      const store = new InMemorySecureKeyStore()
      let answerFirst: (response: DaaHttpResponse) => void = () => undefined
      const firstResponse = new Promise<DaaHttpResponse>((resolve) => {
        answerFirst = resolve
      })
      const first = await pendingRegistration(firstResponse, store)
      const second = await pendingRegistration(daaFailure(409, 420112), store)

      const firstCall = failureDetail(first.pending.complete())
      // As above: the first holds the queue before the second starts.
      while (first.transport.sent.length < 3) {
        await new Promise<void>((resolve) => setImmediate(resolve))
      }
      const secondCall = failureKind(second.pending.complete())
      for (let turn = 0; turn < 20; turn += 1) {
        await new Promise<void>((resolve) => setImmediate(resolve))
      }
      expect(second.transport.sent).toHaveLength(2)

      jest.advanceTimersByTime(120_000)

      expect(await firstCall).toEqual({ kind: 'transport', retryable: false })
      // DAA refuses the second Complete; the first request may still be added
      // as waiting with the seal it sent, so the refusal keeps the secret.
      expect(await secondCall).toBe('device_approval_conflict')
      expect(sentBody(second.transport).codeSeal).toBe(sentBody(first.transport).codeSeal)
      // The first answer comes back late and is ignored.
      answerFirst(daaFailure(409, 420112))
      await new Promise<void>((resolve) => setImmediate(resolve))
      const again = await sealSent(store, waiting)

      expect(again.seal).toBe(sentBody(first.transport).codeSeal)
    } finally {
      jest.useRealTimers()
    }
  })

  it('does not read the AuthKey between an ACTIVE answer and the acknowledgement, so a late call cannot acknowledge', async () => {
    jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask'] })
    try {
      // Any AuthKey read after the Complete is sent stalls past the deadline.
      let sent = false
      let stalled = false
      let releaseReads: () => void = () => undefined
      const readsReleased = new Promise<void>((resolve) => {
        releaseReads = resolve
      })
      let acknowledge: jest.SpyInstance | undefined
      const realResolve = InMemorySecureKeyStore.prototype.resolveOrCreate
      jest
        .spyOn(InMemorySecureKeyStore.prototype, 'resolveOrCreate')
        .mockImplementation(async function (this: InMemorySecureKeyStore, identity) {
          const key = await realResolve.call(this, identity)
          const realThumbprint = key.thumbprint.bind(key)
          jest.spyOn(key, 'thumbprint').mockImplementation(async () => {
            if (sent) {
              stalled = true
              await readsReleased
            }
            return realThumbprint()
          })
          acknowledge = jest.spyOn(key, 'acknowledgeRegistration')
          return key
        })
      let answer: (response: DaaHttpResponse) => void = () => undefined
      const { pending, transport } = await pendingRegistration(
        new Promise<DaaHttpResponse>((resolve) => {
          answer = resolve
        }),
      )

      let settled = false
      const call = pending
        .complete()
        .then(
          (result) => result.status,
          (err: unknown) => (isDaaError(err) ? err.detail.kind : 'unexpected'),
        )
        .finally(() => {
          settled = true
        })
      while (transport.sent.length < 3) {
        await new Promise<void>((resolve) => setImmediate(resolve))
      }
      sent = true
      answer(jsonResponse(200, ACTIVE))
      // Either the call finishes, or it is stuck on a key read after the send.
      while (!settled && !stalled) {
        await new Promise<void>((resolve) => setImmediate(resolve))
      }
      jest.advanceTimersByTime(120_000)
      releaseReads()
      const outcome = await call
      await new Promise<void>((resolve) => setImmediate(resolve))

      expect(outcome).toBe('ACTIVE')
      expect(acknowledge).toHaveBeenCalledTimes(1)
    } finally {
      jest.useRealTimers()
    }
  })

  it('fails a complete() whose AuthKey read stalls, and sends nothing when the read finishes late', async () => {
    jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask'] })
    try {
      let stallReads = false
      let releaseReads: () => void = () => undefined
      const readsReleased = new Promise<void>((resolve) => {
        releaseReads = resolve
      })
      const realResolve = InMemorySecureKeyStore.prototype.resolveOrCreate
      jest
        .spyOn(InMemorySecureKeyStore.prototype, 'resolveOrCreate')
        .mockImplementation(async function (this: InMemorySecureKeyStore, identity) {
          const key = await realResolve.call(this, identity)
          const realPublicKey = key.publicKeySpkiBase64Url.bind(key)
          jest.spyOn(key, 'publicKeySpkiBase64Url').mockImplementation(async () => {
            if (stallReads) await readsReleased
            return realPublicKey()
          })
          return key
        })
      const { pending, transport } = await pendingRegistration(waiting)
      stallReads = true

      const call = failureDetail(pending.complete())
      jest.advanceTimersByTime(120_000)

      expect(await call).toEqual({ kind: 'transport', retryable: false })
      releaseReads()
      for (let turn = 0; turn < 20; turn += 1) {
        await new Promise<void>((resolve) => setImmediate(resolve))
      }
      expect(transport.sent).toHaveLength(2)
    } finally {
      jest.useRealTimers()
    }
  })

  it.each([
    [429, 420109],
    [403, 420111],
    [409, 420112],
    [409, 420113],
  ])(
    'mints a new secret after DAA refuses with %i %i, which leaves no request waiting',
    async (status, code) => {
      const store = new InMemorySecureKeyStore()

      const first = await sealSent(store, waiting)
      await sealSent(store, daaFailure(status, code))
      const third = await sealSent(store, waiting)

      expect(third.seal).not.toBe(first.seal)
    },
  )

  it('keeps separate secrets for separate keys', async () => {
    const first = await sealSent(new InMemorySecureKeyStore(), waiting)
    const second = await sealSent(new InMemorySecureKeyStore(), waiting)

    expect(second.seal).not.toBe(first.seal)
  })
})

describe('pending_activation registration (DAE-5011)', () => {
  // DAO's `KeyCredential` for `DeviceContext.coolingDown` as it sends it:
  // approved from another device, signing in again before the account's
  // cool-down ends.
  const READY_AT = 1795544896000
  const COOLING_DOWN = JSON.stringify({
    type: 'deviceKey',
    credentialStatus: 'pending_activation',
    ownerBindingId: OWNER_BINDING_ID,
    credentialId: AUTH_KEY_ID,
    resolvedAt: 1795541296000,
    readyAt: READY_AT,
  })

  it.each([true, false])(
    'returns PENDING_ACTIVATION with readyAt and no context (addDeviceApproval %s)',
    async (addDeviceApproval) => {
      const { pending } = await pendingRegistration(
        COOLING_DOWN,
        new InMemorySecureKeyStore(),
        addDeviceApproval,
      )

      const result = await pending.complete()

      expect(result).toEqual({
        status: 'PENDING_ACTIVATION',
        authKeyId: AUTH_KEY_ID,
        readyAt: new Date(READY_AT).toISOString(),
      })
      expect(Object.isFrozen(result)).toBe(true)
      expect(result).not.toHaveProperty('context')
    },
  )

  it('acknowledges the key, so restore can find it once the cool-down ends', async () => {
    const store = new InMemorySecureKeyStore()
    const { pending } = await pendingRegistration(COOLING_DOWN, store)

    await pending.complete()

    const registered = await store.resolveExisting({
      appId: 'app-123',
      environment: 'sandbox',
      clientEntityId: CLIENT_ENTITY_ID,
    })
    expect(registered).toMatchObject({ authKeyId: AUTH_KEY_ID, ownerBindingId: OWNER_BINDING_ID })
  })

  it('drops the code secret: no request waits for the key, so the next registration seals a new one', async () => {
    const store = new InMemorySecureKeyStore()
    const first = await sealSent(store, COOLING_DOWN)
    const second = await sealSent(store, COOLING_DOWN)

    expect(first.result?.status).toBe('PENDING_ACTIVATION')
    expect(second.seal).not.toEqual(first.seal)
  })
})
