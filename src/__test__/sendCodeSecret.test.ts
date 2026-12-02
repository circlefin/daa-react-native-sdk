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
import { codeSeal } from '../crypto/matchingCode'
import { DaaError, isDaaError, type DaaSdkError } from '../errors'
import type { PendingDeviceApproval } from '../models/PendingDeviceApproval'
import type { PendingDeviceRegistration } from '../models/PendingDeviceRegistration'
import { InMemorySecureKeyStore } from '../securekey/InMemorySecureKey'
import type { OwnerAuthKey, OwnerKeyIdentity, SecureKeyStore } from '../securekey/SecureKey'
import type { DaaHttpRequest, DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'

/**
 * DAE-4991: the new device sends its code secret, only for the request it is
 * sealed into, and never seals a sent secret again.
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

const LOGIN_REQUEST_ID = '3f1a2b4c-5d6e-4f70-8192-a3b4c5d6e7f8'
const CLIENT_ENTITY_ID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
const OWNER_BINDING_ID = '11111111-2222-4333-8444-555555555555'
const AUTH_KEY_ID = '99999999-8888-4777-8666-555555555555'
const REQUEST_ID = 'c91e4b2a-7d3f-4e1a-8b6c-2f9d0e1a3b4c'
const EXPIRES_AT = '2026-11-23T12:10:00Z'
const HANDLE = 'h'.repeat(32)
const IDENTITY = {
  appId: 'app-123',
  environment: 'sandbox',
  clientEntityId: CLIENT_ENTITY_ID,
} as const
const CODE_NONCE = toBase64Url(new Uint8Array(32).fill(2))
const STATUS_PATH = `/v1/accounts/auth/devices/${AUTH_KEY_ID}`

const PREPARED = `{"loginRequestId":"${LOGIN_REQUEST_ID}","oidcNonce":"${'n'.repeat(48)}","oidcState":"${'s'.repeat(48)}","expiresAt":"${EXPIRES_AT}"}`
const SESSION = `{"registrationHandle":"${HANDLE}","clientEntityId":"${CLIENT_ENTITY_ID}","expiresAt":"${EXPIRES_AT}"}`
const PENDING_REGISTRATION = JSON.stringify({
  type: 'deviceKey',
  credentialStatus: 'pending_approval',
  ownerBindingId: OWNER_BINDING_ID,
  credentialId: AUTH_KEY_ID,
  resolvedAt: EXPIRES_AT,
  requestId: REQUEST_ID,
  expiresAt: EXPIRES_AT,
  codeNonce: CODE_NONCE,
})

const ACTIVE_REGISTRATION = JSON.stringify({
  type: 'deviceKey',
  credentialStatus: 'active',
  ownerBindingId: OWNER_BINDING_ID,
  credentialId: AUTH_KEY_ID,
  resolvedAt: EXPIRES_AT,
})

const OTHER_REQUEST_ID = 'd2f5a8b1-3c4e-4f6a-9b7c-8d9e0f1a2b3c'
const OTHER_PENDING_REGISTRATION = PENDING_REGISTRATION.replace(REQUEST_ID, OTHER_REQUEST_ID)

/** `pending_approval` as DAA sends it once it returns the request's stored codeSeal. */
function sealedRegistration(codeSeal: unknown, requestId: string = REQUEST_ID): DaaHttpResponse {
  return json(200, JSON.stringify({ ...JSON.parse(PENDING_REGISTRATION), requestId, codeSeal }))
}

/** A seal no secret this SDK holds opens: the request was sealed before a restart. */
const FOREIGN_SEAL = toBase64Url(new Uint8Array(32).fill(7))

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

const NO_CONTENT: DaaHttpResponse = { status: 204, headers: {}, bodyBytes: null }

async function failureDetail(operation: Promise<unknown>): Promise<DaaSdkError> {
  try {
    await operation
  } catch (err) {
    if (isDaaError(err)) return err.detail
    throw err
  }
  throw new Error('expected the operation to fail')
}

/** Signs in with `store`'s key and returns what `complete()` returns. */
async function signIn(
  store: SecureKeyStore,
  completeResponse: Scripted,
  transport: ScriptedTransport,
): Promise<Awaited<ReturnType<PendingDeviceRegistration['complete']>>> {
  transport.push(json(201, PREPARED), json(200, SESSION), completeResponse)
  const auth = new AuthClient({
    transport,
    registrationFlowKeys: webCryptoRegistrationFlowKeyProvider(),
    secureKeys: store,
    identity: { appId: 'app-123', environment: 'sandbox' },
    addDeviceApproval: true,
  })
  const prepared = await auth.prepareSocialLogin({ provider: 'GOOGLE' })
  const pending = await prepared.completeSocialSession({
    idToken: 'ID_TOKEN_MARKER',
    clientEntityId: CLIENT_ENTITY_ID,
  })
  return await pending.complete()
}

/** Registers `store`'s key and returns the pending approval and the codeSeal sent. */
async function registerPending(
  store: SecureKeyStore,
  completeResponse: Scripted = json(200, PENDING_REGISTRATION),
  transport: ScriptedTransport = new ScriptedTransport([]),
): Promise<{ approval: PendingDeviceApproval; seal: unknown; transport: ScriptedTransport }> {
  const result = await signIn(store, completeResponse, transport)
  if (result.status !== 'PENDING_APPROVAL') throw new Error('expected PENDING_APPROVAL')
  const body = transport.sent[2]?.bodyBytes
  if (body == null) throw new Error('expected a registration body')
  const seal = (JSON.parse(new TextDecoder().decode(body)) as { codeSeal: unknown }).codeSeal
  return { approval: result.pendingApproval, seal, transport }
}

/** The `auth_key_thumbprint` the registration's flow proof carries. */
function flowProofThumbprint(transport: ScriptedTransport): string {
  const payload = transport.sent[2]?.headers['X-Registration-Flow-Authorization']?.split('.')[1]
  if (payload === undefined) throw new Error('expected a flow proof')
  return (
    JSON.parse(new TextDecoder().decode(fromBase64Url(payload))) as { auth_key_thumbprint: string }
  ).auth_key_thumbprint
}

function bodyOf(request: DaaHttpRequest | undefined): Record<string, unknown> {
  if (request?.bodyBytes == null) throw new Error('expected a body')
  return JSON.parse(new TextDecoder().decode(request.bodyBytes)) as Record<string, unknown>
}

afterEach(() => {
  jest.useRealTimers()
  jest.restoreAllMocks()
})

describe('sendCodeSecret', () => {
  it('sends the secret whose seal was registered, for this request, and resolves on 204', async () => {
    const { approval, seal, transport } = await registerPending(new InMemorySecureKeyStore())
    transport.push(NO_CONTENT)

    await approval.sendCodeSecret()

    const request = transport.sent[3]
    expect(request?.method).toBe('POST')
    expect(request?.path).toBe(`${STATUS_PATH}/codeSecret`)
    expect(request?.headers).toEqual({ 'Content-Type': 'application/json' })
    const body = bodyOf(request)
    expect(Object.keys(body)).toEqual(['requestId', 'codeSecret'])
    expect(body.requestId).toBe(REQUEST_ID)
    // DAA accepts it only if it opens the seal this key signed into its registration.
    const thumbprint = fromBase64Url(flowProofThumbprint(transport))
    expect(toBase64Url(codeSeal(thumbprint, fromBase64Url(body.codeSecret as string)))).toBe(seal)
  })

  it('sends the same bytes again after a 500, and a 204 on that retry is success', async () => {
    const { approval, transport } = await registerPending(new InMemorySecureKeyStore())
    transport.push(failure(500, -1), NO_CONTENT)

    expect(await failureDetail(approval.sendCodeSecret())).toMatchObject({
      kind: 'api',
      httpStatus: 500,
      retryable: true,
    })
    await approval.sendCodeSecret()

    expect(transport.sent[4]?.bodyBytes).toEqual(transport.sent[3]?.bodyBytes)
  })

  it('reports DEVICE_APPROVAL_INVALID as a non-retryable api error and a throw as transport', async () => {
    const { approval, transport } = await registerPending(new InMemorySecureKeyStore())
    transport.push(failure(409, 420117), new Error('offline'))

    expect(await failureDetail(approval.sendCodeSecret())).toEqual({
      kind: 'api',
      httpStatus: 409,
      daaStatusCode: 420117,
      retryable: false,
    })
    expect(await failureDetail(approval.sendCodeSecret())).toEqual({
      kind: 'transport',
      retryable: true,
    })
  })

  it("keeps a DaaError the transport throws as it is, so a permanent failure isn't made retryable", async () => {
    const { approval, transport } = await registerPending(new InMemorySecureKeyStore())
    transport.push(new DaaError({ kind: 'transport', retryable: false }, 'refused by policy'))

    expect(await failureDetail(approval.sendCodeSecret())).toEqual({
      kind: 'transport',
      retryable: false,
    })
  })
})

describe('a sent secret is never sealed into another request', () => {
  it('seals a new secret into the next registration once one was sent, with no status read', async () => {
    const store = new InMemorySecureKeyStore()
    const first = await registerPending(store)
    first.transport.push(NO_CONTENT)
    await first.approval.sendCodeSecret()

    const second = await registerPending(store, json(200, OTHER_PENDING_REGISTRATION))

    expect(second.seal).not.toEqual(first.seal)
    // The new request's code comes from the new seal's secret.
    second.transport.push(NO_CONTENT)
    await second.approval.sendCodeSecret()
    const secret = fromBase64Url(bodyOf(second.transport.sent[3]).codeSecret as string)
    expect(
      toBase64Url(codeSeal(fromBase64Url(flowProofThumbprint(second.transport)), secret)),
    ).toBe(second.seal)
  })

  it("shows the sent secret's code when DAA returns the request it was sent for", async () => {
    const store = new InMemorySecureKeyStore()
    const first = await registerPending(store)
    first.transport.push(NO_CONTENT)
    await first.approval.sendCodeSecret()

    // The request was still waiting: DAA returns it, and the enclave kept its first seal.
    const second = await registerPending(store)

    expect(second.seal).not.toEqual(first.seal)
    expect(second.approval.getMatchingCode()).toBe(first.approval.getMatchingCode())
  })

  it('sends nothing until the secret is deleted from the key, so a failed delete leaves it unsent', async () => {
    const store = new InMemorySecureKeyStore()
    const first = await registerPending(store)
    const authKey = await store.resolveOrCreate(IDENTITY)
    jest
      .spyOn(authKey, 'deleteCodeSecret')
      .mockRejectedValueOnce(
        new DaaError({ kind: 'local_user_authentication_required' }, 'device locked'),
      )

    expect(await failureDetail(first.approval.sendCodeSecret())).toEqual({
      kind: 'local_user_authentication_required',
    })
    expect(first.transport.sent).toHaveLength(3)
    // Still unsent: the same key's next registration seals it again.
    const again = await registerPending(store)
    expect(again.seal).toEqual(first.seal)

    // The retry deletes it, and only then sends.
    again.transport.push(NO_CONTENT)
    await again.approval.sendCodeSecret()
    expect(again.transport.sent).toHaveLength(4)

    const second = await registerPending(store, json(200, OTHER_PENDING_REGISTRATION))
    expect(second.seal).not.toEqual(first.seal)
  })

  it.each(['codeSecret', 'deleteCodeSecret'] as const)(
    'fails closed, sending nothing, for a key with only %s',
    async (method) => {
      // With only codeSecret, the send couldn't delete the secret and the
      // next registration would read the sent secret back and seal it again.
      const transport = new ScriptedTransport([])
      const store = new KeysWithoutCodeSecret([method])
      expect(await failureDetail(registerPending(store, undefined, transport))).toEqual({
        kind: 'contract_violation',
      })
      expect(transport.sent).toHaveLength(2)
    },
  )

  it('ignores a code secret read that finishes after the deadline, so a newer request can still send', async () => {
    jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask'] })
    const store = new InMemorySecureKeyStore()
    const authKey = await store.resolveOrCreate(IDENTITY)
    const read = authKey.codeSecret?.bind(authKey)
    if (read === undefined) throw new Error('expected codeSecret')
    let finishRead: () => void = () => undefined
    const slowRead = new Promise<void>((resolve) => (finishRead = resolve))
    let reads = 0
    jest.spyOn(authKey, 'codeSecret').mockImplementation(async () => {
      reads += 1
      if (reads === 1) await slowRead
      return await read()
    })

    const lateTransport = new ScriptedTransport([])
    const timedOut = failureDetail(registerPending(store, undefined, lateTransport))
    while (reads < 1) {
      await new Promise<void>((resolve) => setImmediate(resolve))
    }
    jest.advanceTimersByTime(120_000)
    expect(await timedOut).toEqual({ kind: 'transport', retryable: false })
    jest.useRealTimers()
    expect(lateTransport.sent).toHaveLength(2)

    // The key's queue moved on: a newer sign-in gets a waiting request. Then
    // the first read finishes, and must not replace that request's secret.
    const newer = await registerPending(store)
    finishRead()
    for (let i = 0; i < 5; i += 1) {
      await new Promise<void>((resolve) => setImmediate(resolve))
    }

    newer.transport.push(NO_CONTENT)
    await newer.approval.sendCodeSecret()
    expect(newer.transport.sent).toHaveLength(4)
    expect(lateTransport.sent).toHaveLength(2)
  })

  it.each([
    ['an ACTIVE answer it saved', json(200, ACTIVE_REGISTRATION), 'ACTIVE'],
    ['a Not me refusal', failure(403, 420111), 'device_denied'],
  ])(
    'keeps %s and deletes the secret before the next registration reads it, even when the delete is slow',
    async (_, response, outcome) => {
      jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask'] })
      const store = new InMemorySecureKeyStore()
      const first = await registerPending(store)
      const authKey = await store.resolveOrCreate(IDENTITY)
      const deleteCodeSecret = authKey.deleteCodeSecret?.bind(authKey)
      if (deleteCodeSecret === undefined) throw new Error('expected deleteCodeSecret')
      let finishDelete: () => void = () => undefined
      const slowDelete = new Promise<void>((resolve) => (finishDelete = resolve))
      let deletes = 0
      jest.spyOn(authKey, 'deleteCodeSecret').mockImplementation(async (secret) => {
        deletes += 1
        await slowDelete
        await deleteCodeSecret(secret)
      })

      // DAA says no request is waiting (approved, or Not me), then deleting the
      // secret takes almost its whole 5-second limit.
      const answered = signIn(store, response, new ScriptedTransport([])).then(
        (result) => result.status,
        (err: unknown) => (isDaaError(err) ? err.detail.kind : err),
      )
      while (deletes < 1) {
        await new Promise<void>((resolve) => setImmediate(resolve))
      }
      jest.advanceTimersByTime(4_999)
      const next = registerPending(store)
      for (let i = 0; i < 5; i += 1) {
        await new Promise<void>((resolve) => setImmediate(resolve))
      }
      finishDelete()

      // Not a timeout.
      expect(await answered).toBe(outcome)
      // The next registration read the key's secret only after the delete, so
      // it seals a new one.
      expect((await next).seal).not.toEqual(first.seal)
    },
  )

  it("bounds a delete that hangs after an ACTIVE answer: the key's next registration fails at its deadline, not never", async () => {
    jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask'] })
    const store = new InMemorySecureKeyStore()
    const first = await registerPending(store)
    const authKey = await store.resolveOrCreate(IDENTITY)
    const read = authKey.codeSecret?.bind(authKey)
    const deleteCodeSecret = authKey.deleteCodeSecret?.bind(authKey)
    if (read === undefined || deleteCodeSecret === undefined) throw new Error('expected both')
    // As on device: the native SDKs run a key's storage calls one at a time,
    // so a read waits behind a delete that hung.
    let recover: () => void = () => undefined
    const storage = new Promise<void>((resolve) => (recover = resolve))
    let reads = 0
    const deletes = jest.spyOn(authKey, 'deleteCodeSecret').mockImplementation(async (secret) => {
      await storage
      await deleteCodeSecret(secret)
    })
    jest.spyOn(authKey, 'codeSecret').mockImplementation(async () => {
      reads += 1
      await storage
      return await read()
    })

    const answered = signIn(store, json(200, ACTIVE_REGISTRATION), new ScriptedTransport([]))
    while (deletes.mock.calls.length < 1) {
      await new Promise<void>((resolve) => setImmediate(resolve))
    }
    jest.advanceTimersByTime(5_000)
    // The first call still returns the answer it saved.
    expect((await answered).status).toBe('ACTIVE')

    // The key's queue moved on, but storage is still hung: the next
    // registration's read waits natively, and fails at the Complete deadline.
    const next = failureDetail(
      signIn(store, json(200, PENDING_REGISTRATION), new ScriptedTransport([])),
    )
    while (reads < 1) {
      await new Promise<void>((resolve) => setImmediate(resolve))
    }
    jest.advanceTimersByTime(120_000)
    expect(await next).toEqual({ kind: 'transport', retryable: false })
    jest.useRealTimers()

    // Once storage recovers, the late delete removes the old secret and the
    // key registers again with a new one.
    recover()
    const after = await registerPending(store)
    expect(after.seal).not.toEqual(first.seal)
  })

  it('sends nothing when deleting the secret before the send never finishes, and calling the same approval again sends after the delete', async () => {
    jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask'] })
    const store = new InMemorySecureKeyStore()
    const first = await registerPending(store)
    const authKey = await store.resolveOrCreate(IDENTITY)
    const deleteCodeSecret = authKey.deleteCodeSecret?.bind(authKey)
    if (deleteCodeSecret === undefined) throw new Error('expected deleteCodeSecret')
    let finishSecondDelete: () => void = () => undefined
    const secondDelete = new Promise<void>((resolve) => (finishSecondDelete = resolve))
    const deletes = jest
      .spyOn(authKey, 'deleteCodeSecret')
      .mockImplementationOnce(() => new Promise<void>(() => undefined))
      .mockImplementationOnce(async (secret) => {
        await secondDelete
        await deleteCodeSecret(secret)
      })

    const sending = failureDetail(first.approval.sendCodeSecret())
    while (deletes.mock.calls.length < 1) {
      await new Promise<void>((resolve) => setImmediate(resolve))
    }
    jest.advanceTimersByTime(5_000)
    expect(await sending).toEqual({ kind: 'transport', retryable: true })
    expect(first.transport.sent).toHaveLength(3)

    // As the README says: call sendCodeSecret() again on the same approval.
    first.transport.push(NO_CONTENT)
    const retry = first.approval.sendCodeSecret()
    while (deletes.mock.calls.length < 2) {
      await new Promise<void>((resolve) => setImmediate(resolve))
    }
    // Nothing goes out until that delete succeeds.
    expect(first.transport.sent).toHaveLength(3)
    finishSecondDelete()
    await retry
    expect(first.transport.sent).toHaveLength(4)
    expect(bodyOf(first.transport.sent[3]).requestId).toBe(REQUEST_ID)
  })

  it.each(['finishes', 'fails'] as const)(
    'ignores a timed-out delete that %s later, and calling the same approval again still sends',
    async (late) => {
      jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask'] })
      const unhandled = jest.fn()
      process.on('unhandledRejection', unhandled)
      try {
        const store = new InMemorySecureKeyStore()
        const first = await registerPending(store)
        const authKey = await store.resolveOrCreate(IDENTITY)
        const deleteCodeSecret = authKey.deleteCodeSecret?.bind(authKey)
        if (deleteCodeSecret === undefined) throw new Error('expected deleteCodeSecret')
        let settleLate: () => void = () => undefined
        const deletes = jest.spyOn(authKey, 'deleteCodeSecret').mockImplementationOnce(
          (secret) =>
            new Promise<void>((resolve, reject) => {
              settleLate = () =>
                late === 'fails'
                  ? reject(new Error('storage failed'))
                  : void deleteCodeSecret(secret).then(resolve, reject)
            }),
        )

        const sending = failureDetail(first.approval.sendCodeSecret())
        while (deletes.mock.calls.length < 1) {
          await new Promise<void>((resolve) => setImmediate(resolve))
        }
        jest.advanceTimersByTime(5_000)
        expect(await sending).toEqual({ kind: 'transport', retryable: true })

        // The stuck delete settles after the SDK stopped waiting for it.
        settleLate()
        for (let i = 0; i < 5; i += 1) {
          await new Promise<void>((resolve) => setImmediate(resolve))
        }
        expect(unhandled).not.toHaveBeenCalled()
        expect(first.transport.sent).toHaveLength(3)

        // The retry deletes again (nothing left to match, or the real one) and sends.
        first.transport.push(NO_CONTENT)
        await first.approval.sendCodeSecret()
        expect(first.transport.sent).toHaveLength(4)
      } finally {
        process.off('unhandledRejection', unhandled)
      }
    },
  )

  it('keeps the secret in memory for a key without codeSecret, and still never reseals a sent one', async () => {
    const store = new KeysWithoutCodeSecret()
    const first = await registerPending(store)
    const again = await registerPending(store)
    expect(again.seal).toEqual(first.seal)

    again.transport.push(NO_CONTENT)
    await again.approval.sendCodeSecret()
    const second = await registerPending(store, json(200, OTHER_PENDING_REGISTRATION))
    expect(second.seal).not.toEqual(first.seal)
  })

  it('keeps sealing a secret that was never sent, and sends it only for the latest request', async () => {
    const store = new InMemorySecureKeyStore()
    const first = await registerPending(store)

    const second = await registerPending(store, json(200, OTHER_PENDING_REGISTRATION))

    expect(second.seal).toEqual(first.seal)
    // The first request ended; its secret now opens the second one's seal.
    expect(await failureDetail(first.approval.sendCodeSecret())).toEqual({
      kind: 'contract_violation',
    })
    expect(first.transport.sent).toHaveLength(3)
  })
})

describe('a send waits for a registration of the same key in flight', () => {
  /** Starts a second registration of `store`'s key whose answer waits for `answer`. */
  function registerInFlight(store: InMemorySecureKeyStore) {
    let answer: (response: DaaHttpResponse) => void = () => undefined
    const stalled = new Promise<DaaHttpResponse>((resolve) => (answer = resolve))
    const transport = new ScriptedTransport([])
    const second = registerPending(store, stalled, transport)
    let failed: unknown = null
    second.catch((err: unknown) => (failed = err))
    // Waits until the registration is on the wire; fails at once, with its
    // error, if the registration failed before it got there.
    const sent = async () => {
      while (transport.sent.length < 3) {
        if (failed !== null) throw new Error(`the registration failed first: ${String(failed)}`)
        await new Promise((r) => setTimeout(r, 0))
      }
    }
    return { answer, second, sent, transport }
  }

  it("sends nothing when that registration's answer is a new request sealed with the same secret", async () => {
    const store = new InMemorySecureKeyStore()
    const first = await registerPending(store)
    const inFlight = registerInFlight(store)
    await inFlight.sent()

    // The first request expires while the registration is on its way: DAA
    // seals the same secret into a new request.
    const send = first.approval.sendCodeSecret()
    inFlight.answer(json(200, OTHER_PENDING_REGISTRATION))
    const second = await inFlight.second

    expect(await failureDetail(send)).toEqual({ kind: 'contract_violation' })
    expect(first.transport.sent).toHaveLength(3)
    expect(second.seal).toEqual(first.seal)
    second.transport.push(NO_CONTENT)
    await second.approval.sendCodeSecret()
    expect(bodyOf(second.transport.sent[3]).requestId).toBe(OTHER_REQUEST_ID)
  })

  it('sends nothing when the send comes while that registration is signing, and DAA seals a new request', async () => {
    const store = new InMemorySecureKeyStore()
    const first = await registerPending(store)
    let signed: () => void = () => undefined
    const signing = new Promise<void>((resolve) => (signed = resolve))
    let paused = false
    const resolve = store.resolveOrCreate.bind(store)
    jest.spyOn(store, 'resolveOrCreate').mockImplementation(async (identity) => {
      const key = await resolve(identity)
      const sign = key.signRegistrationDeviceAuthorization.bind(key)
      jest.spyOn(key, 'signRegistrationDeviceAuthorization').mockImplementation(async (message) => {
        paused = true
        await signing
        return await sign(message)
      })
      return key
    })
    const secondTransport = new ScriptedTransport([])
    const second = registerPending(store, json(200, OTHER_PENDING_REGISTRATION), secondTransport)
    while (!paused) await new Promise((r) => setTimeout(r, 0))

    // The approval's send runs while the registration is waiting for the
    // user; the first request expires before the registration reaches DAA.
    const send = first.approval.sendCodeSecret()
    await new Promise((r) => setTimeout(r, 0))
    signed()
    await second

    expect(await failureDetail(send)).toEqual({ kind: 'contract_violation' })
    expect(first.transport.sent).toHaveLength(3)
    expect((await second).seal).toEqual(first.seal)
  })

  it('sends after it when DAA answers with the same request', async () => {
    const store = new InMemorySecureKeyStore()
    const first = await registerPending(store)
    const inFlight = registerInFlight(store)
    await inFlight.sent()

    first.transport.push(NO_CONTENT)
    const send = first.approval.sendCodeSecret()
    await new Promise((r) => setTimeout(r, 0))
    expect(first.transport.sent).toHaveLength(3)
    inFlight.answer(json(200, PENDING_REGISTRATION))
    await inFlight.second
    await send

    expect(bodyOf(first.transport.sent[3]).requestId).toBe(REQUEST_ID)
  })

  it('sends nothing when that registration got no answer', async () => {
    const store = new InMemorySecureKeyStore()
    const first = await registerPending(store)

    await expect(registerPending(store, new Error('offline'))).rejects.toThrow('offline')

    expect(await failureDetail(first.approval.sendCodeSecret())).toEqual({
      kind: 'contract_violation',
    })
    expect(first.transport.sent).toHaveLength(3)
  })
})

describe('a declined key is never deleted by the SDK', () => {
  // The status calls have no access to keys at all; complete() does, so it is
  // the one path that could delete.
  it('leaves the key in place when registration fails with DEVICE_DENIED', async () => {
    const store = new InMemorySecureKeyStore()
    const forget = jest.spyOn(store, 'forget')
    const { transport } = await registerPending(store)

    const refused = new ScriptedTransport([
      json(201, PREPARED),
      json(200, SESSION),
      failure(403, 420111),
    ])
    const auth = new AuthClient({
      transport: refused,
      registrationFlowKeys: webCryptoRegistrationFlowKeyProvider(),
      secureKeys: store,
      identity: { appId: 'app-123', environment: 'sandbox' },
      addDeviceApproval: true,
    })
    const pending = await (
      await auth.prepareSocialLogin({ provider: 'GOOGLE' })
    ).completeSocialSession({ idToken: 'ID_TOKEN_MARKER', clientEntityId: CLIENT_ENTITY_ID })
    expect((await failureDetail(pending.complete())).kind).toBe('device_denied')

    expect(forget).not.toHaveBeenCalled()
    // The same key signed the refused registration: it was not replaced.
    expect(flowProofThumbprint(refused)).toBe(flowProofThumbprint(transport))
  })
})

describe("DAA's stored codeSeal decides whether this device can show the code", () => {
  it('shows the code and sends the secret when the seal is the one this registration sent', async () => {
    const store = new InMemorySecureKeyStore()
    // Learn the seal this key seals, then sign in again: DAA returns the
    // waiting request with that seal.
    const first = await registerPending(store)
    const second = await registerPending(store, sealedRegistration(first.seal))

    expect(second.seal).toBe(first.seal)
    expect(second.approval.getMatchingCode()).toBe(first.approval.getMatchingCode())
    second.transport.push(NO_CONTENT)
    await second.approval.sendCodeSecret()
    expect(bodyOf(second.transport.sent[3]).requestId).toBe(REQUEST_ID)
  })

  it("shows the sent secret's code when DAA returns the request it was sent for, with its seal", async () => {
    const store = new InMemorySecureKeyStore()
    const first = await registerPending(store)
    first.transport.push(NO_CONTENT)
    await first.approval.sendCodeSecret()

    const second = await registerPending(store, sealedRegistration(first.seal))

    expect(second.seal).not.toBe(first.seal)
    expect(second.approval.getMatchingCode()).toBe(first.approval.getMatchingCode())
  })

  it('reports the code unavailable when DAA returns the request a secret was sent for with a seal that secret does not open', async () => {
    const store = new InMemorySecureKeyStore()
    const first = await registerPending(store)
    first.transport.push(NO_CONTENT)
    await first.approval.sendCodeSecret()

    const second = await registerPending(store, sealedRegistration(FOREIGN_SEAL))

    expect(second.approval.requestId).toBe(REQUEST_ID)
    expect(() => second.approval.getMatchingCode()).toThrow(
      expect.objectContaining({ detail: { kind: 'matching_code_unavailable' } }),
    )
    expect(await failureDetail(second.approval.sendCodeSecret())).toEqual({
      kind: 'matching_code_unavailable',
    })
    expect(second.transport.sent).toHaveLength(3)
  })

  it('reports the code unavailable and sends nothing when the seal is not one this device holds', async () => {
    // As after an app restart: DAA returns the waiting request, sealed with a
    // secret the previous process held.
    const { approval, transport } = await registerPending(
      new InMemorySecureKeyStore(),
      sealedRegistration(FOREIGN_SEAL),
    )

    expect(approval.requestId).toBe(REQUEST_ID)
    expect(() => approval.getMatchingCode()).toThrow(
      expect.objectContaining({ detail: { kind: 'matching_code_unavailable' } }),
    )
    expect(await failureDetail(approval.sendCodeSecret())).toEqual({
      kind: 'matching_code_unavailable',
    })
    expect(transport.sent).toHaveLength(3)
  })

  it('never sends the secret for that request, and seals it into the next one once it expired', async () => {
    const store = new InMemorySecureKeyStore()
    const blocked = await registerPending(store, sealedRegistration(FOREIGN_SEAL))

    // The same request again before it expires: still unavailable.
    const again = await registerPending(store, sealedRegistration(FOREIGN_SEAL))
    expect(again.seal).toBe(blocked.seal)
    expect(await failureDetail(again.approval.sendCodeSecret())).toEqual({
      kind: 'matching_code_unavailable',
    })

    // It expired: DAA opens a new request with this registration's seal.
    const fresh = await registerPending(store, sealedRegistration(blocked.seal, OTHER_REQUEST_ID))
    expect(fresh.seal).toBe(blocked.seal)
    fresh.transport.push(NO_CONTENT)
    await fresh.approval.sendCodeSecret()
    expect(bodyOf(fresh.transport.sent[3]).requestId).toBe(OTHER_REQUEST_ID)
    // The unavailable request still can't get the secret.
    expect(await failureDetail(blocked.approval.sendCodeSecret())).toEqual({
      kind: 'matching_code_unavailable',
    })
    expect(blocked.transport.sent).toHaveLength(3)
  })

  it('behaves as before when DAA does not return codeSeal', async () => {
    const { approval, seal, transport } = await registerPending(new InMemorySecureKeyStore())
    transport.push(NO_CONTENT)

    expect(approval.getMatchingCode()).toMatch(/^\d{6}$/)
    await approval.sendCodeSecret()
    const secret = fromBase64Url(bodyOf(transport.sent[3]).codeSecret as string)
    expect(toBase64Url(codeSeal(fromBase64Url(flowProofThumbprint(transport)), secret))).toBe(seal)
  })

  it('reports the code unavailable when a timed-out registration reached DAA late and opened a new request with a sent seal', async () => {
    jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask'] })
    const store = new InMemorySecureKeyStore()
    let answerLate: (response: DaaHttpResponse) => void = () => undefined
    const lateAnswer = new Promise<DaaHttpResponse>((resolve) => (answerLate = resolve))
    const lateTransport = new ScriptedTransport([])
    const timedOut = failureDetail(registerPending(store, lateAnswer, lateTransport))
    while (lateTransport.sent.length < 3) {
      await new Promise<void>((resolve) => setImmediate(resolve))
    }
    jest.advanceTimersByTime(120_000)
    expect(await timedOut).toEqual({ kind: 'transport', retryable: false })
    jest.useRealTimers()
    const lateSeal = bodyOf(lateTransport.sent[2]).codeSeal

    // Signing in again gets request R1, sealed with the same secret; the app
    // sends it.
    const second = await registerPending(store, sealedRegistration(lateSeal))
    expect(second.seal).toBe(lateSeal)
    second.transport.push(NO_CONTENT)
    await second.approval.sendCodeSecret()

    // R1 expires, and the timed-out registration reaches DAA within its
    // signature's lifetime: DAA opens R2 with the seal of the secret already
    // sent. Its answer reaches the first call late and is ignored.
    answerLate(sealedRegistration(lateSeal, OTHER_REQUEST_ID))
    const third = await registerPending(store, sealedRegistration(lateSeal, OTHER_REQUEST_ID))

    expect(third.seal).not.toBe(lateSeal)
    expect(() => third.approval.getMatchingCode()).toThrow(
      expect.objectContaining({ detail: { kind: 'matching_code_unavailable' } }),
    )
    expect(await failureDetail(third.approval.sendCodeSecret())).toEqual({
      kind: 'matching_code_unavailable',
    })
    expect(third.transport.sent).toHaveLength(3)
  })
})

/**
 * A custom store written before `codeSecret` / `deleteCodeSecret` existed, or
 * one with only the listed methods.
 */
class KeysWithoutCodeSecret implements SecureKeyStore {
  readonly #inner = new InMemorySecureKeyStore()
  readonly #keys = new Map<OwnerAuthKey, OwnerAuthKey>()

  constructor(
    private readonly codeSecretMethods: ReadonlyArray<'codeSecret' | 'deleteCodeSecret'> = [],
  ) {}

  async resolveOrCreate(identity: OwnerKeyIdentity): Promise<OwnerAuthKey> {
    const key = await this.#inner.resolveOrCreate(identity)
    let wrapped = this.#keys.get(key)
    if (wrapped === undefined) {
      wrapped = {
        publicKeySpkiBase64Url: () => key.publicKeySpkiBase64Url(),
        thumbprint: () => key.thumbprint(),
        resolution: () => key.resolution(),
        acknowledgeRegistration: (registration) => key.acknowledgeRegistration(registration),
        signExactBytes: (message) => key.signExactBytes(message),
        signRegistrationDeviceAuthorization: (message) =>
          key.signRegistrationDeviceAuthorization(message),
      }
      for (const method of this.codeSecretMethods) {
        Object.assign(wrapped, { [method]: key[method]?.bind(key) })
      }
      this.#keys.set(key, wrapped)
    }
    return wrapped
  }

  resolveExisting(): Promise<null> {
    return Promise.resolve(null)
  }

  forget(identity: OwnerKeyIdentity): Promise<void> {
    return this.#inner.forget(identity)
  }
}
