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
import {
  webCryptoRegistrationFlowKeyProvider,
  type RegistrationFlowKeyProvider,
} from '../auth/RegistrationFlowKey'
import { fromBase64Url, toBase64Url } from '../crypto/base64url'
import { DaaError, isDaaError } from '../errors'
import type { DeviceRegistrationResult } from '../models/DaaUserContext'
import { InMemorySecureKeyStore } from '../securekey/InMemorySecureKey'
import type { DaaHttpRequest, DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'

/**
 * DAE-4936: with `addDeviceApproval` on, a new device that would wait for
 * approval asks the user before it creates key B, and a device that already
 * has a key picks up where it left off.
 */

type Responder = (request: DaaHttpRequest) => DaaHttpResponse

class ScriptedTransport implements DaaTransport {
  readonly sent: DaaHttpRequest[] = []

  constructor(private readonly responders: Responder[]) {}

  async send(request: DaaHttpRequest): Promise<DaaHttpResponse> {
    this.sent.push(request)
    const responder = this.responders[this.sent.length - 1]
    if (responder === undefined) {
      throw new Error(`unexpected request ${request.method} ${request.path}`)
    }
    return responder(request)
  }
}

const LOGIN_REQUEST_ID = '3f1a2b4c-5d6e-4f70-8192-a3b4c5d6e7f8'
const CLIENT_ENTITY_ID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
const OWNER_BINDING_ID = '11111111-2222-4333-8444-555555555555'
const AUTH_KEY_ID = '99999999-8888-4777-8666-555555555555'
const REQUEST_ID = 'c91e4b2a-7d3f-4e1a-8b6c-2f9d0e1a3b4c'
const NEXT_REQUEST_ID = 'd02f5c3b-8e4a-4f2b-9c7d-3a0e1f2b4c5d'
const EXPIRES_AT = '2026-08-26T12:00:00Z'
const WAITING_UNTIL = '2099-01-01T00:00:00Z'
const READY_AT = '2099-01-02T00:00:00Z'
const HANDLE = 'h'.repeat(32)
const CODE_NONCE = toBase64Url(new Uint8Array(32).fill(2))

const PREPARED = `{"loginRequestId":"${LOGIN_REQUEST_ID}","oidcNonce":"${'n'.repeat(48)}","oidcState":"${'s'.repeat(48)}","expiresAt":"${EXPIRES_AT}"}`

const REQUIRED = { required: true, hasActiveDevice: true }
const IDENTITY = {
  appId: 'app-123',
  environment: 'sandbox',
  clientEntityId: CLIENT_ENTITY_ID,
} as const

function json(status: number, payload: unknown): DaaHttpResponse {
  return {
    status,
    headers: { 'X-Request-Id': 'req-1' },
    bodyBytes: new TextEncoder().encode(JSON.stringify({ data: payload })),
  }
}

function daaFailure(status: number, code: number): DaaHttpResponse {
  return {
    status,
    headers: { 'X-Request-Id': 'req-1' },
    bodyBytes: new TextEncoder().encode(`{"code":${code},"message":"refused"}`),
  }
}

function session(deviceApproval: unknown): Responder {
  return () =>
    json(200, {
      registrationHandle: HANDLE,
      clientEntityId: CLIENT_ENTITY_ID,
      expiresAt: EXPIRES_AT,
      ...(deviceApproval === undefined ? {} : { deviceApproval }),
    })
}

function bodyOf(request: DaaHttpRequest): Record<string, unknown> {
  if (request.bodyBytes === null) throw new Error('expected a body')
  return JSON.parse(new TextDecoder().decode(request.bodyBytes)) as Record<string, unknown>
}

const active: Responder = () =>
  json(200, {
    type: 'deviceKey',
    credentialStatus: 'active',
    ownerBindingId: OWNER_BINDING_ID,
    credentialId: AUTH_KEY_ID,
    resolvedAt: EXPIRES_AT,
  })

const coolingDown: Responder = () =>
  json(200, {
    type: 'deviceKey',
    credentialStatus: 'pending_activation',
    ownerBindingId: OWNER_BINDING_ID,
    credentialId: AUTH_KEY_ID,
    resolvedAt: EXPIRES_AT,
    readyAt: READY_AT,
  })

/** DAA adds the key as waiting, or returns its waiting request, with the seal it was sent. */
function waiting(requestId = REQUEST_ID): Responder {
  return (request) =>
    json(200, {
      type: 'deviceKey',
      credentialStatus: 'pending_approval',
      ownerBindingId: OWNER_BINDING_ID,
      credentialId: AUTH_KEY_ID,
      resolvedAt: EXPIRES_AT,
      requestId,
      expiresAt: WAITING_UNTIL,
      codeNonce: CODE_NONCE,
      codeSeal: bodyOf(request)['codeSeal'],
    })
}

async function prepare(
  store: InMemorySecureKeyStore,
  deviceApproval: unknown,
  complete: Responder[] = [],
  addDeviceApproval = true,
  registrationFlowKeys: RegistrationFlowKeyProvider = webCryptoRegistrationFlowKeyProvider(),
) {
  const transport = new ScriptedTransport([
    () => json(201, JSON.parse(PREPARED)),
    session(deviceApproval),
    ...complete,
  ])
  const auth = new AuthClient({
    transport,
    registrationFlowKeys,
    secureKeys: store,
    identity: { appId: 'app-123', environment: 'sandbox' },
    addDeviceApproval,
  })
  const prepared = await auth.prepareSocialLogin({ provider: 'GOOGLE' })
  return { prepared, transport }
}

function completeSession(prepared: Awaited<ReturnType<typeof prepare>>['prepared']) {
  return prepared.completeSocialSession({
    idToken: 'ID_TOKEN_MARKER',
    clientEntityId: CLIENT_ENTITY_ID,
  })
}

async function signIn(
  store: InMemorySecureKeyStore,
  deviceApproval: unknown,
  complete: Responder[] = [],
  addDeviceApproval = true,
  registrationFlowKeys?: RegistrationFlowKeyProvider,
) {
  const { prepared, transport } = await prepare(
    store,
    deviceApproval,
    complete,
    addDeviceApproval,
    registrationFlowKeys,
  )
  return { pending: await completeSession(prepared), prepared, transport }
}

/** The WebCrypto flow-key provider, counting how often its keys are released. */
function countingFlowKeys(): { provider: RegistrationFlowKeyProvider; releases: () => number } {
  const real = webCryptoRegistrationFlowKeyProvider()
  let releases = 0
  return {
    provider: {
      async generate() {
        const key = await real.generate()
        return {
          publicKeySpkiBase64Url: () => key.publicKeySpkiBase64Url(),
          signExactBytes: (message: Uint8Array) => key.signExactBytes(message),
          async release() {
            releases += 1
            await key.release()
          },
        }
      },
    },
    releases: () => releases,
  }
}

/** The `auth_key_thumbprint` claim of the sent flow proof: the registered AuthKey's. */
function registeredThumbprint(transport: ScriptedTransport): string {
  const payload = transport.sent[2]?.headers['X-Registration-Flow-Authorization']?.split('.')[1]
  if (payload === undefined) throw new Error('expected a flow proof')
  const claims = JSON.parse(new TextDecoder().decode(fromBase64Url(payload))) as {
    auth_key_thumbprint: string
  }
  return claims.auth_key_thumbprint
}

async function failureKind(operation: Promise<unknown>): Promise<string> {
  try {
    await operation
  } catch (err) {
    if (isDaaError(err)) return err.detail.kind
    throw err
  }
  throw new Error('expected the operation to fail')
}

function requestIdOf(result: DeviceRegistrationResult): string {
  if (result.status !== 'PENDING_APPROVAL') throw new Error('expected PENDING_APPROVAL')
  return result.pendingApproval.requestId
}

afterEach(() => {
  jest.restoreAllMocks()
})

describe('asking before key B', () => {
  it('creates no key and sends nothing until the user confirms', async () => {
    const store = new InMemorySecureKeyStore()
    const created = jest.spyOn(store, 'resolveOrCreate')

    const { pending, transport } = await signIn(store, REQUIRED, [waiting()])

    expect(pending.confirmationRequired).toBe(true)
    expect(pending.deviceApproval).toEqual(REQUIRED)
    expect(created).not.toHaveBeenCalled()

    expect(await failureKind(pending.complete())).toBe('contract_violation')
    expect(await failureKind(pending.complete({ confirmAddDevice: false }))).toBe(
      'contract_violation',
    )
    expect(created).not.toHaveBeenCalled()
    expect(transport.sent).toHaveLength(2)

    // The refusals left the registration unused.
    const result = await pending.complete({ confirmAddDevice: true })

    expect(created).toHaveBeenCalledTimes(1)
    expect(transport.sent).toHaveLength(3)
    expect(bodyOf(transport.sent[2]!)['codeSeal']).toEqual(expect.any(String))
    expect(requestIdOf(result)).toBe(REQUEST_ID)
  })

  it('reports that no device can approve, and leaves the decision to the app', async () => {
    const store = new InMemorySecureKeyStore()
    const { pending } = await signIn(store, { required: true, hasActiveDevice: false })

    expect(pending.confirmationRequired).toBe(true)
    expect(pending.deviceApproval?.hasActiveDevice).toBe(false)
  })

  it('takes an ACTIVE answer after asking, where DAA does not add keys as waiting yet', async () => {
    const store = new InMemorySecureKeyStore()
    const { pending } = await signIn(store, REQUIRED, [active])

    const result = await pending.complete({ confirmAddDevice: true })

    expect(result.status).toBe('ACTIVE')
    expect(await store.resolveExisting(IDENTITY)).not.toBeNull()
  })

  it('refuses a confirmAddDevice that is not a boolean and leaves the registration unused', async () => {
    const store = new InMemorySecureKeyStore()
    const { pending, transport } = await signIn(store, REQUIRED, [waiting()])

    expect(
      await failureKind(pending.complete({ confirmAddDevice: 'yes' as unknown as boolean })),
    ).toBe('contract_violation')
    expect(transport.sent).toHaveLength(2)
    expect((await pending.complete({ confirmAddDevice: true })).status).toBe('PENDING_APPROVAL')
  })
})

describe('no question to ask', () => {
  it.each([
    ['approval is not required', { required: false, hasActiveDevice: false }, true],
    ['DAA does not send deviceApproval', undefined, true],
    ['addDeviceApproval is off', REQUIRED, false],
  ])('resolves the key at sign-in when %s', async (_, deviceApproval, addDeviceApproval) => {
    const store = new InMemorySecureKeyStore()
    const created = jest.spyOn(store, 'resolveOrCreate')

    const { pending } = await signIn(store, deviceApproval, [active], addDeviceApproval)

    expect(pending.confirmationRequired).toBe(false)
    expect(created).toHaveBeenCalledTimes(1)
    expect((await pending.complete()).status).toBe('ACTIVE')
  })
})

describe('key states at sign-in', () => {
  it('active: a registered key signs in without asking', async () => {
    const store = new InMemorySecureKeyStore()
    await (
      await signIn(store, { required: false, hasActiveDevice: false }, [active])
    ).pending.complete()

    const { pending } = await signIn(store, REQUIRED, [active])

    expect(pending.confirmationRequired).toBe(false)
    expect((await pending.complete()).status).toBe('ACTIVE')
  })

  it('approved and in its cool-down: signs in without asking', async () => {
    const store = new InMemorySecureKeyStore()
    const first = await signIn(store, REQUIRED, [coolingDown])
    expect((await first.pending.complete({ confirmAddDevice: true })).status).toBe(
      'PENDING_ACTIVATION',
    )

    const { pending } = await signIn(store, REQUIRED, [coolingDown])

    expect(pending.confirmationRequired).toBe(false)
    expect((await pending.complete()).status).toBe('PENDING_ACTIVATION')
  })

  it('pending: reads as no key, and confirming without asking resumes its waiting request', async () => {
    const store = new InMemorySecureKeyStore()
    const first = await signIn(store, REQUIRED, [waiting()])
    const firstResult = await first.pending.complete({ confirmAddDevice: true })

    const second = await signIn(store, REQUIRED, [waiting()])

    // The waiting key isn't registered on this device yet, so the SDK can't
    // tell it from no key without creating one. The app knows the request is
    // waiting (getDeviceStatus on the authKeyId it saved) and confirms for the
    // user, as the README shows.
    expect(second.pending.confirmationRequired).toBe(true)
    const result = await second.pending.complete({ confirmAddDevice: true })

    expect(registeredThumbprint(second.transport)).toBe(registeredThumbprint(first.transport))
    expect(requestIdOf(result)).toBe(requestIdOf(firstResult))
    if (result.status !== 'PENDING_APPROVAL' || firstResult.status !== 'PENDING_APPROVAL') {
      throw new Error('expected PENDING_APPROVAL')
    }
    expect(result.pendingApproval.getMatchingCode()).toBe(
      firstResult.pendingApproval.getMatchingCode(),
    )
  })

  it('expired or cancelled: asks again, and DAA opens a new request for the same key', async () => {
    const store = new InMemorySecureKeyStore()
    const first = await signIn(store, REQUIRED, [waiting()])
    await first.pending.complete({ confirmAddDevice: true })

    const second = await signIn(store, REQUIRED, [waiting(NEXT_REQUEST_ID)])

    expect(second.pending.confirmationRequired).toBe(true)
    const result = await second.pending.complete({ confirmAddDevice: true })
    expect(registeredThumbprint(second.transport)).toBe(registeredThumbprint(first.transport))
    expect(requestIdOf(result)).toBe(NEXT_REQUEST_ID)
  })

  it('denied: reports device_denied and keeps the key until the app forgets it', async () => {
    const store = new InMemorySecureKeyStore()
    const first = await signIn(store, REQUIRED, [waiting()])
    await first.pending.complete({ confirmAddDevice: true })

    const denied = await signIn(store, REQUIRED, [() => daaFailure(403, 420111)])
    expect(denied.pending.confirmationRequired).toBe(true)
    expect(await failureKind(denied.pending.complete({ confirmAddDevice: true }))).toBe(
      'device_denied',
    )

    // The SDK deleted nothing: the same key asks again until the user confirms
    // starting over and the app calls forgetLocalKey.
    const again = await signIn(store, REQUIRED, [() => daaFailure(403, 420111)])
    await failureKind(again.pending.complete({ confirmAddDevice: true }))
    expect(registeredThumbprint(again.transport)).toBe(registeredThumbprint(first.transport))

    await store.forget(IDENTITY)
    const fresh = await signIn(store, REQUIRED, [waiting(NEXT_REQUEST_ID)])
    expect(fresh.pending.confirmationRequired).toBe(true)
    await fresh.pending.complete({ confirmAddDevice: true })
    expect(registeredThumbprint(fresh.transport)).not.toBe(registeredThumbprint(first.transport))
  })
})

describe('declining and failures around key B', () => {
  it('releases the flow key when the app abandons after the user declines', async () => {
    const store = new InMemorySecureKeyStore()
    const created = jest.spyOn(store, 'resolveOrCreate')
    const flowKeys = countingFlowKeys()

    const { pending, prepared, transport } = await signIn(
      store,
      REQUIRED,
      [],
      true,
      flowKeys.provider,
    )
    expect(pending.confirmationRequired).toBe(true)
    expect(flowKeys.releases()).toBe(0)

    await prepared.abandon()

    expect(flowKeys.releases()).toBe(1)
    expect(created).not.toHaveBeenCalled()
    expect(transport.sent).toHaveLength(2)
  })

  it('fails the sign-in when checking for a registered key fails, and sends nothing more', async () => {
    const store = new InMemorySecureKeyStore()
    const created = jest.spyOn(store, 'resolveOrCreate')
    jest.spyOn(store, 'resolveExisting').mockRejectedValueOnce(new Error('keystore read failed'))
    const flowKeys = countingFlowKeys()
    const { prepared, transport } = await prepare(store, REQUIRED, [], true, flowKeys.provider)

    await expect(completeSession(prepared)).rejects.toThrow('keystore read failed')

    expect(created).not.toHaveBeenCalled()
    expect(transport.sent).toHaveLength(2)
    expect(flowKeys.releases()).toBe(1)
  })

  it('uses up the registration when creating the key fails after the user confirmed', async () => {
    const store = new InMemorySecureKeyStore()
    jest
      .spyOn(store, 'resolveOrCreate')
      .mockRejectedValueOnce(new DaaError({ kind: 'device_lock_not_set' }, 'no passcode'))
    const flowKeys = countingFlowKeys()
    const { pending, transport } = await signIn(
      store,
      REQUIRED,
      [waiting()],
      true,
      flowKeys.provider,
    )

    expect(await failureKind(pending.complete({ confirmAddDevice: true }))).toBe(
      'device_lock_not_set',
    )
    expect(transport.sent).toHaveLength(2)
    expect(flowKeys.releases()).toBe(1)
    expect(await failureKind(pending.complete({ confirmAddDevice: true }))).toBe(
      'contract_violation',
    )
    expect(transport.sent).toHaveLength(2)
  })

  it('retries only the save after registration_not_saved, without asking again', async () => {
    const store = new InMemorySecureKeyStore()
    const realResolve = store.resolveOrCreate.bind(store)
    jest.spyOn(store, 'resolveOrCreate').mockImplementation(async (identity) => {
      const key = await realResolve(identity)
      jest
        .spyOn(key, 'acknowledgeRegistration')
        .mockRejectedValueOnce(new Error('keychain write failed'))
      return key
    })
    const { pending, transport } = await signIn(store, REQUIRED, [active])

    expect(await failureKind(pending.complete({ confirmAddDevice: true }))).toBe(
      'registration_not_saved',
    )
    const result = await pending.complete()

    expect(result.status).toBe('ACTIVE')
    expect(transport.sent).toHaveLength(3)
    expect(await store.resolveExisting(IDENTITY)).not.toBeNull()
  })
})
