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

import type * as AuthClientModule from '../api/AuthClient'
import type * as FlowKeyModule from '../auth/RegistrationFlowKey'
import { DEVICE_KEY_POLICY } from '../config'
import { fromBase64Url, toBase64Url } from '../crypto/base64url'
import { toArrayBuffer } from '../crypto/bytes'
import type { DaaSdkError } from '../errors'
import type { PendingDeviceApproval } from '../models/PendingDeviceApproval'
import type * as ResolveNativeBridgeModule from '../securekey/resolveNativeBridge'
import type { DaaHttpRequest, DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'

/**
 * DAE-5237: the add-a-device code secret is kept with the AuthKey in native
 * storage, so a sign-in after an app restart shows the same code for a request
 * still waiting. A secret that was sent is deleted from that storage first, so
 * it is never sealed again.
 *
 * Each "process" loads the SDK modules afresh (`jest.isolateModules`), so the
 * SDK's process memory is gone, over the same fake native module.
 */

const CLIENT_ENTITY_ID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
const OWNER_BINDING_ID = '11111111-2222-4333-8444-555555555555'
const AUTH_KEY_ID = '99999999-8888-4777-8666-555555555555'
const REQUEST_ID = 'c91e4b2a-7d3f-4e1a-8b6c-2f9d0e1a3b4c'
const EXPIRES_AT = '2026-11-23T12:10:00Z'
const CODE_NONCE = toBase64Url(new Uint8Array(32).fill(2))
const PREPARED = `{"loginRequestId":"3f1a2b4c-5d6e-4f70-8192-a3b4c5d6e7f8","oidcNonce":"${'n'.repeat(48)}","oidcState":"${'s'.repeat(48)}","expiresAt":"${EXPIRES_AT}"}`
const SESSION = `{"registrationHandle":"${'h'.repeat(32)}","clientEntityId":"${CLIENT_ENTITY_ID}","expiresAt":"${EXPIRES_AT}"}`
const ACTIVE = `{"type":"deviceKey","credentialStatus":"active","ownerBindingId":"${OWNER_BINDING_ID}","credentialId":"${AUTH_KEY_ID}","resolvedAt":"${EXPIRES_AT}"}`

function pending(codeSeal: string): string {
  return JSON.stringify({
    type: 'deviceKey',
    credentialStatus: 'pending_approval',
    ownerBindingId: OWNER_BINDING_ID,
    credentialId: AUTH_KEY_ID,
    resolvedAt: EXPIRES_AT,
    requestId: REQUEST_ID,
    expiresAt: EXPIRES_AT,
    codeNonce: CODE_NONCE,
    codeSeal,
  })
}

function json(status: number, payload: string): DaaHttpResponse {
  return {
    status,
    headers: { 'X-Request-Id': 'req-1' },
    bodyBytes: new TextEncoder().encode(`{"data":${payload}}`),
  }
}

const NO_CONTENT: DaaHttpResponse = { status: 204, headers: {}, bodyBytes: null }

/** The Expo `DaaSecureKey` module: one key and one stored code secret per slot. */
class FakeDaaSecureKey {
  readonly keys = new Map<string, CryptoKeyPair>()
  readonly codeSecrets = new Map<string, string>()

  module(): Record<string, unknown> {
    const slot = (appId: string, environment: string) => `${appId}.${environment}`
    const pair = (appId: string, environment: string) => {
      const kp = this.keys.get(slot(appId, environment))
      if (kp === undefined) throw Object.assign(new Error('no key'), { code: 'NOT_INITIALIZED' })
      return kp
    }
    const sign = async (appId: string, environment: string, input: string) =>
      toBase64Url(
        new Uint8Array(
          await crypto.subtle.sign(
            { name: 'ECDSA', hash: 'SHA-256' },
            pair(appId, environment).privateKey,
            toArrayBuffer(fromBase64Url(input)),
          ),
        ),
      )
    return {
      declaredKeyPolicy: () => DEVICE_KEY_POLICY,
      resolveOrCreate: async (appId: string, environment: string) => {
        if (!this.keys.has(slot(appId, environment))) {
          this.keys.set(
            slot(appId, environment),
            (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
              'sign',
              'verify',
            ])) as CryptoKeyPair,
          )
        }
        return 'created'
      },
      publicKeySpkiBase64Url: async (appId: string, environment: string) =>
        toBase64Url(
          new Uint8Array(await crypto.subtle.exportKey('spki', pair(appId, environment).publicKey)),
        ),
      acknowledgeRegistration: async () => undefined,
      resolveExisting: async () => null,
      forgetLocalKey: async () => undefined,
      signDeviceAuthorization: sign,
      signRegistrationDeviceAuthorization: sign,
      codeSecret: async (appId: string, environment: string) => {
        pair(appId, environment)
        const key = slot(appId, environment)
        const stored =
          this.codeSecrets.get(key) ?? toBase64Url(crypto.getRandomValues(new Uint8Array(32)))
        this.codeSecrets.set(key, stored)
        return stored
      },
      deleteCodeSecret: async (appId: string, environment: string, secret: string) => {
        const key = slot(appId, environment)
        if (this.codeSecrets.get(key) === secret) {
          this.codeSecrets.delete(key)
        }
      },
    }
  }
}

/** Answers each request from what it carries, so DAA can echo the seal it kept. */
class RespondingTransport implements DaaTransport {
  readonly sent: DaaHttpRequest[] = []

  constructor(private readonly respond: (request: DaaHttpRequest) => DaaHttpResponse) {}

  async send(request: DaaHttpRequest): Promise<DaaHttpResponse> {
    this.sent.push(request)
    return this.respond(request)
  }
}

function sealOf(request: DaaHttpRequest | undefined): string {
  const body = request?.bodyBytes
  if (body == null) throw new Error('expected a registration body')
  return (JSON.parse(new TextDecoder().decode(body)) as { codeSeal: string }).codeSeal
}

/** The isolated modules have their own `DaaError` class, so read `detail` as is. */
async function failureDetail(operation: () => unknown): Promise<DaaSdkError> {
  try {
    await operation()
  } catch (err) {
    const detail = (err as { detail?: DaaSdkError }).detail
    if (detail !== undefined) return detail
    throw err
  }
  throw new Error('expected the operation to fail')
}

describe('the code secret across an app restart', () => {
  let native: FakeDaaSecureKey

  beforeEach(() => {
    native = new FakeDaaSecureKey()
  })

  /**
   * One app process: fresh SDK modules over the same native module. DAA keeps
   * the first seal for its waiting request (`keptSeal`), or adds the request
   * with the seal this registration sent.
   */
  async function signInAgain(
    answer: (sentSeal: string) => string | DaaHttpResponse,
  ): Promise<{ transport: RespondingTransport; result: unknown; seal: string }> {
    let modules!: {
      auth: typeof AuthClientModule
      flowKeys: typeof FlowKeyModule
      bridge: typeof ResolveNativeBridgeModule
    }
    const module = native.module()
    jest.isolateModules(() => {
      const expo = jest.requireMock<{ requireOptionalNativeModule: jest.Mock }>('expo-modules-core')
      const previous = expo.requireOptionalNativeModule.getMockImplementation()
      expo.requireOptionalNativeModule.mockImplementation((name: string) =>
        name === 'DaaSecureKey' ? module : (previous?.(name) ?? null),
      )
      modules = {
        auth: jest.requireActual('../api/AuthClient'),
        flowKeys: jest.requireActual('../auth/RegistrationFlowKey'),
        bridge: jest.requireActual('../securekey/resolveNativeBridge'),
      }
    })
    const transport = new RespondingTransport((request) => {
      switch (transport.sent.length) {
        case 1:
          return json(201, PREPARED)
        case 2:
          return json(200, SESSION)
        case 3: {
          const answered = answer(sealOf(request))
          return typeof answered === 'string' ? json(200, answered) : answered
        }
        default:
          return NO_CONTENT
      }
    })
    const auth = new modules.auth.AuthClient({
      transport,
      registrationFlowKeys: modules.flowKeys.webCryptoRegistrationFlowKeyProvider(),
      secureKeys: modules.bridge.resolveNativeSecureKeyStore(),
      identity: { appId: 'app-123', environment: 'sandbox' },
      addDeviceApproval: true,
    })
    const prepared = await auth.prepareSocialLogin({ provider: 'GOOGLE' })
    const login = await prepared.completeSocialSession({
      idToken: 'ID_TOKEN_MARKER',
      clientEntityId: CLIENT_ENTITY_ID,
    })
    const result = await login.complete().catch((err: unknown) => err)
    return { transport, result, seal: sealOf(transport.sent[2]) }
  }

  function approvalOf(result: unknown): PendingDeviceApproval {
    const r = result as { status: string; pendingApproval?: PendingDeviceApproval }
    if (r.status !== 'PENDING_APPROVAL' || r.pendingApproval === undefined) {
      throw new Error(`expected PENDING_APPROVAL, got ${r.status}`)
    }
    return r.pendingApproval
  }

  it('shows the same code and can still send it after a restart while the request waits', async () => {
    const first = await signInAgain((seal) => pending(seal))
    const code = approvalOf(first.result).getMatchingCode()

    // Restart. DAA returns the same waiting request with its first seal.
    const second = await signInAgain(() => pending(first.seal))
    expect(second.seal).toBe(first.seal)
    const approval = approvalOf(second.result)
    expect(approval.getMatchingCode()).toBe(code)

    await approval.sendCodeSecret()
    expect(second.transport.sent[3]?.path).toBe(
      `/v1/accounts/auth/devices/${AUTH_KEY_ID}/codeSecret`,
    )
    // Deleted from native before it was sent.
    expect(native.codeSecrets.size).toBe(0)
  })

  it('never seals a sent secret again: after a restart the code for that request is unavailable', async () => {
    const first = await signInAgain((seal) => pending(seal))
    await approvalOf(first.result).sendCodeSecret()
    expect(native.codeSecrets.size).toBe(0)

    // Restart. DAA still returns the request, sealed with the sent secret.
    const second = await signInAgain(() => pending(first.seal))
    expect(second.seal).not.toBe(first.seal)
    const approval = approvalOf(second.result)
    expect(await failureDetail(() => approval.getMatchingCode())).toEqual({
      kind: 'matching_code_unavailable',
    })
    expect(await failureDetail(() => approval.sendCodeSecret())).toEqual({
      kind: 'matching_code_unavailable',
    })
    expect(second.transport.sent).toHaveLength(3)
  })

  it('deletes the stored secret once DAA says no request is waiting', async () => {
    const first = await signInAgain((seal) => pending(seal))
    expect(native.codeSecrets.size).toBe(1)

    // Restart. The request was approved; this sign-in comes back ACTIVE.
    const second = await signInAgain(() => ACTIVE)
    expect(second.seal).toBe(first.seal)
    expect((second.result as { status: string }).status).toBe('ACTIVE')
    expect(native.codeSecrets.size).toBe(0)
  })

  it('deletes the stored secret when DAA refuses the registration with Not me', async () => {
    const first = await signInAgain((seal) => pending(seal))
    expect(native.codeSecrets.size).toBe(1)

    // Restart. The user declined this device; DAA refuses the sign-in.
    const second = await signInAgain(() => ({
      status: 403,
      headers: { 'X-Request-Id': 'req-1' },
      bodyBytes: new TextEncoder().encode('{"code":420111,"message":"denied"}'),
    }))
    expect(second.seal).toBe(first.seal)
    expect((second.result as { detail?: DaaSdkError }).detail).toMatchObject({
      kind: 'device_denied',
    })
    expect(native.codeSecrets.size).toBe(0)
  })
})
