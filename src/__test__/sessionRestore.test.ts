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

import { requireOptionalNativeModule } from 'expo-modules-core'
import { DEVICE_AUTHORIZATION_HEADER } from '../auth/deviceAuthorization'
import { DEVICE_KEY_POLICY } from '../config'
import { fromBase64Url, toBase64Url } from '../crypto/base64url'
import { toArrayBuffer } from '../crypto/bytes'
import { DaaClient, type SessionRestoreResult } from '../DaaClient'
import { isDaaError, type DaaSdkError } from '../errors'
import { assertAuthKeyMatchesContext } from '../models/DaaUserContext'
import { parseSecureKeyAlias, secureKeyAlias } from '../securekey/alias'
import { NativeSecureKeyStore } from '../securekey/NativeSecureKey'
import { resolveNativeBridge } from '../securekey/resolveNativeBridge'
import type { DaaHttpRequest, DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'

/**
 * `DaaClient.restore`: rebuilding an ACTIVE context after an app restart from
 * the AuthKey this device already registered, on the production path — the
 * Expo `DaaSecureKey` module, stood in for by a WebCrypto fake with the same
 * JS contract.
 */

const APP_ID = 'app-123'
const CLIENT_ENTITY_ID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
const AUTH_KEY_ID = '99999999-8888-4777-8666-555555555555'
const OWNER_BINDING_ID = '11111111-2222-4333-8444-555555555555'
const RESOLVED_AT = '2026-10-30T12:00:00Z'
const CONTEXT_PATH = '/v1/accounts/auth/context'

type Registration = { authKeyId: string; ownerBindingId: string }

/** A WebCrypto stand-in for the Expo `DaaSecureKey` module, keyed like native. */
class FakeDaaSecureKey {
  readonly keys = new Map<string, CryptoKeyPair>()
  readonly records = new Map<string, Registration>()
  readonly calls = { resolveOrCreate: 0, resolveExisting: 0, sign: 0, forget: 0 }
  signFailure: unknown = null

  static slot(appId: string, environment: string): string {
    return `${appId}|${environment}`
  }

  /** Enroll and acknowledge a key, as a completed login would have. */
  async seed(clientEntityId = CLIENT_ENTITY_ID, authKeyId = AUTH_KEY_ID): Promise<void> {
    const native = parseSecureKeyAlias(
      secureKeyAlias({ appId: APP_ID, environment: 'sandbox', clientEntityId }),
    )
    const slot = FakeDaaSecureKey.slot(native.appId, native.environment)
    this.keys.set(
      slot,
      (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
        'sign',
        'verify',
      ])) as CryptoKeyPair,
    )
    this.records.set(slot, {
      authKeyId,
      ownerBindingId: OWNER_BINDING_ID,
    })
  }

  private pair(appId: string, environment: string): CryptoKeyPair {
    const pair = this.keys.get(FakeDaaSecureKey.slot(appId, environment))
    if (pair === undefined) {
      throw Object.assign(new Error('no key'), { code: 'NOT_INITIALIZED' })
    }
    return pair
  }

  private async signWith(appId: string, environment: string, input: string): Promise<string> {
    this.calls.sign += 1
    if (this.signFailure !== null) {
      throw this.signFailure
    }
    const signature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      this.pair(appId, environment).privateKey,
      toArrayBuffer(fromBase64Url(input)),
    )
    return toBase64Url(new Uint8Array(signature))
  }

  module(): Record<string, unknown> {
    return {
      declaredKeyPolicy: () => DEVICE_KEY_POLICY,
      resolveOrCreate: async () => {
        this.calls.resolveOrCreate += 1
        return 'existing'
      },
      publicKeySpkiBase64Url: async (appId: string, environment: string) =>
        toBase64Url(
          new Uint8Array(
            await crypto.subtle.exportKey('spki', this.pair(appId, environment).publicKey),
          ),
        ),
      acknowledgeRegistration: async () => undefined,
      resolveExisting: async (appId: string, environment: string) => {
        this.calls.resolveExisting += 1
        const slot = FakeDaaSecureKey.slot(appId, environment)
        return this.keys.has(slot) ? (this.records.get(slot) ?? null) : null
      },
      forgetLocalKey: async (appId: string, environment: string) => {
        this.calls.forget += 1
        const slot = FakeDaaSecureKey.slot(appId, environment)
        this.keys.delete(slot)
        this.records.delete(slot)
      },
      signDeviceAuthorization: async (appId: string, environment: string, input: string) =>
        this.signWith(appId, environment, input),
      signRegistrationDeviceAuthorization: async () => {
        throw new Error('restore must not reach the registration seam')
      },
    }
  }
}

class ScriptedTransport implements DaaTransport {
  readonly sent: DaaHttpRequest[] = []

  constructor(private readonly responses: DaaHttpResponse[]) {}

  async send(request: DaaHttpRequest): Promise<DaaHttpResponse> {
    this.sent.push(request)
    const response = this.responses.shift()
    if (response === undefined) {
      throw new Error(`unexpected request ${request.method} ${request.path}`)
    }
    return response
  }
}

function json(status: number, text: string, headers: Record<string, string> = {}): DaaHttpResponse {
  return {
    status,
    headers: { 'X-Request-Id': 'req-restore', ...headers },
    bodyBytes: new TextEncoder().encode(text),
  }
}

function deviceContext(authKeyId = AUTH_KEY_ID): DaaHttpResponse {
  return json(
    200,
    `{"data":{"deviceCredentialStatus":"active","ownerBindingId":"${OWNER_BINDING_ID}",` +
      `"authKeyId":"${authKeyId}","resolvedAt":"${RESOLVED_AT}"}}`,
  )
}

// What DAO's DeviceContextManager answers for a revoked or unknown kid, an
// inactive Owner binding, or an enclave signature rejection:
// DeviceAuthorizationMismatchException -> 403, DEVICE_AUTHORIZATION_REQUEST_MISMATCH.
function rejected(headers: Record<string, string> = {}): DaaHttpResponse {
  return json(403, '{"status":{"code":420036}}', headers)
}

// DAO's structural prevalidator rejecting the header: 401, DEVICE_AUTHORIZATION_INVALID.
function malformedAuthorization(): DaaHttpResponse {
  return json(401, '{"status":{"code":420031}}')
}

function decodeSegment(compact: string, index: number): Record<string, unknown> {
  return JSON.parse(
    new TextDecoder().decode(fromBase64Url(compact.split('.')[index] ?? '')),
  ) as Record<string, unknown>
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

function activeContext(result: SessionRestoreResult) {
  if (result.status !== 'ACTIVE') {
    throw new Error(`expected ACTIVE, got ${result.status}`)
  }
  return result.context
}

describe('DaaClient.restore', () => {
  const requireNative = jest.mocked(requireOptionalNativeModule)
  let previous: ReturnType<typeof requireNative.getMockImplementation>
  let native: FakeDaaSecureKey

  beforeEach(() => {
    previous = requireNative.getMockImplementation()
    native = new FakeDaaSecureKey()
    const module = native.module()
    requireNative.mockImplementation((name: string) =>
      name === 'DaaSecureKey' ? module : (previous?.(name) ?? null),
    )
  })

  afterEach(() => {
    requireNative.mockImplementation(previous ?? (() => null))
  })

  function client(transport: DaaTransport): DaaClient {
    return new DaaClient({
      appId: APP_ID,
      environment: 'sandbox',
      transport,
      keyPolicy: DEVICE_KEY_POLICY,
    })
  }

  it('restores with the stored kid, and forUser then signs a transfer with it', async () => {
    await native.seed()
    const transport = new ScriptedTransport([
      deviceContext(),
      json(
        201,
        '{"data":{"id":"tr-1","source":{"type":"account","id":"acct-src"},' +
          '"destination":{"type":"account","id":"acct-dst"},' +
          '"amount":{"amount":"10.25","currency":"USD"},"status":"pending"}}',
      ),
    ])
    const daa = client(transport)

    const context = activeContext(await daa.restore({ clientEntityId: CLIENT_ENTITY_ID }))
    expect(context.clientEntityId).toBe(CLIENT_ENTITY_ID)
    expect(context.deviceContext).toEqual({
      deviceCredentialStatus: 'active',
      ownerBindingId: OWNER_BINDING_ID,
      authKeyId: AUTH_KEY_ID,
      resolvedAt: RESOLVED_AT,
    })

    const contextRequest = transport.sent[0]
    expect(contextRequest?.method).toBe('GET')
    expect(contextRequest?.path).toBe(CONTEXT_PATH)
    expect(contextRequest?.bodyBytes).toBeNull()
    const restoreJws = contextRequest?.headers[DEVICE_AUTHORIZATION_HEADER] ?? ''
    expect(decodeSegment(restoreJws, 0)).toMatchObject({ kid: AUTH_KEY_ID })
    expect(decodeSegment(restoreJws, 1)).toMatchObject({ discriminator: 'get_device_context' })

    const transfer = await daa.forUser(context).transfers.create({
      idempotencyKey: '22222222-2222-4222-a222-222222222222',
      destination: { type: 'account', id: 'acct-dst' },
      amount: { amount: '10.25', currency: 'USD' },
    })
    expect(transfer.id).toBe('tr-1')
    const transferJws = transport.sent[1]?.headers[DEVICE_AUTHORIZATION_HEADER] ?? ''
    expect(decodeSegment(transferJws, 0)).toMatchObject({ kid: AUTH_KEY_ID })
    expect(decodeSegment(transferJws, 1)).toMatchObject({ discriminator: 'transfer' })
    // One prompt for restore, one for the transfer; native never re-resolved.
    expect(native.calls.sign).toBe(2)
    expect(native.calls.resolveOrCreate).toBe(0)
  })

  it('binds the restored context to the local key, so it passes the forUser key check', async () => {
    await native.seed()
    const daa = client(new ScriptedTransport([deviceContext()]))
    const context = activeContext(await daa.restore({ clientEntityId: CLIENT_ENTITY_ID }))
    const authKey = await new NativeSecureKeyStore(resolveNativeBridge()).resolveOrCreate({
      appId: APP_ID,
      environment: 'sandbox',
      clientEntityId: CLIENT_ENTITY_ID,
    })
    await expect(assertAuthKeyMatchesContext(context, authKey)).resolves.toBeUndefined()
  })

  it('returns no_local_key without minting, prompting, or sending anything', async () => {
    const transport = new ScriptedTransport([])
    const result = await client(transport).restore({ clientEntityId: CLIENT_ENTITY_ID })
    expect(result).toEqual({ status: 'no_local_key' })
    expect(native.calls.resolveExisting).toBe(1)
    expect(native.calls.resolveOrCreate).toBe(0)
    expect(native.calls.sign).toBe(0)
    expect(transport.sent).toHaveLength(0)
  })

  it('returns no_local_key for a clientEntityId this device did not enroll', async () => {
    await native.seed()
    const transport = new ScriptedTransport([])
    const result = await client(transport).restore({
      clientEntityId: '00000000-0000-4000-8000-000000000009',
    })
    expect(result.status).toBe('no_local_key')
    expect(native.calls.resolveOrCreate).toBe(0)
    expect(transport.sent).toHaveLength(0)
  })

  it.each<[string, unknown]>([
    ['not a UUID', 'nope'],
    ['missing', undefined],
    // The enrolled id in another case: the alias hashes the exact string, so
    // this must fail loudly rather than report no_local_key.
    ['an uppercase copy of the enrolled id', CLIENT_ENTITY_ID.toUpperCase()],
  ])('rejects a clientEntityId that is %s before touching the key store', async (_l, value) => {
    const daa = client(new ScriptedTransport([]))
    expect(await detailOf(daa.restore({ clientEntityId: value as string }))).toEqual({
      kind: 'contract_violation',
    })
    expect(native.calls.resolveExisting).toBe(0)
  })

  it('fails closed with contract_violation when the service names a different AuthKey', async () => {
    await native.seed()
    const daa = client(
      new ScriptedTransport([deviceContext('77777777-6666-4555-8444-333333333333')]),
    )
    expect(await detailOf(daa.restore({ clientEntityId: CLIENT_ENTITY_ID }))).toEqual({
      kind: 'contract_violation',
    })
  })

  it('fails closed with contract_violation when the service names a different Owner binding', async () => {
    await native.seed()
    const transport = new ScriptedTransport([
      json(
        200,
        '{"data":{"deviceCredentialStatus":"active",' +
          '"ownerBindingId":"55555555-4444-4333-8222-111111111111",' +
          `"authKeyId":"${AUTH_KEY_ID}","resolvedAt":"${RESOLVED_AT}"}}`,
      ),
    ])
    expect(await detailOf(client(transport).restore({ clientEntityId: CLIENT_ENTITY_ID }))).toEqual(
      {
        kind: 'contract_violation',
      },
    )
    // Nothing was adopted or deleted on the mismatch.
    expect(native.records.size).toBe(1)
    expect([...native.records.values()][0]?.ownerBindingId).toBe(OWNER_BINDING_ID)
    expect(native.calls.forget).toBe(0)
  })

  it('shares one in-flight restore between concurrent callers: one prompt, one send', async () => {
    await native.seed()
    const transport = new ScriptedTransport([deviceContext(), deviceContext()])
    const daa = client(transport)
    const [a, b] = await Promise.all([
      daa.restore({ clientEntityId: CLIENT_ENTITY_ID }),
      daa.restore({ clientEntityId: CLIENT_ENTITY_ID }),
    ])
    expect(activeContext(a)).toBe(activeContext(b))
    expect(native.calls.sign).toBe(1)
    expect(transport.sent).toHaveLength(1)

    // Cleared on settle: a later call on the same client restores afresh, with
    // its own prompt and request rather than the settled promise.
    const later = activeContext(await daa.restore({ clientEntityId: CLIENT_ENTITY_ID }))
    expect(later).not.toBe(activeContext(a))
    expect(native.calls.sign).toBe(2)
    expect(transport.sent).toHaveLength(2)
  })

  it('clears the in-flight entry after a failure, so a retry runs again', async () => {
    await native.seed()
    const transport = new ScriptedTransport([rejected(), deviceContext()])
    const daa = client(transport)
    await expect(daa.restore({ clientEntityId: CLIENT_ENTITY_ID })).rejects.toBeDefined()
    await expect(daa.restore({ clientEntityId: CLIENT_ENTITY_ID })).resolves.toMatchObject({
      status: 'ACTIVE',
    })
    expect(transport.sent).toHaveLength(2)
  })

  it.each<[string, () => DaaHttpResponse]>([
    ['a revoked or unknown AuthKey (403, 420036)', () => rejected()],
    ['a malformed device authorization (401, 420031)', malformedAuthorization],
  ])(
    'reports %s as contract_violation and deletes nothing or starts no login',
    async (_label, response) => {
      await native.seed()
      const transport = new ScriptedTransport([response()])
      expect(
        await detailOf(client(transport).restore({ clientEntityId: CLIENT_ENTITY_ID })),
      ).toEqual({
        kind: 'contract_violation',
        correlationId: 'req-restore',
      })
      expect(native.records.size).toBe(1)
      expect(native.keys.size).toBe(1)
      // Only the signed context request went out: nothing on the login path.
      expect(transport.sent.map((r) => r.path)).toEqual([CONTEXT_PATH])
    },
  )

  it('reports a key in its cool-down (409, DEVICE_PENDING) as device_pending, keeping the key', async () => {
    // DAE-5011: an approved device that signed in again before readyAt has its
    // identifiers stored, but DAA's get_device_context refuses it until then.
    await native.seed()
    const transport = new ScriptedTransport([json(409, '{"status":{"code":420118}}')])
    expect(await detailOf(client(transport).restore({ clientEntityId: CLIENT_ENTITY_ID }))).toEqual(
      { kind: 'device_pending', correlationId: 'req-restore' },
    )
    expect(native.records.size).toBe(1)
    expect(native.calls.forget).toBe(0)
    expect(transport.sent.map((r) => r.path)).toEqual([CONTEXT_PATH])
  })

  it('reports a rejection caused by a device clock ahead of the service as clock_skew', async () => {
    await native.seed()
    // DAA's freshness rejection (400, DEVICE_AUTHORIZATION_INVALID), with a
    // response Date five minutes behind the device: the JWS iat is in the
    // service's future, so the device clock is wrong, not the credential.
    const serverDate = new Date(Date.now() - 5 * 60 * 1000).toUTCString()
    const transport = new ScriptedTransport([
      json(400, '{"status":{"code":420031}}', { Date: serverDate }),
    ])
    expect(await detailOf(client(transport).restore({ clientEntityId: CLIENT_ENTITY_ID }))).toEqual(
      { kind: 'clock_skew', correlationId: 'req-restore' },
    )
    expect(native.records.size).toBe(1)
    expect(transport.sent.map((r) => r.path)).toEqual([CONTEXT_PATH])
  })

  it('reports a dismissed prompt as user_cancelled, sending nothing, and the same key restores on retry', async () => {
    await native.seed()
    native.signFailure = Object.assign(new Error('LAErrorUserCancel -2'), {
      code: 'USER_CANCELLED',
    })
    const transport = new ScriptedTransport([deviceContext()])
    const daa = client(transport)
    expect(await detailOf(daa.restore({ clientEntityId: CLIENT_ENTITY_ID }))).toEqual({
      kind: 'user_cancelled',
    })
    expect(transport.sent).toHaveLength(0)
    expect(native.records.size).toBe(1)

    native.signFailure = null
    await expect(daa.restore({ clientEntityId: CLIENT_ENTITY_ID })).resolves.toMatchObject({
      status: 'ACTIVE',
    })
    expect(transport.sent.map((r) => r.path)).toEqual([CONTEXT_PATH])
    expect(native.calls.sign).toBe(2)
  })

  it('reports a failed user authentication as local_user_authentication_required, sending nothing and keeping the key', async () => {
    await native.seed()
    native.signFailure = Object.assign(new Error('LAErrorAuthenticationFailed'), {
      code: 'USER_AUTH_REQUIRED',
    })
    const transport = new ScriptedTransport([])
    expect(await detailOf(client(transport).restore({ clientEntityId: CLIENT_ENTITY_ID }))).toEqual(
      {
        kind: 'local_user_authentication_required',
      },
    )
    expect(transport.sent).toHaveLength(0)
    expect(native.records.size).toBe(1)
    expect(native.calls.forget).toBe(0)
  })

  it('surfaces a native failure while reading the key as an error, never as no_local_key', async () => {
    await native.seed()
    requireNative.mockImplementation((name: string) =>
      name === 'DaaSecureKey'
        ? {
            ...native.module(),
            resolveExisting: async () => {
              throw Object.assign(new Error('KeyMetadataUnavailable'), {
                code: 'CONTRACT_VIOLATION',
              })
            },
          }
        : (previous?.(name) ?? null),
    )
    const transport = new ScriptedTransport([])
    const err = await client(transport)
      .restore({ clientEntityId: CLIENT_ENTITY_ID })
      .catch((e: unknown) => e)
    expect(isDaaError(err) && err.detail).toEqual({ kind: 'contract_violation' })
    expect(isDaaError(err) && err.message).not.toMatch(/KeyMetadata/)
    expect(transport.sent).toHaveLength(0)
    expect(native.calls.resolveOrCreate).toBe(0)
  })

  it('reports a transport throw as transport', async () => {
    await native.seed()
    const daa = client({
      send: async () => {
        throw new Error('offline')
      },
    })
    expect(await detailOf(daa.restore({ clientEntityId: CLIENT_ENTITY_ID }))).toEqual({
      kind: 'transport',
      retryable: true,
    })
  })
})

describe('DaaClient.forgetLocalKey', () => {
  const requireNative = jest.mocked(requireOptionalNativeModule)
  let previous: ReturnType<typeof requireNative.getMockImplementation>
  let native: FakeDaaSecureKey

  beforeEach(() => {
    previous = requireNative.getMockImplementation()
    native = new FakeDaaSecureKey()
    const module = native.module()
    requireNative.mockImplementation((name: string) =>
      name === 'DaaSecureKey' ? module : (previous?.(name) ?? null),
    )
  })

  afterEach(() => {
    requireNative.mockImplementation(previous ?? (() => null))
  })

  it('deletes the local key through the bridge, after which restore finds none', async () => {
    await native.seed()
    const transport = new ScriptedTransport([])
    const daa = new DaaClient({
      appId: APP_ID,
      environment: 'sandbox',
      transport,
      keyPolicy: DEVICE_KEY_POLICY,
    })
    await daa.forgetLocalKey({ clientEntityId: CLIENT_ENTITY_ID })
    expect(native.calls.forget).toBe(1)
    await expect(daa.restore({ clientEntityId: CLIENT_ENTITY_ID })).resolves.toEqual({
      status: 'no_local_key',
    })
    // Local only: nothing was sent to the service.
    expect(transport.sent).toHaveLength(0)
  })

  it('a forget through one client also drops the key handle another client cached', async () => {
    await native.seed()
    const client = (transport: DaaTransport) =>
      new DaaClient({
        appId: APP_ID,
        environment: 'sandbox',
        transport,
        keyPolicy: DEVICE_KEY_POLICY,
      })
    const restoring = client(new ScriptedTransport([deviceContext()]))
    const context = activeContext(await restoring.restore({ clientEntityId: CLIENT_ENTITY_ID }))

    await client(new ScriptedTransport([])).forgetLocalKey({ clientEntityId: CLIENT_ENTITY_ID })

    // The restoring client's next signed write resolves the key through
    // native again instead of reusing its cached handle to the deleted key.
    await expect(
      restoring.forUser(context).transfers.create({
        idempotencyKey: '22222222-2222-4222-a222-222222222222',
        destination: { type: 'account', id: 'acct-dst' },
        amount: { amount: '10.25', currency: 'USD' },
      }),
    ).rejects.toBeDefined()
    expect(native.calls.resolveOrCreate).toBe(1)
  })

  it('rejects a clientEntityId that is not a UUID', async () => {
    const daa = new DaaClient({
      appId: APP_ID,
      environment: 'sandbox',
      transport: new ScriptedTransport([]),
      keyPolicy: DEVICE_KEY_POLICY,
    })
    expect(await detailOf(daa.forgetLocalKey({ clientEntityId: 'x' }))).toEqual({
      kind: 'contract_violation',
    })
    expect(native.calls.forget).toBe(0)
  })
})
