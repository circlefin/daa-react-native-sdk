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
import { AuthClient } from '../api/AuthClient'
import { webCryptoRegistrationFlowKeyProvider } from '../auth/RegistrationFlowKey'
import { DEVICE_AUTHORIZATION_HEADER } from '../auth/deviceAuthorization'
import {
  KEY_REGISTRATION_PATH,
  REGISTRATION_DEVICE_AUTHORIZATION_HEADER,
  REGISTRATION_FLOW_AUTHORIZATION_HEADER,
} from '../auth/registrationAuthorization'
import { registrationCodeChallengeS256 } from '../auth/registrationCodeVerifier'
import { fromBase64Url, toBase64Url } from '../crypto/base64url'
import { toArrayBuffer } from '../crypto/bytes'
import { p256JwkThumbprint, p256PublicJwkFromSpki } from '../crypto/jwkThumbprint'
import { sha256 } from '../crypto/sha256'
import { DEVICE_KEY_POLICY } from '../config'
import { DaaClient } from '../DaaClient'
import { DaaError, isDaaError } from '../errors'
import { SOCIAL_SESSION_PATH } from '../models/PreparedSocialLogin'
import { InMemorySecureKeyStore } from '../securekey/InMemorySecureKey'
import type { DaaHttpRequest, DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'
import { isUuidV4 } from '../validation/uuid'

/**
 * Social Session, AuthKey selection, Device Registration Complete, and
 * `DaaClient.forUser` — the rest of the login ceremony after Prepare.
 */

class ScriptedTransport implements DaaTransport {
  readonly sent: DaaHttpRequest[] = []

  constructor(private readonly responses: DaaHttpResponse[]) {}

  async send(request: DaaHttpRequest): Promise<DaaHttpResponse> {
    this.sent.push(request)
    const response = this.responses[this.sent.length - 1]
    if (response === undefined) {
      throw new Error(`unexpected request ${request.method} ${request.path}`)
    }
    return response
  }
}

const LOGIN_REQUEST_ID = '3f1a2b4c-5d6e-4f70-8192-a3b4c5d6e7f8'
const CLIENT_ENTITY_ID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
const OWNER_BINDING_ID = '11111111-2222-4333-8444-555555555555'
const AUTH_KEY_ID = '99999999-8888-4777-8666-555555555555'
const NONCE = 'n'.repeat(48)
const STATE = 's'.repeat(48)
const EXPIRES_AT = '2026-08-26T12:00:00Z'
const HANDLE = 'h'.repeat(32)
const ID_TOKEN = 'ID_TOKEN_MARKER'

const PREPARED = `{"loginRequestId":"${LOGIN_REQUEST_ID}","oidcNonce":"${NONCE}","oidcState":"${STATE}","expiresAt":"${EXPIRES_AT}"}`
const SESSION = `{"registrationHandle":"${HANDLE}","clientEntityId":"${CLIENT_ENTITY_ID}","expiresAt":"${EXPIRES_AT}"}`
/** The `KeyCredential` `/v1/accounts/auth/keys` returns for an active device key. */
const ACTIVE = `{"type":"deviceKey","credentialStatus":"active","ownerBindingId":"${OWNER_BINDING_ID}","credentialId":"${AUTH_KEY_ID}","resolvedAt":"${EXPIRES_AT}"}`
// `/v1/accounts/auth/keys` never returns RECOVERY_PENDING.
const RECOVERY = `{"status":"RECOVERY_PENDING","recoveryReference":"${'r'.repeat(16)}","expiresAt":"${EXPIRES_AT}"}`
// A flat `DeviceContext` with no `type`: not a `KeyCredential`.
const ACTIVE_DEVICE_CONTEXT = `{"deviceCredentialStatus":"active","ownerBindingId":"${OWNER_BINDING_ID}","authKeyId":"${AUTH_KEY_ID}","resolvedAt":"${EXPIRES_AT}"}`
// A `credentialStatus` this SDK does not know.
const UNKNOWN_STATUS = `{"type":"deviceKey","credentialStatus":"revoked","ownerBindingId":"${OWNER_BINDING_ID}","credentialId":"${AUTH_KEY_ID}","resolvedAt":"${EXPIRES_AT}"}`

function envelope(payload: string): Uint8Array {
  return new TextEncoder().encode(`{"data":${payload}}`)
}

function jsonResponse(status: number, payload: string): DaaHttpResponse {
  return { status, headers: { 'X-Request-Id': 'req-1' }, bodyBytes: envelope(payload) }
}

function compactJwt(payload: object, header: object = { alg: 'ES256' }): string {
  const encodedHeader = toBase64Url(new TextEncoder().encode(JSON.stringify(header)))
  const body = toBase64Url(new TextEncoder().encode(JSON.stringify(payload)))
  return `${encodedHeader}.${body}.c2ln`
}

function decodeJwsPayload(jws: string): Record<string, unknown> {
  const payload = jws.split('.')[1]
  if (payload === undefined) {
    throw new Error('expected a compact JWS')
  }
  return JSON.parse(new TextDecoder().decode(fromBase64Url(payload))) as Record<string, unknown>
}

function decodeJwsHeader(jws: string): Record<string, unknown> {
  const header = jws.split('.')[0]
  if (header === undefined) {
    throw new Error('expected a compact JWS')
  }
  return JSON.parse(new TextDecoder().decode(fromBase64Url(header))) as Record<string, unknown>
}

function sentJson(request: DaaHttpRequest): Record<string, unknown> {
  if (request.bodyBytes === null) {
    throw new Error('expected a request with a body')
  }
  return JSON.parse(new TextDecoder().decode(request.bodyBytes)) as Record<string, unknown>
}

function ceremonyClient(
  responses: DaaHttpResponse[],
  options: { addDeviceApproval?: boolean } = {},
): {
  client: AuthClient
  transport: ScriptedTransport
  store: InMemorySecureKeyStore
} {
  const transport = new ScriptedTransport(responses)
  const store = new InMemorySecureKeyStore()
  const client = new AuthClient({
    transport,
    registrationFlowKeys: webCryptoRegistrationFlowKeyProvider(),
    secureKeys: store,
    identity: { appId: 'app-123', environment: 'sandbox' },
    ...options,
  })
  return { client, transport, store }
}

describe('Social Session', () => {
  it('posts loginRequestId, idToken, and clientEntityId to the contract path, then selects an AuthKey', async () => {
    const { client, transport, store } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
    ])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })

    expect(transport.sent).toHaveLength(2)
    const session = transport.sent[1]
    if (session === undefined || session.bodyBytes === null) {
      throw new Error('expected a Session request')
    }
    expect(session.method).toBe('POST')
    expect(session.path).toBe(SOCIAL_SESSION_PATH)
    expect(session.query).toBeNull()
    expect(session.headers).toEqual({ 'Content-Type': 'application/json' })
    expect(Object.keys(session.headers)).not.toContain('X-Device-Authorization')

    const body = sentJson(session)
    expect(Object.keys(body).sort()).toEqual([
      'clientEntityId',
      'idToken',
      'idempotencyKey',
      'loginRequestId',
    ])
    expect(body.loginRequestId).toBe(LOGIN_REQUEST_ID)
    expect(body.idToken).toBe(ID_TOKEN)
    expect(body.clientEntityId).toBe(CLIENT_ENTITY_ID)
    expect(new TextDecoder().decode(session.bodyBytes)).toBe(
      JSON.stringify({
        idempotencyKey: body.idempotencyKey,
        loginRequestId: LOGIN_REQUEST_ID,
        idToken: ID_TOKEN,
        clientEntityId: CLIENT_ENTITY_ID,
      }),
    )

    expect(pending.registrationHandle).toBe(HANDLE)
    expect(pending.clientEntityId).toBe(CLIENT_ENTITY_ID)
    expect(pending.expiresAt).toBe(EXPIRES_AT)
    const authKey = await store.resolveOrCreate({
      appId: 'app-123',
      environment: 'sandbox',
      clientEntityId: CLIENT_ENTITY_ID,
    })
    expect(authKey.resolution()).toBe('created')
  })

  // The service declares `clientEntityId` required with no resolve-or-create
  // fallback, so a bad one is a 400 rather than a login. Reject it locally,
  // before the attempt is spent, rather than spending it on a doomed request.
  it.each<[string, unknown]>([
    ['missing', undefined],
    ['null', null],
    ['not a UUID', 'not-a-uuid'],
    ['a UUID with surrounding text', ` ${CLIENT_ENTITY_ID} `],
    ['not a string', 42],
  ])('rejects a clientEntityId that is %s', async (_label, clientEntityId) => {
    const { client, transport } = ceremonyClient([jsonResponse(201, PREPARED)])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })

    const error: unknown = await prepared
      .completeSocialSession({ idToken: ID_TOKEN, clientEntityId } as {
        idToken: string
        clientEntityId: string
      })
      .catch((err: unknown) => err)

    expect(isDaaError(error)).toBe(true)
    if (isDaaError(error)) {
      expect(error.detail.kind).toBe('contract_violation')
    }
    // Prepare and nothing else: the Session request was never sent.
    expect(transport.sent).toHaveLength(1)
  })

  it('fails closed when an Owner grant is missing registrationFlowKeyThumbprint', async () => {
    const grant = compactJwt({ sub: 'GRANT_MARKER', aud: 'circle-digital-asset-accounts' })
    const { client } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(
        200,
        `{"registrationHandle":"${HANDLE}","clientEntityId":"${CLIENT_ENTITY_ID}","expiresAt":"${EXPIRES_AT}","ownerGrant":"${grant}"}`,
      ),
    ])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    try {
      await prepared.completeSocialSession({ idToken: ID_TOKEN, clientEntityId: CLIENT_ENTITY_ID })
    } catch (err) {
      expect(isDaaError(err)).toBe(true)
      if (isDaaError(err)) {
        expect(err.detail.kind).toBe('contract_violation')
      }
      expect((err as Error).message).not.toMatch(/GRANT_MARKER/)
      expect((err as Error).message).not.toMatch(/ID_TOKEN_MARKER/)
      expect(JSON.stringify(err)).not.toMatch(/GRANT_MARKER/)
      return
    }
    throw new Error('expected missing grant thumbprint to fail closed')
  })

  it('accepts an Owner grant only when registrationFlowKeyThumbprint matches the flow key', async () => {
    const transport: DaaTransport & { sent: DaaHttpRequest[] } = {
      sent: [],
      async send(request) {
        transport.sent.push(request)
        if (transport.sent.length === 1) {
          return jsonResponse(201, PREPARED)
        }
        const prepare = transport.sent[0]
        if (prepare === undefined) {
          throw new Error('expected Prepare to be sent first')
        }
        const flowSpki = fromBase64Url(sentJson(prepare).registrationFlowPublicKey as string)
        const grant = compactJwt({
          registrationFlowKeyThumbprint: p256JwkThumbprint(flowSpki),
        })
        return jsonResponse(
          200,
          `{"registrationHandle":"${HANDLE}","clientEntityId":"${CLIENT_ENTITY_ID}","expiresAt":"${EXPIRES_AT}","ownerGrant":"${grant}"}`,
        )
      },
    }
    const client = new AuthClient({
      transport,
      registrationFlowKeys: webCryptoRegistrationFlowKeyProvider(),
      secureKeys: new InMemorySecureKeyStore(),
      identity: { appId: 'app-123', environment: 'sandbox' },
    })
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })
    expect(pending.registrationHandle).toBe(HANDLE)
  })
})

describe('production AuthKey store reuse', () => {
  const requireNative = jest.mocked(requireOptionalNativeModule)

  it('reuses one NativeSecureKeyStore so concurrent Session completions share resolveOrCreate', async () => {
    let resolveCalls = 0
    const previous = requireNative.getMockImplementation()
    requireNative.mockImplementation((name: string) => {
      if (name === 'DaaSecureKey') {
        return {
          declaredKeyPolicy: () => DEVICE_KEY_POLICY,
          resolveOrCreate: async () => {
            resolveCalls += 1
            return 'created'
          },
          publicKeySpkiBase64Url: async () => 'I'.repeat(122),
          acknowledgeRegistration: async () => undefined,
        }
      }
      return previous?.(name) ?? null
    })

    try {
      const transport = new ScriptedTransport([
        jsonResponse(201, PREPARED),
        jsonResponse(201, PREPARED),
        jsonResponse(200, SESSION),
        jsonResponse(200, SESSION),
      ])
      const client = new AuthClient({
        transport,
        registrationFlowKeys: webCryptoRegistrationFlowKeyProvider(),
        identity: { appId: 'app-123', environment: 'sandbox' },
      })
      const first = await client.prepareSocialLogin({ provider: 'GOOGLE' })
      const second = await client.prepareSocialLogin({ provider: 'GOOGLE' })
      await Promise.all([
        first.completeSocialSession({ idToken: ID_TOKEN, clientEntityId: CLIENT_ENTITY_ID }),
        second.completeSocialSession({ idToken: ID_TOKEN, clientEntityId: CLIENT_ENTITY_ID }),
      ])

      expect(resolveCalls).toBe(1)
    } finally {
      requireNative.mockImplementation(previous ?? (() => null))
    }
  })
})

describe('Device Registration Complete', () => {
  it('signs and sends both registration proofs under their two headers: the flow proof with all 14 claims, the device proof with only the 10 request claims', async () => {
    const { client, transport, store } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
      jsonResponse(200, ACTIVE),
    ])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })
    const result = await pending.complete()

    expect(result.status).toBe('ACTIVE')
    if (result.status !== 'ACTIVE') {
      throw new Error('expected ACTIVE')
    }
    expect(result.context.clientEntityId).toBe(CLIENT_ENTITY_ID)
    expect(result.context.deviceContext.authKeyId).toBe(AUTH_KEY_ID)
    expect(result.context.deviceContext.deviceCredentialStatus).toBe('active')

    const complete = transport.sent[2]
    if (complete === undefined || complete.bodyBytes === null) {
      throw new Error('expected a Complete request')
    }
    expect(complete.method).toBe('POST')
    expect(KEY_REGISTRATION_PATH).toBe('/v1/accounts/auth/keys')
    expect(complete.path).toBe('/v1/accounts/auth/keys')
    expect(complete.query).toBeNull()
    expect(Object.keys(complete.headers).sort()).toEqual(
      [
        'Content-Type',
        REGISTRATION_DEVICE_AUTHORIZATION_HEADER,
        REGISTRATION_FLOW_AUTHORIZATION_HEADER,
      ].sort(),
    )
    expect(complete.headers['Content-Type']).toBe('application/json')
    expect(REGISTRATION_DEVICE_AUTHORIZATION_HEADER).toBe('X-Device-Authorization')
    expect(REGISTRATION_FLOW_AUTHORIZATION_HEADER).toBe('X-Registration-Flow-Authorization')

    const body = sentJson(complete)
    // DAA reads this body strictly: any other member is refused.
    expect(Object.keys(body).sort()).toEqual([
      'deviceKeyPublicKey',
      'idempotencyKey',
      'registrationCodeVerifier',
      'registrationHandle',
      'type',
    ])
    expect(body.type).toBe('deviceKey')
    expect(body.deviceKeyPublicKey).toMatch(/^[A-Za-z0-9_-]{122}$/)
    expect(body.registrationHandle).toBe(HANDLE)
    // profile_id (the bound clientEntityId) travels only in the two JWS claim
    // sets, never in the HTTP body itself.
    expect(body).not.toHaveProperty('profileId')
    expect(body).not.toHaveProperty('existingDeviceApprovalJws')
    expect(new TextDecoder().decode(complete.bodyBytes)).toBe(JSON.stringify(body))

    // The verifier redeemed here must be the one minted before Prepare, not a
    // fresh one — that round-trip is the whole point of the challenge/verifier
    // exchange.
    const prepare = transport.sent[0]
    if (prepare === undefined || prepare.bodyBytes === null) {
      throw new Error('expected a Prepare request')
    }
    const prepareChallenge = sentJson(prepare).registrationCodeChallenge as string
    const prepareFlowPublicKey = sentJson(prepare).registrationFlowPublicKey as string
    expect(registrationCodeChallengeS256(body.registrationCodeVerifier as string)).toBe(
      prepareChallenge,
    )

    const deviceJws = complete.headers[REGISTRATION_DEVICE_AUTHORIZATION_HEADER]
    const flowJws = complete.headers[REGISTRATION_FLOW_AUTHORIZATION_HEADER]
    if (deviceJws === undefined || flowJws === undefined) {
      throw new Error('expected both X-Device-Authorization and X-Registration-Flow-Authorization')
    }

    // Both headers embed the signer's own P-256 public JWK, bound to the key
    // that actually holds each role: the proposed AuthKey for the device proof,
    // and the ephemeral flow key minted (and sent to Prepare) for the flow proof.
    const deviceHeader = decodeJwsHeader(deviceJws)
    expect(deviceHeader.alg).toBe('ES256')
    expect(deviceHeader.typ).toBe('daa-device-authorization+jws')
    expect(deviceHeader.kid).toBeUndefined()
    expect(deviceHeader.jwk).toEqual(
      p256PublicJwkFromSpki(fromBase64Url(body.deviceKeyPublicKey as string)),
    )

    const flowHeader = decodeJwsHeader(flowJws)
    expect(flowHeader.alg).toBe('ES256')
    expect(flowHeader.typ).toBe('daa-registration-flow-authorization+jws')
    expect(flowHeader.kid).toBeUndefined()
    expect(flowHeader.jwk).toEqual(p256PublicJwkFromSpki(fromBase64Url(prepareFlowPublicKey)))

    // Every claim DAA checks on Complete, with the right names and values. The flow proof carries all 14.
    const digest = toBase64Url(sha256(complete.bodyBytes))
    const devicePayload = decodeJwsPayload(deviceJws)
    const flowPayload = decodeJwsPayload(flowJws)
    expect(flowPayload.discriminator).toBe('register_device_key')
    expect(flowPayload.schema_version).toBe(3)
    expect(flowPayload.body_sha256).toBe(digest)
    expect(flowPayload.idempotency_key).toBe(body.idempotencyKey)
    expect(flowPayload.canonical_path).toBe('/v1/accounts/auth/keys')
    expect(flowPayload.method).toBe('POST')
    expect(flowPayload.aud).toBe('circle-digital-asset-accounts')
    expect(flowPayload.registration_handle_sha256).toBe(
      toBase64Url(sha256(new TextEncoder().encode(HANDLE))),
    )
    expect(flowPayload.profile_id).toBe(CLIENT_ENTITY_ID)
    expect(flowPayload.auth_key_thumbprint).toBe(
      p256JwkThumbprint(fromBase64Url(body.deviceKeyPublicKey as string)),
    )
    expect(flowPayload.code_verifier_sha256).toBe(
      registrationCodeChallengeS256(body.registrationCodeVerifier as string),
    )
    expect(flowPayload.code_verifier_sha256).toBe(prepareChallenge)
    expect(isUuidV4(flowPayload.jti as string)).toBe(true)
    expect(typeof flowPayload.iat).toBe('number')
    expect(flowPayload.exp).toBe((flowPayload.iat as number) + 300)
    expect(Object.keys(flowPayload).sort()).toEqual([
      'aud',
      'auth_key_thumbprint',
      'body_sha256',
      'canonical_path',
      'code_verifier_sha256',
      'discriminator',
      'exp',
      'iat',
      'idempotency_key',
      'jti',
      'method',
      'profile_id',
      'registration_handle_sha256',
      'schema_version',
    ])

    // The device proof carries only the 10 request claims — DAA
    // decodes it strictly and rejects any binding claim — with the same
    // values as the flow proof, bar jti.
    const flowJti = flowPayload.jti
    const flowRequestClaims = Object.fromEntries(
      Object.entries(flowPayload).filter(([name]) => name in devicePayload && name !== 'jti'),
    )
    const { jti: deviceJti, ...deviceRequestClaims } = devicePayload
    expect(deviceRequestClaims).toEqual(flowRequestClaims)
    expect(Object.keys(devicePayload).sort()).toEqual([
      'aud',
      'body_sha256',
      'canonical_path',
      'discriminator',
      'exp',
      'iat',
      'idempotency_key',
      'jti',
      'method',
      'schema_version',
    ])
    expect(isUuidV4(deviceJti as string)).toBe(true)
    expect(isUuidV4(flowJti as string)).toBe(true)
    expect(flowJti).not.toBe(deviceJti)

    const authKey = await store.resolveOrCreate({
      appId: 'app-123',
      environment: 'sandbox',
      clientEntityId: CLIENT_ENTITY_ID,
    })
    expect(authKey.resolution()).toBe('existing')
    // The acknowledgement recorded the server-assigned identifiers, which is
    // what a later session restore reads back.
    await expect(
      store.resolveExisting({
        appId: 'app-123',
        environment: 'sandbox',
        clientEntityId: CLIENT_ENTITY_ID,
      }),
    ).resolves.toMatchObject({ authKeyId: AUTH_KEY_ID, ownerBindingId: OWNER_BINDING_ID })
  })

  it('re-acknowledges a re-registered key with the new identifiers (upsert)', async () => {
    const NEW_AUTH_KEY_ID = '77777777-6666-4555-8444-333333333333'
    const NEW_OWNER_BINDING_ID = '66666666-5555-4444-8333-222222222222'
    const REREGISTERED = `{"type":"deviceKey","credentialStatus":"active","ownerBindingId":"${NEW_OWNER_BINDING_ID}","credentialId":"${NEW_AUTH_KEY_ID}","resolvedAt":"${EXPIRES_AT}"}`
    const { client, store } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
      jsonResponse(200, ACTIVE),
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
      jsonResponse(200, REREGISTERED),
    ])
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
      const pending = await prepared.completeSocialSession({
        idToken: ID_TOKEN,
        clientEntityId: CLIENT_ENTITY_ID,
      })
      await pending.complete()
    }
    // The same local key (same Owner alias) was registered twice; the stored
    // identifiers are the second registration's, never the stale first ones.
    await expect(
      store.resolveExisting({
        appId: 'app-123',
        environment: 'sandbox',
        clientEntityId: CLIENT_ENTITY_ID,
      }),
    ).resolves.toMatchObject({ authKeyId: NEW_AUTH_KEY_ID, ownerBindingId: NEW_OWNER_BINDING_ID })
  })

  it('does not put JWS, verifier, or idToken into Complete errors', async () => {
    const { client, transport } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
      { status: 400, headers: { 'X-Request-Id': 'req-1' }, bodyBytes: null },
    ])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })
    try {
      await pending.complete()
    } catch (err) {
      const complete = transport.sent[2]
      const deviceJws = complete?.headers[REGISTRATION_DEVICE_AUTHORIZATION_HEADER]
      const flowJws = complete?.headers[REGISTRATION_FLOW_AUTHORIZATION_HEADER]
      const message = (err as Error).message
      expect(message).not.toMatch(/ID_TOKEN_MARKER/)
      if (deviceJws !== undefined) {
        expect(message).not.toContain(deviceJws)
      }
      if (flowJws !== undefined) {
        expect(message).not.toContain(flowJws)
      }
      expect(JSON.stringify(err)).not.toMatch(/ID_TOKEN_MARKER/)
      return
    }
    throw new Error('expected Complete to fail')
  })

  it('fails closed on RECOVERY_PENDING, which /keys never returns, without acknowledging the AuthKey', async () => {
    const { client, store } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
      jsonResponse(200, RECOVERY),
    ])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })
    await expect(pending.complete()).rejects.toMatchObject({
      detail: { kind: 'contract_violation' },
    })
    const authKey = await store.resolveOrCreate({
      appId: 'app-123',
      environment: 'sandbox',
      clientEntityId: CLIENT_ENTITY_ID,
    })
    expect(authKey.resolution()).toBe('created')
  })

  it('fails closed rather than acknowledging the AuthKey for a DeviceContext that is not a KeyCredential', async () => {
    const { client, store } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
      jsonResponse(200, ACTIVE_DEVICE_CONTEXT),
    ])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })

    await expect(pending.complete()).rejects.toMatchObject({
      detail: { kind: 'contract_violation' },
    })

    const authKey = await store.resolveOrCreate({
      appId: 'app-123',
      environment: 'sandbox',
      clientEntityId: CLIENT_ENTITY_ID,
    })
    expect(authKey.resolution()).toBe('created')
  })

  it('fails closed rather than acknowledging the AuthKey for a credentialStatus it does not know', async () => {
    const { client, store } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
      jsonResponse(200, UNKNOWN_STATUS),
    ])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })

    await expect(pending.complete()).rejects.toMatchObject({
      detail: { kind: 'contract_violation' },
    })

    const authKey = await store.resolveOrCreate({
      appId: 'app-123',
      environment: 'sandbox',
      clientEntityId: CLIENT_ENTITY_ID,
    })
    expect(authKey.resolution()).toBe('created')
  })

  // The partner app's Sentinel signals ride in the body both proofs sign, so
  // DAA can read them from bytes the AuthKey and the flow key both covered.
  it('puts riskSignals in the signed body, after the five fields, in a fixed member order', async () => {
    const { client, transport } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
      jsonResponse(200, ACTIVE),
    ])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })
    // Written in a different order than the body sends it.
    const result = await pending.complete({
      riskSignals: { deviceId: 'device-1', sessionId: 'session-1', ipAddress: '198.51.100.7' },
    })
    expect(result.status).toBe('ACTIVE')

    const complete = transport.sent[2]
    if (complete === undefined || complete.bodyBytes === null) {
      throw new Error('expected a Complete request')
    }
    const body = sentJson(complete)
    expect(new TextDecoder().decode(complete.bodyBytes)).toBe(
      '{' +
        '"type":"deviceKey",' +
        `"idempotencyKey":"${body.idempotencyKey as string}",` +
        `"registrationHandle":"${HANDLE}",` +
        `"registrationCodeVerifier":"${body.registrationCodeVerifier as string}",` +
        `"deviceKeyPublicKey":"${body.deviceKeyPublicKey as string}",` +
        '"riskSignals":{"ipAddress":"198.51.100.7","sessionId":"session-1","deviceId":"device-1"}' +
        '}',
    )

    const digest = toBase64Url(sha256(complete.bodyBytes))
    const deviceJws = complete.headers[REGISTRATION_DEVICE_AUTHORIZATION_HEADER]
    const flowJws = complete.headers[REGISTRATION_FLOW_AUTHORIZATION_HEADER]
    if (deviceJws === undefined || flowJws === undefined) {
      throw new Error('expected both registration proofs')
    }
    expect(decodeJwsPayload(deviceJws).body_sha256).toBe(digest)
    expect(decodeJwsPayload(flowJws).body_sha256).toBe(digest)
  })

  it("sends what Sentinel's collect() returns ({ sessionId, deviceId }) as given", async () => {
    const { client, transport } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
      jsonResponse(200, ACTIVE),
    ])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })
    const collected: Readonly<{ sessionId: string; deviceId: string }> = {
      sessionId: 'session-1',
      deviceId: 'device-1',
    }
    await pending.complete({ riskSignals: collected })

    const complete = transport.sent[2]
    if (complete === undefined) {
      throw new Error('expected a Complete request')
    }
    expect(sentJson(complete).riskSignals).toEqual(collected)
  })

  it('sends the five-field body when the input has no riskSignals', async () => {
    const { client, transport } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
      jsonResponse(200, ACTIVE),
    ])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })
    await pending.complete({})

    const complete = transport.sent[2]
    if (complete === undefined) {
      throw new Error('expected a Complete request')
    }
    expect(Object.keys(sentJson(complete)).sort()).toEqual([
      'deviceKeyPublicKey',
      'idempotencyKey',
      'registrationCodeVerifier',
      'registrationHandle',
      'type',
    ])
  })

  it('with addDeviceApproval, signs codeSeal into the body after deviceKeyPublicKey and before riskSignals', async () => {
    const { client, transport } = ceremonyClient(
      [jsonResponse(201, PREPARED), jsonResponse(200, SESSION), jsonResponse(200, ACTIVE)],
      { addDeviceApproval: true },
    )
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })
    await pending.complete({ riskSignals: { deviceId: 'device-1' } })

    const complete = transport.sent[2]
    if (complete === undefined || complete.bodyBytes === null) {
      throw new Error('expected a Complete request')
    }
    const body = sentJson(complete)
    expect(body.codeSeal).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(new TextDecoder().decode(complete.bodyBytes)).toBe(
      '{' +
        '"type":"deviceKey",' +
        `"idempotencyKey":"${body.idempotencyKey as string}",` +
        `"registrationHandle":"${HANDLE}",` +
        `"registrationCodeVerifier":"${body.registrationCodeVerifier as string}",` +
        `"deviceKeyPublicKey":"${body.deviceKeyPublicKey as string}",` +
        `"codeSeal":"${body.codeSeal as string}",` +
        '"riskSignals":{"deviceId":"device-1"}' +
        '}',
    )
  })

  it('sends an empty riskSignals object as given, inside the signed body', async () => {
    const { client, transport } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
      jsonResponse(200, ACTIVE),
    ])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })
    await pending.complete({ riskSignals: {} })

    const complete = transport.sent[2]
    if (complete === undefined || complete.bodyBytes === null) {
      throw new Error('expected a Complete request')
    }
    expect(new TextDecoder().decode(complete.bodyBytes)).toMatch(/,"riskSignals":\{\}\}$/)
  })

  // The enclave refuses a riskSignals member it does not name, or one that is
  // not a string. Refusing it here keeps the registration unused, so the
  // caller can still finish it, for example without the signals.
  it('refuses malformed riskSignals without sending or using up the registration', async () => {
    const invalid: readonly unknown[] = [
      'not an object',
      { riskSignal: { sessionId: 'session-1' } },
      { riskSignals: null },
      { riskSignals: [] },
      { riskSignals: 'session-1' },
      { riskSignals: { ip: '198.51.100.7' } },
      { riskSignals: { SessionId: 'session-1' } },
      { riskSignals: { sessionId: '' } },
      { riskSignals: { deviceId: 7 } },
      { riskSignals: { ipAddress: null } },
    ]

    for (const input of invalid) {
      const { client, transport } = ceremonyClient([
        jsonResponse(201, PREPARED),
        jsonResponse(200, SESSION),
        jsonResponse(200, ACTIVE),
      ])
      const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
      const pending = await prepared.completeSocialSession({
        idToken: ID_TOKEN,
        clientEntityId: CLIENT_ENTITY_ID,
      })

      const err: unknown = await pending.complete(input as never).catch((e: unknown) => e)
      expect(isDaaError(err)).toBe(true)
      if (isDaaError(err)) {
        expect(err.detail.kind).toBe('contract_violation')
      }
      expect(transport.sent).toHaveLength(2)

      const result = await pending.complete()
      expect(result.status).toBe('ACTIVE')
      expect(transport.sent).toHaveLength(3)
    }
  })

  // DAE-4998: DAA answered (ACTIVE, or PENDING_ACTIVATION after DAE-5011) but
  // the local save failed. The handle is spent, so a retry must save the
  // identifiers without sending Complete again.
  describe('when saving the registration fails after ACTIVE or PENDING_ACTIVATION', () => {
    const IDENTITY = {
      appId: 'app-123',
      environment: 'sandbox',
      clientEntityId: CLIENT_ENTITY_ID,
    } as const

    const NATIVE_IO_ERROR = new Error('native: errSecIO writing kSecAttrAccount')
    const NEW_AUTH_KEY_ID = '77777777-6666-4555-8444-333333333333'
    const NEW_OWNER_BINDING_ID = '66666666-5555-4444-8333-222222222222'
    const READY_AT = 1795544896000
    const coolingDown = (authKeyId: string, ownerBindingId: string) =>
      JSON.stringify({
        type: 'deviceKey',
        credentialStatus: 'pending_activation',
        ownerBindingId,
        credentialId: authKeyId,
        resolvedAt: 1795541296000,
        readyAt: READY_AT,
      })

    async function pendingWithFailingSave(
      failures: readonly unknown[],
      laterResponses: readonly DaaHttpResponse[] = [],
      firstAnswer: string = ACTIVE,
    ) {
      const { client, transport, store } = ceremonyClient([
        jsonResponse(201, PREPARED),
        jsonResponse(200, SESSION),
        jsonResponse(200, firstAnswer),
        ...laterResponses,
      ])
      const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
      const pending = await prepared.completeSocialSession({
        idToken: ID_TOKEN,
        clientEntityId: CLIENT_ENTITY_ID,
      })
      const authKey = await store.resolveOrCreate(IDENTITY)
      const save = jest.spyOn(authKey, 'acknowledgeRegistration')
      for (const failure of failures) {
        save.mockRejectedValueOnce(failure)
      }
      const signInAgain = async () => {
        const again = await client.prepareSocialLogin({ provider: 'GOOGLE' })
        return again.completeSocialSession({ idToken: ID_TOKEN, clientEntityId: CLIENT_ENTITY_ID })
      }
      return { pending, transport, store, save, signInAgain }
    }

    // Runs the event loop until `started()`, so a test advances the deadline
    // only once the step it means to interrupt is running. Signing before the
    // save is asynchronous, so a fixed number of turns isn't enough on CI.
    async function turnsUntil(started: () => boolean) {
      for (let turn = 0; turn < 10_000 && !started(); turn += 1) {
        await new Promise<void>((resolve) => setImmediate(resolve))
      }
      expect(started()).toBe(true)
      // Let what `started()` saw finish its promise jobs.
      await new Promise<void>((resolve) => setImmediate(resolve))
    }

    it('throws registration_not_saved without the native error text', async () => {
      const { pending, transport, store } = await pendingWithFailingSave([NATIVE_IO_ERROR])

      const err: unknown = await pending.complete().catch((e: unknown) => e)

      expect(isDaaError(err)).toBe(true)
      if (isDaaError(err)) {
        expect(err.detail).toEqual({ kind: 'registration_not_saved' })
        expect(err.message).not.toMatch(/errSecIO|kSecAttrAccount/)
        // Positive control: the native text is on the error, only off the message.
        expect(err.cause).toBe(NATIVE_IO_ERROR)
      }
      expect(transport.sent).toHaveLength(3)
      await expect(store.resolveExisting(IDENTITY)).resolves.toBeNull()
    })

    it('saves on the next complete() without sending Complete again', async () => {
      const { pending, transport, store, save } = await pendingWithFailingSave([
        NATIVE_IO_ERROR,
        NATIVE_IO_ERROR,
      ])

      await expect(pending.complete()).rejects.toMatchObject({
        detail: { kind: 'registration_not_saved' },
      })
      // A retry that fails again stays retryable.
      await expect(pending.complete()).rejects.toMatchObject({
        detail: { kind: 'registration_not_saved' },
      })
      const result = await pending.complete({ riskSignals: { sessionId: 'ignored' } })

      expect(result.status).toBe('ACTIVE')
      if (result.status === 'ACTIVE') {
        expect(result.context.deviceContext).toMatchObject({
          authKeyId: AUTH_KEY_ID,
          ownerBindingId: OWNER_BINDING_ID,
        })
      }
      expect(transport.sent).toHaveLength(3)
      expect(save).toHaveBeenCalledTimes(3)
      expect(save).toHaveBeenLastCalledWith({
        authKeyId: AUTH_KEY_ID,
        ownerBindingId: OWNER_BINDING_ID,
      })
      await expect(store.resolveExisting(IDENTITY)).resolves.toMatchObject({
        authKeyId: AUTH_KEY_ID,
        ownerBindingId: OWNER_BINDING_ID,
      })

      // Once saved, the registration is used up as before.
      await expect(pending.complete()).rejects.toThrow(/already been consumed/)
      expect(transport.sent).toHaveLength(3)
    })

    it('refuses an older retry once a newer registration of the key answered ACTIVE', async () => {
      const REREGISTERED = `{"type":"deviceKey","credentialStatus":"active","ownerBindingId":"${NEW_OWNER_BINDING_ID}","credentialId":"${NEW_AUTH_KEY_ID}","resolvedAt":"${EXPIRES_AT}"}`
      const { pending, transport, store, save, signInAgain } = await pendingWithFailingSave(
        [NATIVE_IO_ERROR],
        [jsonResponse(201, PREPARED), jsonResponse(200, SESSION), jsonResponse(200, REREGISTERED)],
      )
      await expect(pending.complete()).rejects.toMatchObject({
        detail: { kind: 'registration_not_saved' },
      })

      const newer = await (await signInAgain()).complete()
      expect(newer.status).toBe('ACTIVE')

      await expect(pending.complete()).rejects.toMatchObject({
        detail: { kind: 'contract_violation' },
        message: expect.stringMatching(/newer registration/),
      })
      // The older identifiers were never written over the newer ones.
      expect(save).toHaveBeenCalledTimes(2)
      await expect(store.resolveExisting(IDENTITY)).resolves.toMatchObject({
        authKeyId: NEW_AUTH_KEY_ID,
        ownerBindingId: NEW_OWNER_BINDING_ID,
      })
      expect(transport.sent).toHaveLength(6)
    })

    it('gives up a retried save that never settles after two minutes, and lets the key queue move on', async () => {
      jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask'] })
      try {
        const { pending, transport, store, save, signInAgain } = await pendingWithFailingSave(
          [NATIVE_IO_ERROR],
          [jsonResponse(201, PREPARED), jsonResponse(200, SESSION), jsonResponse(200, ACTIVE)],
        )
        await expect(pending.complete()).rejects.toMatchObject({
          detail: { kind: 'registration_not_saved' },
        })
        save.mockImplementationOnce(() => new Promise<void>(() => undefined))
        const authKey = await store.resolveOrCreate(IDENTITY)
        const read = authKey.thumbprint.bind(authKey)
        // Counted once a read has finished, not when it starts: the next
        // sign-in's read has its own deadline, which must not still be armed
        // when the clock jumps.
        let keyReadsDone = 0
        jest.spyOn(authKey, 'thumbprint').mockImplementation(async () => {
          const value = await read()
          keyReadsDone += 1
          return value
        })

        const retry = pending.complete().catch((e: unknown) => e)
        const next = await signInAgain()
        const nextCall = next.complete()
        // The retry's save is stuck, and the next sign-in read its key (that
        // read has its own deadline) and waits in the key's queue.
        await turnsUntil(() => save.mock.calls.length === 2 && keyReadsDone === 2)
        // The next Complete for the key waits behind the stuck save.
        expect(transport.sent).toHaveLength(5)

        jest.advanceTimersByTime(120_000)

        expect(await retry).toMatchObject({ detail: { kind: 'transport', retryable: false } })
        await expect(nextCall).resolves.toMatchObject({ status: 'ACTIVE' })
        expect(transport.sent).toHaveLength(6)
      } finally {
        jest.useRealTimers()
      }
    })

    it('keeps a first save that never settles for the next complete()', async () => {
      jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask'] })
      try {
        const { pending, transport, store, save } = await pendingWithFailingSave([])
        save.mockImplementationOnce(() => new Promise<void>(() => undefined))

        const first = pending.complete().catch((e: unknown) => e)
        await turnsUntil(() => save.mock.calls.length === 1)
        jest.advanceTimersByTime(120_000)
        expect(await first).toMatchObject({ detail: { kind: 'transport', retryable: false } })

        // Not a dead end: the next complete() saves without sending again.
        await expect(pending.complete()).resolves.toMatchObject({ status: 'ACTIVE' })
        expect(transport.sent).toHaveLength(3)
        expect(save).toHaveBeenCalledTimes(2)
        await expect(store.resolveExisting(IDENTITY)).resolves.toMatchObject({
          authKeyId: AUTH_KEY_ID,
          ownerBindingId: OWNER_BINDING_ID,
        })
      } finally {
        jest.useRealTimers()
      }
    })

    // A first save that hangs until the test settles it, after the deadline.
    async function firstSaveSettlingLate() {
      const setup = await pendingWithFailingSave([])
      let settle: (outcome: Error | null) => void = () => undefined
      setup.save.mockImplementationOnce(
        async (registration) =>
          await new Promise<void>((resolve, reject) => {
            settle = (outcome) => {
              if (outcome !== null) {
                reject(outcome)
                return
              }
              void setup.store
                .resolveOrCreate(IDENTITY)
                .then(async (key) => await key.acknowledgeRegistration(registration))
                .then(resolve)
            }
          }),
      )
      const first = setup.pending.complete().catch((e: unknown) => e)
      await turnsUntil(() => setup.save.mock.calls.length === 1)
      jest.advanceTimersByTime(120_000)
      expect(await first).toMatchObject({ detail: { kind: 'transport', retryable: false } })
      const settleLate = async (outcome: Error | null) => {
        settle(outcome)
        // The late save's settling runs on promise jobs only.
        await turnsUntil(() => setup.save.mock.calls.length === (outcome === null ? 2 : 1))
        await new Promise<void>((resolve) => setImmediate(resolve))
      }
      return { ...setup, settleLate }
    }

    it('drops the kept save once a save that ran past the deadline finishes', async () => {
      jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask'] })
      try {
        const { pending, store, settleLate } = await firstSaveSettlingLate()

        await settleLate(null)

        await expect(store.resolveExisting(IDENTITY)).resolves.toMatchObject({
          authKeyId: AUTH_KEY_ID,
        })
        // Saved, so the registration is used up, not "replaced".
        await expect(pending.complete()).rejects.toThrow(/already been consumed/)
      } finally {
        jest.useRealTimers()
      }
    })

    it('keeps nothing to retry when a save that ran past the deadline finds the key gone', async () => {
      jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask'] })
      try {
        const { pending, save, settleLate } = await firstSaveSettlingLate()

        await settleLate(new DaaError({ kind: 'key_invalidated' }, 'DAA: the device key is gone'))

        await expect(pending.complete()).rejects.toThrow(/already been consumed/)
        expect(save).toHaveBeenCalledTimes(1)
      } finally {
        jest.useRealTimers()
      }
    })

    it('retries a failed PENDING_ACTIVATION save and returns the same result', async () => {
      const { pending, transport, store, save } = await pendingWithFailingSave(
        [NATIVE_IO_ERROR],
        [],
        coolingDown(AUTH_KEY_ID, OWNER_BINDING_ID),
      )

      await expect(pending.complete()).rejects.toMatchObject({
        detail: { kind: 'registration_not_saved' },
      })
      const result = await pending.complete()

      expect(result).toEqual({
        status: 'PENDING_ACTIVATION',
        authKeyId: AUTH_KEY_ID,
        readyAt: new Date(READY_AT).toISOString(),
      })
      expect(transport.sent).toHaveLength(3)
      expect(save).toHaveBeenCalledTimes(2)
      await expect(store.resolveExisting(IDENTITY)).resolves.toMatchObject({
        authKeyId: AUTH_KEY_ID,
        ownerBindingId: OWNER_BINDING_ID,
      })
    })

    it('refuses an older ACTIVE retry once a newer registration of the key answered PENDING_ACTIVATION', async () => {
      const { pending, store, save, signInAgain } = await pendingWithFailingSave(
        [NATIVE_IO_ERROR],
        [
          jsonResponse(201, PREPARED),
          jsonResponse(200, SESSION),
          jsonResponse(200, coolingDown(NEW_AUTH_KEY_ID, NEW_OWNER_BINDING_ID)),
        ],
      )
      await expect(pending.complete()).rejects.toMatchObject({
        detail: { kind: 'registration_not_saved' },
      })

      const newer = await (await signInAgain()).complete()
      expect(newer.status).toBe('PENDING_ACTIVATION')

      await expect(pending.complete()).rejects.toMatchObject({
        detail: { kind: 'contract_violation' },
        message: expect.stringMatching(/newer registration/),
      })
      expect(save).toHaveBeenCalledTimes(2)
      await expect(store.resolveExisting(IDENTITY)).resolves.toMatchObject({
        authKeyId: NEW_AUTH_KEY_ID,
        ownerBindingId: NEW_OWNER_BINDING_ID,
      })
    })

    it('saves nothing when the key read before a retried save finishes after the deadline', async () => {
      jest.useFakeTimers({ doNotFake: ['setImmediate', 'nextTick', 'queueMicrotask'] })
      try {
        const REREGISTERED = `{"type":"deviceKey","credentialStatus":"active","ownerBindingId":"${NEW_OWNER_BINDING_ID}","credentialId":"${NEW_AUTH_KEY_ID}","resolvedAt":"${EXPIRES_AT}"}`
        const { pending, store, save, signInAgain } = await pendingWithFailingSave(
          [NATIVE_IO_ERROR],
          [
            jsonResponse(201, PREPARED),
            jsonResponse(200, SESSION),
            jsonResponse(200, REREGISTERED),
          ],
        )
        await expect(pending.complete()).rejects.toMatchObject({
          detail: { kind: 'registration_not_saved' },
        })
        const authKey = await store.resolveOrCreate(IDENTITY)
        const thumbprint = await authKey.thumbprint()
        const read = authKey.thumbprint.bind(authKey)
        let finishRead: (value: string) => void = () => undefined
        let readStarted = false
        let nextReadDone = false
        jest
          .spyOn(authKey, 'thumbprint')
          .mockImplementationOnce(
            async () =>
              await new Promise<string>((resolve) => {
                readStarted = true
                finishRead = resolve
              }),
          )
          // Finished, not just started: its deadline must not still be armed
          // when the clock jumps.
          .mockImplementationOnce(async () => {
            const value = await read()
            nextReadDone = true
            return value
          })

        const retry = pending.complete().catch((e: unknown) => e)
        const next = await signInAgain()
        const nextCall = next.complete()
        // The retry's key read is stuck, and the next sign-in read its key
        // (that read has its own deadline) and waits in the key's queue.
        await turnsUntil(() => readStarted && nextReadDone)
        jest.advanceTimersByTime(120_000)
        expect(await retry).toMatchObject({ detail: { kind: 'transport', retryable: false } })
        await expect(nextCall).resolves.toMatchObject({ status: 'ACTIVE' })

        // The old read comes back after the newer registration saved.
        finishRead(thumbprint)
        await turnsUntil(() => true)

        expect(save).toHaveBeenCalledTimes(2)
        await expect(store.resolveExisting(IDENTITY)).resolves.toMatchObject({
          authKeyId: NEW_AUTH_KEY_ID,
          ownerBindingId: NEW_OWNER_BINDING_ID,
        })
        // The save stays retryable, and the retry is refused by the newer one.
        await expect(pending.complete()).rejects.toMatchObject({
          detail: { kind: 'contract_violation' },
          message: expect.stringMatching(/newer registration/),
        })
      } finally {
        jest.useRealTimers()
      }
    })

    it.each(['key_invalidated', 'device_not_initialized'] as const)(
      'passes %s through and keeps nothing to retry: the key is gone',
      async (kind) => {
        const keyGone = new DaaError({ kind }, 'DAA: the device key is gone')
        const { pending, transport, save } = await pendingWithFailingSave([keyGone])

        await expect(pending.complete()).rejects.toBe(keyGone)
        await expect(pending.complete()).rejects.toThrow(/already been consumed/)
        expect(save).toHaveBeenCalledTimes(1)
        expect(transport.sent).toHaveLength(3)
      },
    )

    it("refuses a retry once the device's key was replaced (forgetLocalKey, then a new sign-in)", async () => {
      const { pending, store, save } = await pendingWithFailingSave([NATIVE_IO_ERROR])
      await expect(pending.complete()).rejects.toMatchObject({
        detail: { kind: 'registration_not_saved' },
      })
      // The native slot now holds another key: its thumbprint is what the
      // handle reads back, and the native save would write to it.
      const authKey = await store.resolveOrCreate(IDENTITY)
      jest.spyOn(authKey, 'thumbprint').mockResolvedValue('B'.repeat(43))

      await expect(pending.complete()).rejects.toMatchObject({
        detail: { kind: 'contract_violation' },
        message: expect.stringMatching(/replaced since this registration/),
      })
      expect(save).toHaveBeenCalledTimes(1)
      await expect(pending.complete()).rejects.toThrow(/already been consumed/)
    })

    it('keeps the save to retry when reading the key before the retry fails', async () => {
      const { pending, store, save } = await pendingWithFailingSave([NATIVE_IO_ERROR])
      await expect(pending.complete()).rejects.toMatchObject({
        detail: { kind: 'registration_not_saved' },
      })
      const authKey = await store.resolveOrCreate(IDENTITY)
      jest.spyOn(authKey, 'thumbprint').mockRejectedValueOnce(NATIVE_IO_ERROR)

      await expect(pending.complete()).rejects.toMatchObject({
        detail: { kind: 'registration_not_saved' },
      })
      await expect(pending.complete()).resolves.toMatchObject({ status: 'ACTIVE' })
      expect(save).toHaveBeenCalledTimes(2)
    })

    it('wraps a kind the user can fix (device_lock_not_set) and keeps the save to retry', async () => {
      const noLock = new DaaError({ kind: 'device_lock_not_set' }, 'DAA: no screen lock')
      const { pending, transport } = await pendingWithFailingSave([noLock])

      const err: unknown = await pending.complete().catch((e: unknown) => e)
      expect(err).toMatchObject({ detail: { kind: 'registration_not_saved' } })
      expect((err as DaaError).cause).toBe(noLock)
      await expect(pending.complete()).resolves.toMatchObject({ status: 'ACTIVE' })
      expect(transport.sent).toHaveLength(3)
    })

    it('runs one retry at a time: a second call while a retry runs is refused as consumed', async () => {
      const { pending, transport, save } = await pendingWithFailingSave([NATIVE_IO_ERROR])
      await expect(pending.complete()).rejects.toMatchObject({
        detail: { kind: 'registration_not_saved' },
      })

      const [first, second] = await Promise.allSettled([pending.complete(), pending.complete()])

      expect(first).toMatchObject({ status: 'fulfilled', value: { status: 'ACTIVE' } })
      expect(second).toMatchObject({
        status: 'rejected',
        reason: { detail: { kind: 'contract_violation' } },
      })
      expect((second as PromiseRejectedResult).reason.message).toMatch(/already been consumed/)
      expect(save).toHaveBeenCalledTimes(2)
      expect(transport.sent).toHaveLength(3)
    })
  })

  // Complete spends a single-use registration handle, so the same pending
  // registration is never sent twice, even after a successful first call.
  it('is one-shot: a second complete() is rejected without another request', async () => {
    const { client, transport } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
      jsonResponse(200, ACTIVE),
    ])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })
    const result = await pending.complete()
    expect(result.status).toBe('ACTIVE')
    expect(transport.sent).toHaveLength(3)

    const retry: unknown = await pending.complete().catch((err: unknown) => err)
    expect(isDaaError(retry)).toBe(true)
    if (isDaaError(retry)) {
      expect(retry.detail.kind).toBe('contract_violation')
    }
    expect((retry as Error).message).toMatch(/already been consumed/)
    expect(transport.sent).toHaveLength(3)
  })
})

describe('DaaClient.forUser', () => {
  it('opens the operations surface only for an ACTIVE context', async () => {
    const { client } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
      jsonResponse(200, ACTIVE),
    ])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })
    const result = await pending.complete()
    if (result.status !== 'ACTIVE') {
      throw new Error('expected ACTIVE')
    }

    const transport: DaaTransport = {
      async send() {
        return { status: 200, headers: {}, bodyBytes: null }
      },
    }
    const daa = new DaaClient({
      appId: 'app-123',
      environment: 'sandbox',
      transport,
      keyPolicy: DEVICE_KEY_POLICY,
    })
    const user = daa.forUser(result.context)
    expect(user.accounts).toBeDefined()
    expect(() => daa.forUser({} as never)).toThrow(/ACTIVE DaaUserContext/)
  })

  it('carries publicApiOrigin into the surface as the pagination trust anchor', async () => {
    const { client } = ceremonyClient([
      jsonResponse(201, PREPARED),
      jsonResponse(200, SESSION),
      jsonResponse(200, ACTIVE),
    ])
    const prepared = await client.prepareSocialLogin({ provider: 'GOOGLE' })
    const pending = await prepared.completeSocialSession({
      idToken: ID_TOKEN,
      clientEntityId: CLIENT_ENTITY_ID,
    })
    const result = await pending.complete()
    if (result.status !== 'ACTIVE') {
      throw new Error('expected ACTIVE')
    }

    const publicApiOrigin = 'https://api-test.circle.com'
    const page = new TextEncoder().encode('{"data":[]}')
    const transport = new ScriptedTransport([
      {
        status: 200,
        headers: { Link: `<${publicApiOrigin}/v1/accounts?pageAfter=x>; rel="next"` },
        bodyBytes: page,
      },
      { status: 200, headers: {}, bodyBytes: page },
    ])
    const daa = new DaaClient({
      appId: 'app-123',
      environment: 'sandbox',
      transport,
      keyPolicy: DEVICE_KEY_POLICY,
      publicApiOrigin,
    })
    const first = await daa.forUser(result.context).accounts.list()
    await first.next()
    expect(transport.sent[1]?.query).toBe('pageAfter=x')
  })

  /**
   * End to end on the production path: hand an ACTIVE context to `forUser`,
   * and perform an authorized write signed by the real native AuthKey store.
   * It is written against the native `DaaSecureKey` module rather than an
   * injected store because what it pins is the wiring — if `forUser` validated
   * the context and then built the operations surface without it, every write
   * would have no credential to sign with and none of the read tests could
   * notice.
   *
   * The native `DaaSecureKey` mock is used by both registration completion and
   * the later DaaClient, so the context's local thumbprint binding is the same
   * one the signed operation resolves. The registration-flow key remains
   * WebCrypto here because the test does not exercise the native flow-key
   * provider.
   */
  it('signs a create with the context authKeyId and the AuthKey that login resolved', async () => {
    const requireNative = jest.mocked(requireOptionalNativeModule)
    const previous = requireNative.getMockImplementation()
    const keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
      'sign',
      'verify',
    ])
    let resolveCalls = 0
    const acknowledged: Array<[string, string]> = []
    const signWithKey = async (signingInputBase64Url: string): Promise<string> =>
      toBase64Url(
        new Uint8Array(
          await crypto.subtle.sign(
            { name: 'ECDSA', hash: 'SHA-256' },
            keyPair.privateKey,
            toArrayBuffer(fromBase64Url(signingInputBase64Url)),
          ),
        ),
      )
    requireNative.mockImplementation((name: string) => {
      if (name === 'DaaSecureKey') {
        return {
          declaredKeyPolicy: () => DEVICE_KEY_POLICY,
          resolveOrCreate: async () => {
            resolveCalls += 1
            return 'existing'
          },
          publicKeySpkiBase64Url: async () =>
            toBase64Url(new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey))),
          acknowledgeRegistration: async (
            _appId: string,
            _environment: string,
            authKeyId: string,
            ownerBindingId: string,
          ) => {
            acknowledged.push([authKeyId, ownerBindingId])
          },
          signDeviceAuthorization: async (
            _appId: string,
            _environment: string,
            signingInputBase64Url: string,
          ) => signWithKey(signingInputBase64Url),
          signRegistrationDeviceAuthorization: async (
            _appId: string,
            _environment: string,
            signingInputBase64Url: string,
          ) => signWithKey(signingInputBase64Url),
        }
      }
      return previous?.(name) ?? null
    })

    try {
      const authTransport = new ScriptedTransport([
        jsonResponse(201, PREPARED),
        jsonResponse(200, SESSION),
        jsonResponse(200, ACTIVE),
      ])
      const authClient = new AuthClient({
        transport: authTransport,
        registrationFlowKeys: webCryptoRegistrationFlowKeyProvider(),
        identity: { appId: 'app-123', environment: 'sandbox' },
      })
      const prepared = await authClient.prepareSocialLogin({ provider: 'GOOGLE' })
      const pending = await prepared.completeSocialSession({
        idToken: ID_TOKEN,
        clientEntityId: CLIENT_ENTITY_ID,
      })
      const result = await pending.complete()
      if (result.status !== 'ACTIVE') {
        throw new Error('expected ACTIVE')
      }

      const transport = new ScriptedTransport([
        jsonResponse(
          201,
          '{"accountId":"acct-1","balances":[],"entityId":"e","purpose":"custody",' +
            '"status":"pending","type":"first_party","custodyType":"self"}',
        ),
      ])
      const daa = new DaaClient({
        appId: 'app-123',
        environment: 'sandbox',
        transport,
        keyPolicy: DEVICE_KEY_POLICY,
      })

      const account = await daa.forUser(result.context).accounts.create({
        idempotencyKey: '22222222-2222-4222-a222-222222222222',
        clientEntityId: CLIENT_ENTITY_ID,
        custodyType: 'self',
        type: 'third_party',
        purpose: 'custody',
        description: 'Primary',
        blockchain: 'ARC',
      })

      expect(account.accountId).toBe('acct-1')
      const create = transport.sent[0]
      if (create === undefined) {
        throw new Error('expected a create request')
      }
      expect(create.method).toBe('POST')
      expect(create.path).toBe('/v1/accounts')
      const compact = create.headers[DEVICE_AUTHORIZATION_HEADER]
      if (compact === undefined) {
        throw new Error('expected a device authorization on the create')
      }
      const header: unknown = JSON.parse(
        new TextDecoder().decode(fromBase64Url(compact.split('.')[0] ?? '')),
      )
      const claims: unknown = JSON.parse(
        new TextDecoder().decode(fromBase64Url(compact.split('.')[1] ?? '')),
      )
      // The `kid` is the service-assigned id from the ACTIVE DeviceContext, not
      // a fresh one the SDK made up — that is the value being carried through.
      expect(header).toMatchObject({ kid: AUTH_KEY_ID })
      expect(claims).toMatchObject({
        canonical_path: '/v1/accounts',
        discriminator: 'create_account',
      })
      // AuthClient and DaaClient each have a JS resolver, but both resolve the
      // same native key identity; the thumbprint check is what ties the context
      // and the later JWS kid together across those two handles.
      expect(resolveCalls).toBe(2)
      // Complete acknowledged through the bridge with the ACTIVE context's ids.
      expect(acknowledged).toEqual([[AUTH_KEY_ID, OWNER_BINDING_ID]])
    } finally {
      requireNative.mockImplementation(previous ?? (() => null))
    }
  })

  /**
   * A real `DaaClient`'s registration-flow key comes from the native
   * `DaaRegistration` module by default. That module's flow-key
   * `signRegistrationAuthorization` is bridged on both platforms (see
   * `RegistrationFlowKey.ts`), but this suite's `jest.setup.js` fake does not
   * implement it, so Complete on the production path still fails closed here
   * rather than silently succeeding without the flow-key proof — pinning that
   * a missing native sign method is caught, not silently swallowed.
   */
  it('fails closed at Complete when the native registration-flow key cannot sign', async () => {
    // Just enough native DaaSecureKey to get through AuthKey selection at
    // Social Session; the point of this test is the flow-key sign step in
    // Complete, not AuthKey behavior.
    const requireNative = jest.mocked(requireOptionalNativeModule)
    const previous = requireNative.getMockImplementation()
    const keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
      'sign',
      'verify',
    ])
    requireNative.mockImplementation((name: string) => {
      if (name === 'DaaSecureKey') {
        return {
          declaredKeyPolicy: () => DEVICE_KEY_POLICY,
          resolveOrCreate: async () => 'created',
          publicKeySpkiBase64Url: async () =>
            toBase64Url(new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey))),
          acknowledgeRegistration: async () => undefined,
          signDeviceAuthorization: async () => {
            throw new Error('signDeviceAuthorization should not be reached in this test')
          },
        }
      }
      return previous?.(name) ?? null
    })

    try {
      const transport = new ScriptedTransport([
        jsonResponse(201, PREPARED),
        jsonResponse(200, SESSION),
      ])
      const daa = new DaaClient({
        appId: 'app-123',
        environment: 'sandbox',
        transport,
        keyPolicy: DEVICE_KEY_POLICY,
      })
      const prepared = await daa.auth.prepareSocialLogin({ provider: 'GOOGLE' })
      const pending = await prepared.completeSocialSession({
        idToken: ID_TOKEN,
        clientEntityId: CLIENT_ENTITY_ID,
      })
      const error: unknown = await pending.complete().catch((err: unknown) => err)

      expect(isDaaError(error)).toBe(true)
      if (isDaaError(error)) {
        expect(error.detail.kind).toBe('contract_violation')
      }
      expect((error as Error).message).toMatch(/signRegistrationAuthorization is required/)
    } finally {
      requireNative.mockImplementation(previous ?? (() => null))
    }
  })
})
