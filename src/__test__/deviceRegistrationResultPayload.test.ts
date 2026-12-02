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

import { toDeviceRegistrationResult } from '../wire/deviceRegistrationResultPayload'
import { MalformedPayloadError } from '../wire/payload'

const CLIENT_ENTITY_ID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
const OWNER_BINDING_ID = '11111111-2222-4333-8444-555555555555'
const AUTH_KEY_ID = '99999999-8888-4777-8666-555555555555'
const REQUEST_ID = '22222222-3333-4444-8555-666666666666'
const RESOLVED_AT = '2026-08-26T12:00:00Z'
const EXPIRES_AT = '2026-08-26T12:10:00Z'
const CODE_NONCE = 'A'.repeat(42) + 'E'
const CODE_SEAL = 'B'.repeat(42) + 'E'

/** The `KeyCredential` `/v1/accounts/auth/keys` returns for a device key. */
function keyCredential(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    type: 'deviceKey',
    credentialStatus: 'active',
    ownerBindingId: OWNER_BINDING_ID,
    credentialId: AUTH_KEY_ID,
    resolvedAt: RESOLVED_AT,
    ...extra,
  }
}

function pendingApproval(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return keyCredential({
    credentialStatus: 'pending_approval',
    requestId: REQUEST_ID,
    expiresAt: EXPIRES_AT,
    codeSeal: CODE_SEAL,
    codeNonce: CODE_NONCE,
    ...extra,
  })
}

function rejectedField(payload: unknown): string {
  let thrown: unknown
  try {
    toDeviceRegistrationResult(payload, CLIENT_ENTITY_ID)
  } catch (err) {
    thrown = err
  }
  expect(thrown).toBeInstanceOf(MalformedPayloadError)
  return (thrown as MalformedPayloadError).fieldName
}

describe('toDeviceRegistrationResult — KeyCredential', () => {
  it('decodes active with credentialId as authKeyId and credentialStatus as deviceCredentialStatus', () => {
    const result = toDeviceRegistrationResult(keyCredential(), CLIENT_ENTITY_ID)
    if (result.status !== 'ACTIVE') {
      throw new Error('expected ACTIVE')
    }
    expect(result.context.clientEntityId).toBe(CLIENT_ENTITY_ID)
    expect(result.context.deviceContext).toEqual({
      deviceCredentialStatus: 'active',
      ownerBindingId: OWNER_BINDING_ID,
      authKeyId: AUTH_KEY_ID,
      resolvedAt: RESOLVED_AT,
    })
  })

  it('reads authKeyId only from credentialId', () => {
    const result = toDeviceRegistrationResult(
      keyCredential({ authKeyId: OWNER_BINDING_ID }),
      CLIENT_ENTITY_ID,
    )
    if (result.status !== 'ACTIVE') {
      throw new Error('expected ACTIVE')
    }
    expect(result.context.deviceContext.authKeyId).toBe(AUTH_KEY_ID)
  })

  it('decodes pending_approval with the request, codeNonce and codeSeal', () => {
    expect(toDeviceRegistrationResult(pendingApproval(), CLIENT_ENTITY_ID)).toEqual({
      status: 'PENDING_APPROVAL',
      requestId: REQUEST_ID,
      authKeyId: AUTH_KEY_ID,
      expiresAt: EXPIRES_AT,
      codeNonce: CODE_NONCE,
      codeSeal: CODE_SEAL,
    })
  })

  it('decodes a pending_approval without codeSeal as a null seal', () => {
    const payload = pendingApproval()
    delete payload.codeSeal
    const result = toDeviceRegistrationResult(payload, CLIENT_ENTITY_ID)
    expect(result).toMatchObject({ status: 'PENDING_APPROVAL', codeSeal: null })
  })

  it('refuses a missing or other type', () => {
    const payload = keyCredential()
    delete payload.type
    expect(rejectedField(payload)).toBe('type')
    expect(rejectedField(keyCredential({ type: 'passkey' }))).toBe('type')
    expect(rejectedField(keyCredential({ type: 'DeviceKey' }))).toBe('type')
  })

  it('fails closed on a missing or unknown credentialStatus, naming credentialStatus', () => {
    const payload = keyCredential()
    delete payload.credentialStatus
    expect(rejectedField(payload)).toBe('credentialStatus')
    for (const credentialStatus of ['ACTIVE', 'revoked', 1]) {
      expect(rejectedField(keyCredential({ credentialStatus }))).toBe('credentialStatus')
    }
  })

  it('names credentialId for a missing or malformed id', () => {
    const payload = keyCredential()
    delete payload.credentialId
    expect(rejectedField(payload)).toBe('credentialId')
    expect(rejectedField(keyCredential({ credentialId: 'not-a-uuid' }))).toBe('credentialId')
    expect(rejectedField(pendingApproval({ credentialId: 'not-a-uuid' }))).toBe('credentialId')
  })

  it('fails closed on a malformed ownerBindingId, resolvedAt, requestId, expiresAt, codeNonce or codeSeal', () => {
    expect(rejectedField(keyCredential({ ownerBindingId: 'x' }))).toBe('ownerBindingId')
    expect(rejectedField(keyCredential({ resolvedAt: 'yesterday' }))).toBe('resolvedAt')
    expect(rejectedField(pendingApproval({ requestId: 'x' }))).toBe('requestId')
    expect(rejectedField(pendingApproval({ expiresAt: 'soon' }))).toBe('expiresAt')
    expect(rejectedField(pendingApproval({ codeNonce: 'short' }))).toBe('codeNonce')
    expect(rejectedField(pendingApproval({ codeSeal: 'short' }))).toBe('codeSeal')
  })

  it('refuses the DeviceContext, wrapped and RECOVERY_PENDING shapes, which /keys never returns', () => {
    const deviceContext = {
      deviceCredentialStatus: 'active',
      ownerBindingId: OWNER_BINDING_ID,
      authKeyId: AUTH_KEY_ID,
      resolvedAt: RESOLVED_AT,
    }
    expect(rejectedField(deviceContext)).toBe('type')
    expect(
      rejectedField({
        status: 'ACTIVE',
        context: { clientEntityId: CLIENT_ENTITY_ID, deviceContext },
      }),
    ).toBe('type')
    expect(
      rejectedField({
        type: 'deviceKey',
        status: 'RECOVERY_PENDING',
        recoveryReference: 'r'.repeat(16),
        expiresAt: EXPIRES_AT,
      }),
    ).toBe('credentialStatus')
  })
})

describe('toDeviceRegistrationResult — pending_activation (approved device in its cool-down)', () => {
  // DAO's `KeyCredential.from("deviceKey", DeviceContext.coolingDown(...))`
  // as Jackson writes it: NON_NULL, so only these six members, and `Instant`s
  // in this response as epoch milliseconds.
  const DAO_PENDING_ACTIVATION =
    `{"type":"deviceKey","credentialStatus":"pending_activation",` +
    `"ownerBindingId":"${OWNER_BINDING_ID}","credentialId":"${AUTH_KEY_ID}",` +
    `"resolvedAt":1795541296000,"readyAt":1795544896000}`

  it('decodes the literal JSON DAO sends, with readyAt as ISO-8601 text', () => {
    expect(
      toDeviceRegistrationResult(JSON.parse(DAO_PENDING_ACTIVATION), CLIENT_ENTITY_ID),
    ).toEqual({
      status: 'PENDING_ACTIVATION',
      authKeyId: AUTH_KEY_ID,
      ownerBindingId: OWNER_BINDING_ID,
      readyAt: '2026-11-24T18:28:16.000Z',
    })
  })

  it('accepts readyAt as ISO-8601 text too', () => {
    const payload = { ...JSON.parse(DAO_PENDING_ACTIVATION), readyAt: RESOLVED_AT }
    expect(toDeviceRegistrationResult(payload, CLIENT_ENTITY_ID)).toMatchObject({
      status: 'PENDING_ACTIVATION',
      readyAt: RESOLVED_AT,
    })
  })

  it.each([
    ['no readyAt', { readyAt: undefined }, 'readyAt'],
    ['a readyAt that is not a timestamp', { readyAt: 'soon' }, 'readyAt'],
    ['a credentialId that is not a UUID', { credentialId: 'kid' }, 'credentialId'],
    ['no ownerBindingId', { ownerBindingId: undefined }, 'ownerBindingId'],
    ['a pending_approval requestId', { requestId: AUTH_KEY_ID }, 'requestId'],
    ['a pending_approval expiresAt', { expiresAt: RESOLVED_AT }, 'expiresAt'],
    ['a pending_approval codeNonce', { codeNonce: 'n'.repeat(43) }, 'codeNonce'],
    ['a pending_approval codeSeal', { codeSeal: 's'.repeat(43) }, 'codeSeal'],
  ])('refuses a payload with %s', (_name, overrides, field) => {
    const payload = { ...JSON.parse(DAO_PENDING_ACTIVATION), ...overrides }
    let thrown: unknown
    try {
      toDeviceRegistrationResult(payload, CLIENT_ENTITY_ID)
    } catch (err) {
      thrown = err
    }
    expect(thrown).toBeInstanceOf(MalformedPayloadError)
    expect((thrown as MalformedPayloadError).fieldName).toBe(field)
  })

  it('still refuses a device status this SDK does not know', () => {
    expect(() =>
      toDeviceRegistrationResult(keyCredential({ credentialStatus: 'cooling' }), CLIENT_ENTITY_ID),
    ).toThrow(MalformedPayloadError)
  })
})
