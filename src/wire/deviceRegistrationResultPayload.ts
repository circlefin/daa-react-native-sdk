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
  DaaUserContext,
  DECODER_TOKEN,
  type DeviceRegistrationResult,
} from '../models/DaaUserContext'
import { canonicalBytes32 } from '../crypto/matchingCode'
import { isUuid } from '../validation/uuid'
import { toDeviceContext } from './deviceContextPayload'
import { requiredDateTime } from './instant'
import { asObject, MalformedPayloadError, optionalString, requiredString } from './payload'

/** The only `type` a device key registration may echo. */
const DEVICE_KEY_TYPE = 'deviceKey'

/**
 * The `KeyCredential` members that `DeviceContext` names differently, by their
 * `DeviceContext` name. A decoder error names the `KeyCredential` member.
 */
const KEY_CREDENTIAL_NAMES: Readonly<Record<string, string>> = Object.freeze({
  deviceCredentialStatus: 'credentialStatus',
  authKeyId: 'credentialId',
})

/**
 * A `pending_approval` registration as DAA sends it. `PendingDeviceRegistration`
 * adds the local code secret and AuthKey thumbprint to make the public
 * `PendingDeviceApproval`.
 */
export type PendingApprovalPayload = Readonly<{
  status: 'PENDING_APPROVAL'
  requestId: string
  authKeyId: string
  expiresAt: string
  codeNonce: string
  /** The request's stored seal, or `null` from a DAA that doesn't send it. */
  codeSeal: string | null
}>

/**
 * A `pending_activation` registration as DAA sends it: a device approved from
 * another device, signing in again during the account's cool-down.
 * `PendingDeviceRegistration` acknowledges the key with `ownerBindingId`,
 * which the public result leaves out.
 */
export type PendingActivationPayload = Readonly<{
  status: 'PENDING_ACTIVATION'
  authKeyId: string
  ownerBindingId: string
  readyAt: string
}>

/**
 * Complete's decoded payload, before the pending variants get their local state.
 * `/v1/accounts/auth/keys` never returns `RECOVERY_PENDING`, so this decoder
 * never produces it, although the public `DeviceRegistrationResult` keeps it.
 */
export type DecodedDeviceRegistration =
  | Extract<DeviceRegistrationResult, { status: 'ACTIVE' }>
  | PendingApprovalPayload
  | PendingActivationPayload

/**
 * Map Complete's `data` payload: the `KeyCredential` that
 * `POST /v1/accounts/auth/keys` returns for `"type": "deviceKey"`.
 *
 * DAA builds a `KeyCredential` from the same `DeviceContext` that
 * `get_device_context` returns, with names that fit both key types. For a
 * device key, `credentialStatus` is the `deviceCredentialStatus` and
 * `credentialId` is the `authKeyId` (the `kid` that later
 * `X-Device-Authorization` requests sign with). Every other member keeps its
 * name. So the payload is checked for `type: "deviceKey"`, those two members
 * are renamed, and the result is decoded as a `DeviceContext`:
 *
 * - `active` is `ACTIVE` (`toDeviceContext`), a first device or a key the
 *   account already holds;
 * - `pending_approval` is a new device on an account that already has one (see
 *   `toPendingApproval`);
 * - `pending_activation` is an approved device signing in again during its
 *   cool-down (see `toPendingActivation`);
 * - any other status, or a missing one, fails closed, as does a malformed
 *   UUID or timestamp.
 *
 * Any other `type` is refused. Extra members are otherwise ignored.
 * `clientEntityId` comes from Social Session, not this payload.
 */
export function toDeviceRegistrationResult(
  value: unknown,
  sessionClientEntityId: string,
): DecodedDeviceRegistration {
  const payload = deviceContextFromKeyCredential(asObject(value, 'payload'))
  try {
    const credentialStatus = optionalString(payload, 'deviceCredentialStatus')
    if (credentialStatus === 'pending_approval') {
      return toPendingApproval(payload)
    }
    if (credentialStatus === 'pending_activation') {
      return toPendingActivation(payload)
    }
    const result: DecodedDeviceRegistration = Object.freeze({
      status: 'ACTIVE',
      context: new DaaUserContext(DECODER_TOKEN, {
        clientEntityId: sessionClientEntityId,
        deviceContext: toDeviceContext(payload),
      }),
    })
    return result
  } catch (error) {
    if (error instanceof MalformedPayloadError) {
      throw new MalformedPayloadError(KEY_CREDENTIAL_NAMES[error.fieldName] ?? error.fieldName)
    }
    throw error
  }
}

/**
 * The `KeyCredential` as a flat `DeviceContext`: `credentialStatus` becomes
 * `deviceCredentialStatus` and `credentialId` becomes `authKeyId`; every other
 * member is kept as it is.
 */
function deviceContextFromKeyCredential(payload: Record<string, unknown>): Record<string, unknown> {
  if (requiredString(payload, 'type') !== DEVICE_KEY_TYPE) {
    throw new MalformedPayloadError('type')
  }
  const deviceContext: Record<string, unknown> = { ...payload }
  delete deviceContext.type
  delete deviceContext.credentialStatus
  delete deviceContext.credentialId
  deviceContext.deviceCredentialStatus = payload.credentialStatus
  deviceContext.authKeyId = payload.credentialId
  return deviceContext
}

/**
 * The `DeviceContext` DAA returns for a new device on an account that
 * already has one: `deviceCredentialStatus: "pending_approval"` with the
 * request's `requestId`, `expiresAt` and the enclave's `codeNonce` (32 bytes,
 * canonical unpadded Base64URL, so `PendingDeviceApproval` can decode it).
 * `codeSeal`, when present, is the seal the request was created with (32
 * bytes, the same encoding): for a key that was already waiting it is the one
 * from its first registration, not this body's. A DAA that doesn't send it
 * yet decodes as `null`. `ownerBindingId` and `resolvedAt` are not read:
 * nothing here signs until the request is approved.
 */
function toPendingApproval(payload: Record<string, unknown>): PendingApprovalPayload {
  const codeNonce = requiredString(payload, 'codeNonce')
  if (canonicalBytes32(codeNonce) === null) {
    throw new MalformedPayloadError('codeNonce')
  }
  const codeSeal = optionalString(payload, 'codeSeal')
  if (codeSeal !== null && canonicalBytes32(codeSeal) === null) {
    throw new MalformedPayloadError('codeSeal')
  }
  return Object.freeze({
    status: 'PENDING_APPROVAL',
    requestId: requiredUuid(payload, 'requestId'),
    authKeyId: requiredUuid(payload, 'authKeyId'),
    expiresAt: requiredDateTime(payload, 'expiresAt'),
    codeNonce,
    codeSeal,
  })
}

/**
 * The `DeviceContext` DAA returns for a device an existing device already
 * approved, signing in again before the account's cool-down ends:
 * `deviceCredentialStatus: "pending_activation"` with `readyAt`, when the key
 * may sign. The key is the account's, so `ownerBindingId` and `authKeyId` are
 * final. The `pending_approval` fields (`requestId`, `expiresAt`, `codeNonce`,
 * `codeSeal`) make the payload ambiguous, so a payload carrying any of them is
 * refused. `resolvedAt` is not read.
 */
function toPendingActivation(payload: Record<string, unknown>): PendingActivationPayload {
  for (const name of ['requestId', 'expiresAt', 'codeNonce', 'codeSeal']) {
    const value = payload[name]
    if (value !== undefined && value !== null) {
      throw new MalformedPayloadError(name)
    }
  }
  return Object.freeze({
    status: 'PENDING_ACTIVATION',
    authKeyId: requiredUuid(payload, 'authKeyId'),
    ownerBindingId: requiredUuid(payload, 'ownerBindingId'),
    readyAt: requiredDateTime(payload, 'readyAt'),
  })
}

function requiredUuid(payload: Record<string, unknown>, name: string): string {
  const value = requiredString(payload, name)
  if (!isUuid(value)) {
    throw new MalformedPayloadError(name)
  }
  return value
}
