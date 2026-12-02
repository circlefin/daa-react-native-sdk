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

// The approving device's side of add-a-device: an existing device approves a
// new one after the user types the code the new device shows.
//
// 1. Read the device list and find the request. Its entry carries everything
//    the approval signs (the new key's id and thumbprint, `codeSeal`,
//    `codeNonce`) and the new device's code secret.
// 2. Check that the secret opens `codeSeal`, and that the typed code is the
//    code they produce. A wrong code stops here: nothing is signed or sent and
//    no biometric prompt is shown.
// 3. Serialize the approval body once, sign `approve_device` over it with the
//    native approval seam (which checks the same things again and shows the
//    code in its prompt), and send those bytes.
//
// The secret and the body both come from the server, so step 2's seal check
// only catches inconsistent data; the typed code is what ties the approval to
// the screen the user is looking at.
//
// A retry signs the same body again. DAA answers an approval it already
// committed when the body hash and the approving key match, whatever the
// `jti`, but drops the request from the device list once it is decided. So
// the client keeps each request's body until it has a valid result or
// `device_approval_invalid`, and a second call
// for that request skips step 1 and signs those bytes again: after a lost
// response the user gets DAA's saved result, not `device_approval_invalid`.

import { randomUuidV4 } from '../crypto/random'
import { serializeBody } from '../crypto/serialization'
import { canonicalBytes32, codeSeal, matchingCode } from '../crypto/matchingCode'
import { toBase64Url } from '../crypto/base64url'
import { contractViolation, DaaError, deviceApprovalFailure } from '../errors'
import type { DeviceStatus } from '../models/DeviceStatus'
import type { DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'
import { headerValueIgnoringCase } from '../transport/headers'
import { isUuid } from '../validation/uuid'
import { isDaaStatus } from '../wire/daaStatusCodes'
import { toDeviceStatus } from '../wire/deviceStatusPayload'
import { readDaaStatusCode } from '../wire/errorEnvelope'
import { asObject, MalformedPayloadError, optionalString, requiredString } from '../wire/payload'
import { authorizeSignedPost, postAuthorizedResource, type DaaUserSigning } from './signedResource'
import { readResource } from './resourceRequest'

/** The device list: the user's devices and the new devices waiting for approval. */
export const DEVICE_LIST_PATH = '/v1/accounts/auth/devices'

/** One `pendingRequests` entry, as far as an approval reads it. */
type PendingRequest = Readonly<{
  requestId: string
  authKeyId: string
  publicKeyThumbprint: string
  codeSeal: string
  codeNonce: string
  codeSecret: string | null
}>

/**
 * What a retry of one request's approval needs: the exact body (its
 * `idempotencyKey` included), the code secret native checks against it, and
 * the code a typed code must match.
 */
type KeptApproval = Readonly<{
  targetAuthKeyId: string
  codeSecret: Uint8Array
  code: string
  bodyBytes: Uint8Array
}>

/** Approval bodies DAA has not answered yet, by lowercase request id. One per `DaaUserClient`. */
export type KeptApprovals = Map<string, KeptApproval>

export type ApproveDeviceArgs = Readonly<{
  /** The add-a-device request to approve, from the device list or the partner's push. */
  requestId: string
  /** The six digits the user typed from the new device's screen. Spaces and dashes are ignored. */
  typedCode: string
}>

/**
 * Approve the waiting device `requestId` with the code the user typed. Resolves
 * with the new device's status, normally `pending_activation` with its
 * `readyAt`.
 */
export async function approveDevice(
  transport: DaaTransport,
  signing: DaaUserSigning,
  kept: KeptApprovals,
  assertOpen: () => void,
  args: ApproveDeviceArgs,
): Promise<DeviceStatus> {
  const { requestId, typedCode } = requireArgs(args)
  const id = requestId.toLowerCase()
  const approval =
    kept.get(id) ?? (await prepareApproval(transport, signing.clientEntityId, requestId))
  // `close()` may have run during the read and cleared `kept`. Checked with no
  // await before `kept.set`, so a closed client never keeps the body again.
  assertOpen()
  if (stripSeparators(typedCode) !== approval.code) {
    throw deviceApprovalFailure('matching_code_mismatch')
  }
  kept.set(id, approval)

  let status: DeviceStatus
  try {
    const authorization = await authorizeSignedPost({
      operation: 'approve_device',
      authKey: await signing.resolveAuthKey(),
      authKeyId: signing.authKeyId,
      bodyBytes: approval.bodyBytes,
      approval: { codeSecret: approval.codeSecret, enteredCode: typedCode },
    })
    status = await postAuthorizedResource({
      transport,
      operation: 'approve_device',
      bodyBytes: approval.bodyBytes,
      authorization,
      expectedStatuses: [200],
      decode: toDeviceStatus,
      failure: approvalFailure,
    })
  } catch (err) {
    if (daaAnswered(err)) {
      kept.delete(id)
    }
    throw err
  }
  // Checked before forgetting the body: DAA may have committed, so a retry
  // must still be able to sign these bytes again and get its saved result.
  if (status.authKeyId.toLowerCase() !== approval.targetAuthKeyId.toLowerCase()) {
    throw contractViolation('the approval result names a different AuthKey')
  }
  kept.delete(id)
  return status
}

/**
 * Read the request from the device list, check the new device's secret
 * against its seal, and serialize the approval body once.
 */
async function prepareApproval(
  transport: DaaTransport,
  clientEntityId: string,
  requestId: string,
): Promise<KeptApproval> {
  const request = await readPendingRequest(transport, clientEntityId, requestId)
  if (request.codeSecret === null) {
    throw deviceApprovalFailure('device_approval_not_ready')
  }
  const thumbprint = requireBytes32(request.publicKeyThumbprint)
  const secret = requireBytes32(request.codeSecret)
  if (toBase64Url(codeSeal(thumbprint, secret)) !== request.codeSeal) {
    throw contractViolation("the new device's code secret does not open its codeSeal")
  }
  return Object.freeze({
    targetAuthKeyId: request.authKeyId,
    codeSecret: secret,
    code: matchingCode(thumbprint, requireBytes32(request.codeNonce), secret),
    bodyBytes: serializeBody({
      requestId: request.requestId,
      targetAuthKeyId: request.authKeyId,
      publicKeyThumbprint: request.publicKeyThumbprint,
      codeSeal: request.codeSeal,
      codeNonce: request.codeNonce,
      idempotencyKey: randomUuidV4(),
    }),
  })
}

/**
 * Whether DAA gave a final answer about this request, so a retry must start
 * over from the device list. Only `device_approval_invalid` says so. Anything
 * else (a transport failure, any other `api` status such as a gateway 401, a
 * response the SDK could not read, a cancelled prompt, a busy account) says
 * nothing about an approval that may already be committed, and a retry signs
 * the same body again.
 */
function daaAnswered(err: unknown): boolean {
  return err instanceof DaaError && err.detail.kind === 'device_approval_invalid'
}

function requireArgs(args: ApproveDeviceArgs): ApproveDeviceArgs {
  if (typeof args !== 'object' || args === null) {
    throw contractViolation('approveDevice requires { requestId, typedCode }')
  }
  const { requestId, typedCode } = args
  if (typeof requestId !== 'string' || !isUuid(requestId)) {
    throw contractViolation('approveDevice requestId must be a UUID')
  }
  if (typeof typedCode !== 'string') {
    throw contractViolation('approveDevice typedCode must be a string')
  }
  return { requestId, typedCode }
}

/** The code is shown as "482 913", so ASCII spaces and dashes are ignored, as natively. */
function stripSeparators(typedCode: string): string {
  return typedCode.replace(/[ -]/g, '')
}

async function readPendingRequest(
  transport: DaaTransport,
  clientEntityId: string,
  requestId: string,
): Promise<PendingRequest> {
  const id = requestId.toLowerCase()
  const request = await readResource({
    transport,
    path: DEVICE_LIST_PATH,
    query: `clientEntityId=${encodeURIComponent(clientEntityId)}`,
    decode: (value) => findPendingRequest(value, id),
  })
  // DAA leaves a request out of the list once it expires or is decided.
  if (request === null) {
    throw deviceApprovalFailure('device_approval_invalid')
  }
  return request
}

/**
 * The `pendingRequests` entry for `requestId`, or `null` when there is none.
 * Only that entry is decoded: a malformed entry for another request must not
 * stop this approval.
 */
function findPendingRequest(value: unknown, requestId: string): PendingRequest | null {
  const list = asObject(value, 'payload')
  const pending = list['pendingRequests']
  if (pending === undefined || pending === null) {
    return null
  }
  if (!Array.isArray(pending)) {
    throw new MalformedPayloadError('pendingRequests')
  }
  for (const item of pending) {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      continue
    }
    const entry = item as Record<string, unknown>
    const itemId = entry['requestId']
    if (typeof itemId !== 'string' || itemId.toLowerCase() !== requestId) {
      continue
    }
    const authKeyId = requiredString(entry, 'authKeyId')
    if (!isUuid(authKeyId)) {
      throw new MalformedPayloadError('authKeyId')
    }
    return Object.freeze({
      requestId: requiredString(entry, 'requestId'),
      authKeyId,
      publicKeyThumbprint: requiredBytes32String(entry, 'publicKeyThumbprint'),
      codeSeal: requiredBytes32String(entry, 'codeSeal'),
      codeNonce: requiredBytes32String(entry, 'codeNonce'),
      codeSecret:
        optionalString(entry, 'codeSecret') === null
          ? null
          : requiredBytes32String(entry, 'codeSecret'),
    })
  }
  return null
}

function requiredBytes32String(entry: Record<string, unknown>, name: string): string {
  const value = requiredString(entry, name)
  if (canonicalBytes32(value) === null) {
    throw new MalformedPayloadError(name)
  }
  return value
}

function requireBytes32(value: string): Uint8Array {
  const bytes = canonicalBytes32(value)
  if (bytes === null) {
    throw contractViolation('device approval input must be 32 bytes in canonical Base64URL')
  }
  return bytes
}

function approvalFailure(response: DaaHttpResponse): DaaError | null {
  if (response.status !== 409) {
    return null
  }
  const code = readDaaStatusCode(response.bodyBytes)
  const correlationId = headerValueIgnoringCase(response.headers, 'X-Request-Id')
  if (isDaaStatus(code, 'DEVICE_APPROVAL_INVALID')) {
    return deviceApprovalFailure('device_approval_invalid', correlationId)
  }
  if (isDaaStatus(code, 'DEVICE_APPROVAL_BUSY')) {
    return deviceApprovalFailure('device_approval_busy', correlationId)
  }
  return null
}
