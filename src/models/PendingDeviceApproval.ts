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

import { DEVICE_PATH_PREFIX } from '../api/deviceStatus'
import { fromBase64Url, toBase64Url } from '../crypto/base64url'
import { matchingCode } from '../crypto/matchingCode'
import { serializeBody } from '../crypto/serialization'
import {
  apiFailure,
  contractViolation,
  isDaaError,
  matchingCodeUnavailable,
  transportFailure,
} from '../errors'
import { headerValueIgnoringCase } from '../transport/headers'
import type { DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'
import type { OwnerAuthKey } from '../securekey/SecureKey'
import { isUuid } from '../validation/uuid'
import { readDaaStatusCode } from '../wire/errorEnvelope'
import { markCodeSecretSent, oneAtATime } from './codeSecrets'

const APPROVAL_TOKEN: unique symbol = Symbol('daa.pendingDeviceApproval')

/**
 * A new device's registration on an account that already has a device: DAA
 * added this AuthKey as waiting for approval, and an existing device must
 * approve it before it can sign.
 *
 * The app calls {@link sendCodeSecret}, which is what makes DAA tell the
 * partner (`account.device.pending` webhook) to prompt the existing device,
 * and shows {@link getMatchingCode} on this device. The user types the code on
 * the existing device, which approves after checking that the typed code is
 * the one this device's code secret produces. The key can't sign anything
 * until then, and DAA cancels the request at `expiresAt`. Follow the request
 * with `DaaClient.watchDeviceStatus({ authKeyId })`.
 *
 * The code secret is kept with the AuthKey (Keychain on iOS, Keystore-encrypted
 * storage on Android) until DAA says no request is waiting for it, or until
 * {@link sendCodeSecret} sends it. It leaves the device only through
 * {@link sendCodeSecret}, for this request only.
 *
 * If the app discards this object, or restarts, signing in again before
 * `expiresAt` returns the same request and the same code. Once
 * {@link sendCodeSecret} has run, the secret is kept in process memory only:
 * after a restart a sign-in before `expiresAt` still returns the same request,
 * but this device no longer holds the secret its seal commits to. DAA returns
 * that seal, so this SDK can tell: {@link getMatchingCode} and
 * {@link sendCodeSecret} then throw `matching_code_unavailable` and nothing is
 * sent. Have the user wait until `expiresAt` and sign in again.
 *
 * Not constructible by a consumer: exported from `index.ts` as a type only.
 */
export class PendingDeviceApproval {
  /** The add-a-device request this device waits on. */
  readonly requestId: string
  /** This device's new AuthKey id. It can't sign until the request is approved. */
  readonly authKeyId: string
  /** When DAA cancels the request unless it was approved, as ISO-8601 text. */
  readonly expiresAt: string

  readonly #thumbprint: Uint8Array
  readonly #codeNonce: Uint8Array
  /** `null` when DAA's seal for the request isn't this device's. */
  readonly #codeSecret: Uint8Array | null
  readonly #authKeyThumbprint: string
  readonly #authKey: OwnerAuthKey
  readonly #transport: DaaTransport

  /** @internal Constructed only by `PendingDeviceRegistration.complete`. */
  constructor(
    token: symbol,
    fields: {
      readonly requestId: string
      readonly authKeyId: string
      readonly expiresAt: string
      readonly codeNonce: string
      readonly authKeyThumbprint: string
      readonly authKey: OwnerAuthKey
      readonly codeSecret: Uint8Array | null
      readonly transport: DaaTransport
    },
  ) {
    if (token !== APPROVAL_TOKEN) {
      throw contractViolation('PendingDeviceApproval must be constructed by the DAA SDK')
    }
    if (!isUuid(fields.requestId) || !isUuid(fields.authKeyId)) {
      throw contractViolation('PendingDeviceApproval ids must be UUIDs')
    }
    this.requestId = fields.requestId
    this.authKeyId = fields.authKeyId
    this.expiresAt = fields.expiresAt
    this.#thumbprint = fromBase64Url(fields.authKeyThumbprint)
    this.#codeNonce = fromBase64Url(fields.codeNonce)
    // Not copied: `markCodeSecretSent` finds the kept secret by reference.
    // Only `PendingDeviceRegistration` passes it, and nothing writes to it.
    this.#codeSecret = fields.codeSecret
    this.#authKeyThumbprint = fields.authKeyThumbprint
    this.#authKey = fields.authKey
    this.#transport = fields.transport
    // Fails here, at registration, rather than later when the app asks for
    // the code: all three inputs must be 32 bytes.
    if (this.#codeSecret !== null) {
      matchingCode(this.#thumbprint, this.#codeNonce, this.#codeSecret)
    }
    Object.freeze(this)
  }

  /**
   * The six digits to show on this device, such as `"482913"`. Show them with
   * a space in the middle (`482 913`); the approving device ignores spaces and
   * dashes in what the user types. The same value every time.
   *
   * @throws DaaError with `detail.kind === 'matching_code_unavailable'` when
   *   DAA's seal for this request isn't one this device holds the secret for
   *   (the app restarted after the secret was sent): no code it shows
   *   could match. Tell the user to wait until `expiresAt` and sign in again.
   */
  getMatchingCode(): string {
    if (this.#codeSecret === null) {
      throw matchingCodeUnavailable()
    }
    return matchingCode(this.#thumbprint, this.#codeNonce, this.#codeSecret)
  }

  /**
   * Send this device's code secret to DAA for this request:
   * `POST /v1/accounts/auth/devices/{authKeyId}/codeSecret`. DAA checks it
   * against the seal this device signed into its registration, stores it, and
   * sends the `account.device.pending` webhook so the partner can prompt the
   * existing device. Until it is sent, the existing device can't check the
   * code. Call it once the request is `PENDING_APPROVAL`, before or while
   * showing {@link getMatchingCode}.
   *
   * Safe to call again: DAA accepts the same secret for the same request again
   * (`204`) and re-sends the webhook while the request is waiting. That is the
   * retry for a `500` or a transport failure, which may mean the secret was
   * saved but the webhook was not sent.
   *
   * Once sent, this SDK never seals the secret into another request: the
   * key's next registration seals a new one (a registration that timed out
   * before the send may still reach DAA later with it; see `codeSecrets.ts`). If DAA answers that registration with
   * this same request (it was still waiting), the code still comes from this
   * secret. Waits for any registration of this key in flight: if DAA answers it
   * with a different request, or doesn't answer, this request is no longer the
   * one the secret is sealed into, and nothing is sent.
   *
   * @throws DaaError with `detail.kind === 'transport'` (retryable) when the
   *   transport throws; `api` for any status but `204`: retryable for `429`
   *   and `5xx` (call again), and not retryable for the `409` with
   *   `DEVICE_APPROVAL_INVALID` (`420117`), which DAA returns when this is no
   *   longer the key's latest request, the request has ended, or the secret
   *   doesn't match the seal; `contract_violation` (not retryable, nothing
   *   sent) when this SDK already knows the request is not the one the secret
   *   is sealed into: a later sign-in of this key returned another request or
   *   got no answer, or DAA said no request is waiting for the key. Sign in
   *   again for the current request. `matching_code_unavailable` (nothing
   *   sent), as for {@link getMatchingCode}: this device doesn't hold the
   *   secret DAA's seal for the request commits to. A secure-key error kind
   *   (nothing sent, call again) when deleting the secret from the AuthKey's
   *   storage failed, or `transport` (retryable, nothing sent) when that
   *   delete didn't finish within 5 seconds: it is deleted before the send so
   *   it is never sealed into another request, even after a restart.
   */
  async sendCodeSecret(): Promise<void> {
    if (this.#codeSecret === null) {
      throw matchingCodeUnavailable()
    }
    const codeSecret = this.#codeSecret
    const bodyBytes = serializeBody({
      requestId: this.requestId,
      codeSecret: toBase64Url(codeSecret),
    })
    // Decided after any registration of this key in flight has its answer,
    // and recorded before sending: a request whose response is lost may still
    // have reached DAA.
    const maySend = await oneAtATime(this.#authKeyThumbprint, () =>
      markCodeSecretSent(this.#authKeyThumbprint, codeSecret, this.requestId, this.#authKey),
    )
    if (!maySend) {
      throw contractViolation(
        'this request is no longer the one this code secret is sealed into; ' +
          'use the PendingDeviceApproval from the latest sign-in',
      )
    }
    let response: DaaHttpResponse
    try {
      response = await this.#transport.send({
        method: 'POST',
        path: `${DEVICE_PATH_PREFIX}${this.authKeyId}/codeSecret`,
        query: null,
        headers: { 'Content-Type': 'application/json' },
        bodyBytes,
      })
    } catch (err) {
      // A DaaError the consumer's transport threw keeps its own kind and
      // retryability, as in `asTransportFailure`.
      throw isDaaError(err) ? err : transportFailure(err)
    }
    if (response.status !== 204) {
      throw apiFailure({
        httpStatus: response.status,
        daaStatusCode: readDaaStatusCode(response.bodyBytes),
        correlationId: headerValueIgnoringCase(response.headers, 'X-Request-Id'),
      })
    }
  }
}

/** @internal */
export function newPendingDeviceApproval(
  fields: ConstructorParameters<typeof PendingDeviceApproval>[1],
): PendingDeviceApproval {
  return new PendingDeviceApproval(APPROVAL_TOKEN, fields)
}
