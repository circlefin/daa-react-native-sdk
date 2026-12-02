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
  authorizeRegistrationComplete,
  KEY_REGISTRATION_PATH,
  REGISTRATION_DEVICE_AUTHORIZATION_HEADER,
  REGISTRATION_FLOW_AUTHORIZATION_HEADER,
} from '../auth/registrationAuthorization'
import { releaseQuietly, type RegistrationFlowKey } from '../auth/RegistrationFlowKey'
import { toBase64Url } from '../crypto/base64url'
import { canonicalBytes32, codeSeal } from '../crypto/matchingCode'
import { randomUuidV4 } from '../crypto/random'
import { serializeBody } from '../crypto/serialization'
import { contractViolation, DaaError, registrationNotSaved } from '../errors'
import { requireBodyObject, requireKnownProperties } from '../validation/requestBody'
import type { AuthKeyRegistration, OwnerAuthKey } from '../securekey/SecureKey'
import type { DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'
import { loginStepFailure } from '../api/loginFailure'
import { decodeResourceResponse } from '../api/resourceRequest'
import {
  toDeviceRegistrationResult,
  type DecodedDeviceRegistration,
} from '../wire/deviceRegistrationResultPayload'
import type { DeviceApprovalHint } from '../wire/pendingRegistrationPayload'
import { bindAuthKeyToContext, type DeviceRegistrationResult } from './DaaUserContext'
import {
  codeSecretFor,
  codeSecretForRequest,
  deleteStoredCodeSecret,
  dropCodeSecret,
  holdCodeSecret,
  oneAtATime,
  sealingCodeSecret,
} from './codeSecrets'
import { newPendingDeviceApproval } from './PendingDeviceApproval'

const AUTH_KEY_PUBLIC_KEY = /^[A-Za-z0-9_-]{122}$/
/** The `type` that selects device key registration on `/v1/accounts/auth/keys`. */
const DEVICE_KEY_TYPE = 'deviceKey'

/**
 * How long one queued `complete()` may run, authentication prompt and
 * transport included, before it fails and the next step for the key starts.
 * Without it, a `send()` that never settles would hold every later sign-in
 * with the key (and every `sendCodeSecret()`) until the process exits. Reading the AuthKey before queuing has
 * its own deadline of the same length.
 */
const COMPLETE_DEADLINE_MS = 120_000

/**
 * Save failures that mean the key is gone from the device: invalidated, or no
 * longer there (`device_not_initialized` is what both native bridges report
 * for a key not found). No retry could succeed, so these pass through as is.
 */
const KEY_GONE_KINDS: ReadonlySet<string> = new Set(['key_invalidated', 'device_not_initialized'])

/**
 * An `ACTIVE` or `PENDING_ACTIVATION` answer whose identifiers this device
 * hasn't saved yet.
 */
type UnsavedRegistration = Readonly<{
  result: DeviceRegistrationResult
  authKeyThumbprint: string
  registration: AuthKeyRegistration
}>

/**
 * The newest `ACTIVE` or `PENDING_ACTIVATION` answer per AuthKey thumbprint
 * whose identifiers may not be saved yet. A retried save goes ahead only while
 * its answer is still the newest: once a newer registration of the key
 * answered, that one's
 * identifiers are the ones to keep, and saving the older ones would overwrite
 * them. Kept per process, like the key queue in `codeSecrets.ts`.
 */
const newestAnswer = new Map<string, UnsavedRegistration>()

/**
 * One queued `complete()`: `late` once its deadline passed. `onLate` runs at
 * the deadline if set: a save still running then keeps its answer for the
 * next `complete()`. `afterDeadline` runs once the call settled in time, still
 * in the key's queue, outside the deadline.
 */
type QueuedComplete = {
  late: boolean
  sentSecret: Uint8Array | null
  onLate: (() => void) | null
  afterDeadline: (() => Promise<void>) | null
}

/**
 * Runs `step` and settles within `COMPLETE_DEADLINE_MS`. At the deadline the
 * call fails and the key's queue moves on, but `step` may still be running.
 * It checks `late`: it doesn't send after it, and it ignores a response that
 * comes back after it, so a late answer can't drop the secret. A secret it
 * already sent is held (`holdCodeSecret`): DAA may still add that request as
 * waiting with its seal after a later Complete for the key was refused.
 */
async function withDeadline<T>(step: (call: QueuedComplete) => Promise<T>): Promise<T> {
  const call: QueuedComplete = { late: false, sentSecret: null, onLate: null, afterDeadline: null }
  let timer: ReturnType<typeof setTimeout> | undefined
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      call.late = true
      if (call.sentSecret !== null) {
        holdCodeSecret(call.sentSecret)
      }
      call.onLate?.()
      reject(completeTimedOut())
    }, COMPLETE_DEADLINE_MS)
  })
  try {
    return await Promise.race([step(call), deadline])
  } finally {
    clearTimeout(timer)
    // Set only by a step that settled before its deadline: nothing is awaited
    // between setting it and settling, so a timer can't fire in between.
    await call.afterDeadline?.()
  }
}

function completeTimedOut(): DaaError {
  return new DaaError(
    { kind: 'transport', retryable: false },
    `DAA: Device Registration Complete did not finish within ${COMPLETE_DEADLINE_MS / 1000} seconds`,
  )
}

const NO_WAITING_REQUEST_KINDS: ReadonlySet<string> = new Set([
  'device_registration_limit',
  'device_denied',
  'device_approval_conflict',
  'device_approval_unavailable',
])

const COMPLETE_INPUT_PROPERTIES = Object.freeze(['riskSignals', 'confirmAddDevice'])
const RISK_SIGNAL_PROPERTIES = Object.freeze(['ipAddress', 'sessionId', 'deviceId'])

/**
 * Optional device signals for this registration, passed unchanged. DAA uses
 * them to show the device's model and OS in the device list. None of the
 * members is required.
 */
export type DeviceRegistrationRiskSignals = Readonly<{
  ipAddress?: string
  sessionId?: string
  deviceId?: string
}>

export type { DeviceApprovalHint }

/**
 * Pending device registration after Social Session.
 *
 * `complete()` is Device Registration Complete: `POST /v1/accounts/auth/keys`
 * with the body (`type: "deviceKey"`, `idempotencyKey`, `registrationHandle`,
 * `registrationCodeVerifier`, `deviceKeyPublicKey`, and `codeSeal` with
 * `addDeviceApproval` on), plus `riskSignals` when the caller passes them,
 * including the registration code verifier minted before
 * Prepare and redeemed here against the challenge Prepare sent. Two JWSs
 * authorize it — `X-Device-Authorization` (signed by the proposed AuthKey) and
 * `X-Registration-Flow-Authorization` (signed by the per-attempt flow key from
 * Prepare) — both over the exact body bytes. Both carry the same request claims
 * bar `jti`; only the flow proof also carries the binding claims (registration
 * handle, profile, AuthKey thumbprint, code verifier). Building and signing
 * those proofs is `authorizeRegistrationComplete`.
 *
 * Every device takes this same path, first or additional, with the same body
 * and no mode to select. A first device comes back `ACTIVE`. A new device on an
 * Owner that already has an active device comes back `PENDING_APPROVAL`: DAA
 * adds the key as waiting, and an existing device approves it after the user
 * types the matching code this device shows (see `PendingDeviceApproval`).
 * `codeSeal` is what makes that code possible, so it is sent on every
 * registration: the SDK can't know beforehand which outcome DAA will return.
 *
 * With `addDeviceApproval` on, the SDK asks first. When the Session's
 * `deviceApproval.required` says a new device would wait for approval and this
 * device has no AuthKey Circle registered for the end user,
 * `confirmationRequired` is `true` and this sign-in hasn't created a key. Ask
 * the user whether to add this device (`deviceApproval.hasActiveDevice` says
 * whether one of their devices can approve it), and call
 * `complete({ confirmAddDevice: true })` only if they confirm. That creates
 * the key, or reuses the one this device made for an earlier request, and
 * registers it. DAA's answer still decides the outcome: a request already
 * waiting comes back `PENDING_APPROVAL` again, and `ACTIVE` is possible where
 * DAA doesn't add keys as waiting yet.
 *
 * There is no `abandon()` here: call `PreparedSocialLogin.abandon()`, which
 * releases the same flow key. If the caller backs out after Session without
 * calling `complete()` or that `abandon()`, the native flow-key cache is held until the process
 * exits; `complete()` releases it in `finally`. The API has no cancel call for
 * a pending registration.
 *
 * Not constructible by a consumer: exported from `index.ts` as a type only.
 */
export class PendingDeviceRegistration {
  readonly registrationHandle: string
  readonly clientEntityId: string
  /**
   * When the registration handle expires, as ISO-8601 text. The decoder also
   * accepts the epoch-millisecond form the service sends for this timestamp
   * and normalises it here, so a consumer never sees the wire's disagreement.
   */
  readonly expiresAt: string
  /**
   * The Session's `deviceApproval`: whether a new device key for this end user
   * would wait for approval, as DAA saw it when it answered. A hint for what to
   * tell the user, not the outcome. `null` when DAA didn't send it.
   */
  readonly deviceApproval: DeviceApprovalHint | null
  /**
   * `true` when the user must confirm adding this device before `complete()`
   * creates and registers a key: `addDeviceApproval` is on,
   * `deviceApproval.required` is `true`, and this device has no AuthKey Circle
   * registered for the end user. Call `complete({ confirmAddDevice: true })`
   * only after the user confirms, or without asking when the app knows this
   * device's request is still waiting (`DaaClient.getDeviceStatus` on the
   * `authKeyId` it saved says `pending_approval`): a key waiting for approval
   * isn't registered on the device yet, so it reads as no key here. If the
   * user declines, call `abandon()` on the `PreparedSocialLogin` this came
   * from: nothing was created, but its native flow key is otherwise held until
   * the process exits.
   */
  readonly confirmationRequired: boolean

  readonly #transport: DaaTransport
  readonly #registrationCodeVerifier: string
  readonly #registrationFlowKey: RegistrationFlowKey
  /** `null` until `complete()` creates it, when `confirmationRequired`. */
  #authKey: OwnerAuthKey | null
  readonly #resolveAuthKey: () => Promise<OwnerAuthKey>
  readonly #addDeviceApproval: boolean
  #consumed = false
  // Set when DAA answered ACTIVE but saving its identifiers on this device
  // failed: the next `complete()` retries only that save.
  #unsaved: UnsavedRegistration | null = null

  /** @internal Constructed only by `PreparedSocialLogin.completeSocialSession`. */
  constructor(fields: {
    readonly registrationHandle: string
    readonly clientEntityId: string
    readonly expiresAt: string
    readonly deviceApproval: DeviceApprovalHint | null
    readonly confirmationRequired: boolean
    readonly transport: DaaTransport
    readonly registrationCodeVerifier: string
    readonly registrationFlowKey: RegistrationFlowKey
    /** The AuthKey, or `null` to create it in `complete()` after confirmation. */
    readonly authKey: OwnerAuthKey | null
    readonly resolveAuthKey: () => Promise<OwnerAuthKey>
    readonly addDeviceApproval: boolean
  }) {
    this.registrationHandle = fields.registrationHandle
    this.clientEntityId = fields.clientEntityId
    this.expiresAt = fields.expiresAt
    this.deviceApproval = fields.deviceApproval
    this.confirmationRequired = fields.confirmationRequired
    this.#transport = fields.transport
    this.#registrationCodeVerifier = fields.registrationCodeVerifier
    this.#registrationFlowKey = fields.registrationFlowKey
    this.#authKey = fields.authKey
    this.#resolveAuthKey = fields.resolveAuthKey
    this.#addDeviceApproval = fields.addDeviceApproval
    Object.freeze(this)
  }

  /**
   * Finish the ceremony: `POST /v1/accounts/auth/keys` with both
   * `X-Device-Authorization` and `X-Registration-Flow-Authorization` bound to
   * the exact body bytes. Both proofs name `register_device_key` version 3.
   * DAA reads the body strictly and refuses any member outside the set in the
   * class doc.
   *
   * The body is the same fields for every device — see the class doc.
   * `codeSeal` is sent only with `addDeviceApproval` on (off by default). It
   * commits to the AuthKey's 32-byte code secret. The same secret is sealed
   * again until DAA says no request is waiting for this key, because DAA
   * returns a waiting key's request and keeps its first seal; once
   * `sendCodeSecret()` revealed it, the next registration seals a new one (see
   * `codeSecrets.ts`). On `PENDING_APPROVAL` the returned
   * `PendingDeviceApproval` holds the secret that request's seal commits to.
   * DAA returns that seal, and if this SDK doesn't hold its secret (the app
   * restarted after the secret was sent), the `PendingDeviceApproval`
   * reports the code as unavailable (`matching_code_unavailable`) and sends
   * nothing.
   * DAA must run an enclave that accepts `codeSeal` (0.1.93 or later); older
   * enclaves refuse the body. With the switch off, a `pending_approval` answer
   * (a key already waiting from an earlier registration with it on) throws
   * `contract_violation`: there is no secret to show its code from.
   * The only input is the optional `riskSignals`, device signals for this
   * registration. When given, they go into the body both proofs sign, so nothing
   * between the app and DAA can change them. Without them, registration works
   * the same and the device list shows the device without a model or OS.
   *
   * When `confirmationRequired` is `true`, pass `confirmAddDevice: true` once
   * the user confirmed adding this device: only then is the AuthKey created
   * and the registration sent. Without it, `complete()` throws
   * `contract_violation` and nothing is created or sent. When
   * `confirmationRequired` is `false`, `confirmAddDevice` is ignored.
   *
   * The input is checked before anything else: a malformed `riskSignals`, a
   * `confirmAddDevice` that is not a boolean, or a missing confirmation throws
   * `contract_violation` and leaves this registration unused, so the caller can
   * call `complete()` again.
   *
   * The service returns a `KeyCredential` (see
   * `wire/deviceRegistrationResultPayload.ts`): `credentialStatus: "active"`
   * is `ACTIVE`, with `credentialId` as `deviceContext.authKeyId`;
   * `pending_approval` is `PENDING_APPROVAL`; and `pending_activation` is
   * `PENDING_ACTIVATION`. This endpoint never returns
   * `RECOVERY_PENDING`. On `PENDING_APPROVAL`, the
   * AuthKey is not acknowledged: it can't sign until an existing device
   * approves it. On `PENDING_ACTIVATION` (approved, in the account's cool-down
   * until `readyAt`) it is acknowledged but no context is returned: after
   * `readyAt`, `DaaClient.restore` returns it. On `ACTIVE`, acknowledges
   * the AuthKey with the context's `authKeyId` and `ownerBindingId`, so later
   * `resolveOrCreate` returns `existing` and `SecureKeyStore.resolveExisting`
   * can find it.
   *
   * @throws DaaError with `detail.kind === 'login_request_expired'` for `410`;
   *   `idempotency_conflict` for a `409` with `IDEMPOTENCY_KEY_REUSED`
   *   (`420034`); `contract_violation` for `LOGIN_REQUEST_CONSUMED` (`420039`),
   *   for a second call (except the retry after `registration_not_saved`,
   *   below), for unusable key material, for a response the SDK cannot read
   *   (including a `credentialStatus` other than `active`, `pending_approval`
   *   or `pending_activation`), and for malformed `riskSignals` (nothing is
   *   sent and this registration stays unused, so `complete()` can be called
   *   again), and for a missing `confirmAddDevice: true` when
   *   `confirmationRequired` (likewise nothing is sent and this registration
   *   stays unused); and `api` for any other status besides the documented
   *   `200`, including the `409` that DAA sends with `AUTH_KEY_BINDING_CONFLICT`
   *   (`420038`) or `PASSKEY_OWNER_CREDENTIAL_KIND_MISMATCH` (`420080`);
   *   `device_registration_limit`, `device_denied`, `device_approval_conflict`
   *   or `device_approval_unavailable` for the four add-a-device refusals (see
   *   `deviceRegistrationFailure`); `transport` with `retryable: false` when
   *   reading the AuthKey, or the queued prompt and `send()`, takes longer than
   *   two minutes (a later read or response is ignored; trying again needs a
   *   new login, unless DAA had answered and only saving its answer ran
   *   late: `complete()` then retries that save, as after
   *   `registration_not_saved`. If that late save finished first, the retry
   *   throws `contract_violation` ("already been consumed"): the identifiers
   *   are saved, and `DaaClient.restore` finds the key).
   *   `user_cancelled` when the user dismisses the authentication
   *   prompt: nothing was sent, but this registration is used up, so trying
   *   again needs a new login (which reuses the same AuthKey).
   *   When `confirmationRequired`, the AuthKey is created here, so a native
   *   failure creating it (for example `device_lock_not_set` or
   *   `device_not_supported`) is thrown here too; nothing was sent, but this
   *   registration is used up, so trying again needs a new login.
   *   `registration_not_saved` when DAA answered `ACTIVE` or
   *   `PENDING_ACTIVATION` but saving its
   *   `authKeyId` and `ownerBindingId` on this device failed (for example a
   *   Keychain or Keystore write error). The device is registered with Circle.
   *   Call `complete()` again: it sends nothing, retries only the save, and
   *   on success returns the same result (its input is ignored).
   *   The retry has the same two-minute deadline. If a newer registration of
   *   the same key answered in the meantime, the retry throws
   *   `contract_violation` and saves nothing: the newer registration's
   *   identifiers are the ones to keep.
   *   If the key on the device was replaced since (`forgetLocalKey`, then a
   *   new sign-in), the retry also throws `contract_violation` and saves
   *   nothing. If the save fails with `key_invalidated` or
   *   `device_not_initialized` (the key is gone), that kind is thrown as is and
   *   nothing is kept to retry: no save can succeed. Other native kinds (for
   *   example `device_lock_not_set` or `device_not_supported`, which the user
   *   can fix or retry) come as `registration_not_saved`, with the original on
   *   `cause`.
   */
  async complete(input?: {
    readonly riskSignals?: DeviceRegistrationRiskSignals
    readonly confirmAddDevice?: boolean
  }): Promise<DeviceRegistrationResult> {
    const unsaved = this.#unsaved
    if (unsaved !== null) {
      this.#unsaved = null
      return await this.#save(unsaved)
    }
    if (this.#consumed) {
      throw contractViolation('this pending device registration has already been consumed')
    }
    const riskSignals = completeRiskSignals(input)
    const confirmed = completeConfirmation(input)
    if (this.confirmationRequired && !confirmed) {
      throw contractViolation(
        'adding this device needs the user to confirm first; call complete({ confirmAddDevice: true }) after they do',
      )
    }
    this.#consumed = true

    try {
      // Reading the key (native) has its own deadline: the call isn't queued
      // yet, and a read that finishes late can't go on to queue and send.
      // Creating it, after the user confirmed, is under the same deadline.
      const authKey =
        this.#authKey ?? (this.#authKey = await withDeadline(() => this.#resolveAuthKey()))
      const { deviceKeyPublicKey, authKeyThumbprint, thumbprintBytes } = await withDeadline(() =>
        readAuthKey(authKey),
      )
      return await oneAtATime(authKeyThumbprint, () =>
        withDeadline(async (call) => {
          // Without `addDeviceApproval` the body is what it was before add-a-device:
          // no secret and no codeSeal, which an enclave older than 0.1.93 accepts.
          const codeSecret = this.#addDeviceApproval
            ? await codeSecretFor(authKeyThumbprint, authKey, () => call.late)
            : null
          if (call.late) {
            throw completeTimedOut()
          }
          const idempotencyKey = randomUuidV4()
          const bodyBytes = serializeBody({
            type: DEVICE_KEY_TYPE,
            idempotencyKey,
            registrationHandle: this.registrationHandle,
            registrationCodeVerifier: this.#registrationCodeVerifier,
            deviceKeyPublicKey,
            ...(codeSecret === null
              ? {}
              : { codeSeal: toBase64Url(codeSeal(thumbprintBytes, codeSecret)) }),
            ...(riskSignals === undefined ? {} : { riskSignals }),
          })
          const { deviceJws, flowJws } = await authorizeRegistrationComplete({
            bodyBytes,
            registrationHandle: this.registrationHandle,
            registrationCodeVerifier: this.#registrationCodeVerifier,
            clientEntityId: this.clientEntityId,
            flowKey: this.#registrationFlowKey,
            authKey,
          })

          if (call.late) {
            throw completeTimedOut()
          }
          call.sentSecret = codeSecret
          if (codeSecret !== null) {
            sealingCodeSecret(authKeyThumbprint, codeSecret)
          }
          let response: DaaHttpResponse
          try {
            response = await this.#transport.send({
              method: 'POST',
              path: KEY_REGISTRATION_PATH,
              query: null,
              headers: {
                'Content-Type': 'application/json',
                [REGISTRATION_DEVICE_AUTHORIZATION_HEADER]: deviceJws,
                [REGISTRATION_FLOW_AUTHORIZATION_HEADER]: flowJws,
              },
              bodyBytes,
            })
          } catch (error) {
            // No answer (say, the relay timed out): DAA may still add the
            // request with this secret's seal.
            holdCodeSecret(codeSecret)
            throw error
          }
          if (call.late) {
            throw completeTimedOut()
          }

          const failure = loginStepFailure(response, idempotencyKey)
          if (failure !== null && NO_WAITING_REQUEST_KINDS.has(failure.detail.kind)) {
            // Not late: checked just above, with nothing awaited since.
            if (dropCodeSecret(authKeyThumbprint, codeSecret) && codeSecret !== null) {
              call.afterDeadline = () => deleteStoredCodeSecret(authKey, codeSecret)
            }
            throw failure
          }
          if (response.status < 200 || response.status >= 300) {
            // Any other refusal, or a status from something between the app and
            // DAA (a 504 from a relay that timed out), doesn't say whether DAA
            // added the request, so keep the secret as for no answer.
            holdCodeSecret(codeSecret)
          }
          if (failure !== null) {
            throw failure
          }

          const result = decodeResourceResponse({
            response,
            expectedStatus: 200,
            decode: (value) => toDeviceRegistrationResult(value, this.clientEntityId),
          })
          const dropped =
            result.status !== 'PENDING_APPROVAL' && dropCodeSecret(authKeyThumbprint, codeSecret)
          try {
            return await this.#finish(result, authKeyThumbprint, thumbprintBytes, codeSecret, call)
          } finally {
            // After the save: nothing may be awaited between DAA's answer and
            // the acknowledgement (see `ACTIVE` in `#finish`). Outside the
            // deadline, so a slow delete can't fail a call whose answer was
            // saved, but before the key's queue moves on, so the next
            // registration can't read this secret back first, unless the
            // delete passes its time limit (`deleteWithinLimit` in
            // `codeSecrets.ts`). Skipped once the deadline passed: the queue
            // already moved on.
            if (dropped && codeSecret !== null && !call.late) {
              call.afterDeadline = () => deleteStoredCodeSecret(authKey, codeSecret)
            }
          }
        }),
      )
    } finally {
      await releaseQuietly(this.#registrationFlowKey)
    }
  }

  /**
   * The AuthKey `complete()` registered. Set before anything is sent, so every
   * step after DAA answered has it.
   */
  #key(): OwnerAuthKey {
    if (this.#authKey === null) {
      throw contractViolation('this pending device registration has no AuthKey yet')
    }
    return this.#authKey
  }

  /**
   * Save the identifiers DAA assigned. If that fails, keep them so the next
   * `complete()` can retry the save without sending Complete again: DAA already
   * answered, and the spent registration handle can't be sent twice. The
   * caller sets `onLate` first, so a save still running at the deadline is
   * kept for retry too.
   *
   * A native save that runs past the deadline can't be cancelled, but it can't
   * overwrite a newer one either: the AuthKey handle queues each save behind
   * the one before it (`#ackTail`), so a newer registration's save lands last.
   */
  async #acknowledge(unsaved: UnsavedRegistration): Promise<DeviceRegistrationResult> {
    try {
      await this.#key().acknowledgeRegistration(unsaved.registration)
    } catch (error) {
      throw this.#notSaved(unsaved, error)
    }
    this.#forget(unsaved)
    return unsaved.result
  }

  /**
   * Nothing left to retry for this answer: it was saved, or its key is gone.
   * Also drops what the deadline kept, if the save ran past it.
   */
  #forget(unsaved: UnsavedRegistration): void {
    if (this.#unsaved === unsaved) {
      this.#unsaved = null
    }
    if (newestAnswer.get(unsaved.authKeyThumbprint) === unsaved) {
      newestAnswer.delete(unsaved.authKeyThumbprint)
    }
  }

  /**
   * The error for a save that failed. A key that is gone from the device
   * passes through as is and nothing is kept: no retry could succeed. Anything
   * else keeps the save for the next `complete()`.
   */
  #notSaved(unsaved: UnsavedRegistration, error: unknown): DaaError {
    if (error instanceof DaaError && KEY_GONE_KINDS.has(error.detail.kind)) {
      this.#forget(unsaved)
      return error
    }
    this.#unsaved = unsaved
    return registrationNotSaved(error)
  }

  /**
   * A retried save: queued behind any registration in flight for the same key,
   * under the same deadline as `complete()`, and refused once a newer
   * registration of the key answered, or once the key on the device
   * is no longer this registration's.
   */
  async #save(unsaved: UnsavedRegistration): Promise<DeviceRegistrationResult> {
    return await oneAtATime(unsaved.authKeyThumbprint, () =>
      withDeadline(async (call) => {
        if (newestAnswer.get(unsaved.authKeyThumbprint) !== unsaved) {
          throw contractViolation(
            'a newer registration of this AuthKey replaced this one; use its result',
          )
        }
        call.onLate = () => {
          this.#unsaved = unsaved
        }
        // The native save writes to whatever key the slot holds now. After
        // `forgetLocalKey` and a new sign-in that is a different key, and
        // these identifiers would overwrite its own.
        let current: string
        try {
          current = await this.#key().thumbprint()
        } catch (error) {
          throw this.#notSaved(unsaved, error)
        }
        if (call.late) {
          // The key's queue moved on at the deadline, so a newer Complete may
          // have saved since the check above. Save nothing now: `onLate` kept
          // the save, and the next `complete()` checks again.
          throw completeTimedOut()
        }
        if (current !== unsaved.authKeyThumbprint) {
          newestAnswer.delete(unsaved.authKeyThumbprint)
          throw contractViolation(
            "this device's AuthKey was replaced since this registration; sign in again",
          )
        }
        return await this.#acknowledge(unsaved)
      }),
    )
  }

  /**
   * Save a final answer's identifiers as the newest answer for its key. If
   * the deadline passes while the save runs, the answer is kept for the next
   * `complete()`.
   */
  async #saveAnswer(answer: UnsavedRegistration, call: QueuedComplete) {
    newestAnswer.set(answer.authKeyThumbprint, answer)
    call.onLate = () => {
      this.#unsaved = answer
    }
    return await this.#acknowledge(answer)
  }

  async #finish(
    result: DecodedDeviceRegistration,
    authKeyThumbprint: string,
    thumbprintBytes: Uint8Array,
    codeSecret: Uint8Array | null,
    call: QueuedComplete,
  ): Promise<DeviceRegistrationResult> {
    switch (result.status) {
      case 'ACTIVE':
        // Keep the server-assigned authKeyId as the JWS kid, but retain the
        // local key's thumbprint alongside it. `DaaClient.forUser` checks this
        // pairing every time it resolves the key for a signed operation.
        //
        // The acknowledgement records the server-assigned identifiers beside
        // the key. That record is what `SecureKeyStore.resolveExisting` reads
        // back without creating a key: `authKeyId` is the `kid` the service
        // looks the key up by. It is an upsert, so a re-registration of the
        // same key that assigned new identifiers replaces the stored ones.
        //
        // No await before the acknowledgement: the queued call's deadline can
        // only pass at an await, and a late call must not overwrite the
        // identifiers a newer Complete for the key stored.
        const boundContext = bindAuthKeyToContext(result.context, authKeyThumbprint)
        const answer: UnsavedRegistration = Object.freeze({
          result: Object.freeze({ ...result, context: boundContext }),
          authKeyThumbprint,
          registration: {
            authKeyId: result.context.deviceContext.authKeyId,
            ownerBindingId: result.context.deviceContext.ownerBindingId,
          },
        })
        return await this.#saveAnswer(answer, call)
      case 'PENDING_ACTIVATION':
        // Approved from another device: the key is the account's, so its
        // identifiers are final and are stored now, letting
        // `DaaClient.restore` return the ACTIVE context once `readyAt` passes
        // (before then DAA answers it with `device_pending`). No context is
        // returned here, so nothing can sign before `readyAt`. A failed save
        // is retried as for `ACTIVE`.
        return await this.#saveAnswer(
          Object.freeze({
            result: Object.freeze({
              status: 'PENDING_ACTIVATION',
              authKeyId: result.authKeyId,
              readyAt: result.readyAt,
            }),
            authKeyThumbprint,
            registration: { authKeyId: result.authKeyId, ownerBindingId: result.ownerBindingId },
          }),
          call,
        )
      case 'PENDING_APPROVAL':
        if (codeSecret === null) {
          // Only a key already waiting from a registration sent with
          // `addDeviceApproval` on: there is no secret to show its code from.
          throw contractViolation(
            'DAA returned pending_approval for a registration sent without codeSeal; turn on addDeviceApproval',
          )
        }
        return Object.freeze({
          status: 'PENDING_APPROVAL',
          pendingApproval: newPendingDeviceApproval({
            requestId: result.requestId,
            authKeyId: result.authKeyId,
            expiresAt: result.expiresAt,
            codeNonce: result.codeNonce,
            authKeyThumbprint,
            authKey: this.#key(),
            // `null` when DAA's seal for the request isn't this device's:
            // the code is unavailable and nothing is sent for it.
            codeSecret: codeSecretForRequest(
              authKeyThumbprint,
              thumbprintBytes,
              codeSecret,
              result.requestId,
              result.codeSeal,
            ),
            transport: this.#transport,
          }),
        })
      default: {
        const exhaustive: never = result
        void exhaustive
        throw contractViolation('device registration status is not in the closed set')
      }
    }
  }
}

async function readAuthKey(authKey: OwnerAuthKey): Promise<{
  deviceKeyPublicKey: string
  authKeyThumbprint: string
  thumbprintBytes: Uint8Array
}> {
  const deviceKeyPublicKey = await authKey.publicKeySpkiBase64Url()
  if (!AUTH_KEY_PUBLIC_KEY.test(deviceKeyPublicKey)) {
    throw contractViolation(
      'AuthKey public key must be a 122-character unpadded Base64URL P-256 SPKI',
    )
  }
  const authKeyThumbprint = await authKey.thumbprint()
  const thumbprintBytes = canonicalBytes32(authKeyThumbprint)
  if (thumbprintBytes === null) {
    throw contractViolation('AuthKey thumbprint must be a 43-character unpadded Base64URL digest')
  }
  return { deviceKeyPublicKey, authKeyThumbprint, thumbprintBytes }
}

/**
 * Check the optional `complete()` input and build the `riskSignals` member.
 *
 * The enclave refuses a registration body whose `riskSignals` has any member
 * besides these three, or a member that is not a string, so an unknown or
 * malformed member is refused here rather than dropped: the caller learns of
 * it before a registration is spent. Building a new object rather than
 * forwarding the caller's also fixes the member order in the signed bytes.
 */
function completeRiskSignals(
  input: { readonly riskSignals?: DeviceRegistrationRiskSignals } | undefined,
): DeviceRegistrationRiskSignals | undefined {
  if (input === undefined) return undefined
  requireBodyObject(input, 'complete input')
  requireKnownProperties(input, COMPLETE_INPUT_PROPERTIES, 'complete input')
  const { riskSignals } = input
  if (riskSignals === undefined) return undefined
  requireBodyObject(riskSignals, 'registration risk signals')
  requireKnownProperties(riskSignals, RISK_SIGNAL_PROPERTIES, 'registration risk signals')
  const { ipAddress, sessionId, deviceId } = riskSignals
  requireOptionalRiskSignal(ipAddress, 'ipAddress')
  requireOptionalRiskSignal(sessionId, 'sessionId')
  requireOptionalRiskSignal(deviceId, 'deviceId')
  // None of the members is required, so `{}` is a valid `riskSignals` (the
  // enclave and DAA both accept it) and is sent as the empty object the caller
  // passed, as on transfers and withdrawals.
  return {
    ...(ipAddress === undefined ? {} : { ipAddress }),
    ...(sessionId === undefined ? {} : { sessionId }),
    ...(deviceId === undefined ? {} : { deviceId }),
  }
}

/** `complete()`'s `confirmAddDevice`: whether the user confirmed adding this device. */
function completeConfirmation(input: { readonly confirmAddDevice?: boolean } | undefined): boolean {
  const confirmAddDevice = input?.confirmAddDevice
  if (confirmAddDevice !== undefined && typeof confirmAddDevice !== 'boolean') {
    throw contractViolation('confirmAddDevice must be a boolean')
  }
  return confirmAddDevice === true
}

function requireOptionalRiskSignal(value: string | undefined, name: string): void {
  if (value !== undefined && (typeof value !== 'string' || value.length === 0)) {
    throw contractViolation(`registration risk signal ${name} must be a non-empty string`)
  }
}
