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

// Stable SDK error model. Unknown DAA codes remain observable as
// `api` and are never guessed retryable. Errors never expose Owner grants, JWS
// values, raw key material, native key handles, or sealed server state.
//
// `device_revoked` and `owner_binding_invalid` are reserved: DAA returns no
// code that produces them, so the SDK never throws them. They stay in the type
// so that a later DAA code does not change the public type.
//
// `clock_skew` is a local classification, not a DAA code. It is not a
// credential problem and not a reason for an application to fall back to social
// login or delete its AuthKey: see `clockSkew` below.
//
// `user_cancelled` is a local classification, not a DAA code. It is not a
// credential problem: an application keeps its AuthKey and does not start a
// login on its own. See `userCancelled` below.
//
// The four `device_*` registration kinds are DAA codes that Device Registration
// Complete returns when a new device joins an account that already has one.
// Each is a different state with a different next step for the app, so each
// gets its own kind rather than `api`. See `deviceRegistrationFailure` below.
//
// `registration_not_saved` is a local classification, not a DAA code: DAA
// registered the device, and only saving that on this device failed. See
// `registrationNotSaved` below.
//
// `matching_code_unavailable` is a local classification, not a DAA code: see
// `matchingCodeUnavailable` below.
//
// The four kinds `DaaUserClient.approveDevice` adds are for the device that
// approves a new one. `matching_code_mismatch` and `device_approval_not_ready`
// are local classifications; `device_approval_invalid` and
// `device_approval_busy` are DAA codes. See `deviceApprovalFailure` below.
//
// `device_pending` is DAA's `DEVICE_PENDING` on a signed request: the signing
// key is approved but in its cool-down, or still waiting for approval. See
// `devicePending` below.

export type DaaSdkError =
  | { kind: 'transport'; retryable: boolean; idempotencyKey?: string }
  | { kind: 'api'; httpStatus: number; daaStatusCode?: string | number; retryable: boolean }
  | { kind: 'local_user_authentication_required' }
  | { kind: 'device_lock_not_set' }
  | { kind: 'device_not_supported' }
  | { kind: 'key_invalidated' }
  | { kind: 'login_request_expired' }
  | { kind: 'owner_grant_invalid' }
  | { kind: 'owner_grant_expired' }
  | { kind: 'owner_binding_invalid' }
  | { kind: 'device_not_initialized' }
  | { kind: 'device_revoked' }
  | { kind: 'idempotency_conflict'; idempotencyKey: string; correlationId?: string }
  | { kind: 'contract_violation'; correlationId?: string }
  | { kind: 'clock_skew'; correlationId?: string }
  | { kind: 'user_cancelled' }
  | { kind: 'device_registration_limit'; retryAfterSeconds?: number; correlationId?: string }
  | { kind: 'device_denied'; correlationId?: string }
  | { kind: 'device_approval_conflict'; correlationId?: string }
  | { kind: 'device_approval_unavailable'; correlationId?: string }
  | { kind: 'registration_not_saved' }
  | { kind: 'matching_code_unavailable' }
  | { kind: 'matching_code_mismatch' }
  | { kind: 'device_approval_not_ready' }
  | { kind: 'device_approval_invalid'; correlationId?: string }
  | { kind: 'device_approval_busy'; correlationId?: string }
  | { kind: 'device_pending'; correlationId?: string }

/**
 * An Error carrying a structured `DaaSdkError`. The SDK throws this so callers
 * get the stable model (`err.detail.kind`) instead of raw platform text.
 */
export class DaaError extends Error {
  readonly detail: DaaSdkError
  // The originating error. Kept off `message` (so it never lands in logs by
  // default) but available to a host that deliberately inspects `err.cause`.
  readonly cause: unknown

  constructor(detail: DaaSdkError, message: string, cause: unknown = undefined) {
    super(message)
    this.name = 'DaaError'
    this.detail = detail
    this.cause = cause
    // Keep `cause` non-enumerable so JSON.stringify and crash reporters that
    // walk own enumerable properties do not export the raw native error (its
    // code / userInfo / native stack). It stays readable via `err.cause`.
    Object.defineProperty(this, 'cause', { enumerable: false })
  }
}

/** Narrow an unknown caught value to `DaaError` (so callers can read `.detail`). */
export function isDaaError(err: unknown): err is DaaError {
  return err instanceof DaaError
}

/** A local boundary/contract check failed (no request was sent). */
export function contractViolation(message: string, correlationId?: string | null): DaaError {
  if (correlationId === undefined || correlationId === null) {
    return new DaaError({ kind: 'contract_violation' }, `DAA: ${message}`)
  }
  return new DaaError(
    { kind: 'contract_violation', correlationId },
    `DAA: ${message}${requestIdSuffix(correlationId)}`,
  )
}

/**
 * A correlation id is a server-supplied header value, and it reaches
 * `DaaError.message` — which a consuming app is likely to log verbatim. A header
 * carrying CR, LF, or other control characters could therefore forge log lines,
 * so only printable ASCII is interpolated.
 *
 * This does not cost the value: a correlation id is printable, so the message
 * carries the exact header. Only one already carrying control characters comes
 * through altered, and the missing characters are the ones that made it unsafe.
 * Where the error model carries the field — `contract_violation` — the detail
 * still holds it exactly, for a caller reading it deliberately rather than
 * logging it.
 */
function messageSafe(correlationId: string): string {
  return correlationId.replace(/[^\x20-\x7e]/g, '')
}

/** The ` (requestId=…)` message suffix, or nothing when there is no correlation id. */
function requestIdSuffix(correlationId: string | null): string {
  return correlationId === null ? '' : ` (requestId=${messageSafe(correlationId)})`
}

/**
 * A successful response could not be read as the contract's shape.
 *
 * The same `contract_violation` kind as a local check: the model describes a
 * broken contract, not which side broke it, and a caller's recovery is the same
 * either way — the call cannot be made to succeed by retrying it. What
 * distinguishes this one is `correlationId`, the provider's `X-Request-Id`, which
 * is what makes it diagnosable server-side.
 *
 * Nothing derived from the response *body* is carried. The body is the thing the
 * SDK could not vouch for; a misrouted or intercepted response must not be able
 * to put its own text into a consumer's logs. Not even the name of the field that
 * was missing goes in.
 */
export function malformedResponse(correlationId: string | null): DaaError {
  const detail: DaaSdkError =
    correlationId === null
      ? { kind: 'contract_violation' }
      : { kind: 'contract_violation', correlationId }
  return new DaaError(
    detail,
    `DAA: the response did not match the DAA API contract${requestIdSuffix(correlationId)}`,
  )
}

/**
 * A DAA API call returned an unexpected status.
 *
 * `retryable` is decided by the HTTP status alone. A caller may safely retry
 * `429` and `5xx` responses; write retries must reuse the original body and
 * idempotency key. Other `4xx` responses will not become successes on a second
 * attempt. The DAA status code is carried for logging and support but is
 * deliberately **not** consulted — an unknown DAA code stays observable and is
 * never guessed retryable.
 *
 * `correlationId` goes in the message and **not** on the detail, because the
 * `api` variant does not model one — the error model puts the field on
 * `contract_violation` only, and the SDK does not widen the `api` type to carry
 * it. Sanitising costs nothing here: a correlation id is printable, so the
 * message copy is the exact header. Only a header already carrying control
 * characters differs, and that value is not one to hand back untouched.
 */
export function apiFailure(args: {
  httpStatus: number
  daaStatusCode: string | number | null
  correlationId: string | null
}): DaaError {
  const retryable = args.httpStatus === 429 || args.httpStatus >= 500
  const detail: DaaSdkError = {
    kind: 'api',
    httpStatus: args.httpStatus,
    retryable,
    ...(args.daaStatusCode === null ? {} : { daaStatusCode: args.daaStatusCode }),
  }
  return new DaaError(
    detail,
    `DAA: API call failed (status=${args.httpStatus})${requestIdSuffix(args.correlationId)}`,
  )
}

/**
 * The consumer's transport threw instead of returning a response.
 *
 * The error model calls this `transport`. A throw from `DaaTransport.send` does
 * not say whether the request reached DAA. Cancellation after transport
 * submission remains an ambiguous result and follows the retry rules; a throw
 * from the transport leaves the same unknown outcome. The retry rule is to
 * retry with the same body bytes and the same idempotency key. That is why
 * `retryable` is `true`, and why the idempotency key of the request handed to
 * the transport, when its body has one, goes on the detail: it is the key the
 * retry must reuse.
 *
 * The thrown value is the consumer's own error. It is kept as `cause`, not
 * copied into `message`: the SDK cannot vouch for its text, and `message` is
 * what crash reporters log by default.
 *
 * Every `DaaUserClient` operation reports a transport throw this way. The three
 * login calls (Prepare, Social Session, and Device Registration Complete) do
 * not: they rethrow the consumer's error unchanged, because the SDK mints their
 * idempotency keys itself and does not let a caller resend the same bytes, so
 * `retryable: true` would not be true for them.
 */
export function transportFailure(cause: unknown, idempotencyKey?: string): DaaError {
  const detail: DaaSdkError =
    idempotencyKey === undefined
      ? { kind: 'transport', retryable: true }
      : { kind: 'transport', retryable: true, idempotencyKey }
  return new DaaError(detail, 'DAA: the transport failed before a response was received', cause)
}

/**
 * The pending login request expired (`410`).
 *
 * The contract's rule for the Prepare and Social Session calls: "An exact retry
 * after expiry returns `410`; the SDK starts a new logical attempt with a fresh,
 * permanently unused key." So the caller's recovery is a new `prepareSocialLogin`,
 * not a retry, and the expired key is never reused.
 *
 * `correlationId`, the response's `X-Request-Id`, goes in the message only, as
 * on `api`. The error model puts a correlation id on `contract_violation`;
 * `idempotency_conflict` also carries it, as an optional field (see
 * {@link idempotencyConflict}), and this variant does not.
 */
export function loginRequestExpired(correlationId: string | null): DaaError {
  return new DaaError(
    { kind: 'login_request_expired' },
    `DAA: the login request has expired${requestIdSuffix(correlationId)}`,
  )
}

/**
 * An idempotency key was reused with different request bytes: a `409` with
 * `IDEMPOTENCY_KEY_REUSED` (`420034`). Another `409` is not this error.
 *
 * The key goes on the detail so a caller can correlate the conflict; it stays
 * out of `message` because that string is what crash reporters log by default.
 * The response's `X-Request-Id` is the server's id, not the caller's, so it goes
 * in both, in the shape `contract_violation` uses: a host that reports
 * `err.detail` rather than the message can still trace the conflict
 * server-side. The error model puts a correlation id on `contract_violation`;
 * `idempotency_conflict` also carries it, as an optional field.
 */
export function idempotencyConflict(
  idempotencyKey: string,
  correlationId: string | null,
): DaaError {
  const detail: DaaSdkError =
    correlationId === null
      ? { kind: 'idempotency_conflict', idempotencyKey }
      : { kind: 'idempotency_conflict', idempotencyKey, correlationId }
  return new DaaError(
    detail,
    `DAA: idempotency key was reused with a different request${requestIdSuffix(correlationId)}`,
  )
}

/**
 * DAA refused a registered-device authorization as invalid
 * (`DEVICE_AUTHORIZATION_INVALID`), and the authorization's own `iat`/`exp`
 * fail DAA's 60-second freshness rule against the response's HTTP `Date`.
 *
 * The device clock was wrong when the authorization was signed, so the
 * recovery is to correct the device time and send a newly signed request — not
 * to treat the AuthKey as rejected. A prepared contract execution cannot be
 * re-signed: `submit` resends the authorization made at `prepare`, so correcting
 * the clock does not help it; prepare a new execution instead, as for an expired
 * authorization (see `ContractExecutionsClient.submit`). `Date` is not signed,
 * so it is used only to choose this classification; its value is not carried on
 * the error.
 */
export function clockSkew(correlationId: string | null): DaaError {
  const detail: DaaSdkError =
    correlationId === null ? { kind: 'clock_skew' } : { kind: 'clock_skew', correlationId }
  const suffix = correlationId === null ? '' : ` (requestId=${messageSafe(correlationId)})`
  return new DaaError(
    detail,
    `DAA: the device authorization was rejected and the device clock differs from the service clock${suffix}`,
  )
}

/**
 * The user dismissed the device's user-authentication prompt (biometrics or
 * device credential) for an AuthKey operation.
 *
 * Deliberate user intent, not a credential problem: the AuthKey is untouched
 * and nothing was sent. The caller keeps the key and lets the user try again
 * when they choose. For a signed request, that means sending it again. For
 * Device Registration Complete the pending registration is used up, so trying
 * again means a new login started by the user. That login reuses the same
 * AuthKey.
 */
export function userCancelled(cause: unknown = undefined): DaaError {
  return new DaaError({ kind: 'user_cancelled' }, 'DAA: the user cancelled authentication', cause)
}

/**
 * DAA refused a signed request because the signing key can't sign yet
 * (`DEVICE_PENDING`, `420118`, `409`): it was approved from another device and
 * is in the account's cool-down until its `readyAt`, or it is still waiting
 * for approval. `restore`, `refreshContext` and every signed write report it.
 * Nothing changed on DAA and the key stays valid: keep it, wait (follow
 * `watchDeviceStatus` until `active`), then call `restore` again. Never
 * `forgetLocalKey` or start a new login for it.
 */
export function devicePending(correlationId: string | null = null): DaaError {
  return new DaaError(
    correlationId === null ? { kind: 'device_pending' } : { kind: 'device_pending', correlationId },
    `DAA: this device can't sign yet; wait until it is active${requestIdSuffix(correlationId)}`,
  )
}

/**
 * This device can't show the matching code for its add-a-device request: DAA
 * returned the request with a `codeSeal` that this device's code secret
 * doesn't open. The request was sealed with a secret this SDK no longer holds
 * (the app restarted while it was waiting, or a registration that timed out
 * reached DAA late). A code shown now could never match, so
 * `PendingDeviceApproval.getMatchingCode()` and `sendCodeSecret()` throw this
 * instead, and nothing is sent. Tell the user to wait until the request's
 * `expiresAt` and sign in again: that opens a new request this device can show
 * the code for.
 */
export function matchingCodeUnavailable(): DaaError {
  return new DaaError(
    { kind: 'matching_code_unavailable' },
    "DAA: this device can't show the matching code for this request; sign in again after it expires",
  )
}

/**
 * Device Registration Complete succeeded, and DAA has this device's AuthKey
 * `ACTIVE` (or `PENDING_ACTIVATION`), but saving the `authKeyId` and
 * `ownerBindingId` it returned on this device failed (for example a Keychain or
 * Keystore write error). Until they are saved, session restore can't find the key, and a new login with it fails with
 * DAA's `AUTH_KEY_BINDING_CONFLICT`. Call `complete()` on the same
 * `PendingDeviceRegistration` again: it sends nothing and retries only the save.
 * The native error is on `cause`, never in the message. A save that fails
 * because the key is gone (`key_invalidated`, `device_not_initialized`) throws
 * that kind instead: retrying could never succeed.
 */
export function registrationNotSaved(cause: unknown): DaaError {
  return new DaaError(
    { kind: 'registration_not_saved' },
    'DAA: the device is registered, but saving its registration on this device failed; call complete() again',
    cause,
  )
}

/**
 * The add-a-device states Device Registration Complete can refuse with, by the
 * DAA code it sends. What the app does next differs for each:
 *
 * - `device_registration_limit` (`DEVICE_REGISTRATION_LIMIT`, `420109`, `429`):
 *   the account had 5 add-a-device requests in the last 10 minutes. Wait
 *   `retryAfterSeconds` (from `Retry-After`, when the response has a whole
 *   number of seconds there) and sign in again.
 * - `device_denied` (`DEVICE_DENIED`, `420111`, `403`): the user declined this
 *   key with Not me on another device, so this key can't ask again.
 * - `device_approval_conflict` (`DEVICE_APPROVAL_CONFLICT`, `420112`, `409`):
 *   another new device was already waiting, so DAA cancelled both requests.
 *   Both devices must sign in again.
 * - `device_approval_unavailable` (`DEVICE_APPROVAL_UNAVAILABLE`, `420113`,
 *   `409`): the account has no active device that could approve this one. If a
 *   device is in its cool-down, signing in again after it ends works;
 *   otherwise the user must recover the account.
 *
 * In every case this `PendingDeviceRegistration` is used up: trying again
 * needs a new login.
 * `correlationId`, the response's `X-Request-Id`, goes on the detail and in
 * the message, as on `contract_violation`.
 */
export function deviceRegistrationFailure(
  kind:
    | 'device_registration_limit'
    | 'device_denied'
    | 'device_approval_conflict'
    | 'device_approval_unavailable',
  correlationId: string | null,
  retryAfterSeconds: number | null = null,
): DaaError {
  const correlation = correlationId === null ? {} : { correlationId }
  const detail: DaaSdkError =
    kind === 'device_registration_limit'
      ? { kind, ...(retryAfterSeconds === null ? {} : { retryAfterSeconds }), ...correlation }
      : { kind, ...correlation }
  return new DaaError(
    detail,
    `DAA: ${DEVICE_REGISTRATION_MESSAGES[kind]}${requestIdSuffix(correlationId)}`,
  )
}

const DEVICE_REGISTRATION_MESSAGES = Object.freeze({
  device_registration_limit: 'too many add-a-device requests on this account recently',
  device_denied: 'this device was declined on this account',
  device_approval_conflict:
    'another device was waiting for approval, so both requests were cancelled',
  device_approval_unavailable: 'this account has no active device that can approve a new device',
})

/**
 * Why `DaaUserClient.approveDevice` refused, and what the app does next:
 *
 * - `matching_code_mismatch` (local): the code the user typed is not the one
 *   the new device shows. Nothing was signed or sent, and no biometric prompt
 *   was shown. Let the user type it again.
 * - `device_approval_not_ready` (local): the new device has not sent its code
 *   secret yet, so the code can't be checked. Nothing was signed or sent.
 *   Try again in a few seconds.
 * - `device_approval_invalid` (`DEVICE_APPROVAL_INVALID`, `420117`, `409`, or
 *   the request is no longer in the device list): the request is not waiting
 *   any more. It expired, was decided on another device, or was cancelled.
 *   Don't retry; the new device signs in again if the user still wants it.
 * - `device_approval_busy` (`DEVICE_APPROVAL_BUSY`, `420120`, `409`): the
 *   account changed while DAA was approving. Call `approveDevice` again; it
 *   signs the same approval body again, so the user sees the biometric prompt again.
 *
 * `correlationId`, the response's `X-Request-Id`, goes on the two DAA kinds'
 * detail and in the message, as on `contract_violation`.
 */
export function deviceApprovalFailure(
  kind:
    | 'matching_code_mismatch'
    | 'device_approval_not_ready'
    | 'device_approval_invalid'
    | 'device_approval_busy',
  correlationId: string | null = null,
  cause: unknown = undefined,
): DaaError {
  const detail: DaaSdkError =
    kind === 'device_approval_invalid' || kind === 'device_approval_busy'
      ? { kind, ...(correlationId === null ? {} : { correlationId }) }
      : { kind }
  return new DaaError(
    detail,
    `DAA: ${DEVICE_APPROVAL_MESSAGES[kind]}${requestIdSuffix(correlationId)}`,
    cause,
  )
}

const DEVICE_APPROVAL_MESSAGES = Object.freeze({
  matching_code_mismatch: 'the typed code is not the code the new device shows',
  device_approval_not_ready: 'the new device has not sent its code secret yet',
  device_approval_invalid: 'the device request is no longer waiting for approval',
  device_approval_busy: 'the account changed while approving; approve again',
})

// The codes the native secure-key modules send. iOS async functions reject
// without a code and Expo prefixes the message ("Calling the '…' function has
// failed\n→ Caused by: …"), so the iOS module also starts each message with
// its code in brackets. Same rule as `mapNativeScaError`: a known `code` wins;
// otherwise the tag at the start of the innermost cause; otherwise none. The
// message is read only for that tag and never reaches `.message`.
const NATIVE_SECURE_KEY_CODES: ReadonlySet<string> = new Set([
  'USER_CANCELLED',
  'USER_AUTH_REQUIRED',
  'NOT_INITIALIZED',
  'DEVICE_LOCK_NOT_SET',
  'DEVICE_NOT_SUPPORTED',
  'KEY_INVALIDATED',
  'MATCHING_CODE_MISMATCH',
])
const CAUSE_SEPARATOR = '→ Caused by: '
const CODE_TAG = /^\[([A-Z_]+)\]/

function nativeSecureKeyCode(err: unknown): string | undefined {
  const fields = err as { code?: unknown; message?: unknown } | null | undefined
  const code = fields?.code
  if (typeof code === 'string' && NATIVE_SECURE_KEY_CODES.has(code)) {
    return code
  }
  const message = fields?.message
  if (typeof message !== 'string') {
    return undefined
  }
  const at = message.lastIndexOf(CAUSE_SEPARATOR)
  const innermost = at < 0 ? message : message.slice(at + CAUSE_SEPARATOR.length)
  const tag = CODE_TAG.exec(innermost)?.[1]
  return tag !== undefined && NATIVE_SECURE_KEY_CODES.has(tag) ? tag : undefined
}

/**
 * Map an error thrown by the native secure-key module onto `DaaSdkError`. The
 * raw native message is never propagated into `.message` — it can contain
 * keystore/enclave internals that must not reach host-app logs — but is retained
 * as `.cause` for deliberate inspection.
 *
 * An already-structured `DaaError` passes through unchanged. Otherwise a stable
 * native code (the error's `code`, or on iOS the `[CODE]` tag on the innermost
 * cause) maps the known custody states; anything else collapses to
 * `contract_violation`.
 */
export function mapNativeError(err: unknown): DaaError {
  if (err instanceof DaaError) {
    return err
  }
  const code = nativeSecureKeyCode(err)
  if (code === 'USER_CANCELLED') {
    // Checked ahead of USER_AUTH_REQUIRED on purpose: a dismissed prompt is the
    // user's choice, not a failed or unavailable authentication.
    return userCancelled(err)
  }
  if (code === 'MATCHING_CODE_MISMATCH') {
    // Native's own typed-code check, before its biometric prompt.
    // `approveDevice` checks first, so this is reached only if the two disagree.
    return deviceApprovalFailure('matching_code_mismatch', null, err)
  }
  if (code === 'USER_AUTH_REQUIRED') {
    return new DaaError(
      { kind: 'local_user_authentication_required' },
      'DAA: user authentication is required',
      err,
    )
  }
  if (code === 'NOT_INITIALIZED') {
    return new DaaError(
      { kind: 'device_not_initialized' },
      'DAA: secure key is not initialized',
      err,
    )
  }
  // The next three are device states the user can't fix by trying the prompt
  // again, so each gets its own kind rather than
  // `local_user_authentication_required` ("try again") or `contract_violation`.
  // On Android `device_not_supported` can also be a temporary hardware or
  // keystore failure; docs/native-secure-key.md says how apps should treat it.
  if (code === 'DEVICE_LOCK_NOT_SET') {
    return new DaaError(
      { kind: 'device_lock_not_set' },
      'DAA: the device has no screen lock or biometric set up',
      err,
    )
  }
  if (code === 'DEVICE_NOT_SUPPORTED') {
    return new DaaError(
      { kind: 'device_not_supported' },
      'DAA: secure hardware is unavailable for this operation',
      err,
    )
  }
  if (code === 'KEY_INVALIDATED') {
    return new DaaError(
      { kind: 'key_invalidated' },
      'DAA: the device key was invalidated and cannot be recovered',
      err,
    )
  }
  return new DaaError(
    { kind: 'contract_violation' },
    'DAA: native secure-key operation failed',
    err,
  )
}
