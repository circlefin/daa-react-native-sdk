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

// Signed public POST/GET: either serialize-once body bytes, or no body at all,
// plus a fresh `X-Device-Authorization` compact JWS.
//
// Signed v1 operations carry `query = null`. Failures are classified on the
// numeric DAA status code only, through `wire/daaStatusCodes.ts`.
// An invalid, missing, replayed, or mismatched authorization becomes
// `contract_violation` — the credential rejection a caller must handle on every
// signed request. The one exception is a `DEVICE_AUTHORIZATION_INVALID` whose
// own `iat`/`exp` fail DAA's 60-second freshness rule against the response's
// HTTP `Date`: that is `clock_skew` (see `isClockSkewed`). A `409` whose
// body carries `IDEMPOTENCY_KEY_REUSED` (`420034`) becomes
// `idempotency_conflict`, with the key recovered from the same request bytes
// that were signed and sent, not the (unsigned) response body; the caller
// reconciles the original operation rather than replacing the key.
//
// DAA has no code for an expired device authorization, a missing one, or a
// revoked credential: it reports them as `DEVICE_AUTHORIZATION_INVALID` or,
// on context refresh, `DEVICE_AUTHORIZATION_REQUEST_MISMATCH`, and the SDK
// classifies the code it receives. So a signed call is sent once, with no
// fresh-JWS retry, and no DAA response produces `device_revoked`. A
// non-numeric string `code` is `api`, even when it is the name of one of these
// conditions or of a row this mapping classifies.
//
// `AccountsClient.create` (`create_account`),
// `TransfersClient.create` (`transfer`), and `WithdrawalsClient.create`
// (`withdrawal`) call `postSignedResource`. `ContractExecutionsClient`
// (`contract_execution`) splits the same POST in two —
// `authorizeSignedPost` once, then `postAuthorizedResource` for the first send
// and every retry — because DAA requires a replay to carry the originally
// accepted authorization, not a fresh one; see
// `models/PreparedContractExecution.ts`. `DaaUserClient.refreshContext`
// (`get_device_context`) calls `getSignedResource` — the device-authorization
// contract treats "signed context refresh" alongside protected writes, and
// `securekey/SecureKey.ts` lists it alongside them as one of the defined DAA
// operations signing is reachable for.

import {
  authorizeExactRequest,
  DEVICE_AUTHORIZATION_HEADER,
  deviceAuthorizationProfile,
  idempotencyKeyFromExactBody,
  jwsSegmentJson,
  type DeviceAuthorizationOperation,
} from '../auth/deviceAuthorization'
import {
  apiFailure,
  clockSkew,
  contractViolation,
  devicePending,
  idempotencyConflict,
  type DaaError,
} from '../errors'
import type { OwnerAuthKeyResolver } from '../securekey/ownerAuthKeyResolver'
import type { DeviceApprovalCheck, OwnerAuthKey } from '../securekey/SecureKey'
import type { DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'
import { headerValueIgnoringCase, httpDateMillis } from '../transport/headers'
import { isDaaStatus } from '../wire/daaStatusCodes'
import { readDaaStatusCode } from '../wire/errorEnvelope'
import { decodeResourceResponse } from './resourceRequest'

/**
 * What a resource client needs to authorize a signed write: the same pair
 * `postSignedResource` takes, except the key is resolved when a write is
 * actually made rather than held from the moment `forUser` returns.
 *
 * The two halves come from the same `ACTIVE` Device Registration Complete.
 * `authKeyId` is the `DeviceContext` value the service assigned; the key itself
 * is enclave-held and is not a field on that decoded result, so it is
 * re-resolved by the `{appId, environment, clientEntityId}` alias login
 * already used.
 *
 * Passed as one required value, because the failure this prevents is
 * `DaaClient.forUser` validating a user context and then building the
 * operations surface without it — leaving every write with nothing to sign
 * with. A required constructor parameter makes that omission a compile error.
 *
 * Not on the public entry. A consumer holding one could reach
 * `OwnerAuthKey.signExactBytes`, which is the generic signing surface this SDK
 * deliberately does not expose.
 */
export type DaaUserSigning = Readonly<{
  /** Resolves the installation AuthKey. Signing fails closed until it is registered. */
  resolveAuthKey: OwnerAuthKeyResolver
  /** `DeviceContext.authKeyId`, which becomes the authorization JWS `kid`. */
  authKeyId: string
  /**
   * The Owner this key signs for, from the same context. Unsigned reads that
   * DAA scopes by Owner, such as the device list an approval reads, need it.
   */
  clientEntityId: string
}>

export type PostSignedResourceOptions<T> = Readonly<{
  transport: DaaTransport
  operation: DeviceAuthorizationOperation
  authKey: OwnerAuthKey
  authKeyId: string
  /** Final serialized bytes. Hashed and sent as this same slice. */
  bodyBytes: Uint8Array
  expectedStatus: number
  decode: (value: unknown) => T
}>

/** Execute a public POST with a fresh registered-device authorization header. */
export async function postSignedResource<T>({
  transport,
  operation,
  authKey,
  authKeyId,
  bodyBytes,
  expectedStatus,
  decode,
}: PostSignedResourceOptions<T>): Promise<T> {
  const profile = deviceAuthorizationProfile(operation)
  if (profile.method !== 'POST') {
    throw contractViolation('postSignedResource only sends POST registry operations')
  }

  return postAuthorizedResource({
    transport,
    operation,
    bodyBytes,
    authorization: await authorizeSignedPost({ operation, authKey, authKeyId, bodyBytes }),
    expectedStatuses: [expectedStatus],
    decode,
  })
}

export type GetSignedResourceOptions<T> = Readonly<{
  transport: DaaTransport
  operation: DeviceAuthorizationOperation
  authKey: OwnerAuthKey
  authKeyId: string
  expectedStatus: number
  decode: (value: unknown) => T
}>

/** No body to serialize for a bodyless signed read; the signature hashes the empty byte array. */
const EMPTY_BODY = new Uint8Array(0)

/**
 * Execute a public GET with a fresh registered-device authorization header.
 *
 * The only registry operation this reaches is `get_device_context`
 * (`DaaUserClient.refreshContext`). There is no request body to serialize or
 * sign over: `authorizeExactRequest` hashes the empty byte array per the
 * bodyless-request rule, and nothing is sent as a request entity — the same
 * bodyless shape `resourceRequest.ts`'s unsigned `readResource` sends.
 */
export async function getSignedResource<T>({
  transport,
  operation,
  authKey,
  authKeyId,
  expectedStatus,
  decode,
}: GetSignedResourceOptions<T>): Promise<T> {
  const profile = deviceAuthorizationProfile(operation)
  if (profile.method !== 'GET') {
    throw contractViolation('getSignedResource only sends GET registry operations')
  }

  const authorization = await authorizeExactRequest({
    authKey,
    authKeyId,
    operation,
    bodyBytes: EMPTY_BODY,
  })
  const response = await sendSignedGet({
    transport,
    path: profile.canonicalPath,
    authorization,
  })

  if (response.status !== expectedStatus) {
    throw mapSignedRequestFailure(response, EMPTY_BODY, authorization)
  }
  return decodeResourceResponse({ response, expectedStatus, decode })
}

function sendSignedGet(args: {
  transport: DaaTransport
  path: string
  authorization: string
}): Promise<DaaHttpResponse> {
  return args.transport.send({
    method: 'GET',
    path: args.path,
    query: null,
    headers: {
      [DEVICE_AUTHORIZATION_HEADER]: args.authorization,
    },
    bodyBytes: null,
  })
}

function sendAuthorizedPost(args: {
  transport: DaaTransport
  path: string
  bodyBytes: Uint8Array
  authorization: string
}): Promise<DaaHttpResponse> {
  return args.transport.send({
    method: 'POST',
    path: args.path,
    query: null,
    headers: {
      'Content-Type': 'application/json',
      [DEVICE_AUTHORIZATION_HEADER]: args.authorization,
    },
    bodyBytes: args.bodyBytes,
  })
}

export type AuthorizeSignedPostOptions = Readonly<{
  operation: DeviceAuthorizationOperation
  authKey: OwnerAuthKey
  authKeyId: string
  /** Final serialized bytes. The returned authorization is bound to this slice. */
  bodyBytes: Uint8Array
  /** Required for `approve_device` only; see `DeviceAuthorizationRequest.approval`. */
  approval?: DeviceApprovalCheck
}>

/**
 * Sign a POST registry operation's authorization over exact bytes, without
 * sending anything. The signing half of {@link postSignedResource}.
 */
export async function authorizeSignedPost({
  operation,
  authKey,
  authKeyId,
  bodyBytes,
  approval,
}: AuthorizeSignedPostOptions): Promise<string> {
  if (deviceAuthorizationProfile(operation).method !== 'POST') {
    throw contractViolation('authorizeSignedPost only signs POST registry operations')
  }
  return authorizeExactRequest({
    authKey,
    authKeyId,
    operation,
    bodyBytes,
    ...(approval === undefined ? {} : { approval }),
  })
}

export type PostAuthorizedResourceOptions<T> = Readonly<{
  transport: DaaTransport
  operation: DeviceAuthorizationOperation
  /** The exact bytes `authorization` was signed over. */
  bodyBytes: Uint8Array
  /** A compact JWS from {@link authorizeSignedPost}, sent unchanged. */
  authorization: string
  /** Every status that is a success for this operation, each decoded the same way. */
  expectedStatuses: readonly number[]
  decode: (value: unknown) => T
  /**
   * Endpoint-specific classification of an unexpected status, as on
   * `postResource`. A non-`null` result is thrown; `null` leaves the response
   * to the common signed-request mapping.
   */
  failure?: (response: DaaHttpResponse) => DaaError | null
}>

/**
 * Send a POST with an authorization signed earlier, unchanged — the sending
 * half of {@link postSignedResource}, and the one to call again on a retry.
 *
 * Nothing here signs, and nothing reads the authorization's `exp`: an exact
 * replay of a request DAA already accepted is answered from its stored result
 * whether or not the JWS has expired, and DAA, not the SDK, decides that.
 * Failures map exactly as {@link postSignedResource}'s do.
 */
export async function postAuthorizedResource<T>({
  transport,
  operation,
  bodyBytes,
  authorization,
  expectedStatuses,
  decode,
  failure,
}: PostAuthorizedResourceOptions<T>): Promise<T> {
  const profile = deviceAuthorizationProfile(operation)
  if (profile.method !== 'POST') {
    throw contractViolation('postAuthorizedResource only sends POST registry operations')
  }

  const response = await sendAuthorizedPost({
    transport,
    path: profile.canonicalPath,
    bodyBytes,
    authorization,
  })

  if (!expectedStatuses.includes(response.status)) {
    throw failure?.(response) ?? mapSignedRequestFailure(response, bodyBytes, authorization)
  }
  return decodeResourceResponse({ response, expectedStatus: response.status, decode })
}

function mapSignedRequestFailure(
  response: DaaHttpResponse,
  bodyBytes: Uint8Array,
  authorization: string,
): DaaError {
  const correlationId = headerValueIgnoringCase(response.headers, 'X-Request-Id')
  const daaStatusCode = readDaaStatusCode(response.bodyBytes)
  const fallback = (): DaaError =>
    apiFailure({
      httpStatus: response.status,
      daaStatusCode,
      correlationId,
    })
  if (isDaaStatus(daaStatusCode, 'IDEMPOTENCY_KEY_REUSED')) {
    // Gated on both the status code and the HTTP status, so a body that
    // carries this code on some other status falls through to the generic
    // `api` failure below rather than being trusted. The contract puts this
    // code at `409`, which is where DAA's transfer and withdrawal
    // create routes send it. Non-custodial account create never sends it (a
    // reused key returns the original account). Recovered from the signed
    // request's own bytes, not the response — `idempotencyKeyFromExactBody`
    // returns `undefined` for a bodyless request (`getSignedResource`), so this
    // never fires for `get_device_context`.
    const idempotencyKey =
      response.status === 409 ? idempotencyKeyFromExactBody(bodyBytes) : undefined
    return idempotencyKey !== undefined
      ? idempotencyConflict(idempotencyKey, correlationId)
      : fallback()
  }
  if (
    isDaaStatus(daaStatusCode, 'DEVICE_AUTHORIZATION_REPLAYED') ||
    isDaaStatus(daaStatusCode, 'DEVICE_AUTHORIZATION_REQUEST_MISMATCH')
  ) {
    return contractViolation(
      'the device authorization was replayed or did not match the request',
      correlationId,
    )
  }
  if (isDaaStatus(daaStatusCode, 'DEVICE_PENDING')) {
    // The key can't sign yet: approved and in its cool-down, or still
    // waiting for approval. Not a credential problem, so not
    // `contract_violation`. Gated on `409`, where every DAA route sends it,
    // like `IDEMPOTENCY_KEY_REUSED` above.
    return response.status === 409 ? devicePending(correlationId) : fallback()
  }
  if (isDaaStatus(daaStatusCode, 'DEVICE_AUTHORIZATION_INVALID')) {
    // DAA's freshness check reports this code (as a `400`), so only this code
    // is refined; a replayed or mismatched authorization is never a clock
    // problem, and a `401` from something other than DAA carries no DAA code.
    return isClockSkewed(response, authorization)
      ? clockSkew(correlationId)
      : contractViolation('the device authorization was rejected', correlationId)
  }
  return fallback()
}

/**
 * DAA's freshness rule for a device authorization
 * (`OwnerAuthorizationPrevalidator.validateFreshness`): it is refused when
 * `iat > now + 60` or `exp < now - 60`, in whole epoch seconds.
 */
const FRESHNESS_SKEW_SECONDS = 60

/**
 * Slack for the time between DAA reading its clock and stamping the response
 * `Date`. Only the `exp` side needs it: `Date` is never earlier than the check,
 * so `iat > Date + 60` already proves `iat > now + 60`.
 */
const RESPONSE_DATE_SLACK_SECONDS = 5

/**
 * Whether DAA refused this authorization because the device clock is wrong,
 * judged from the authorization's own `iat`/`exp` against the response's HTTP
 * `Date`, with DAA's own rule.
 *
 * - `iat` more than 60 s after `Date`: the device clock was ahead when it
 *   signed. Compared with the signed `iat`, not `Date.now()`, so neither the
 *   whole-second `Date` nor response transit time can push a clock that is
 *   within tolerance over the line.
 * - `exp` more than 60 s before `Date`: the authorization had expired, and the
 *   device clock now reads more than `exp - iat + 60` seconds (360 s) behind
 *   the service — far enough that an authorization signed now would be
 *   refused too. A device less far behind passes DAA's rule, so an expiry
 *   there is the authorization's age, not the clock: that matters for
 *   `contractExecutions.submit`, whose authorization was signed at `prepare`
 *   and may simply have aged out, whatever the clock did since.
 *
 * `Date` is unsigned and the transport is the consumer's, so this only chooses
 * between two classifications of a response that has already failed. A
 * missing or unreadable `Date` or claim is not skew.
 */
function isClockSkewed(response: DaaHttpResponse, authorization: string): boolean {
  const serverMillis = httpDateMillis(headerValueIgnoringCase(response.headers, 'Date'))
  const claims = jwsSegmentJson(authorization, 1)
  const iat = claims?.['iat']
  const exp = claims?.['exp']
  if (serverMillis === null || typeof iat !== 'number' || typeof exp !== 'number') {
    return false
  }
  const serverSeconds = serverMillis / 1000
  if (iat > serverSeconds + FRESHNESS_SKEW_SECONDS) {
    return true
  }
  return (
    exp < serverSeconds - FRESHNESS_SKEW_SECONDS - RESPONSE_DATE_SLACK_SECONDS &&
    serverMillis - Date.now() > (exp - iat + FRESHNESS_SKEW_SECONDS) * 1000
  )
}
