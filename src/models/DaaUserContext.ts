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

import { isUuid } from '../validation/uuid'
import { contractViolation } from '../errors'
import type { OwnerAuthKey } from '../securekey/SecureKey'
import type { PendingDeviceApproval } from './PendingDeviceApproval'

/** RFC 7638 P-256 JWK thumbprints are 32-byte unpadded Base64URL digests. */
const JWK_THUMBPRINT = /^[A-Za-z0-9_-]{43}$/

/**
 * Owner-bound local SDK context: `DaaUserContext`.
 *
 * Produced only by an `ACTIVE` Device Registration Complete, or by
 * `DaaClient.restore` for a key such a Complete registered. It is not a DAA
 * bearer token or an application session. The `#` private field makes the type
 * nominal: an object literal cannot be typed or passed as one, so `forUser`
 * cannot be opened with a fabricated context. The constructor is also brand-
 * gated (see `DECODER_TOKEN` below), so holding one real context does not let
 * a caller reach the class through `ctx.constructor` and mint another for a
 * different Owner.
 *
 * Not constructible by a consumer: exported from `index.ts` as a type only.
 */
export type DeviceContext = Readonly<{
  deviceCredentialStatus: 'active'
  ownerBindingId: string
  authKeyId: string
  /**
   * When the context was resolved, as ISO-8601 text. The decoder also accepts
   * the epoch-millisecond form the service sends for this timestamp and
   * normalises it here, so a consumer never sees the wire's disagreement.
   */
  resolvedAt: string
}>

/**
 * Brands the constructor, not just the instance. `isActiveDaaUserContext`'s
 * `instanceof` plus its read of `#active` stops a consumer-fabricated object
 * literal, but not the class itself: any code holding one real
 * `DaaUserContext` can still reach `DaaUserContext` via `ctx.constructor` and
 * call it directly, with no import of this module at all. Requiring this
 * exact `Symbol` as the constructor's first argument closes that path —
 * `ctx.constructor` is reachable, but constructing anything with it throws
 * unless the caller already holds this token. Three entry points use it:
 *
 * 1. the Device Registration Complete decoder in
 *    `../wire/deviceRegistrationResultPayload.ts`;
 * 2. {@link bindAuthKeyToContext} below, which re-mints that same context
 *    paired with the AuthKey that authorized Complete;
 * 3. {@link restoreDaaUserContext} below, used only by `DaaClient.restore`.
 *
 * The third is safe for the same reason as the first: it mints only from a
 * `DeviceContext` the service returned to a registered-device authorization
 * signed by the stored AuthKey (`get_device_context`), decoded by the same
 * `toDeviceContext`, whose `authKeyId` `DaaClient.restore` has already checked
 * equals the one stored with that key, and it binds the context to that key's
 * thumbprint exactly as Complete does. The token stays inside this module: the
 * restore path calls the factory rather than holding the token itself.
 *
 * Exported so those wire decoders can import it, but never re-exported from
 * `index.ts` — the package's `exports` map has no entry for this module's
 * path, so a consuming application cannot import it either.
 */
export const DECODER_TOKEN: unique symbol = Symbol('daa.context')

/** Internal storage: the binding must not become part of the public context shape. */
const AUTH_KEY_THUMBPRINTS = new WeakMap<DaaUserContext, string>()

export class DaaUserContext {
  readonly clientEntityId: string
  readonly deviceContext: DeviceContext
  readonly #active: true

  /**
   * @internal Constructed only by this module and the Device Registration
   * Complete decoder, which are the only code paths able to supply `token`.
   */
  constructor(
    token: symbol,
    fields: { readonly clientEntityId: string; readonly deviceContext: DeviceContext },
    /** @internal Set only after Complete pairs the response with its local AuthKey. */
    authKeyThumbprint?: string,
  ) {
    if (token !== DECODER_TOKEN) {
      throw contractViolation('DaaUserContext must be constructed by the DAA decoder')
    }
    if (!isUuid(fields.clientEntityId)) {
      throw contractViolation('DaaUserContext.clientEntityId must be a UUID')
    }
    // Re-checked here rather than only trusted from the wire decoder: this
    // constructor is the sole gate the brand above funnels every caller
    // through, so the invariants the decoder happens to also enforce should
    // hold no matter which of its call sites reaches this point.
    if (fields.deviceContext.deviceCredentialStatus !== 'active') {
      throw contractViolation('DaaUserContext.deviceContext.deviceCredentialStatus must be active')
    }
    if (!isUuid(fields.deviceContext.authKeyId)) {
      throw contractViolation('DaaUserContext.deviceContext.authKeyId must be a UUID')
    }
    if (authKeyThumbprint !== undefined && !JWK_THUMBPRINT.test(authKeyThumbprint)) {
      throw contractViolation('DaaUserContext AuthKey thumbprint is malformed')
    }
    this.clientEntityId = fields.clientEntityId
    this.deviceContext = Object.freeze({
      deviceCredentialStatus: fields.deviceContext.deviceCredentialStatus,
      ownerBindingId: fields.deviceContext.ownerBindingId,
      authKeyId: fields.deviceContext.authKeyId,
      resolvedAt: fields.deviceContext.resolvedAt,
    })
    this.#active = true
    if (authKeyThumbprint !== undefined) {
      AUTH_KEY_THUMBPRINTS.set(this, authKeyThumbprint)
    }
    Object.freeze(this)
  }

  /** @internal */
  isActive(): boolean {
    return this.#active
  }
}

/**
 * Pair an ACTIVE server context with the AuthKey that authorized Complete.
 *
 * The server-assigned `authKeyId` remains the JWS `kid`; the thumbprint is a
 * local, non-enumerable guard that prevents a later key resolution from being
 * silently paired with that server identifier. The returned context is a new
 * branded value because contexts are immutable once exposed to an application.
 */
export function bindAuthKeyToContext(
  context: DaaUserContext,
  authKeyThumbprint: string,
): DaaUserContext {
  if (!isActiveDaaUserContext(context)) {
    throw contractViolation('only an ACTIVE DaaUserContext can be bound to an AuthKey')
  }
  return new DaaUserContext(
    DECODER_TOKEN,
    { clientEntityId: context.clientEntityId, deviceContext: context.deviceContext },
    authKeyThumbprint,
  )
}

/**
 * Mint the `ACTIVE` context for a restored session.
 *
 * Reached only from `DaaClient.restore`, after the service answered a
 * `get_device_context` request signed by the stored AuthKey and the returned
 * `authKeyId` matched the stored one. Like {@link bindAuthKeyToContext}, the
 * result is paired with that AuthKey's thumbprint, so `forUser` re-checks on
 * every signed operation that it still resolves the same key. All the
 * constructor's own invariants (UUID `clientEntityId`, `active` status, UUID
 * `authKeyId`, well-formed thumbprint) apply unchanged.
 *
 * Kept here, rather than exporting {@link DECODER_TOKEN} to the restore path,
 * so the brand never leaves the modules that decode or bind a context.
 */
export function restoreDaaUserContext(
  clientEntityId: string,
  deviceContext: DeviceContext,
  authKeyThumbprint: string,
): DaaUserContext {
  return new DaaUserContext(DECODER_TOKEN, { clientEntityId, deviceContext }, authKeyThumbprint)
}

/** Fail closed when the local key no longer matches the key paired at Complete. */
export async function assertAuthKeyMatchesContext(
  context: DaaUserContext,
  authKey: OwnerAuthKey,
): Promise<void> {
  const expectedThumbprint = AUTH_KEY_THUMBPRINTS.get(context)
  if (expectedThumbprint === undefined) {
    throw contractViolation('DaaUserContext has no local AuthKey binding')
  }
  if ((await authKey.thumbprint()) !== expectedThumbprint) {
    throw contractViolation('the resolved AuthKey does not match the ACTIVE DaaUserContext')
  }
}

/** True only for a context this SDK decoded from an ACTIVE registration. */
export function isActiveDaaUserContext(value: unknown): value is DaaUserContext {
  return value instanceof DaaUserContext && value.isActive()
}

/**
 * What Device Registration Complete returns: an ACTIVE context (a first device,
 * or a key the account already holds); for a new device on an account that
 * already has one, `PENDING_APPROVAL` with the matching code to show; for a
 * device already approved from another device but still in the account's
 * cool-down, `PENDING_ACTIVATION` with `readyAt` (no context: it can't sign
 * until then; `DaaClient.restore` returns its context once it can); or the
 * non-authorizing `RECOVERY_PENDING`, which `/v1/accounts/auth/keys` never
 * returns and this SDK never produces. It stays in the type so a consumer's
 * exhaustive `switch` keeps compiling.
 */
export type DeviceRegistrationResult =
  | Readonly<{ status: 'ACTIVE'; context: DaaUserContext }>
  | Readonly<{ status: 'PENDING_APPROVAL'; pendingApproval: PendingDeviceApproval }>
  | Readonly<{
      status: 'PENDING_ACTIVATION'
      /** The key's id: follow it with `DaaClient.watchDeviceStatus`. */
      authKeyId: string
      /** When the cool-down ends and the key may sign, as ISO-8601 text. */
      readyAt: string
    }>
  | Readonly<{
      status: 'RECOVERY_PENDING'
      recoveryReference: string
      expiresAt: string
    }>
