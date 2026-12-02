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

import { AuthClient } from './api/AuthClient'
import { readDeviceStatus, watchDeviceStatus } from './api/deviceStatus'
import { asTransportFailure, createDaaUserClient, type DaaUserClient } from './api/DaaUserClient'
import { getSignedResource } from './api/signedResource'
import {
  assertAddDeviceApproval,
  assertDeviceKeyPolicy,
  assertPublicApiOrigin,
  DAA_ENVIRONMENTS,
  isRecord,
} from './config'
import type { DaaEnvironment, DaaSdkConfiguration, DeviceKeyPolicy } from './config'
import { contractViolation } from './errors'
import type { DeviceStatus } from './models/DeviceStatus'
import {
  assertAuthKeyMatchesContext,
  isActiveDaaUserContext,
  restoreDaaUserContext,
  type DaaUserContext,
  type DeviceContext,
} from './models/DaaUserContext'
import {
  createAppOwnerKeys,
  type AppAuthKeyResolver,
  type AppOwnerKeys,
} from './securekey/ownerAuthKeyResolver'
import { assertAppId, assertClientEntityId } from './securekey/alias'
import { assertNativeModuleKeyPolicyIfPresent } from './securekey/resolveNativeBridge'
import type { RegisteredOwnerAuthKey } from './securekey/SecureKey'
import type { DaaHttpRequest, DaaTransport } from './transport/DaaTransport'
import { toDeviceContext } from './wire/deviceContextPayload'

/**
 * The result of {@link DaaClient.restore}.
 *
 * - `ACTIVE` — Circle confirmed the AuthKey registered on this device; pass
 *   `context` to {@link DaaClient.forUser}.
 * - `no_local_key` — this device holds no registered AuthKey for that
 *   `clientEntityId`: the app was reinstalled, the key was forgotten, or the
 *   `clientEntityId` is not the one this device enrolled. Run the social login
 *   ceremony (`auth.prepareSocialLogin`) when the user chooses to sign in.
 *
 * Every other outcome is a thrown `DaaError`, never a variant here, so an app
 * cannot mistake a failure for "no key" and silently start a new login.
 */
export type SessionRestoreResult =
  Readonly<{ status: 'ACTIVE'; context: DaaUserContext }> | Readonly<{ status: 'no_local_key' }>

const NO_LOCAL_KEY: SessionRestoreResult = Object.freeze({ status: 'no_local_key' })

/**
 * Root DAA client.
 *
 * `auth.prepareSocialLogin` starts the three-call login. Social Session and
 * Device Registration Complete live on the values that returns. `forUser`
 * opens the authenticated operations surface only for an `ACTIVE`
 * `DaaUserContext`.
 */
export class DaaClient {
  readonly #config: DaaSdkConfiguration
  /** The validated `publicApiOrigin`, or `undefined` for the environment's origin. */
  readonly #publicApiOrigin: string | undefined
  readonly #auth: AuthClient
  /**
   * One resolver for the installation AuthKey, shared by login and `forUser`.
   * Takes the Owner's `clientEntityId` per call rather than baking
   * one in, since this `DaaClient` may serve more than one Owner over its
   * lifetime.
   *
   * Held here rather than inside `AuthClient` because both need it and neither
   * may hand it to a consumer: `AuthClient` is reachable as `client.auth`, so an
   * `OwnerAuthKey` returned from a method on it would be a generic signing
   * surface. This field is `#`-private, so it is reachable from `forUser` and
   * from nowhere else.
   */
  readonly #authKeys: AppAuthKeyResolver
  /**
   * The same store as {@link #authKeys}, with the read-only and forget
   * operations session restore needs. `#`-private for the same reason.
   */
  readonly #ownerKeys: AppOwnerKeys
  /**
   * One in-flight restore per `clientEntityId`. Concurrent callers share the
   * promise — one user-authentication prompt, one signed request — and the
   * entry is removed once it settles, so a later call starts afresh.
   */
  readonly #restores = new Map<string, Promise<SessionRestoreResult>>()

  constructor(config: DaaSdkConfiguration) {
    if (!config.appId) {
      throw new Error('DAA: appId is required')
    }
    if (!config.transport) {
      throw new Error('DAA: transport is required')
    }
    if (!(DAA_ENVIRONMENTS as readonly string[]).includes(config.environment)) {
      throw new Error(
        `DAA: unknown environment "${config.environment}"; expected one of ${DAA_ENVIRONMENTS.join(', ')}`,
      )
    }
    // The key-namespace limits, checked here rather than first on key
    // resolution: that runs after Social Session, so a bad appId would fail
    // only once the service had bound the end user. After the presence checks,
    // so a missing field is reported first.
    assertAppId(config.appId)
    const publicApiOrigin = assertPublicApiOrigin(config.environment, config.publicApiOrigin)
    const keyPolicy = assertDeviceKeyPolicy(config.keyPolicy)
    const addDeviceApproval = assertAddDeviceApproval(config.addDeviceApproval)
    // When DaaSecureKey is present, fail closed if it declares a weaker policy
    // than the configured closed set. Absent (Node / Jest) is not a pass —
    // resolveNativeBridge() still checks on first AuthKey use.
    assertNativeModuleKeyPolicyIfPresent(keyPolicy)
    this.#config = Object.freeze({ ...config, keyPolicy })
    this.#publicApiOrigin = publicApiOrigin
    // Built eagerly, but it resolves nothing until something asks: the Expo
    // DaaSecureKey module is reached on first resolution, so constructing a
    // DaaClient still does not require it.
    this.#ownerKeys = createAppOwnerKeys(
      { appId: config.appId, environment: config.environment },
      null,
    )
    this.#authKeys = this.#ownerKeys.resolveOrCreate
    // Constructed eagerly. Prepare needs no AuthKey and no DaaSecureKey. The
    // Expo DaaRegistration module (CSPRNG, flow key) is resolved on first
    // prepare, not here — matching randomBytes / randomUuidV4. A host missing
    // that module fails closed at login. Jest injects a fake. AuthKey selection
    // is lazy on Social Session.
    this.#auth = new AuthClient({
      transport: config.transport,
      ownerKeys: this.#ownerKeys,
      addDeviceApproval,
    })
  }

  get appId(): string {
    return this.#config.appId
  }

  get environment(): DaaEnvironment {
    return this.#config.environment
  }

  get transport(): DaaTransport {
    return this.#config.transport
  }

  get keyPolicy(): DeviceKeyPolicy {
    return this.#config.keyPolicy
  }

  /** Starts one social-login attempt (Prepare). */
  get auth(): AuthClient {
    return this.#auth
  }

  /**
   * The authenticated operations surface for one user.
   *
   * Opens only for an `ACTIVE` `DaaUserContext` this SDK minted: one decoded
   * from Device Registration Complete, or one returned by {@link restore} after
   * the service confirmed the stored registration. Both are bound to the local
   * AuthKey's thumbprint, which every signed operation re-checks. A fabricated
   * object, a `RECOVERY_PENDING` result, or a missing context fail closed —
   * they are not an Owner-bound credential.
   *
   * The context is carried into the surface rather than only checked at the
   * door. `deviceContext.authKeyId` is the `kid` every signed write's
   * `X-Device-Authorization` announces, and the AuthKey it names is re-resolved
   * by the `{appId, environment}` alias login already used, together with
   * THIS context's own `clientEntityId` — the key itself is
   * enclave-held and is not a field on a decoded server result. Validating the
   * context and then dropping it would leave this surface with no credential
   * to sign with at all.
   */
  forUser(context: DaaUserContext): DaaUserClient {
    if (!isActiveDaaUserContext(context)) {
      throw contractViolation(
        'forUser requires an ACTIVE DaaUserContext from Device Registration Complete',
      )
    }
    // Bound to this context's clientEntityId now, once, rather than passed
    // through: `DaaUserSigning.resolveAuthKey` is a zero-arg
    // `OwnerAuthKeyResolver` (api/signedResource.ts) because a resource client
    // has no Owner concept of its own — it only ever signs for the user this
    // `forUser` call already validated.
    const clientEntityId = context.clientEntityId
    return createDaaUserClient(
      this.#config.transport,
      this.#config.environment,
      {
        resolveAuthKey: async () => {
          const authKey = await this.#authKeys(clientEntityId)
          await assertAuthKeyMatchesContext(context, authKey)
          return authKey
        },
        authKeyId: context.deviceContext.authKeyId,
        clientEntityId,
      },
      this.#publicApiOrigin,
    )
  }
  /**
   * Restore a signed-in user after an app restart with the AuthKey this device
   * already registered, instead of a new social login.
   *
   * `clientEntityId` is the value the app stored, keyed by its own user id,
   * when that user last completed login (`DaaUserContext.clientEntityId`). It
   * only selects which local key to look for; it grants nothing by itself — see
   * the `OwnerKeyIdentity` note in `securekey/SecureKey.ts`.
   *
   * Steps:
   *
   * 1. Look up the registered AuthKey and the `authKeyId` recorded when Circle
   *    registered it. This never creates a key and never prompts. None found
   *    resolves `{ status: 'no_local_key' }`.
   * 2. Sign `GET /v1/accounts/auth/context` (`get_device_context`) with that
   *    key, `kid` = the stored `authKeyId`. This is the one user-authentication
   *    prompt (biometrics or device credential).
   * 3. Require the returned `authKeyId` and `ownerBindingId` to equal the
   *    stored ones, then return an `ACTIVE` context bound to the key, for
   *    {@link forUser}.
   *
   * Call it while the app is in the foreground: iOS cannot show the
   * authentication prompt during a background launch.
   *
   * Concurrent calls for the same `clientEntityId` share one restore.
   *
   * On failure this deletes nothing and starts no login. An application must
   * not do either automatically: keep the key, report the error, and let the
   * user decide (retry, or sign in again). A throw is never "no key" — that is
   * only ever the `no_local_key` result. In particular a native failure while
   * reading the key (for example its local protection metadata is
   * unreadable) throws through the usual native error mapping; it is not
   * turned into `no_local_key`, so it must not start enrollment either.
   *
   * `clientEntityId` must be the lowercase UUID exactly as
   * `DaaUserContext.clientEntityId` returned it. The key slot is derived from
   * those exact characters, so an uppercase copy (for example after a round
   * trip through Swift's `UUID.uuidString`) would find no key; it is rejected
   * instead of being reported as `no_local_key`.
   *
   * @throws DaaError with `detail.kind === 'contract_violation'` for a
   *   `clientEntityId` that is not a lowercase UUID, for a returned `authKeyId`
   *   or `ownerBindingId` that does not match the stored one, for a key
   *   forgotten while the restore was reading it, for a response the SDK
   *   cannot read, and when the service rejects the device
   *   authorization (the credential is no longer accepted — the same mapping
   *   as every signed write; on a revoked or unknown AuthKey the service
   *   answers `403` with DAA status `420036`). The application's response is
   *   the same for all of them: keep the key and offer sign-in. One exception:
   *   on iOS a prompt the system or the app interrupted also arrives as
   *   `contract_violation` today, so retry `restore` in the foreground first
   *   if the app left it during the prompt (see the README);
   *   `user_cancelled` when the user dismisses the authentication prompt:
   *   nothing was sent and the key is untouched, so calling `restore` again
   *   prompts again; `local_user_authentication_required` when user
   *   authentication failed or is unavailable; `clock_skew` when the service
   *   rejected the authorization because the device clock is off, the same as
   *   `refreshContext`; `api` for any other status besides `200`; `transport` if
   *   the consumer's transport throws, with the thrown value as `err.cause`.
   */
  async restore(args: { clientEntityId: string }): Promise<SessionRestoreResult> {
    const clientEntityId = requireClientEntityId(args)
    let inFlight = this.#restores.get(clientEntityId)
    if (inFlight === undefined) {
      inFlight = this.#restoreOnce(clientEntityId).finally(() => {
        this.#restores.delete(clientEntityId)
      })
      this.#restores.set(clientEntityId, inFlight)
    }
    return inFlight
  }

  /**
   * Delete this device's AuthKey for `clientEntityId`, and its local
   * registration record.
   *
   * Call it only on an explicit user action, such as "remove this device",
   * confirming the removal of a key Circle has revoked, or confirming that the
   * user starts over after this new device was declined (status `denied` from
   * {@link getDeviceStatus}, or a registration refused with `device_denied`) —
   * never as an
   * automatic reaction to a failed {@link restore}, a rejected write, or any
   * other status or error. The SDK never deletes the key by itself.
   *
   * It is local only and does NOT revoke the key with Circle, which keeps the
   * registered public key. It cannot be undone: the next login on this device registers a new
   * AuthKey. Succeeds when no key exists.
   *
   * Contexts and `DaaUserClient`s already handed out are not invalidated by
   * this call. Operations that need a new signature fail once the key is gone,
   * but an authorization signed before the delete stays valid, because Circle
   * still accepts the key: a contract execution prepared earlier can still be
   * sent with `contractExecutions.submit`. Close those clients and drop any
   * prepared value you do not intend to send as part of the same action.
   *
   * Do not call it while a login or a {@link restore} for the same
   * `clientEntityId` is still in flight; finish or abandon that first. A
   * restore that is reading the key when the delete starts fails closed with
   * `contract_violation`. A login ceremony that already holds the key is not
   * cancelled: whether its key survives depends on the order the native SDK
   * runs the two calls in, so the outcome is not defined.
   *
   * @throws DaaError with `detail.kind === 'contract_violation'` for a
   *   `clientEntityId` that is not a lowercase UUID, and for a native failure
   *   that has no more specific mapping. Native failures go through the same
   *   mapping as every other AuthKey operation, so the delete can also report
   *   `local_user_authentication_required` or `device_not_initialized` if the
   *   platform raises one of those.
   */
  async forgetLocalKey(args: { clientEntityId: string }): Promise<void> {
    const clientEntityId = requireClientEntityId(args)
    await this.#ownerKeys.forget(clientEntityId)
  }

  /**
   * The add-a-device status of this device's new AuthKey:
   * `GET /v1/accounts/auth/devices/{authKeyId}`, with the `authKeyId` DAA
   * returned when it added the key as waiting. One read, for example when the app is reopened
   * while a request was waiting (the app must have saved `authKeyId`); use
   * {@link watchDeviceStatus} to wait for the outcome.
   *
   * `denied` means the user declined this device on another one. The key
   * can't ask again: after the user confirms, the app may delete it with
   * {@link forgetLocalKey} and sign in again with a new key. The SDK never
   * deletes it by itself.
   *
   * `authKeyId` may be in either case.
   *
   * @throws DaaError with `detail.kind === 'contract_violation'` for an
   *   `authKeyId` that is not a UUID string and for a response the SDK cannot read;
   *   `transport` (retryable) when the transport throws; `api` for any status
   *   but `200`, including `404` when DAA doesn't know the key.
   */
  async getDeviceStatus(args: { authKeyId: string }): Promise<DeviceStatus> {
    return await readDeviceStatus(
      withTransportFailure(this.#config.transport),
      requireAuthKeyId(args),
    )
  }

  /**
   * Wait for the add-a-device outcome: read {@link getDeviceStatus} until it is
   * no longer `pending_approval` or `pending_activation` (so `active`,
   * `denied`, `expired`, `cancelled`, or `unrecognized`), and resolve with it.
   *
   * Reads every 5 s while `pending_approval`, and during the cool-down
   * (`pending_activation`) at `readyAt` or every 30 s, whichever is sooner.
   * DAA reports `expired` once `expiresAt` passes on its clock, so this
   * device's clock never ends the watch. After a retryable failure the wait
   * doubles, up to 30 s, with a random part so that watches that failed
   * together don't retry together. `onStatus` gets the first status and every
   * change; if it throws, the watch rejects with that error. Aborting `signal`
   * stops the watch at once, even during a read, and rejects with the
   * signal's reason; a late response is ignored.
   *
   * Every call runs its own loop. Run one watch per `authKeyId` and abort it
   * when the screen that started it goes away: each extra watch is another
   * read every 5 s against the partner's rate limit for this route.
   *
   * @throws the same errors as {@link getDeviceStatus}, and
   *   `contract_violation` for an `onStatus` that is not a function or a
   *   `signal` that is not an `AbortSignal`, before anything is sent.
   *   Ones marked `retryable` (`transport`, or `api` with `429`/`5xx`) are
   *   retried, and the watch rejects with the last one after 10 in a row; any
   *   other, such as a transport's own `DaaError` with `retryable: false`,
   *   rejects at once.
   */
  async watchDeviceStatus(args: {
    authKeyId: string
    onStatus?: (status: DeviceStatus) => void
    signal?: AbortSignal
  }): Promise<DeviceStatus> {
    return await watchDeviceStatus(
      withTransportFailure(this.#config.transport),
      requireWatchArgs(args),
    )
  }

  async #restoreOnce(clientEntityId: string): Promise<SessionRestoreResult> {
    const registered = await this.#ownerKeys.resolveExisting(clientEntityId)
    if (registered === null) {
      return NO_LOCAL_KEY
    }
    // Read before any prompt: the thumbprint comes from the public key.
    const authKeyThumbprint = await registered.authKey.thumbprint()
    const deviceContext = await this.#confirmRegistration(registered)
    return Object.freeze({
      status: 'ACTIVE',
      context: restoreDaaUserContext(clientEntityId, deviceContext, authKeyThumbprint),
    })
  }

  /**
   * Ask the service for the device context with a registered-device
   * authorization signed by the stored key, through the same
   * `getSignedResource` path as `DaaUserClient.refreshContext`, and require
   * that it names the same `authKeyId` and `ownerBindingId` that were stored
   * when the key was acknowledged.
   *
   * A different `ownerBindingId` fails closed rather than being adopted: the
   * stored record and the service disagree about which Owner binding this key
   * belongs to, and the SDK has no basis to pick one. Re-registration through
   * login is the path that legitimately records new identifiers.
   */
  async #confirmRegistration(registered: RegisteredOwnerAuthKey): Promise<DeviceContext> {
    const deviceContext = await getSignedResource({
      transport: withTransportFailure(this.#config.transport),
      operation: 'get_device_context',
      authKey: registered.authKey,
      authKeyId: registered.authKeyId,
      expectedStatus: 200,
      decode: toDeviceContext,
    })
    if (deviceContext.authKeyId !== registered.authKeyId) {
      throw contractViolation('the restored device context names a different AuthKey')
    }
    if (deviceContext.ownerBindingId !== registered.ownerBindingId) {
      throw contractViolation('the restored device context names a different Owner binding')
    }
    return deviceContext
  }
}

function requireClientEntityId(args: unknown): string {
  const clientEntityId = isRecord(args) ? args['clientEntityId'] : undefined
  if (typeof clientEntityId !== 'string') {
    throw contractViolation('clientEntityId must be a UUID')
  }
  // The same rule enrollment applies when it derives the key alias (lowercase
  // UUID), checked up front so a bad value never reaches the key store.
  assertClientEntityId(clientEntityId)
  return clientEntityId
}

/** The `authKeyId` of a status call; the UUID check itself is `readDeviceStatus`'s. */
function requireAuthKeyId(args: unknown): string {
  const authKeyId = isRecord(args) ? args['authKeyId'] : undefined
  if (typeof authKeyId !== 'string') {
    throw contractViolation('authKeyId must be a UUID')
  }
  return authKeyId
}

/** `watchDeviceStatus`'s arguments, checked before the first read. */
function requireWatchArgs(args: unknown): {
  authKeyId: string
  onStatus?: (status: DeviceStatus) => void
  signal?: AbortSignal
} {
  const authKeyId = requireAuthKeyId(args)
  const { onStatus, signal } = args as Record<string, unknown>
  if (onStatus !== undefined && typeof onStatus !== 'function') {
    throw contractViolation('onStatus must be a function')
  }
  // Everything the watch uses, so a partial object fails here, before the
  // first read, not in a cleanup that would leave the watch never settling.
  if (
    signal !== undefined &&
    !(
      isRecord(signal) &&
      typeof signal['aborted'] === 'boolean' &&
      typeof signal['addEventListener'] === 'function' &&
      typeof signal['removeEventListener'] === 'function'
    )
  ) {
    throw contractViolation('signal must be an AbortSignal')
  }
  return {
    authKeyId,
    ...(onStatus === undefined ? {} : { onStatus: onStatus as (status: DeviceStatus) => void }),
    ...(signal === undefined ? {} : { signal: signal as unknown as AbortSignal }),
  }
}

/**
 * The consumer's transport, with a throw reported as the spec's `transport`
 * error through the same `asTransportFailure` every `DaaUserClient` operation
 * uses.
 */
function withTransportFailure(transport: DaaTransport): DaaTransport {
  return Object.freeze({
    send: async (request: DaaHttpRequest) => {
      try {
        return await transport.send(request)
      } catch (err) {
        throw asTransportFailure(err, request)
      }
    },
  })
}
