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

import type { DaaEnvironment } from '../config'

/**
 * The consumer's application-level identity: `appId` and `environment`, known
 * at `DaaClient`/`AuthClient` construction, before any Owner is known.
 *
 * Combined with a per-Owner `clientEntityId` — available only after the
 * Social Session response — to form the full {@link OwnerKeyIdentity} the
 * secure-key store resolves. Kept as its own type so the two are
 * never silently conflated: an app-level identity cannot select an AuthKey by
 * itself, and code that only has one cannot pretend otherwise.
 */
export type AppKeyIdentity = Readonly<{
  appId: string
  environment: DaaEnvironment
}>

/**
 * Identity that namespaces the installation AuthKey: one non-exportable
 * P-256/ES256 key per `{appId, environment, clientEntityId (Owner),
 * installation}`.
 *
 * When a key is CREATED, `clientEntityId` must be the SERVER-CONFIRMED value
 * the Social Session response echoed back — never a caller-supplied value the
 * SDK has not validated. See `models/PreparedSocialLogin.ts#completeSocialSession`.
 *
 * {@link SecureKeyStore.resolveExisting} takes the same identity but never
 * creates a key: it only finds one already registered under the derived alias.
 *
 * The raw value never reaches native or the alias in the clear: `alias.ts`
 * only ever folds it into `deriveKeyScope`'s SHA-256 digest.
 */
export type OwnerKeyIdentity = AppKeyIdentity &
  Readonly<{
    clientEntityId: string
  }>

/**
 * Result of resolving the installation AuthKey. Same name and same two cases as
 * the native SDKs' `AuthKeyResolution` (`daa-ios-sdk`, `daa-android-sdk`), so
 * the discriminant is not renamed or re-interpreted as it crosses the bridge.
 *
 * This is about REGISTRATION state, not about which call minted the key:
 *
 * - `created` — the key was just minted, OR a key already exists but carries no
 *   durable registration acknowledgement. Per the native SDK contract, passcode
 *   removal, Keychain reset, device restore, or a crash before acknowledgement
 *   all resolve to `created` rather than silently presenting an unregistered
 *   key as registered.
 * - `existing` — returned only for a key with a durable acknowledgement, i.e.
 *   after {@link OwnerAuthKey.acknowledgeRegistration} has succeeded, or for a
 *   key {@link SecureKeyStore.resolveExisting} found registered.
 */
export type AuthKeyResolution = 'created' | 'existing'

/**
 * The server-assigned identifiers Circle returned when it registered an
 * AuthKey: `DeviceContext.authKeyId` (the JWS `kid` the service looks the key
 * up by) and `DeviceContext.ownerBindingId`. Both are UUIDs.
 *
 * Neither is secret, but both identify the Owner, so keep them out of logs.
 */
export type AuthKeyRegistration = Readonly<{
  authKeyId: string
  ownerBindingId: string
}>

/**
 * A registered AuthKey found on this device, with the identifiers recorded
 * when Circle's registration was acknowledged.
 *
 * Returned by {@link SecureKeyStore.resolveExisting}. `authKey` is already
 * `existing`, so it can sign a registered-device authorization straight away
 * with `authKeyId` as the `kid`.
 */
export type RegisteredOwnerAuthKey = Readonly<{
  authKey: OwnerAuthKey
  /** The server-assigned AuthKey id, exactly as it was acknowledged. */
  authKeyId: string
  /** The server-assigned Owner binding id, exactly as it was acknowledged. */
  ownerBindingId: string
}>

/**
 * What the approving device's key needs, beyond the signing input, to sign an
 * `approve_device` authorization: the new device's 32-byte code secret and the
 * code the user typed from its screen.
 */
export type DeviceApprovalCheck = Readonly<{
  codeSecret: Uint8Array
  enteredCode: string
}>

/**
 * {@link DeviceApprovalCheck} plus the exact approval body the signing input's
 * `body_sha256` commits to.
 */
export type DeviceApprovalSigning = DeviceApprovalCheck &
  Readonly<{
    requestBody: Uint8Array
  }>

/**
 * The DAA Owner AuthKey.
 *
 * The private key never leaves the secure key handle. There is deliberately NO
 * generic `sign(bytes)` at the SDK surface — signing is reachable only through
 * this DAA-specific API, for defined DAA operations (login completion, protected
 * writes, signed context refresh). See SECURITY.md.
 *
 * **Not the ephemeral registration-flow key.** The login contract has two
 * P-256 keys, and this is the durable, namespaced, enclave-held one. The other —
 * per login attempt, anonymous, process memory only, exported at Prepare — is
 * `auth/RegistrationFlowKey.ts`, which never comes from this store and carries a
 * comparison table for the difference.
 */
export interface OwnerAuthKey {
  /** Unpadded Base64URL DER SubjectPublicKeyInfo of the public key. */
  publicKeySpkiBase64Url(): Promise<string>

  /** RFC 7638 JWK thumbprint (`jkt`) of the P-256 public key. */
  thumbprint(): Promise<string>

  /**
   * Registration state of this handle: `created` while Circle's acknowledgement
   * is still outstanding, `existing` once it is durably recorded. Read from the
   * value the store observed when it resolved the key, and refreshed locally by
   * {@link acknowledgeRegistration}.
   */
  resolution(): AuthKeyResolution

  /**
   * Persist that Circle registered this public key under `registration`'s
   * identifiers, moving the handle from `created` to `existing`.
   *
   * Always an upsert, never a no-op: when Circle registers the same key again
   * and assigns new identifiers, the stored ones are replaced, so a later
   * {@link SecureKeyStore.resolveExisting} never returns a stale `authKeyId`
   * the service would no longer accept as a `kid`. Calls on one handle reach
   * native in call order, so the last call's identifiers are the ones kept.
   * The ordering is per handle: the built-in stores hand out one handle per
   * key, and a custom {@link SecureKeyStore} must do the same to keep it.
   *
   * Per the native SDK contract the caller invokes this only AFTER Circle has
   * successfully registered the exported SPKI. Device Registration Complete
   * calls it on an `ACTIVE` result with that result's `DeviceContext`
   * identifiers. `RECOVERY_PENDING` must not.
   */
  acknowledgeRegistration(registration: AuthKeyRegistration): Promise<void>

  /**
   * Produce an ES256 signature (JOSE `R || S`, 64 bytes) over the exact message
   * bytes. The caller passes the already-serialized signing input; this method
   * does not reserialize or canonicalize.
   *
   * This seam does NOT gate on {@link resolution}. Registered-device
   * authorization (`auth/deviceAuthorization.ts`) requires `existing` before it
   * calls this. Production `NativeSecureKeyStore` reaches native
   * `signDeviceAuthorization`, which rejects with `authKeyRegistrationRequired`
   * until acknowledgement succeeds (except native-allowed login completion).
   * There is no public generic `sign(bytes)`.
   *
   * **Post-activation only.** Do not call this for the Device Registration
   * Complete device proof — see {@link signRegistrationDeviceAuthorization}.
   */
  signExactBytes(message: Uint8Array): Promise<Uint8Array>

  /**
   * Produce an ES256 signature (JOSE `R || S`, 64 bytes) over the exact
   * Device Registration Complete device-proof signing input
   * (`auth/registrationAuthorization.ts`'s `X-Device-Authorization`, the
   * registration profile's claim/header shape, not the post-activation one
   * of the same header name).
   *
   * A DIFFERENT native seam from {@link signExactBytes}, on purpose: this key
   * has typically not been acknowledged yet (Complete runs before
   * `acknowledgeRegistration`), and the registration profile's claim set and
   * embedded-JWK header are validated by native's registration validator, not
   * `DaaDeviceAuthorizationSigningInput`. Production `NativeSecureKeyStore`
   * reaches native `signRegistrationDeviceAuthorization`. Routing this proof
   * through `signExactBytes` instead would sign valid bytes against the wrong
   * native validator and fail on a real device even though it looks correct
   * in this SDK's own JWS construction.
   */
  signRegistrationDeviceAuthorization(message: Uint8Array): Promise<Uint8Array>

  /**
   * Produce an ES256 signature (JOSE `R || S`, 64 bytes) over the exact
   * `approve_device` signing input, after checking that `approval.requestBody`
   * is the body the input commits to, that `approval.codeSecret` opens the
   * body's `codeSeal`, and that `approval.enteredCode` is the matching code
   * they produce (spaces and dashes ignored).
   *
   * A third native seam: production `NativeSecureKeyStore` reaches native
   * `DaaDeviceAuthorizationSigningInput`'s approval initializer, which refuses
   * a wrong code before any biometric prompt and shows the code in it.
   * `signExactBytes` refuses an `approve_device` input.
   *
   * Optional so a custom {@link SecureKeyStore} written before device approval
   * keeps compiling; `DaaUserClient.approveDevice` fails closed with
   * `contract_violation` on a key without it.
   */
  signDeviceApproval?(message: Uint8Array, approval: DeviceApprovalSigning): Promise<Uint8Array>

  /**
   * This key's add-a-device code secret: 32 random bytes, created on the first
   * call and returned unchanged by later calls, across app restarts, until
   * {@link deleteCodeSecret} deletes it, the key is forgotten, or a new key
   * replaces it. Device Registration Complete seals it into `codeSeal`, and
   * DAA keeps a waiting request's first seal, so a restart must not lose it.
   * No user-authentication prompt. Each call returns a new array; never log it.
   *
   * Production `NativeSecureKeyStore` reaches native `codeSecret()` (Keychain
   * on iOS, Keystore-encrypted storage on Android), which needs the key
   * resolved first. Optional, with {@link deleteCodeSecret}, so a custom
   * {@link SecureKeyStore} written before it keeps compiling: without them the
   * secret lives in process memory only, and after a restart a waiting
   * request's code is unavailable (`matching_code_unavailable`). Implement
   * both or neither: with only one, `complete()` fails with
   * `contract_violation` before it sends anything.
   */
  codeSecret?(): Promise<Uint8Array>

  /**
   * Delete the stored code secret only when its bytes equal `secret`, so an
   * answer to an older registration can't delete a newer secret. Succeeds when
   * nothing is stored, the stored secret differs, or the key is gone.
   */
  deleteCodeSecret?(secret: Uint8Array): Promise<void>
}

export interface SecureKeyStore {
  /** Resolve the installation AuthKey, creating it only when absent. */
  resolveOrCreate(identity: OwnerKeyIdentity): Promise<OwnerAuthKey>

  /**
   * Find the AuthKey Circle registered for `identity` on this device, with the
   * identifiers recorded when that registration was acknowledged.
   *
   * Read-only: it never creates a key and never shows a user-authentication
   * prompt. Returns `null` when there is no key, when the key that exists
   * has no recorded registration identifiers (it was never acknowledged, or
   * was acknowledged before identifiers were recorded), or when native does
   * not trust the recorded metadata (malformed, an unknown version, or
   * written for a different key); `resolveOrCreate` reports that metadata
   * problem as an error. A failure to read storage throws; it is never
   * `null`. Each call reads native, so a call made after an acknowledgement
   * settles sees the identifiers it recorded.
   */
  resolveExisting(identity: OwnerKeyIdentity): Promise<RegisteredOwnerAuthKey | null>

  /**
   * Delete this installation's AuthKey for `identity`, and its local
   * registration record.
   *
   * Local only: it does NOT revoke the key with Circle, which still holds the
   * registered public key. Idempotent: succeeds when no key exists. The next
   * {@link resolveOrCreate} mints a new key that must be registered again.
   */
  forget(identity: OwnerKeyIdentity): Promise<void>
}
