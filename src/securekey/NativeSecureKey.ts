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

import { isRecord } from '../config'
import { fromBase64Url, toBase64Url } from '../crypto/base64url'
import { p256JwkThumbprint } from '../crypto/jwkThumbprint'
import { contractViolation, mapNativeError } from '../errors'
import { isUuid } from '../validation/uuid'
import { secureKeyAlias } from './alias'
import type { NativeSecureKeyBridge } from './NativeSecureKeyBridge'
import { assertRegistration } from './registration'
import type {
  AuthKeyRegistration,
  AuthKeyResolution,
  DeviceApprovalSigning,
  OwnerAuthKey,
  OwnerKeyIdentity,
  RegisteredOwnerAuthKey,
  SecureKeyStore,
} from './SecureKey'

// Production DAA Owner-key store backed by the platform secure-key module. It
// holds no key material itself — every operation delegates to the native bridge,
// which keeps the non-exportable private key behind the OS keystore/enclave.
//
// The bridge is injected so this class is unit-testable without native hardware
// (see src/__test__/nativeSecureKey.test.ts). Production wiring resolves the
// real native module via resolveNativeBridge().
//
// The `'created' | 'existing'` discriminant native returns from resolveOrCreate
// is retained on the handle rather than discarded, so a caller can tell an
// AuthKey still awaiting Circle's registration acknowledgement from one that
// already has it. It is deliberately NOT flattened at this seam.

// The alias namespaces one key per `{appId, environment, clientEntityId}` —
// per Owner, not per installation (see secureKeyAlias).
// The Expo module parses that alias in TypeScript, then constructs native
// `DaaAuthKeyIdentity` with a durable per-install UUID it owns (app-container
// file excluded from backup on iOS, app-private no-backup storage on Android;
// both are deleted on uninstall). Native key tags therefore include the
// installation UUID.

// Run a native bridge call, mapping any rejection onto DaaSdkError so raw
// keystore/enclave text never reaches the caller.
async function guardNative<T>(op: () => Promise<T>): Promise<T> {
  try {
    return await op()
  } catch (err) {
    throw mapNativeError(err)
  }
}

// Decode a Base64URL value the native module returned and assert its exact byte
// length — the seam is the last place to enforce the OwnerAuthKey contract
// before these values reach the wire or pin an Owner key.
function decodeExact(value: string, expected: number, what: string): Uint8Array {
  let bytes: Uint8Array
  try {
    bytes = fromBase64Url(value)
  } catch {
    throw contractViolation(`native ${what} is not valid Base64URL`)
  }
  if (bytes.length !== expected) {
    throw contractViolation(`native ${what} must be ${expected} bytes; got ${bytes.length}`)
  }
  return bytes
}

// Re-validate the discriminant at the store seam. resolveNativeBridge() already
// checks it for the production module, but an injected stand-in is untyped at
// runtime, so a third value must fail closed here too rather than being pinned
// onto a handle and read back later as if it were meaningful.
function parseNativeResolution(value: unknown): AuthKeyResolution {
  if (value === 'created' || value === 'existing') {
    return value
  }
  throw contractViolation('native resolveOrCreate must return created or existing')
}

// The record resolveExisting returned, validated at the store seam for the same
// reason as parseNativeResolution: an injected stand-in is untyped at runtime,
// and these identifiers become a JWS `kid` and an Owner-bound context.
function parseNativeRegistration(value: unknown): Omit<RegisteredOwnerAuthKey, 'authKey'> {
  if (!isRecord(value)) {
    throw contractViolation('native resolveExisting must return a registration record or null')
  }
  const { authKeyId, ownerBindingId } = value
  if (
    typeof authKeyId !== 'string' ||
    typeof ownerBindingId !== 'string' ||
    !isUuid(authKeyId) ||
    !isUuid(ownerBindingId)
  ) {
    throw contractViolation('native resolveExisting returned malformed registration identifiers')
  }
  return { authKeyId, ownerBindingId }
}

class NativeOwnerAuthKey implements OwnerAuthKey {
  #resolution: AuthKeyResolution
  // The most recently queued acknowledgement. Every acknowledgement chains
  // behind it, so upserts reach native in call order.
  #ackTail: { key: string; done: Promise<void> } | null = null
  readonly #bridge: NativeSecureKeyBridge
  readonly #alias: string

  constructor(bridge: NativeSecureKeyBridge, alias: string, resolution: AuthKeyResolution) {
    this.#bridge = bridge
    this.#alias = alias
    this.#resolution = resolution
  }

  /**
   * @internal Native has just confirmed this key's registration
   * (`resolveExisting`). A handle cached as `created` before the key was
   * acknowledged, for example by another `DaaClient`'s store, would otherwise
   * stay `created` and be refused for registered-device signing. Moves it to
   * `existing` and keeps its acknowledgement queue.
   */
  markRegistered(): void {
    this.#resolution = 'existing'
  }

  resolution(): AuthKeyResolution {
    return this.#resolution
  }

  async acknowledgeRegistration(registration: AuthKeyRegistration): Promise<void> {
    const { authKeyId, ownerBindingId } = assertRegistration(registration)
    // No early return once `existing`: native always upserts, which is what
    // lets a re-registration that assigned new identifiers replace the stored
    // ones.
    //
    // Serialized per handle: each acknowledgement waits for the one queued
    // before it (whatever its outcome), so when two calls carry different
    // identifiers the later call's identifiers are the ones native keeps. A
    // call recording the SAME identifiers as the most recently queued one
    // shares it instead of queuing a duplicate round trip — it would write the
    // same record in the same position.
    //
    // The tail is cleared once it settles either way: on success so a later
    // call upserts again rather than trusting an earlier write, and on failure
    // so a transient native error stays retryable instead of being memoized.
    const key = `${authKeyId}\n${ownerBindingId}`
    const tail = this.#ackTail
    if (tail !== null && tail.key === key) {
      return tail.done
    }
    const previous = tail === null ? Promise.resolve() : tail.done.catch(() => undefined)
    const done: Promise<void> = previous
      .then(() =>
        guardNative(() =>
          this.#bridge.acknowledgeRegistration(this.#alias, authKeyId, ownerBindingId),
        ),
      )
      .then(() => {
        this.#resolution = 'existing'
      })
      .finally(() => {
        if (this.#ackTail?.done === done) {
          this.#ackTail = null
        }
      })
    this.#ackTail = { key, done }
    return done
  }

  async publicKeySpkiBase64Url(): Promise<string> {
    const spki = await guardNative(() => this.#bridge.publicKeySpkiBase64Url(this.#alias))
    decodeExact(spki, 91, 'public key (P-256 SPKI)') // P-256 SPKI is exactly 91 DER bytes
    return spki
  }

  async thumbprint(): Promise<string> {
    // Derived in TS from the (length-checked) SPKI — one RFC 7638 implementation
    // shared with the in-memory store; no native thumbprint to drift.
    const spki = await this.publicKeySpkiBase64Url()
    return p256JwkThumbprint(fromBase64Url(spki))
  }

  async signExactBytes(message: Uint8Array): Promise<Uint8Array> {
    const raw = await guardNative(() => this.#bridge.sign(this.#alias, toBase64Url(message)))
    // A native module that forgets DER -> R||S returns ~70 bytes that decode
    // cleanly; the exact-length check catches it here, before the wire.
    return decodeExact(raw, 64, 'signature (JOSE R||S; convert DER ECDSA to R||S)')
  }

  async signRegistrationDeviceAuthorization(message: Uint8Array): Promise<Uint8Array> {
    // A DIFFERENT bridge call from signExactBytes/sign above — see
    // SecureKey.ts and NativeSecureKeyBridge.ts for why the registration
    // device proof cannot share the post-activation seam.
    const raw = await guardNative(() =>
      this.#bridge.signRegistrationDeviceAuthorization(this.#alias, toBase64Url(message)),
    )
    return decodeExact(raw, 64, 'registration signature (JOSE R||S; convert DER ECDSA to R||S)')
  }

  async signDeviceApproval(
    message: Uint8Array,
    approval: DeviceApprovalSigning,
  ): Promise<Uint8Array> {
    const signDeviceApproval = this.#bridge.signDeviceApproval
    if (typeof signDeviceApproval !== 'function') {
      throw contractViolation('native DaaSecureKey.signDeviceApproval is required')
    }
    const raw = await guardNative(() =>
      signDeviceApproval.call(
        this.#bridge,
        this.#alias,
        toBase64Url(message),
        toBase64Url(approval.requestBody),
        toBase64Url(approval.codeSecret),
        approval.enteredCode,
      ),
    )
    return decodeExact(raw, 64, 'approval signature (JOSE R||S; convert DER ECDSA to R||S)')
  }

  async codeSecret(): Promise<Uint8Array> {
    const codeSecret = this.#bridge.codeSecret
    if (typeof codeSecret !== 'function') {
      throw contractViolation('native DaaSecureKey.codeSecret is required')
    }
    const raw = await guardNative(() => codeSecret.call(this.#bridge, this.#alias))
    return decodeExact(raw, 32, 'code secret')
  }

  async deleteCodeSecret(secret: Uint8Array): Promise<void> {
    const deleteCodeSecret = this.#bridge.deleteCodeSecret
    if (typeof deleteCodeSecret !== 'function') {
      throw contractViolation('native DaaSecureKey.deleteCodeSecret is required')
    }
    await guardNative(() => deleteCodeSecret.call(this.#bridge, this.#alias, toBase64Url(secret)))
  }
}

export class NativeSecureKeyStore implements SecureKeyStore {
  readonly #keys = new Map<string, Promise<NativeOwnerAuthKey>>()
  // Bumped by `forget`, per alias. A `resolveExisting` read that started under
  // an older generation raced a forget, and must not cache or return a handle
  // to the key that forget deleted.
  readonly #generations = new Map<string, number>()
  // How many `forget` calls are running for each alias. A read that settles
  // while a delete is still in progress fails closed even when the generation
  // still matches: it may have read the record just before native deleted it.
  readonly #forgetting = new Map<string, number>()
  readonly #bridge: NativeSecureKeyBridge

  constructor(bridge: NativeSecureKeyBridge) {
    this.#bridge = bridge
  }

  async resolveOrCreate(identity: OwnerKeyIdentity): Promise<OwnerAuthKey> {
    const alias = secureKeyAlias(identity)
    let existing = this.#keys.get(alias)
    if (!existing) {
      // Evict on failure so a transient native error is not memoized forever;
      // map the native rejection onto DaaSdkError.
      existing = guardNative(() => this.#bridge.resolveOrCreate(alias))
        .then((raw) => new NativeOwnerAuthKey(this.#bridge, alias, parseNativeResolution(raw)))
        .catch((err: unknown) => {
          // Only this call's own entry: `forget` may have evicted it and a
          // newer resolveOrCreate installed its own in the meantime.
          if (this.#keys.get(alias) === existing) {
            this.#keys.delete(alias)
          }
          throw err
        })
      this.#keys.set(alias, existing)
    }
    return existing
  }

  async resolveExisting(identity: OwnerKeyIdentity): Promise<RegisteredOwnerAuthKey | null> {
    const alias = secureKeyAlias(identity)
    const generation = this.#generations.get(alias) ?? 0
    // Never bridge.resolveOrCreate: this is the read-only path. Every call
    // reads native, never joining a read already in flight: an acknowledgement
    // can settle while that read is outstanding, and a caller arriving after it
    // must see the identifiers it recorded.
    const raw = await guardNative(() => this.#bridge.resolveExisting(alias))
    if (raw === null) {
      return null
    }
    const registration = parseNativeRegistration(raw)
    // Checked before a handle is cached (inside `#registeredHandle`, after each
    // wait), and again before it is returned, since a forget can start after.
    this.#assertNotForgotten(alias, generation)
    const authKey = await this.#registeredHandle(alias, generation)
    this.#assertNotForgotten(alias, generation)
    return Object.freeze({ authKey, ...registration })
  }

  /**
   * `forget` ran, or is still running, while a read was in flight: the record
   * may describe a key that no longer exists. Fail closed rather than hand a
   * restore a handle it would try to sign with, or put that handle back into
   * the cache for a later resolveOrCreate to reuse.
   */
  #assertNotForgotten(alias: string, generation: number): void {
    if (
      (this.#generations.get(alias) ?? 0) !== generation ||
      (this.#forgetting.get(alias) ?? 0) > 0
    ) {
      throw contractViolation('the local AuthKey was forgotten while it was being read')
    }
  }

  /**
   * The one handle for `alias` that native has just confirmed is registered.
   *
   * One handle per alias, never two: each handle serializes its own
   * acknowledgements, so a second handle for the same key would let upserts
   * reach native out of call order. A cached handle, including a
   * `resolveOrCreate` still in flight, is reused and marked `existing`,
   * since native has just confirmed the registration. Only when nothing usable is
   * cached is a new `existing` handle stored, so a later `resolveOrCreate`
   * (`DaaClient.forUser`) reuses it instead of calling native again.
   *
   * A forget can finish while this waits on a cached resolution. So after
   * every wait, and before touching the cache or a handle, it re-checks
   * `generation`: otherwise it could cache an `existing` handle to the deleted
   * key, or mark a key minted after the forget as `existing`.
   */
  async #registeredHandle(alias: string, generation: number): Promise<OwnerAuthKey> {
    let cached = this.#keys.get(alias)
    while (cached !== undefined) {
      let handle: NativeOwnerAuthKey | undefined
      try {
        handle = await cached
      } catch {
        // That resolveOrCreate failed and has evicted itself. Native has just
        // returned this key's registration, so a failed resolution must not
        // fail this read: reuse whatever replaced it, else mint a fresh handle.
      }
      this.#assertNotForgotten(alias, generation)
      if (handle !== undefined) {
        handle.markRegistered()
        return handle
      }
      const next = this.#keys.get(alias)
      cached = next === cached ? undefined : next
    }
    const authKey = new NativeOwnerAuthKey(this.#bridge, alias, 'existing')
    this.#keys.set(alias, Promise.resolve(authKey))
    return authKey
  }

  async forget(identity: OwnerKeyIdentity): Promise<void> {
    const alias = secureKeyAlias(identity)
    // Invalidate any resolveExisting already in flight.
    this.#generations.set(alias, (this.#generations.get(alias) ?? 0) + 1)
    this.#forgetting.set(alias, (this.#forgetting.get(alias) ?? 0) + 1)
    // Evicted before and after: a handle cached here must not outlive the
    // native key it names, even when the native delete fails part-way.
    this.#keys.delete(alias)
    try {
      await guardNative(() => this.#bridge.forgetLocalKey(alias))
    } finally {
      // A read that starts while the delete runs fails closed either way: if
      // it settles before the delete does, `#forgetting` is still non-zero;
      // if it settles after, this second bump has changed its generation.
      const pending = (this.#forgetting.get(alias) ?? 1) - 1
      if (pending > 0) {
        this.#forgetting.set(alias, pending)
      } else {
        this.#forgetting.delete(alias)
      }
      this.#generations.set(alias, (this.#generations.get(alias) ?? 0) + 1)
      this.#keys.delete(alias)
    }
  }
}
