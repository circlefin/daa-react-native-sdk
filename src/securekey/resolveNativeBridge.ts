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

import { requireOptionalNativeModule } from 'expo-modules-core'
import { DEVICE_KEY_POLICY, isRecord } from '../config'
import type { DeviceKeyPolicy } from '../config'
import { contractViolation } from '../errors'
import { parseSecureKeyAlias } from './alias'
import { NativeSecureKeyStore } from './NativeSecureKey'
import type {
  NativeAuthKeyResolution,
  NativeRegisteredAuthKey,
  NativeSecureKeyBridge,
} from './NativeSecureKeyBridge'

// JS shape of the Expo `DaaSecureKey` native module. Identity is passed as
// structured `{appId, environment}` fields after TypeScript parses the RN
// alias; the native module owns the per-install UUID and constructs
// `DaaAuthKeyIdentity`.
interface DaaSecureKeyNativeModule {
  /**
   * The DeviceKeyPolicy this native module was built to enforce. This is a
   * version-skew guard, not a live capability readback: it is a compiled-in
   * constant on both sides of the bridge (mirrors `DEVICE_KEY_POLICY`), so a
   * mismatch means the JS and native module versions disagree about the
   * closed set, not that a specific key's real hardware/OS protection was
   * measured and found wanting. Neither native SDK exposes a public API for
   * that.
   */
  declaredKeyPolicy?: () => unknown
  resolveOrCreate(appId: string, environment: string): Promise<string>
  publicKeySpkiBase64Url(appId: string, environment: string): Promise<string>
  acknowledgeRegistration(
    appId: string,
    environment: string,
    authKeyId: string,
    ownerBindingId: string,
  ): Promise<void>
  /**
   * Native `DaaSecureKey.resolveExisting()`: the registration record as
   * `{ authKeyId, ownerBindingId }`, or `null`.
   * Read-only; never mints a key and never prompts. Optional at the type level
   * so a native module built before it existed fails closed in the wrapper
   * below rather than with an untyped `undefined is not a function`.
   */
  resolveExisting?: (appId: string, environment: string) => Promise<unknown>
  /**
   * Native `DaaSecureKey.forgetLocalKey()`: deletes the key and its local
   * metadata. Local only, idempotent. Optional for the same reason as
   * {@link resolveExisting}.
   */
  forgetLocalKey?: (appId: string, environment: string) => Promise<void>
  signDeviceAuthorization(
    appId: string,
    environment: string,
    signingInputBase64Url: string,
  ): Promise<string>
  /**
   * The registration-profile counterpart of {@link signDeviceAuthorization}.
   * A separate native function with a separate validator
   * (`DaaRegistrationAuthorizationSigningInput`), not an overload — see
   * `NativeSecureKeyBridge.signRegistrationDeviceAuthorization`.
   */
  signRegistrationDeviceAuthorization(
    appId: string,
    environment: string,
    signingInputBase64Url: string,
  ): Promise<string>
  /**
   * The `approve_device` counterpart of {@link signDeviceAuthorization}: native
   * checks the approval body, code secret and typed code against the signing
   * input before any biometric prompt. Optional for the same reason as
   * {@link resolveExisting}.
   */
  signDeviceApproval?: (
    appId: string,
    environment: string,
    signingInputBase64Url: string,
    requestBodyBase64Url: string,
    codeSecretBase64Url: string,
    enteredCode: string,
  ) => Promise<string>
  /**
   * Native `DaaSecureKey.codeSecret()`, as unpadded Base64URL. Optional for
   * the same reason as {@link resolveExisting}.
   */
  codeSecret?: (appId: string, environment: string) => Promise<string>
  /**
   * Native `DaaSecureKey.deleteCodeSecret(_:)`. Optional for the same reason
   * as {@link resolveExisting}.
   */
  deleteCodeSecret?: (appId: string, environment: string, secretBase64Url: string) => Promise<void>
}

/**
 * When the Expo `DaaSecureKey` module is loaded, require that its declared
 * policy matches the configured closed set. No-ops when the module is absent
 * (Node / Jest) so Prepare can still construct a client.
 *
 * This is a version-skew guard between the JS and native module, not a live
 * attestation of a specific key's real protection level — see
 * `declaredKeyPolicy` on `DaaSecureKeyNativeModule` above.
 */
export function assertNativeModuleKeyPolicyIfPresent(configured: DeviceKeyPolicy): void {
  const native = requireOptionalNativeModule<DaaSecureKeyNativeModule>('DaaSecureKey')
  if (native === null) {
    return
  }
  assertNativeDeclaredKeyPolicy(native, configured)
}

function assertNativeDeclaredKeyPolicy(
  native: DaaSecureKeyNativeModule,
  configured: DeviceKeyPolicy,
): void {
  const query = native.declaredKeyPolicy
  if (typeof query !== 'function') {
    throw contractViolation('native DaaSecureKey module did not declare a DeviceKeyPolicy')
  }
  const declared = query.call(native)
  if (
    !isRecord(declared) ||
    declared['hardwareBacked'] !== configured.hardwareBacked ||
    declared['userVerification'] !== configured.userVerification
  ) {
    throw contractViolation(
      'native DaaSecureKey declared keyPolicy does not match the configured DeviceKeyPolicy',
    )
  }
}

// Production wiring to the platform native module (Swift under ios/, Kotlin
// under android/), resolved via expo-modules-core.
//
// Node / Jest have no native module: fail closed rather than silently no-op.
// Tests inject a NativeSecureKeyBridge explicitly.
export function resolveNativeBridge(): NativeSecureKeyBridge {
  return wrapNativeModule(requireNativeModule())
}

// One store per native module, so per process in an app. Native keeps one key
// per alias for the whole process, so every DaaClient must share one handle
// cache: a forget through one client otherwise leaves another client's cached
// handle pointing at the deleted key. Keyed by the module object rather than
// a plain singleton so a test that installs a fresh fake gets a fresh store.
const nativeStores = new WeakMap<DaaSecureKeyNativeModule, NativeSecureKeyStore>()

/** The process-wide {@link NativeSecureKeyStore} over the DaaSecureKey module. */
export function resolveNativeSecureKeyStore(): NativeSecureKeyStore {
  const native = requireNativeModule()
  let store = nativeStores.get(native)
  if (store === undefined) {
    store = new NativeSecureKeyStore(wrapNativeModule(native))
    nativeStores.set(native, store)
  }
  return store
}

function requireNativeModule(): DaaSecureKeyNativeModule {
  const native = requireOptionalNativeModule<DaaSecureKeyNativeModule>('DaaSecureKey')
  if (native === null) {
    throw contractViolation(
      'native DaaSecureKey module is not available. Provide a NativeSecureKeyBridge ' +
        'explicitly, or run inside a React Native app that includes the DaaSecureKey Expo ' +
        'module.',
    )
  }
  assertNativeDeclaredKeyPolicy(native, DEVICE_KEY_POLICY)
  return native
}

function wrapNativeModule(native: DaaSecureKeyNativeModule): NativeSecureKeyBridge {
  return {
    async resolveOrCreate(alias: string): Promise<NativeAuthKeyResolution> {
      const identity = parseSecureKeyAlias(alias)
      const resolution = await native.resolveOrCreate(identity.appId, identity.environment)
      if (resolution === 'created' || resolution === 'existing') {
        return resolution
      }
      throw contractViolation('native resolveOrCreate returned an unknown resolution')
    },

    async publicKeySpkiBase64Url(alias: string): Promise<string> {
      const identity = parseSecureKeyAlias(alias)
      return await native.publicKeySpkiBase64Url(identity.appId, identity.environment)
    },

    async acknowledgeRegistration(
      alias: string,
      authKeyId: string,
      ownerBindingId: string,
    ): Promise<void> {
      // Native `acknowledgeRegistration(authKeyId, ownerBindingId)`, which
      // always upserts the identifiers into the durable registration record
      // (Data Protection Keychain on iOS, app-private storage on Android). The
      // no-identifier variant is not reached from here: it records no ids, so
      // a key acknowledged only that way has nothing for resolveExisting to read.
      const identity = parseSecureKeyAlias(alias)
      await native.acknowledgeRegistration(
        identity.appId,
        identity.environment,
        authKeyId,
        ownerBindingId,
      )
    },

    async resolveExisting(alias: string): Promise<NativeRegisteredAuthKey | null> {
      // Read-only on purpose: this lookup must never reach
      // resolveOrCreate, which would mint a fresh, unregistered key.
      const resolveExisting = native.resolveExisting
      if (typeof resolveExisting !== 'function') {
        throw contractViolation('native DaaSecureKey.resolveExisting is required')
      }
      const identity = parseSecureKeyAlias(alias)
      const record = await resolveExisting.call(native, identity.appId, identity.environment)
      // Only an explicit null is "no key": Expo delivers a Swift nil or a
      // Kotlin null return as JS null. `undefined` is not a shape native
      // sends, so it fails closed below instead of becoming "no key".
      if (record === null) {
        return null
      }
      if (!isRecord(record)) {
        throw contractViolation('native resolveExisting returned an unknown shape')
      }
      // Field-level validation happens once, at the store seam
      // (NativeSecureKeyStore), which also covers injected stand-ins.
      return record as NativeRegisteredAuthKey
    },

    async forgetLocalKey(alias: string): Promise<void> {
      const forgetLocalKey = native.forgetLocalKey
      if (typeof forgetLocalKey !== 'function') {
        throw contractViolation('native DaaSecureKey.forgetLocalKey is required')
      }
      const identity = parseSecureKeyAlias(alias)
      await forgetLocalKey.call(native, identity.appId, identity.environment)
    },

    async sign(alias: string, messageBase64Url: string): Promise<string> {
      // Typed native signDeviceAuthorization — not a generic sign(bytes) Expo
      // method. `messageBase64Url` is the exact compact-JWS signing input
      // `deviceAuthorization.ts` already constructed. Native wraps those bytes
      // in DaaDeviceAuthorizationSigningInput (validates, does not re-encode)
      // and returns 64-byte JOSE R||S as unpadded Base64URL.
      if (typeof native.signDeviceAuthorization !== 'function') {
        throw contractViolation('native DaaSecureKey.signDeviceAuthorization is required')
      }
      // No prompt text crosses the bridge: the native SDK derives the
      // biometric prompt from the validated operation itself.
      const identity = parseSecureKeyAlias(alias)
      return await native.signDeviceAuthorization(
        identity.appId,
        identity.environment,
        messageBase64Url,
      )
    },

    async signDeviceApproval(
      alias: string,
      messageBase64Url: string,
      requestBodyBase64Url: string,
      codeSecretBase64Url: string,
      enteredCode: string,
    ): Promise<string> {
      // Native `DaaDeviceAuthorizationSigningInput` approval initializer (iOS)
      // or `forDeviceApproval` (Android). Like `sign`, no prompt text crosses
      // the bridge: native shows the matching code it derived itself.
      const signDeviceApproval = native.signDeviceApproval
      if (typeof signDeviceApproval !== 'function') {
        throw contractViolation('native DaaSecureKey.signDeviceApproval is required')
      }
      const identity = parseSecureKeyAlias(alias)
      return await signDeviceApproval.call(
        native,
        identity.appId,
        identity.environment,
        messageBase64Url,
        requestBodyBase64Url,
        codeSecretBase64Url,
        enteredCode,
      )
    },

    async codeSecret(alias: string): Promise<string> {
      const codeSecret = native.codeSecret
      if (typeof codeSecret !== 'function') {
        throw contractViolation('native DaaSecureKey.codeSecret is required')
      }
      const identity = parseSecureKeyAlias(alias)
      return await codeSecret.call(native, identity.appId, identity.environment)
    },

    async deleteCodeSecret(alias: string, secretBase64Url: string): Promise<void> {
      const deleteCodeSecret = native.deleteCodeSecret
      if (typeof deleteCodeSecret !== 'function') {
        throw contractViolation('native DaaSecureKey.deleteCodeSecret is required')
      }
      const identity = parseSecureKeyAlias(alias)
      await deleteCodeSecret.call(native, identity.appId, identity.environment, secretBase64Url)
    },

    async signRegistrationDeviceAuthorization(
      alias: string,
      messageBase64Url: string,
    ): Promise<string> {
      // Typed native signRegistrationDeviceAuthorization — the registration
      // counterpart of `sign` above, NOT the same native call. `messageBase64Url`
      // is the exact compact-JWS signing input `registrationAuthorization.ts`
      // already constructed. Native wraps those bytes in
      // DaaRegistrationAuthorizationSigningInput (a different validator from
      // DaaDeviceAuthorizationSigningInput: registration `typ`s, an embedded
      // JWK header, and the 14-claim registration payload) and returns the
      // 64-byte JOSE R||S signature as unpadded Base64URL. Unlike `sign`, this
      // does not require a durably acknowledged key.
      if (typeof native.signRegistrationDeviceAuthorization !== 'function') {
        throw contractViolation(
          'native DaaSecureKey.signRegistrationDeviceAuthorization is required',
        )
      }
      const identity = parseSecureKeyAlias(alias)
      return await native.signRegistrationDeviceAuthorization(
        identity.appId,
        identity.environment,
        messageBase64Url,
      )
    },
  }
}
