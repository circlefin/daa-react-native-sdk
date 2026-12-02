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
import { DEVICE_KEY_POLICY } from '../config'
import { fromBase64Url, toBase64Url } from '../crypto/base64url'
import { toArrayBuffer } from '../crypto/bytes'
import { DaaError, isDaaError } from '../errors'
import type {
  NativeRegisteredAuthKey,
  NativeSecureKeyBridge,
} from '../securekey/NativeSecureKeyBridge'
import { NativeSecureKeyStore } from '../securekey/NativeSecureKey'
import { resolveNativeBridge } from '../securekey/resolveNativeBridge'

// `expo-modules-core` is mocked globally in jest.setup.js (returns null, so the
// native module is always absent in Node). The import above picks up that mock;
// `jest.mocked()` below re-points it per test.

// A WebCrypto-backed stand-in for the platform native module. It exercises the
// exact bridge contract (Base64URL in/out, one non-exportable P-256 key per
// alias) without device hardware, so it validates NativeSecureKeyStore's
// delegation and byte transport end-to-end. The thumbprint is derived in TS, so
// the bridge does not implement it.
class FakeNativeBridge implements NativeSecureKeyBridge {
  private readonly keys = new Map<string, CryptoKeyPair>()
  private readonly acknowledged = new Map<string, NativeRegisteredAuthKey>()
  public resolveCalls = 0
  public resolveExistingCalls = 0
  public forgetCalls = 0

  private subtle(): SubtleCrypto {
    return globalThis.crypto.subtle
  }

  private pair(alias: string): CryptoKeyPair {
    const kp = this.keys.get(alias)
    if (!kp) throw new Error(`no key for ${alias}`)
    return kp
  }

  async resolveOrCreate(alias: string): Promise<'created' | 'existing'> {
    this.resolveCalls += 1
    if (!this.keys.has(alias)) {
      const kp = (await this.subtle().generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, [
        'sign',
        'verify',
      ])) as CryptoKeyPair
      this.keys.set(alias, kp)
      return 'created'
    }
    // A key that exists but was never acknowledged still resolves 'created' —
    // this mirrors the native SDK contract, where only a durable
    // acknowledgement yields 'existing'.
    return this.acknowledged.has(alias) ? 'existing' : 'created'
  }

  async acknowledgeRegistration(
    alias: string,
    authKeyId: string,
    ownerBindingId: string,
  ): Promise<void> {
    this.pair(alias) // native rejects an ack for a key that was never resolved
    // Always an upsert, like native.
    this.acknowledged.set(alias, { authKeyId, ownerBindingId })
  }

  async resolveExisting(alias: string): Promise<NativeRegisteredAuthKey | null> {
    this.resolveExistingCalls += 1
    if (!this.keys.has(alias)) {
      return null
    }
    return this.acknowledged.get(alias) ?? null
  }

  async forgetLocalKey(alias: string): Promise<void> {
    this.forgetCalls += 1
    this.keys.delete(alias)
    this.acknowledged.delete(alias)
  }

  async publicKeySpkiBase64Url(alias: string): Promise<string> {
    const spki = await this.subtle().exportKey('spki', this.pair(alias).publicKey)
    return toBase64Url(new Uint8Array(spki))
  }

  async sign(alias: string, messageBase64Url: string): Promise<string> {
    const signature = await this.subtle().sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      this.pair(alias).privateKey,
      toArrayBuffer(fromBase64Url(messageBase64Url)),
    )
    return toBase64Url(new Uint8Array(signature))
  }

  registrationSignCalls = 0

  async signRegistrationDeviceAuthorization(
    alias: string,
    messageBase64Url: string,
  ): Promise<string> {
    // A distinct bridge method from `sign`, tracked separately so a test can
    // assert which one a caller actually reached, even though this fake signs
    // with the same underlying key either way.
    this.registrationSignCalls += 1
    return this.sign(alias, messageBase64Url)
  }
}

const CLIENT_ENTITY_ID = '00000000-0000-4000-8000-000000000001'

const REGISTRATION = {
  authKeyId: '11111111-1111-4111-8111-111111111111',
  ownerBindingId: '22222222-2222-4222-8222-222222222222',
} as const

// Fills the restore primitives for a hand-written stand-in that does not
// exercise them, so each test only spells out the calls it is about.
function stubBridge(
  bridge: Omit<NativeSecureKeyBridge, 'resolveExisting' | 'forgetLocalKey'> &
    Partial<Pick<NativeSecureKeyBridge, 'resolveExisting' | 'forgetLocalKey'>>,
): NativeSecureKeyBridge {
  return {
    resolveExisting: async () => null,
    forgetLocalKey: async () => undefined,
    ...bridge,
  }
}

const identity = {
  appId: 'app-123',
  environment: 'sandbox',
  clientEntityId: CLIENT_ENTITY_ID,
} as const

describe('NativeSecureKeyStore', () => {
  it('returns the same installation key for the same identity', async () => {
    const store = new NativeSecureKeyStore(new FakeNativeBridge())
    const a = await store.resolveOrCreate(identity)
    const b = await store.resolveOrCreate(identity)
    expect(a).toBe(b)
  })

  it('reports created until acknowledgement, then existing, and still signs while created', async () => {
    const store = new NativeSecureKeyStore(new FakeNativeBridge())
    const key = await store.resolveOrCreate(identity)
    expect(key.resolution()).toBe('created')
    const sig = await key.signExactBytes(new Uint8Array([1, 2, 3]))
    expect(sig.length).toBe(64)

    await key.acknowledgeRegistration(REGISTRATION)
    expect(key.resolution()).toBe('existing')
    await key.acknowledgeRegistration(REGISTRATION)
    expect(key.resolution()).toBe('existing')
  })

  it('reports created again for an unacknowledged key resolved by a fresh store', async () => {
    // The durable state lives in the bridge (native), not in the store's
    // in-process handle cache. A second store over the same bridge is what a
    // relaunch looks like: an existing-but-unacknowledged key must NOT be
    // reported as 'existing'.
    const bridge = new FakeNativeBridge()
    const first = await new NativeSecureKeyStore(bridge).resolveOrCreate(identity)
    expect(first.resolution()).toBe('created')

    const afterRelaunch = await new NativeSecureKeyStore(bridge).resolveOrCreate(identity)
    expect(afterRelaunch.resolution()).toBe('created')

    await afterRelaunch.acknowledgeRegistration(REGISTRATION)
    const afterAck = await new NativeSecureKeyStore(bridge).resolveOrCreate(identity)
    expect(afterAck.resolution()).toBe('existing')
  })

  it('upserts on every acknowledgement, even once the handle is existing', async () => {
    let acks = 0
    const counting: NativeSecureKeyBridge = stubBridge({
      async resolveOrCreate() {
        return 'created'
      },
      async acknowledgeRegistration() {
        acks += 1
      },
      async publicKeySpkiBase64Url() {
        return toBase64Url(new Uint8Array(91))
      },
      async sign() {
        return toBase64Url(new Uint8Array(64))
      },
      async signRegistrationDeviceAuthorization() {
        return toBase64Url(new Uint8Array(64))
      },
    })
    const key = await new NativeSecureKeyStore(counting).resolveOrCreate(identity)
    await key.acknowledgeRegistration(REGISTRATION)
    await key.acknowledgeRegistration(REGISTRATION)
    await key.acknowledgeRegistration(REGISTRATION)
    // Native owns idempotence; the handle never short-circuits, so a
    // re-registration with new identifiers is never silently dropped.
    expect(acks).toBe(3)
    expect(key.resolution()).toBe('existing')
  })

  it('de-duplicates concurrent acknowledgement to a single native call', async () => {
    let acks = 0
    let release: (() => void) | undefined
    const gate = new Promise<void>((resolve) => {
      release = resolve
    })
    const slow: NativeSecureKeyBridge = stubBridge({
      async resolveOrCreate() {
        return 'created'
      },
      async acknowledgeRegistration() {
        acks += 1
        await gate // hold the call open so both callers overlap
      },
      async publicKeySpkiBase64Url() {
        return toBase64Url(new Uint8Array(91))
      },
      async sign() {
        return toBase64Url(new Uint8Array(64))
      },
      async signRegistrationDeviceAuthorization() {
        return toBase64Url(new Uint8Array(64))
      },
    })
    const key = await new NativeSecureKeyStore(slow).resolveOrCreate(identity)
    const both = Promise.all([
      key.acknowledgeRegistration(REGISTRATION),
      key.acknowledgeRegistration(REGISTRATION),
    ])
    release?.()
    await both
    expect(acks).toBe(1)
    expect(key.resolution()).toBe('existing')
  })

  it('retries acknowledgement after a failure rather than memoizing it', async () => {
    let calls = 0
    const flakyAck: NativeSecureKeyBridge = stubBridge({
      async resolveOrCreate() {
        return 'created'
      },
      async acknowledgeRegistration() {
        calls += 1
        if (calls === 1) throw new Error('kSecUseAuthenticationUI -25293')
      },
      async publicKeySpkiBase64Url() {
        return toBase64Url(new Uint8Array(91))
      },
      async sign() {
        return toBase64Url(new Uint8Array(64))
      },
      async signRegistrationDeviceAuthorization() {
        return toBase64Url(new Uint8Array(64))
      },
    })
    const key = await new NativeSecureKeyStore(flakyAck).resolveOrCreate(identity)
    await expect(key.acknowledgeRegistration(REGISTRATION)).rejects.toBeInstanceOf(DaaError)
    expect(key.resolution()).toBe('created')
    // The failed attempt is not memoized: a retry reaches native and succeeds.
    await expect(key.acknowledgeRegistration(REGISTRATION)).resolves.toBeUndefined()
    expect(calls).toBe(2)
    expect(key.resolution()).toBe('existing')
  })

  it('keeps the handle created when native acknowledgement fails, and maps the error', async () => {
    const failing: NativeSecureKeyBridge = stubBridge({
      async resolveOrCreate() {
        return 'created'
      },
      async acknowledgeRegistration() {
        throw new Error('SecItemUpdate OSStatus -25300')
      },
      async publicKeySpkiBase64Url() {
        return toBase64Url(new Uint8Array(91))
      },
      async sign() {
        return toBase64Url(new Uint8Array(64))
      },
      async signRegistrationDeviceAuthorization() {
        return toBase64Url(new Uint8Array(64))
      },
    })
    const key = await new NativeSecureKeyStore(failing).resolveOrCreate(identity)
    const err = await key.acknowledgeRegistration(REGISTRATION).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(DaaError)
    expect((err as DaaError).detail.kind).toBe('contract_violation')
    expect((err as DaaError).message).not.toMatch(/OSStatus/) // raw native text suppressed
    // Fail closed: a failed ack must not present the key as registered.
    expect(key.resolution()).toBe('created')
  })

  it('rejects a native resolution other than created or existing', async () => {
    const bad: NativeSecureKeyBridge = stubBridge({
      async resolveOrCreate() {
        return 'maybe' as never
      },
      async acknowledgeRegistration() {},
      async publicKeySpkiBase64Url() {
        return toBase64Url(new Uint8Array(91))
      },
      async sign() {
        return toBase64Url(new Uint8Array(64))
      },
      async signRegistrationDeviceAuthorization() {
        return toBase64Url(new Uint8Array(64))
      },
    })
    await expect(new NativeSecureKeyStore(bad).resolveOrCreate(identity)).rejects.toThrow(
      /created or existing/,
    )
  })

  it('delegates signing across the bridge and yields a verifiable ES256 R||S', async () => {
    const store = new NativeSecureKeyStore(new FakeNativeBridge())
    const key = await store.resolveOrCreate(identity)
    const message = new TextEncoder().encode('{"idempotencyKey":"k"}')
    const sig = await key.signExactBytes(message)
    expect(sig.length).toBe(64)

    const spki = fromBase64Url(await key.publicKeySpkiBase64Url())
    const verifyKey = await globalThis.crypto.subtle.importKey(
      'spki',
      toArrayBuffer(spki),
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    )
    const ok = await globalThis.crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      verifyKey,
      toArrayBuffer(sig),
      toArrayBuffer(message),
    )
    expect(ok).toBe(true)
  })

  it('routes signRegistrationDeviceAuthorization through a distinct bridge call from signExactBytes', async () => {
    const bridge = new FakeNativeBridge()
    const store = new NativeSecureKeyStore(bridge)
    const key = await store.resolveOrCreate(identity)
    const message = new TextEncoder().encode('{"idempotencyKey":"k"}')

    const sig = await key.signRegistrationDeviceAuthorization(message)
    expect(sig.length).toBe(64)
    expect(bridge.registrationSignCalls).toBe(1)

    // The two AuthKey methods are not interchangeable: signExactBytes must not
    // have reached the registration bridge call, and vice versa.
    await key.signExactBytes(message)
    expect(bridge.registrationSignCalls).toBe(1)
  })

  it('passes the code secret and its delete across the bridge as Base64URL', async () => {
    const stored = new Uint8Array(32).fill(5)
    const deleted: [string, string][] = []
    const bridge = new FakeNativeBridge()
    const store = new NativeSecureKeyStore(
      Object.assign(bridge, {
        codeSecret: async () => toBase64Url(stored),
        deleteCodeSecret: async (alias: string, secret: string) => {
          deleted.push([alias, secret])
        },
      }),
    )
    const key = await store.resolveOrCreate(identity)
    expect(await key.codeSecret?.()).toEqual(stored)
    await key.deleteCodeSecret?.(stored)
    expect(deleted).toHaveLength(1)
    expect(deleted[0]?.[1]).toBe(toBase64Url(stored))
  })

  it('fails closed on a code secret that is not 32 bytes, or a bridge without the methods', async () => {
    const short = new NativeSecureKeyStore(
      Object.assign(new FakeNativeBridge(), {
        codeSecret: async () => toBase64Url(new Uint8Array(31)),
      }),
    )
    const shortKey = await short.resolveOrCreate(identity)
    await expect(shortKey.codeSecret?.()).rejects.toMatchObject({
      detail: { kind: 'contract_violation' },
    })

    const old = await new NativeSecureKeyStore(new FakeNativeBridge()).resolveOrCreate(identity)
    await expect(old.codeSecret?.()).rejects.toMatchObject({
      detail: { kind: 'contract_violation' },
    })
    await expect(old.deleteCodeSecret?.(new Uint8Array(32))).rejects.toMatchObject({
      detail: { kind: 'contract_violation' },
    })
  })

  it('derives distinct thumbprints per environment namespace', async () => {
    const store = new NativeSecureKeyStore(new FakeNativeBridge())
    const sandbox = await store.resolveOrCreate({
      appId: 'app-123',
      environment: 'sandbox',
      clientEntityId: CLIENT_ENTITY_ID,
    })
    const production = await store.resolveOrCreate({
      appId: 'app-123',
      environment: 'production',
      clientEntityId: CLIENT_ENTITY_ID,
    })
    expect(await sandbox.thumbprint()).not.toBe(await production.thumbprint())
  })

  it('derives distinct thumbprints per Owner namespace', async () => {
    const store = new NativeSecureKeyStore(new FakeNativeBridge())
    const ownerA = await store.resolveOrCreate(identity)
    const ownerB = await store.resolveOrCreate({
      ...identity,
      clientEntityId: '00000000-0000-4000-8000-000000000002',
    })
    expect(await ownerA.thumbprint()).not.toBe(await ownerB.thumbprint())
  })

  it('maps a native failure to a DaaError without leaking its text, and evicts it', async () => {
    let calls = 0
    const flaky: NativeSecureKeyBridge = stubBridge({
      async resolveOrCreate() {
        calls += 1
        if (calls === 1) throw new Error('SecItemCopyMatching OSStatus -25300')
        return 'existing'
      },
      async acknowledgeRegistration() {},
      async publicKeySpkiBase64Url() {
        return toBase64Url(new Uint8Array(91))
      },
      async sign() {
        return toBase64Url(new Uint8Array(64))
      },
      async signRegistrationDeviceAuthorization() {
        return toBase64Url(new Uint8Array(64))
      },
    })
    const store = new NativeSecureKeyStore(flaky)
    const err = await store.resolveOrCreate(identity).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(DaaError)
    expect((err as DaaError).detail.kind).toBe('contract_violation')
    expect((err as DaaError).message).not.toMatch(/OSStatus/) // raw native text suppressed
    // Not memoized: a second call succeeds.
    await expect(store.resolveOrCreate(identity)).resolves.toBeDefined()
    expect(calls).toBe(2)
  })

  it('de-duplicates concurrent resolution to a single native call', async () => {
    const bridge = new FakeNativeBridge()
    const store = new NativeSecureKeyStore(bridge)
    const [a, b] = await Promise.all([
      store.resolveOrCreate(identity),
      store.resolveOrCreate(identity),
    ])
    expect(a).toBe(b)
    expect(bridge.resolveCalls).toBe(1)
  })

  it('rejects a native signature that is not 64-byte R||S', async () => {
    const derLike: NativeSecureKeyBridge = stubBridge({
      async resolveOrCreate() {
        return 'existing'
      },
      async acknowledgeRegistration() {},
      async publicKeySpkiBase64Url() {
        return toBase64Url(new Uint8Array(91))
      },
      // 70 bytes — what a native module returns if it forgets DER -> R||S.
      async sign() {
        return toBase64Url(new Uint8Array(70))
      },
      async signRegistrationDeviceAuthorization() {
        return toBase64Url(new Uint8Array(64))
      },
    })
    const key = await new NativeSecureKeyStore(derLike).resolveOrCreate(identity)
    await expect(key.signExactBytes(new Uint8Array([1, 2, 3]))).rejects.toThrow(/64 bytes/)
  })

  it('rejects a public key that is not a 91-byte P-256 SPKI', async () => {
    const rawPoint: NativeSecureKeyBridge = stubBridge({
      async resolveOrCreate() {
        return 'existing'
      },
      async acknowledgeRegistration() {},
      // 65-byte uncompressed point instead of the 91-byte SPKI.
      async publicKeySpkiBase64Url() {
        return toBase64Url(new Uint8Array(65))
      },
      async sign() {
        return toBase64Url(new Uint8Array(64))
      },
      async signRegistrationDeviceAuthorization() {
        return toBase64Url(new Uint8Array(64))
      },
    })
    const key = await new NativeSecureKeyStore(rawPoint).resolveOrCreate(identity)
    await expect(key.publicKeySpkiBase64Url()).rejects.toThrow(/91 bytes/)
  })

  it('rejects a 91-byte public key that is not an uncompressed-point SPKI (thumbprint path)', async () => {
    const notSpki: NativeSecureKeyBridge = stubBridge({
      async resolveOrCreate() {
        return 'existing'
      },
      async acknowledgeRegistration() {},
      // Right length, but byte 26 !== 0x04 — passes decodeExact, fails jkt.
      async publicKeySpkiBase64Url() {
        return toBase64Url(new Uint8Array(91))
      },
      async sign() {
        return toBase64Url(new Uint8Array(64))
      },
      async signRegistrationDeviceAuthorization() {
        return toBase64Url(new Uint8Array(64))
      },
    })
    const key = await new NativeSecureKeyStore(notSpki).resolveOrCreate(identity)
    const err = await key.thumbprint().catch((e: unknown) => e)
    expect(err).toBeInstanceOf(DaaError)
    expect((err as DaaError).detail.kind).toBe('contract_violation')
  })

  it('rejects a native value that is not valid Base64URL', async () => {
    const bad: NativeSecureKeyBridge = stubBridge({
      async resolveOrCreate() {
        return 'existing'
      },
      async acknowledgeRegistration() {},
      async publicKeySpkiBase64Url() {
        return 'A' // length % 4 === 1 — impossible for Base64URL
      },
      async sign() {
        return toBase64Url(new Uint8Array(64))
      },
      async signRegistrationDeviceAuthorization() {
        return toBase64Url(new Uint8Array(64))
      },
    })
    const key = await new NativeSecureKeyStore(bad).resolveOrCreate(identity)
    await expect(key.publicKeySpkiBase64Url()).rejects.toThrow(/not valid Base64URL/)
  })

  it('acknowledges with new identifiers after a re-registration, replacing the old ones', async () => {
    const bridge = new FakeNativeBridge()
    const store = new NativeSecureKeyStore(bridge)
    const key = await store.resolveOrCreate(identity)
    await key.acknowledgeRegistration(REGISTRATION)
    const reRegistered = {
      authKeyId: '33333333-3333-4333-8333-333333333333',
      ownerBindingId: '44444444-4444-4444-8444-444444444444',
    }
    await key.acknowledgeRegistration(reRegistered)

    const restored = await new NativeSecureKeyStore(bridge).resolveExisting(identity)
    expect(restored).toMatchObject(reRegistered)
  })

  it('serializes acknowledgements with different identifiers so native sees them in call order', async () => {
    const order: string[] = []
    const releases: Array<() => void> = []
    const bridge = stubBridge({
      async resolveOrCreate() {
        return 'created'
      },
      async acknowledgeRegistration(_alias: string, authKeyId: string) {
        order.push(`start:${authKeyId}`)
        // Hold every native call open until the test releases it, so a
        // second call could only overtake the first if it were not chained.
        await new Promise<void>((resolve) => releases.push(resolve))
        order.push(`end:${authKeyId}`)
      },
      async publicKeySpkiBase64Url() {
        return toBase64Url(new Uint8Array(91))
      },
      async sign() {
        return toBase64Url(new Uint8Array(64))
      },
      async signRegistrationDeviceAuthorization() {
        return toBase64Url(new Uint8Array(64))
      },
    })
    const key = await new NativeSecureKeyStore(bridge).resolveOrCreate(identity)
    const second = {
      authKeyId: '33333333-3333-4333-8333-333333333333',
      ownerBindingId: '44444444-4444-4444-8444-444444444444',
    }
    const first = key.acknowledgeRegistration(REGISTRATION)
    const next = key.acknowledgeRegistration(second)
    const flush = async () => {
      for (let i = 0; i < 10; i += 1) await Promise.resolve()
    }
    await flush()
    // The second has not reached native while the first is still open.
    expect(order).toEqual([`start:${REGISTRATION.authKeyId}`])
    releases.shift()?.()
    await first
    await flush()
    releases.shift()?.()
    await next
    expect(order).toEqual([
      `start:${REGISTRATION.authKeyId}`,
      `end:${REGISTRATION.authKeyId}`,
      `start:${second.authKeyId}`,
      `end:${second.authKeyId}`,
    ])
  })

  it('still runs a queued acknowledgement after the one before it fails', async () => {
    const acked: string[] = []
    const bridge = stubBridge({
      async resolveOrCreate() {
        return 'created'
      },
      async acknowledgeRegistration(_alias: string, authKeyId: string) {
        if (authKeyId === REGISTRATION.authKeyId) throw new Error('OSStatus -25300')
        acked.push(authKeyId)
      },
      async publicKeySpkiBase64Url() {
        return toBase64Url(new Uint8Array(91))
      },
      async sign() {
        return toBase64Url(new Uint8Array(64))
      },
      async signRegistrationDeviceAuthorization() {
        return toBase64Url(new Uint8Array(64))
      },
    })
    const key = await new NativeSecureKeyStore(bridge).resolveOrCreate(identity)
    const second = {
      authKeyId: '33333333-3333-4333-8333-333333333333',
      ownerBindingId: '44444444-4444-4444-8444-444444444444',
    }
    const results = await Promise.allSettled([
      key.acknowledgeRegistration(REGISTRATION),
      key.acknowledgeRegistration(second),
    ])
    expect(results.map((r) => r.status)).toEqual(['rejected', 'fulfilled'])
    expect(acked).toEqual([second.authKeyId])
    expect(key.resolution()).toBe('existing')
  })

  it('rejects acknowledgement identifiers that are not UUIDs before reaching native', async () => {
    const bridge = new FakeNativeBridge()
    const ack = jest.spyOn(bridge, 'acknowledgeRegistration')
    const key = await new NativeSecureKeyStore(bridge).resolveOrCreate(identity)
    await expect(
      key.acknowledgeRegistration({
        authKeyId: 'kid',
        ownerBindingId: REGISTRATION.ownerBindingId,
      }),
    ).rejects.toThrow(/must be UUIDs/)
    expect(ack).not.toHaveBeenCalled()
    expect(key.resolution()).toBe('created')
  })

  describe('resolveExisting', () => {
    it('returns null without minting or resolving when no key exists', async () => {
      const bridge = new FakeNativeBridge()
      await expect(new NativeSecureKeyStore(bridge).resolveExisting(identity)).resolves.toBeNull()
      expect(bridge.resolveCalls).toBe(0)
      expect(bridge.resolveExistingCalls).toBe(1)
    })

    it('returns null for a key that was never acknowledged', async () => {
      const bridge = new FakeNativeBridge()
      await new NativeSecureKeyStore(bridge).resolveOrCreate(identity)
      await expect(new NativeSecureKeyStore(bridge).resolveExisting(identity)).resolves.toBeNull()
    })

    it('returns an existing handle with the recorded identifiers, shared with resolveOrCreate', async () => {
      const bridge = new FakeNativeBridge()
      const enrolled = await new NativeSecureKeyStore(bridge).resolveOrCreate(identity)
      await enrolled.acknowledgeRegistration(REGISTRATION)

      // A fresh store over the same bridge is what an app restart looks like.
      const store = new NativeSecureKeyStore(bridge)
      const resolveCallsBefore = bridge.resolveCalls
      const restored = await store.resolveExisting(identity)
      if (restored === null) {
        throw new Error('expected a registered key')
      }
      expect(restored.authKeyId).toBe(REGISTRATION.authKeyId)
      expect(restored.ownerBindingId).toBe(REGISTRATION.ownerBindingId)
      expect(restored.authKey.resolution()).toBe('existing')
      expect(await restored.authKey.thumbprint()).toBe(await enrolled.thumbprint())
      // forUser's later resolveOrCreate reuses the handle rather than calling native.
      await expect(store.resolveOrCreate(identity)).resolves.toBe(restored.authKey)
      expect(bridge.resolveCalls).toBe(resolveCallsBefore)
    })

    it('reuses the handle resolveOrCreate already returned, so acks share one queue', async () => {
      const bridge = new FakeNativeBridge()
      const store = new NativeSecureKeyStore(bridge)
      const enrolled = await store.resolveOrCreate(identity)
      await enrolled.acknowledgeRegistration(REGISTRATION)
      const restored = await store.resolveExisting(identity)
      expect(restored?.authKey).toBe(enrolled)
      await expect(store.resolveOrCreate(identity)).resolves.toBe(enrolled)
    })

    it('marks a handle cached as created existing once another store acknowledged the key', async () => {
      const bridge = new FakeNativeBridge()
      // Two DaaClient instances: each has its own store over one native key.
      const storeA = new NativeSecureKeyStore(bridge)
      const storeB = new NativeSecureKeyStore(bridge)
      const cachedInA = await storeA.resolveOrCreate(identity)
      expect(cachedInA.resolution()).toBe('created')
      const inB = await storeB.resolveOrCreate(identity)
      await inB.acknowledgeRegistration(REGISTRATION)

      const restored = await storeA.resolveExisting(identity)
      expect(restored?.authKey).toBe(cachedInA)
      // Registered-device signing requires `existing` (deviceAuthorization.ts).
      expect(cachedInA.resolution()).toBe('existing')
    })

    it('waits for a resolveOrCreate in flight and reuses its handle', async () => {
      const bridge = new FakeNativeBridge()
      await new NativeSecureKeyStore(bridge)
        .resolveOrCreate(identity)
        .then((key) => key.acknowledgeRegistration(REGISTRATION))
      const store = new NativeSecureKeyStore(bridge)
      const creating = store.resolveOrCreate(identity)
      const restored = await store.resolveExisting(identity)
      expect(restored?.authKey).toBe(await creating)
    })

    it('keeps the restored handle when a resolveOrCreate in flight fails', async () => {
      const bridge = new FakeNativeBridge()
      await new NativeSecureKeyStore(bridge)
        .resolveOrCreate(identity)
        .then((key) => key.acknowledgeRegistration(REGISTRATION))
      const store = new NativeSecureKeyStore(bridge)
      jest.spyOn(bridge, 'resolveOrCreate').mockRejectedValueOnce(new Error('transient'))
      const creating = store.resolveOrCreate(identity)
      const restored = await store.resolveExisting(identity)
      await expect(creating).rejects.toBeDefined()
      if (restored === null) {
        throw new Error('expected a registered key')
      }
      expect(restored.authKey.resolution()).toBe('existing')
      // The failed resolution's eviction did not remove the restored handle.
      await expect(store.resolveOrCreate(identity)).resolves.toBe(restored.authKey)
    })

    it('keeps the restored handle when the resolveOrCreate that replaced a failed one also fails', async () => {
      const bridge = new FakeNativeBridge()
      await new NativeSecureKeyStore(bridge)
        .resolveOrCreate(identity)
        .then((key) => key.acknowledgeRegistration(REGISTRATION))
      const store = new NativeSecureKeyStore(bridge)
      let failFirst: (err: Error) => void = () => {}
      jest
        .spyOn(bridge, 'resolveOrCreate')
        .mockImplementationOnce(
          () =>
            new Promise((_resolve, reject) => {
              failFirst = reject
            }),
        )
        .mockRejectedValueOnce(new Error('transient again'))
      const first = store.resolveOrCreate(identity)
      first.catch(() => {}) // asserted below; keep Jest from flagging it unhandled first
      const reading = store.resolveExisting(identity)
      // Let the read reach #registeredHandle, which now waits on `first`.
      await new Promise<void>((resolve) => setImmediate(resolve))

      // Start a second resolveOrCreate the instant the first evicts itself,
      // before the waiting read resumes. Only a Map.delete hook can place it
      // in that gap deterministically.
      const realDelete = Map.prototype.delete
      let second: Promise<unknown> | undefined
      const deleteSpy = jest.spyOn(Map.prototype, 'delete').mockImplementation(function (
        this: Map<unknown, unknown>,
        key: unknown,
      ) {
        const removed = realDelete.call(this, key)
        deleteSpy.mockRestore() // first eviction only
        second = store.resolveOrCreate(identity)
        second.catch(() => {})
        return removed
      })
      failFirst(new Error('transient'))
      const restored = await reading

      await expect(first).rejects.toBeDefined()
      await expect(second).rejects.toBeDefined()
      if (restored === null) {
        throw new Error('expected a registered key')
      }
      expect(restored.authKey.resolution()).toBe('existing')
      await expect(store.resolveOrCreate(identity)).resolves.toBe(restored.authKey)
    })

    it('reads native on every call, so a read after an ack sees its identifiers', async () => {
      const bridge = new FakeNativeBridge()
      const store = new NativeSecureKeyStore(bridge)
      const key = await store.resolveOrCreate(identity)
      await key.acknowledgeRegistration(REGISTRATION)

      // Hold the first native read open across a re-registration ack.
      let release: () => void = () => undefined
      const gate = new Promise<void>((resolve) => {
        release = resolve
      })
      const read = bridge.resolveExisting.bind(bridge)
      jest.spyOn(bridge, 'resolveExisting').mockImplementationOnce(async (alias) => {
        const stale = await read(alias)
        await gate
        return stale
      })
      const earlier = store.resolveExisting(identity)

      const next = {
        authKeyId: '33333333-3333-4333-8333-333333333333',
        ownerBindingId: '44444444-4444-4444-8444-444444444444',
      }
      await key.acknowledgeRegistration(next)
      const later = store.resolveExisting(identity)
      release()

      await expect(earlier).resolves.toMatchObject(REGISTRATION)
      await expect(later).resolves.toMatchObject(next)
      expect(bridge.resolveExistingCalls).toBe(2)
      expect((await earlier)?.authKey).toBe((await later)?.authKey)
    })

    it('maps a failed native read to a DaaError rather than null, and reads native again on retry', async () => {
      const bridge = new FakeNativeBridge()
      await new NativeSecureKeyStore(bridge)
        .resolveOrCreate(identity)
        .then((key) => key.acknowledgeRegistration(REGISTRATION))
      const store = new NativeSecureKeyStore(bridge)
      const resolveCallsBefore = bridge.resolveCalls
      jest
        .spyOn(bridge, 'resolveExisting')
        .mockRejectedValueOnce(new Error('SecItemCopyMatching OSStatus -25308'))

      const err = await store.resolveExisting(identity).catch((e: unknown) => e)
      expect(err).toBeInstanceOf(DaaError)
      expect((err as DaaError).detail.kind).toBe('contract_violation')
      expect((err as DaaError).message).not.toMatch(/OSStatus/) // raw native text suppressed

      // Not memoized: a retry through the same store reads native again and
      // finds the registered key.
      const restored = await store.resolveExisting(identity)
      expect(restored).toMatchObject(REGISTRATION)
      expect(restored?.authKey.resolution()).toBe('existing')
      // The read path never fell back to resolveOrCreate.
      expect(bridge.resolveCalls).toBe(resolveCallsBefore)
    })

    it.each<[string, unknown]>([
      ['not a record', 'kid'],
      ['a non-UUID authKeyId', { ...REGISTRATION, authKeyId: 'kid' }],
      ['a missing ownerBindingId', { authKeyId: REGISTRATION.authKeyId }],
    ])('fails closed on a native record that is %s', async (_label, record) => {
      const store = new NativeSecureKeyStore(
        stubBridge({
          async resolveOrCreate() {
            return 'existing'
          },
          async acknowledgeRegistration() {},
          async publicKeySpkiBase64Url() {
            return toBase64Url(new Uint8Array(91))
          },
          async sign() {
            return toBase64Url(new Uint8Array(64))
          },
          async signRegistrationDeviceAuthorization() {
            return toBase64Url(new Uint8Array(64))
          },
          resolveExisting: async () => record as NativeRegisteredAuthKey,
        }),
      )
      const err = await store.resolveExisting(identity).catch((e: unknown) => e)
      expect(isDaaError(err) && err.detail.kind === 'contract_violation').toBe(true)
    })
  })

  describe('forget', () => {
    it('deletes the native key and evicts the cached handle', async () => {
      const bridge = new FakeNativeBridge()
      const store = new NativeSecureKeyStore(bridge)
      const before = await store.resolveOrCreate(identity)
      await before.acknowledgeRegistration(REGISTRATION)

      await store.forget(identity)
      expect(bridge.forgetCalls).toBe(1)
      await expect(store.resolveExisting(identity)).resolves.toBeNull()
      const after = await store.resolveOrCreate(identity)
      expect(after).not.toBe(before)
      expect(after.resolution()).toBe('created')
    })

    it('fails an in-flight resolveExisting that a forget overtakes, and leaves no cached handle', async () => {
      const bridge = new FakeNativeBridge()
      const enrolled = await new NativeSecureKeyStore(bridge).resolveOrCreate(identity)
      await enrolled.acknowledgeRegistration(REGISTRATION)

      // Defer the native read: capture its result, and settle it only after
      // forget has finished.
      const realRead = bridge.resolveExisting.bind(bridge)
      let releaseRead: (() => void) | undefined
      jest.spyOn(bridge, 'resolveExisting').mockImplementationOnce(async (alias) => {
        const record = await realRead(alias)
        await new Promise<void>((resolve) => {
          releaseRead = resolve
        })
        return record
      })

      const store = new NativeSecureKeyStore(bridge)
      const reading = store.resolveExisting(identity)
      for (let i = 0; i < 10 && releaseRead === undefined; i += 1) await Promise.resolve()
      await store.forget(identity)
      releaseRead?.()

      const err = await reading.catch((e: unknown) => e)
      expect(isDaaError(err) && err.detail.kind).toBe('contract_violation')

      // No stale `existing` handle was cached: the next resolution reaches
      // native and gets a freshly minted, unregistered key.
      const resolveCallsBefore = bridge.resolveCalls
      const after = await store.resolveOrCreate(identity)
      expect(bridge.resolveCalls).toBe(resolveCallsBefore + 1)
      expect(after.resolution()).toBe('created')
    })

    it('fails a resolveExisting that starts and settles while the native delete is running', async () => {
      const bridge = new FakeNativeBridge()
      const enrolled = await new NativeSecureKeyStore(bridge).resolveOrCreate(identity)
      await enrolled.acknowledgeRegistration(REGISTRATION)

      // Hold the native delete open; the read runs to completion inside it.
      const realForget = bridge.forgetLocalKey.bind(bridge)
      let releaseForget: (() => void) | undefined
      jest.spyOn(bridge, 'forgetLocalKey').mockImplementationOnce(async (alias) => {
        await new Promise<void>((resolve) => {
          releaseForget = resolve
        })
        await realForget(alias)
      })

      const store = new NativeSecureKeyStore(bridge)
      const forgetting = store.forget(identity)
      for (let i = 0; i < 10 && releaseForget === undefined; i += 1) await Promise.resolve()

      // The record is still there natively, so this read would succeed if it
      // were not for the pending delete.
      const err = await store.resolveExisting(identity).catch((e: unknown) => e)
      expect(isDaaError(err) && err.detail.kind).toBe('contract_violation')

      releaseForget?.()
      await forgetting

      // Nothing was cached: the next resolution reaches native and mints anew.
      const resolveCallsBefore = bridge.resolveCalls
      const after = await store.resolveOrCreate(identity)
      expect(bridge.resolveCalls).toBe(resolveCallsBefore + 1)
      expect(after.resolution()).toBe('created')
    })

    // A restore waiting on a cached resolveOrCreate that a forget overtakes.
    // Returns the pending read and a function that rejects the held resolution.
    async function readWaitingOnHeldResolution(
      bridge: FakeNativeBridge,
      store: NativeSecureKeyStore,
    ) {
      let failHeld: (err: Error) => void = () => {}
      jest.spyOn(bridge, 'resolveOrCreate').mockImplementationOnce(
        () =>
          new Promise((_resolve, reject) => {
            failHeld = reject
          }),
      )
      const held = store.resolveOrCreate(identity)
      held.catch(() => {})
      const reading = store.resolveExisting(identity)
      reading.catch(() => {})
      // Let the read reach #registeredHandle, which now waits on `held`.
      await new Promise<void>((resolve) => setImmediate(resolve))
      await store.forget(identity)
      return { reading, failHeld }
    }

    it('caches no handle to the deleted key when the resolution it waited on fails after a forget', async () => {
      const bridge = new FakeNativeBridge()
      await new NativeSecureKeyStore(bridge)
        .resolveOrCreate(identity)
        .then((key) => key.acknowledgeRegistration(REGISTRATION))
      const store = new NativeSecureKeyStore(bridge)
      const { reading, failHeld } = await readWaitingOnHeldResolution(bridge, store)

      failHeld(new Error('transient'))
      const err = await reading.catch((e: unknown) => e)
      expect(isDaaError(err) && err.detail.kind).toBe('contract_violation')

      // The next resolution reaches native and gets a new, unregistered key,
      // not a cached `existing` handle to the one forget deleted.
      const resolveCallsBefore = bridge.resolveCalls
      const after = await store.resolveOrCreate(identity)
      expect(bridge.resolveCalls).toBe(resolveCallsBefore + 1)
      expect(after.resolution()).toBe('created')
    })

    it('does not mark a key minted after a forget as existing', async () => {
      const bridge = new FakeNativeBridge()
      await new NativeSecureKeyStore(bridge)
        .resolveOrCreate(identity)
        .then((key) => key.acknowledgeRegistration(REGISTRATION))
      const store = new NativeSecureKeyStore(bridge)
      const { reading, failHeld } = await readWaitingOnHeldResolution(bridge, store)
      const minted = await store.resolveOrCreate(identity)
      expect(minted.resolution()).toBe('created')

      failHeld(new Error('transient'))
      const err = await reading.catch((e: unknown) => e)
      expect(isDaaError(err) && err.detail.kind).toBe('contract_violation')
      // Still unacknowledged, so it must not report `existing`.
      expect(minted.resolution()).toBe('created')
    })

    it('evicts the cached handle even when the native delete fails', async () => {
      const bridge = new FakeNativeBridge()
      const store = new NativeSecureKeyStore(bridge)
      await store.resolveOrCreate(identity)
      jest.spyOn(bridge, 'forgetLocalKey').mockRejectedValueOnce(new Error('SecItemDelete failed'))

      await expect(store.forget(identity)).rejects.toBeInstanceOf(DaaError)

      const resolveCallsBefore = bridge.resolveCalls
      await store.resolveOrCreate(identity)
      expect(bridge.resolveCalls).toBe(resolveCallsBefore + 1)
    })

    it('keeps failing reads closed until the last of two overlapping forgets finishes', async () => {
      const bridge = new FakeNativeBridge()
      await new NativeSecureKeyStore(bridge)
        .resolveOrCreate(identity)
        .then((key) => key.acknowledgeRegistration(REGISTRATION))
      // Both deletes are held open and leave the native record in place, so a
      // read fails only because a forget is still counted as running.
      const releases: (() => void)[] = []
      jest.spyOn(bridge, 'forgetLocalKey').mockImplementation(
        () =>
          new Promise<void>((resolve) => {
            releases.push(resolve)
          }),
      )
      const store = new NativeSecureKeyStore(bridge)
      const first = store.forget(identity)
      const second = store.forget(identity)
      for (let i = 0; i < 10 && releases.length < 2; i += 1) await Promise.resolve()

      releases[1]?.()
      await second
      const err = await store.resolveExisting(identity).catch((e: unknown) => e)
      expect(isDaaError(err) && err.detail.kind).toBe('contract_violation')

      releases[0]?.()
      await first
      await expect(store.resolveExisting(identity)).resolves.toMatchObject(REGISTRATION)
    })

    it('does not evict a newer resolveOrCreate when an older one fails after a forget', async () => {
      let calls = 0
      let failFirst: ((err: Error) => void) | undefined
      const bridge = stubBridge({
        resolveOrCreate: () => {
          calls += 1
          if (calls === 1) {
            return new Promise<'created' | 'existing'>((_resolve, reject) => {
              failFirst = reject
            })
          }
          return Promise.resolve('created')
        },
        async acknowledgeRegistration() {},
        async publicKeySpkiBase64Url() {
          return toBase64Url(new Uint8Array(91))
        },
        async sign() {
          return toBase64Url(new Uint8Array(64))
        },
        async signRegistrationDeviceAuthorization() {
          return toBase64Url(new Uint8Array(64))
        },
      })
      const store = new NativeSecureKeyStore(bridge)
      const first = store.resolveOrCreate(identity)
      for (let i = 0; i < 10 && failFirst === undefined; i += 1) await Promise.resolve()
      await store.forget(identity)
      const second = await store.resolveOrCreate(identity)

      failFirst?.(new Error('SecItemAdd OSStatus -25300'))
      await expect(first).rejects.toBeInstanceOf(DaaError)

      // The second caller's entry survived the first call's failure.
      await expect(store.resolveOrCreate(identity)).resolves.toBe(second)
      expect(calls).toBe(2)
    })

    it('maps a native failure without leaking its text', async () => {
      const store = new NativeSecureKeyStore(
        stubBridge({
          async resolveOrCreate() {
            return 'existing'
          },
          async acknowledgeRegistration() {},
          async publicKeySpkiBase64Url() {
            return toBase64Url(new Uint8Array(91))
          },
          async sign() {
            return toBase64Url(new Uint8Array(64))
          },
          async signRegistrationDeviceAuthorization() {
            return toBase64Url(new Uint8Array(64))
          },
          forgetLocalKey: async () => {
            throw new Error('SecItemDelete OSStatus -25300')
          },
        }),
      )
      const err = await store.forget(identity).catch((e: unknown) => e)
      expect(err).toBeInstanceOf(DaaError)
      expect((err as DaaError).message).not.toMatch(/OSStatus/)
    })
  })

  it('rejects an appId that is not a valid key namespace', async () => {
    const store = new NativeSecureKeyStore(new FakeNativeBridge())
    await expect(
      store.resolveOrCreate({
        appId: '',
        environment: 'sandbox',
        clientEntityId: CLIENT_ENTITY_ID,
      }),
    ).rejects.toThrow(/appId must match/)
  })
})

describe('resolveNativeBridge', () => {
  const requireNative = jest.mocked(requireOptionalNativeModule)

  function nativeModule(
    overrides: {
      declaredKeyPolicy?: () => unknown
      resolveOrCreate?: jest.Mock
      publicKeySpkiBase64Url?: jest.Mock
      acknowledgeRegistration?: jest.Mock
      resolveExisting?: jest.Mock
      forgetLocalKey?: jest.Mock
      signDeviceAuthorization?: jest.Mock
      signRegistrationDeviceAuthorization?: jest.Mock
    } = {},
  ) {
    return {
      declaredKeyPolicy: () => DEVICE_KEY_POLICY,
      resolveOrCreate: jest.fn(async () => 'created'),
      publicKeySpkiBase64Url: jest.fn(async () => toBase64Url(new Uint8Array(91))),
      acknowledgeRegistration: jest.fn(async () => undefined),
      ...overrides,
    }
  }

  afterEach(() => {
    requireNative.mockReset()
    requireNative.mockImplementation(() => null)
  })

  it('fails closed when the native module is absent', () => {
    requireNative.mockReturnValue(null)
    expect(() => resolveNativeBridge()).toThrow(/not available/)
  })

  it('parses a dotted appId from the right and delegates resolve and SPKI', async () => {
    const native = nativeModule()
    requireNative.mockReturnValue(native)

    const bridge = resolveNativeBridge()
    await expect(bridge.resolveOrCreate('acme.staging.sandbox')).resolves.toBe('created')
    expect(native.resolveOrCreate).toHaveBeenCalledWith('acme.staging', 'sandbox')

    await expect(bridge.publicKeySpkiBase64Url('acme.staging.sandbox')).resolves.toBe(
      toBase64Url(new Uint8Array(91)),
    )
    expect(native.publicKeySpkiBase64Url).toHaveBeenCalledWith('acme.staging', 'sandbox')
  })

  it('delegates acknowledgement to the native module as structured identity', async () => {
    const native = nativeModule()
    requireNative.mockReturnValue(native)

    const bridge = resolveNativeBridge()
    await expect(
      bridge.acknowledgeRegistration(
        'acme.staging.sandbox',
        REGISTRATION.authKeyId,
        REGISTRATION.ownerBindingId,
      ),
    ).resolves.toBeUndefined()
    // The alias is split from the right, exactly as resolve and SPKI do, and
    // the identifiers reach native unchanged.
    expect(native.acknowledgeRegistration).toHaveBeenCalledWith(
      'acme.staging',
      'sandbox',
      REGISTRATION.authKeyId,
      REGISTRATION.ownerBindingId,
    )
  })

  it('rejects acknowledgement for a malformed alias before calling native', async () => {
    const native = nativeModule({
      resolveOrCreate: jest.fn(),
      publicKeySpkiBase64Url: jest.fn(),
      acknowledgeRegistration: jest.fn(),
    })
    requireNative.mockReturnValue(native)

    const bridge = resolveNativeBridge()
    await expect(
      bridge.acknowledgeRegistration(
        'acme.mainnet',
        REGISTRATION.authKeyId,
        REGISTRATION.ownerBindingId,
      ),
    ).rejects.toThrow(/unknown environment/)
    expect(native.acknowledgeRegistration).not.toHaveBeenCalled()
  })

  it('surfaces a native acknowledgement rejection to the caller', async () => {
    const native = nativeModule({
      resolveOrCreate: jest.fn(),
      publicKeySpkiBase64Url: jest.fn(),
      acknowledgeRegistration: jest.fn(async () => {
        throw new Error('NOT_INITIALIZED')
      }),
    })
    requireNative.mockReturnValue(native)

    const bridge = resolveNativeBridge()
    // The bridge does not swallow it; NativeSecureKeyStore's guardNative maps it.
    await expect(
      bridge.acknowledgeRegistration(
        'acme.sandbox',
        REGISTRATION.authKeyId,
        REGISTRATION.ownerBindingId,
      ),
    ).rejects.toThrow(/NOT_INITIALIZED/)
  })

  it('delegates sign to native signDeviceAuthorization with structured identity', async () => {
    const signature = toBase64Url(new Uint8Array(64))
    const native = nativeModule({
      resolveOrCreate: jest.fn(),
      publicKeySpkiBase64Url: jest.fn(),
      acknowledgeRegistration: jest.fn(),
      signDeviceAuthorization: jest.fn(async () => signature),
    })
    requireNative.mockReturnValue(native)

    const bridge = resolveNativeBridge()
    await expect(bridge.sign('acme.staging.sandbox', 'AAAA')).resolves.toBe(signature)
    // Exactly three arguments: the native SDK sets all of the biometric prompt
    // text from the validated operation, so the bridge passes none.
    expect(native.signDeviceAuthorization).toHaveBeenCalledWith('acme.staging', 'sandbox', 'AAAA')
    expect(native).not.toHaveProperty('sign')
  })

  it('rejects sign for a malformed alias before calling native', async () => {
    const native = nativeModule({
      resolveOrCreate: jest.fn(),
      publicKeySpkiBase64Url: jest.fn(),
      acknowledgeRegistration: jest.fn(),
      signDeviceAuthorization: jest.fn(),
    })
    requireNative.mockReturnValue(native)

    const bridge = resolveNativeBridge()
    await expect(bridge.sign('acme.mainnet', 'AAAA')).rejects.toThrow(/unknown environment/)
    expect(native.signDeviceAuthorization).not.toHaveBeenCalled()
  })

  it('fail-closes sign when native signDeviceAuthorization is absent', async () => {
    const native = nativeModule({
      resolveOrCreate: jest.fn(),
      publicKeySpkiBase64Url: jest.fn(),
      acknowledgeRegistration: jest.fn(),
    })
    requireNative.mockReturnValue(native)

    const bridge = resolveNativeBridge()
    const err = await bridge.sign('acme.sandbox', 'AAAA').catch((e: unknown) => e)
    expect(isDaaError(err) && err.detail.kind === 'contract_violation').toBe(true)
    expect(native).not.toHaveProperty('sign')
    expect(native).not.toHaveProperty('signDeviceAuthorization')
  })

  it('fail-closes when native resolveOrCreate returns an unknown resolution', async () => {
    const native = nativeModule({
      resolveOrCreate: jest.fn(async () => 'rotated'),
      publicKeySpkiBase64Url: jest.fn(),
      acknowledgeRegistration: jest.fn(),
    })
    requireNative.mockReturnValue(native)

    const bridge = resolveNativeBridge()
    await expect(bridge.resolveOrCreate('acme.sandbox')).rejects.toThrow(/unknown resolution/)
  })

  it('delegates registration signing to native signRegistrationDeviceAuthorization, a DIFFERENT native function from sign', async () => {
    const signature = toBase64Url(new Uint8Array(64))
    const native = nativeModule({
      resolveOrCreate: jest.fn(),
      publicKeySpkiBase64Url: jest.fn(),
      acknowledgeRegistration: jest.fn(),
      signDeviceAuthorization: jest.fn(async () => {
        throw new Error('signDeviceAuthorization should not be reached for registration')
      }),
      signRegistrationDeviceAuthorization: jest.fn(async () => signature),
    })
    requireNative.mockReturnValue(native)

    const bridge = resolveNativeBridge()
    await expect(
      bridge.signRegistrationDeviceAuthorization('acme.staging.sandbox', 'AAAA'),
    ).resolves.toBe(signature)
    // No prompt text here either; see the signDeviceAuthorization case above.
    expect(native.signRegistrationDeviceAuthorization).toHaveBeenCalledWith(
      'acme.staging',
      'sandbox',
      'AAAA',
    )
    expect(native.signDeviceAuthorization).not.toHaveBeenCalled()
  })

  it('rejects registration signing for a malformed alias before calling native', async () => {
    const native = nativeModule({
      resolveOrCreate: jest.fn(),
      publicKeySpkiBase64Url: jest.fn(),
      acknowledgeRegistration: jest.fn(),
      signRegistrationDeviceAuthorization: jest.fn(),
    })
    requireNative.mockReturnValue(native)

    const bridge = resolveNativeBridge()
    await expect(
      bridge.signRegistrationDeviceAuthorization('acme.mainnet', 'AAAA'),
    ).rejects.toThrow(/unknown environment/)
    expect(native.signRegistrationDeviceAuthorization).not.toHaveBeenCalled()
  })

  it('fail-closes registration signing when native signRegistrationDeviceAuthorization is absent', async () => {
    const native = nativeModule({
      resolveOrCreate: jest.fn(),
      publicKeySpkiBase64Url: jest.fn(),
      acknowledgeRegistration: jest.fn(),
    })
    requireNative.mockReturnValue(native)

    const bridge = resolveNativeBridge()
    const err = await bridge
      .signRegistrationDeviceAuthorization('acme.sandbox', 'AAAA')
      .catch((e: unknown) => e)
    expect(isDaaError(err) && err.detail.kind === 'contract_violation').toBe(true)
    expect(native).not.toHaveProperty('signRegistrationDeviceAuthorization')
  })

  it('delegates resolveExisting and passes a null record through', async () => {
    const record = { ...REGISTRATION }
    const native = nativeModule({
      resolveExisting: jest.fn(async () => record),
    })
    requireNative.mockReturnValue(native)

    const bridge = resolveNativeBridge()
    await expect(bridge.resolveExisting('acme.staging.sandbox')).resolves.toEqual(record)
    expect(native.resolveExisting).toHaveBeenCalledWith('acme.staging', 'sandbox')
    // resolveExisting must never reach the minting call.
    expect(native.resolveOrCreate).not.toHaveBeenCalled()

    native.resolveExisting?.mockResolvedValueOnce(null)
    await expect(bridge.resolveExisting('acme.staging.sandbox')).resolves.toBeNull()
  })

  it('fail-closes an undefined resolveExisting result instead of reporting no key', async () => {
    const native = nativeModule({ resolveExisting: jest.fn(async () => undefined) })
    requireNative.mockReturnValue(native)
    const err = await resolveNativeBridge()
      .resolveExisting('acme.staging.sandbox')
      .catch((e: unknown) => e)
    expect(isDaaError(err) && err.detail.kind === 'contract_violation').toBe(true)
  })

  it('fail-closes resolveExisting and forgetLocalKey when native predates them', async () => {
    requireNative.mockReturnValue(nativeModule())
    const bridge = resolveNativeBridge()
    const read = await bridge.resolveExisting('acme.sandbox').catch((e: unknown) => e)
    expect(isDaaError(read) && read.detail.kind === 'contract_violation').toBe(true)
    const forget = await bridge.forgetLocalKey('acme.sandbox').catch((e: unknown) => e)
    expect(isDaaError(forget) && forget.detail.kind === 'contract_violation').toBe(true)
  })

  it('delegates forgetLocalKey as structured identity', async () => {
    const native = nativeModule({ forgetLocalKey: jest.fn(async () => undefined) })
    requireNative.mockReturnValue(native)

    await expect(
      resolveNativeBridge().forgetLocalKey('acme.staging.sandbox'),
    ).resolves.toBeUndefined()
    expect(native.forgetLocalKey).toHaveBeenCalledWith('acme.staging', 'sandbox')
  })
})
