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

import { toBase64Url } from '../crypto/base64url'
import { codeSeal } from '../crypto/matchingCode'
import { randomBytes } from '../crypto/random'
import { contractViolation, DaaError } from '../errors'
import type { OwnerAuthKey } from '../securekey/SecureKey'

/**
 * The add-a-device code secrets of each AuthKey, by thumbprint, for this
 * process.
 *
 * `unsent` is what the key's next registration seals. When a key whose request
 * is still waiting registers again (the app dropped its
 * `PendingDeviceApproval`, or the response was lost), DAA returns that earlier
 * request with its `codeNonce`, and the enclave keeps the first registration's
 * `codeSeal`. A new secret would then show a code that can't match, so
 * `PendingDeviceRegistration.complete()` keeps sealing the same `unsent`
 * secret until DAA says no request is waiting for the key: it comes back
 * `ACTIVE` or `PENDING_ACTIVATION`, or DAA refuses it with one of the four
 * add-a-device codes (DAA checks for a waiting request before any of them).
 * There is no expiry on this device's clock, which may be wrong.
 *
 * Reusing a secret only commits a later request to the same seal, which is
 * harmless while the secret never left the device. So
 * `PendingDeviceApproval.sendCodeSecret()` sends `unsent` only for
 * `sealedInto`, the request DAA last returned for its seal. Any other request
 * has ended, or was never sealed with it, and DAA would refuse it anyway.
 * `sealedInto` is `null` while a registration that sealed `unsent` has no
 * answer: DAA may have put that seal into a new request. Once sent for request
 * R, the secret moves to `sent` and the next registration seals a fresh
 * `unsent` secret, whether or not this process ever learns that R ended.
 * `sent` is kept so that the send can be retried, and so that if DAA returns R
 * itself (it was still waiting and kept its first seal), the code is shown
 * from the secret R's seal commits to.
 *
 * DAA returns the request's stored `codeSeal`, and a secret that doesn't open
 * it is never shown or sent for that request (`codeSecretForRequest` returns
 * `null`). That happens when the request was sealed with a secret this SDK no
 * longer holds: the process restarted after the secret was sent, or a registration
 * that sealed a secret and got no answer (it passed its deadline, say) reached
 * DAA later, while its signature was valid (five minutes, plus skew), after
 * that secret was sent for an earlier request R that has since expired. The
 * code is unavailable until that request expires. Nothing else learns more
 * than the send already told DAA.
 *
 * Every read and update runs in the key's {@link oneAtATime} queue: a
 * registration holds it from choosing the secret until DAA's answer is
 * recorded, so a send can't reveal a secret a registration in flight is
 * sealing into a new request.
 *
 * Only `unsent` outlives the process: it is read from, and deleted from, the
 * key's own storage (`OwnerAuthKey.codeSecret` / `deleteCodeSecret`, the
 * Keychain or Keystore), so after an app restart a sign-in that DAA answers
 * with the request still waiting shows the same code and can still send it.
 * The send deletes the secret from that storage first, so a secret that left
 * the device is never sealed again, even after a restart; `sent` and
 * `sealedInto` are process memory only. A restart after the send therefore
 * loses the code for that request: the next registration seals a new secret,
 * which doesn't open the request's seal. A key whose store has no
 * `codeSecret` keeps `unsent` in process memory too.
 */
const codeSecrets = new Map<
  string,
  {
    /** `null` after a send: the next registration reads the key's new one. */
    unsent: Uint8Array | null
    sealedInto: string | null
    sent: { readonly secret: Uint8Array; readonly requestId: string } | null
  }
>()

/**
 * Secrets sealed by a `complete()` that got no answer from DAA: it passed its
 * deadline, `send()` threw, or the response was neither a success nor one of
 * the four add-a-device refusals (a 504 from a relay that timed out). DAA may
 * still add that request as waiting with this secret's seal after a later
 * Complete for the key was refused, so a refusal no longer drops it. Keeping a
 * secret too long is harmless while it was never sent. Process memory only: a
 * restart forgets which secrets are held.
 */
const heldCodeSecrets = new WeakSet<Uint8Array>()

/**
 * Keep `secret` even when a later refusal says no request is waiting. `null`
 * (a registration sent without `addDeviceApproval`, so with no secret) does
 * nothing.
 */
export function holdCodeSecret(secret: Uint8Array | null): void {
  if (secret !== null) {
    heldCodeSecrets.add(secret)
  }
}

/** The last queued step of each AuthKey, by thumbprint. */
const keyQueue = new Map<string, Promise<unknown>>()

/**
 * Runs `step` once every earlier step for the same key has settled: each
 * `complete()` of the key, and each `sendCodeSecret()` deciding what to send.
 *
 * Two overlapping Completes for one key send the same secret. DAA can refuse
 * the first (say, 409 conflict: another device was waiting, so both requests
 * were cancelled) and then add the second as waiting with that secret's seal.
 * If the refusal reached the app last, it would drop the secret the waiting
 * request needs, and the next login would show a code that can't match.
 */
export async function oneAtATime<T>(thumbprint: string, step: () => Promise<T>): Promise<T> {
  const previous = keyQueue.get(thumbprint) ?? Promise.resolve()
  const run = previous.then(step)
  const settled = run.then(
    () => undefined,
    () => undefined,
  )
  keyQueue.set(thumbprint, settled)
  try {
    return await run
  } finally {
    if (keyQueue.get(thumbprint) === settled) {
      keyQueue.delete(thumbprint)
    }
  }
}

/**
 * The secret the key's next registration seals: the one this process holds,
 * else the key's stored one (`authKey.codeSecret()`, which creates it on first
 * use), else, for a key without that method, a new 32-byte one. Call it in the
 * key's {@link oneAtATime} queue.
 *
 * A key must have both `codeSecret` and `deleteCodeSecret`, or neither: with
 * only `codeSecret`, the send couldn't delete the secret and the next
 * registration would read the sent secret back and seal it again.
 *
 * Records nothing once `late()` is true: the queue has moved on, and a
 * registration queued after this one may already have its own secret here.
 */
export async function codeSecretFor(
  thumbprint: string,
  authKey: OwnerAuthKey,
  late: () => boolean,
): Promise<Uint8Array> {
  if ((authKey.codeSecret === undefined) !== (authKey.deleteCodeSecret === undefined)) {
    throw contractViolation('an AuthKey needs both codeSecret and deleteCodeSecret, or neither')
  }
  const kept = codeSecrets.get(thumbprint)
  if (kept?.unsent != null) {
    return kept.unsent
  }
  const secret = authKey.codeSecret === undefined ? randomBytes(32) : await authKey.codeSecret()
  if (secret.length !== 32) {
    throw contractViolation('the AuthKey code secret must be 32 bytes')
  }
  if (late()) {
    return secret
  }
  if (kept === undefined) {
    codeSecrets.set(thumbprint, { unsent: secret, sealedInto: null, sent: null })
  } else {
    kept.unsent = secret
    kept.sealedInto = null
  }
  return secret
}

/**
 * A registration that sealed `secret` is about to go out: until DAA answers,
 * the request that seal ends up in is unknown.
 */
export function sealingCodeSecret(thumbprint: string, secret: Uint8Array): void {
  const kept = codeSecrets.get(thumbprint)
  if (kept?.unsent === secret) {
    kept.sealedInto = null
  }
}

/**
 * The secret behind `requestId`, which DAA returned as waiting after a
 * registration that sealed `sealed`: the sent secret if DAA returned the
 * request it was sent for, else `sealed`, now recorded as sealed into
 * `requestId`. Forgets a sent secret whose request DAA no longer returns,
 * since a key has only one waiting request.
 *
 * `requestSeal` is the request's stored `codeSeal` as DAA returned it. If the
 * chosen secret doesn't open it, returns `null` and records nothing against
 * that request: the request was sealed with a secret this SDK no longer
 * holds, so no code from this device can match it and nothing may be sent for
 * it. `sealed` stays the key's unsent secret, harmless to seal again since it
 * never left the device.
 * A `null` `requestSeal` (a DAA that doesn't return it) is not checked.
 */
export function codeSecretForRequest(
  thumbprint: string,
  thumbprintBytes: Uint8Array,
  sealed: Uint8Array,
  requestId: string,
  requestSeal: string | null,
): Uint8Array | null {
  const opens = (secret: Uint8Array) =>
    requestSeal === null || toBase64Url(codeSeal(thumbprintBytes, secret)) === requestSeal
  const kept = codeSecrets.get(thumbprint)
  if (kept?.sent != null && kept.sent.requestId === requestId) {
    return opens(kept.sent.secret) ? kept.sent.secret : null
  }
  if (kept !== undefined) {
    kept.sent = null
  }
  if (!opens(sealed)) {
    return null
  }
  if (kept?.unsent === sealed) {
    kept.sealedInto = requestId
  }
  return sealed
}

/**
 * Whether `secret` may be sent for `requestId`: it was already sent for that
 * request (a retry), or it is the unsent secret DAA last returned that request
 * for. If so, records it as sent, before the request goes out (a send whose
 * response is lost may still have reached DAA): deletes it from the key's
 * storage, so the key's next registration seals a new secret, then keeps it
 * here as `sent`. If that delete throws or passes its time limit
 * ({@link deleteWithinLimit}), nothing changes and nothing may be sent; a
 * retry deletes again. Compares by reference, so `secret` must be the array
 * this module handed out. Call it in the key's {@link oneAtATime} queue.
 */
export async function markCodeSecretSent(
  thumbprint: string,
  secret: Uint8Array,
  requestId: string,
  authKey: OwnerAuthKey,
): Promise<boolean> {
  const kept = codeSecrets.get(thumbprint)
  if (kept === undefined) {
    return false
  }
  if (kept.sent?.secret === secret && kept.sent.requestId === requestId) {
    return true
  }
  if (kept.unsent !== secret || kept.sealedInto !== requestId) {
    return false
  }
  await deleteWithinLimit(authKey, secret)
  kept.sent = { secret, requestId }
  kept.unsent = null
  kept.sealedInto = null
  return true
}

/**
 * DAA said no request is waiting for the key after a registration that sealed
 * `secret`: forget the key's secrets, unless a later registration or send
 * already replaced `secret`. Compares by reference: don't copy it
 * (`.slice()`) on the way here, or nothing is ever dropped.
 *
 * Returns `true` when it forgot the unsent secret, which the caller then
 * deletes from the key's storage with {@link deleteStoredCodeSecret}. That is
 * left to the caller so a registration can save DAA's answer first.
 */
export function dropCodeSecret(thumbprint: string, secret: Uint8Array | null): boolean {
  if (secret === null || heldCodeSecrets.has(secret)) {
    return false
  }
  const kept = codeSecrets.get(thumbprint)
  if (kept?.unsent === secret) {
    codeSecrets.delete(thumbprint)
    return true
  } else if (kept?.sent?.secret === secret) {
    // Not reached today: the queue stops a registration from sealing a secret
    // after it was sent, and a late registration holds its secret first (so it
    // returned above). Kept so a future path that does reach it forgets the
    // sent secret rather than leaving it to show a code.
    kept.sent = null
  }
  return false
}

/**
 * Delete a secret {@link dropCodeSecret} forgot from the key's storage. A
 * failure or a timeout is ignored: the secret never left the device, so
 * keeping it is harmless, and the next registration reads it back and seals it
 * again.
 */
export async function deleteStoredCodeSecret(
  authKey: OwnerAuthKey,
  secret: Uint8Array,
): Promise<void> {
  try {
    await deleteWithinLimit(authKey, secret)
  } catch {
    // Kept; see above.
  }
}

/** How long a code-secret delete may take before the key's queue moves on. */
const CODE_SECRET_DELETE_LIMIT_MS = 5_000

/**
 * `authKey.deleteCodeSecret(secret)`, failing with a retryable `transport`
 * error once it takes longer than {@link CODE_SECRET_DELETE_LIMIT_MS}. Both
 * deletes run in the key's {@link oneAtATime} queue, which has no deadline of
 * its own: a Keychain or Keystore delete that hung would hold every later
 * `complete()` and `sendCodeSecret()` of the key until the app is killed.
 *
 * This bounds only the wait here: the native delete is not cancelled. Both
 * native SDKs run it one at a time with the key's other storage calls
 * (Android's `resolutionLock`, iOS's metadata executor), so while storage
 * stays hung the key's next native calls wait behind it too. They still end:
 * `complete()` reads the key and its secret under its own deadline and fails
 * with `transport`, and a retried send hits this limit again. Once storage
 * recovers, the next call succeeds.
 *
 * Accepted trade-off: a delete that timed out may still finish later. The
 * native SDKs delete only a stored secret equal to `secret`, so it can't
 * remove a newer one. But the key's next registration may read `secret` back
 * from storage and seal it again before the late delete removes it. The code
 * still shows in this process, which keeps the secret in memory; only after a
 * restart does that request answer `matching_code_unavailable`, as it did
 * before secrets were stored. This only happens after a hang.
 */
async function deleteWithinLimit(authKey: OwnerAuthKey, secret: Uint8Array): Promise<void> {
  if (authKey.deleteCodeSecret === undefined) {
    return
  }
  let timer: ReturnType<typeof setTimeout> | undefined
  const limit = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () =>
        reject(
          new DaaError(
            { kind: 'transport', retryable: true },
            `DAA: deleting the code secret from the device key's storage did not finish within ${CODE_SECRET_DELETE_LIMIT_MS / 1000} seconds`,
          ),
        ),
      CODE_SECRET_DELETE_LIMIT_MS,
    )
  })
  try {
    await Promise.race([authKey.deleteCodeSecret(secret), limit])
  } finally {
    clearTimeout(timer)
  }
}
