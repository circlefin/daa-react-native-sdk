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

import { contractViolation } from '../errors'
import { fromBase64Url } from './base64url'
import { sha256 } from './sha256'

const SEAL_DOMAIN = new TextEncoder().encode('daa-device-code-seal-v1')
const CODE_DOMAIN = new TextEncoder().encode('daa-device-approval-v1')

/**
 * The add-a-device matching code, shared with `DeviceApprovalMatchingCode` in
 * daa-ios-sdk and its daa-android-sdk counterpart. The new device and the
 * approving device must produce the same six digits from the same inputs; the
 * tests pin the native SDKs' known-answer vector.
 *
 * All three inputs are 32 bytes: `thumbprint` is the new AuthKey's RFC 7638
 * JWK thumbprint, `codeNonce` is the enclave's, and `codeSecret` is the new
 * device's own random value.
 */

/**
 * `SHA-256("daa-device-code-seal-v1" || thumbprint || codeSecret)`: the
 * commitment the new device signs into its registration as `codeSeal`, before
 * the enclave picks `codeNonce`.
 */
export function codeSeal(thumbprint: Uint8Array, codeSecret: Uint8Array): Uint8Array {
  requireBytes32(thumbprint, 'thumbprint')
  requireBytes32(codeSecret, 'codeSecret')
  return sha256(concat(SEAL_DOMAIN, thumbprint, codeSecret))
}

/**
 * Six ASCII digits: the first four bytes of
 * `SHA-256("daa-device-approval-v1" || thumbprint || codeNonce || codeSecret)`
 * as a big-endian integer, modulo 1,000,000, zero-padded.
 */
export function matchingCode(
  thumbprint: Uint8Array,
  codeNonce: Uint8Array,
  codeSecret: Uint8Array,
): string {
  requireBytes32(thumbprint, 'thumbprint')
  requireBytes32(codeNonce, 'codeNonce')
  requireBytes32(codeSecret, 'codeSecret')
  const digest = sha256(concat(CODE_DOMAIN, thumbprint, codeNonce, codeSecret))
  const value = new DataView(digest.buffer, digest.byteOffset, 4).getUint32(0)
  return String(value % 1_000_000).padStart(6, '0')
}

/**
 * The 32 bytes a 43-character unpadded Base64URL value encodes, or `null` when
 * it is any other length, uses another alphabet, or is not the canonical
 * encoding (non-zero trailing bits). For the wire and native forms of the
 * thumbprint and `codeNonce`, so a malformed value fails as the caller's typed
 * error rather than as `fromBase64Url`'s plain `Error`.
 */
export function canonicalBytes32(value: string): Uint8Array | null {
  if (!BYTES32_BASE64URL.test(value)) {
    return null
  }
  try {
    return fromBase64Url(value)
  } catch {
    return null
  }
}

const BYTES32_BASE64URL = /^[A-Za-z0-9_-]{43}$/

function requireBytes32(value: Uint8Array, name: string): void {
  if (value.length !== 32) {
    throw contractViolation(`matching code input ${name} must be 32 bytes`)
  }
}

function concat(...parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0))
  let offset = 0
  for (const part of parts) {
    out.set(part, offset)
    offset += part.length
  }
  return out
}
