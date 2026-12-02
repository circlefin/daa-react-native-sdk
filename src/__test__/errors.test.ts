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

import {
  contractViolation,
  idempotencyConflict,
  isDaaError,
  loginRequestExpired,
  mapNativeError,
} from '../errors'

describe('the login-attempt errors', () => {
  it('models an expired login request without inventing a retry hint', () => {
    const err = loginRequestExpired(null)
    expect(err.detail).toEqual({ kind: 'login_request_expired' })
    // The recovery is a new prepare, not a retry, so there is no `retryable` flag
    // for a caller to misread.
    expect(err.detail).not.toHaveProperty('retryable')
  })

  it('can attach a correlation id to a contract violation without interpolating a JWS', () => {
    const err = contractViolation('the device authorization was replayed', 'req-1')
    expect(err.detail).toEqual({ kind: 'contract_violation', correlationId: 'req-1' })
    expect(err.message).toMatch(/requestId=req-1/)
    expect(err.message).not.toMatch(/eyJ/)
  })

  it('carries the conflicting idempotency key on the detail but not in the message', () => {
    const err = idempotencyConflict('22222222-2222-4222-a222-222222222222', null)
    expect(err.detail).toEqual({
      kind: 'idempotency_conflict',
      idempotencyKey: '22222222-2222-4222-a222-222222222222',
    })
    expect(err.message).not.toMatch(/22222222/)
  })
})

describe('a request id with control characters', () => {
  // The id comes from a response header and reaches `message`, which an app
  // logs; CR/LF there could forge a log line.
  const HOSTILE = 'abc\r\ndef\u0007'

  it.each([
    ['loginRequestExpired', () => loginRequestExpired(HOSTILE)],
    [
      'idempotencyConflict',
      () => idempotencyConflict('22222222-2222-4222-a222-222222222222', HOSTILE),
    ],
  ])('%s keeps only printable ASCII in the message', (_name, build) => {
    const err = build()
    expect(err.message.endsWith(' (requestId=abcdef)')).toBe(true)
    expect(err.message).not.toMatch(/[^\x20-\x7e]/)
  })

  it('keeps the exact id on the idempotency_conflict detail', () => {
    const err = idempotencyConflict('22222222-2222-4222-a222-222222222222', HOSTILE)
    expect(err.detail).toHaveProperty('correlationId', HOSTILE)
  })
})

describe('mapNativeError', () => {
  it('maps the two custody codes to their kinds and keeps native text out of message', () => {
    const auth = mapNativeError(
      Object.assign(new Error('SecItemCopyMatching OSStatus -25293'), {
        code: 'USER_AUTH_REQUIRED',
      }),
    )
    expect(auth.detail.kind).toBe('local_user_authentication_required')
    expect(auth.message).not.toMatch(/OSStatus/)

    const init = mapNativeError(
      Object.assign(new Error('keystore uninitialized'), { code: 'NOT_INITIALIZED' }),
    )
    expect(init.detail.kind).toBe('device_not_initialized')

    expect(mapNativeError(new Error('anything else')).detail.kind).toBe('contract_violation')
    expect(mapNativeError(undefined).detail.kind).toBe('contract_violation')
  })

  it.each([
    [
      'DEVICE_LOCK_NOT_SET',
      'device_lock_not_set',
      'DAA: the device has no screen lock or biometric set up',
    ],
    // Neutral on purpose: on Android this code can also mean the hardware is
    // only temporarily unavailable, so the message must not say it is missing.
    [
      'DEVICE_NOT_SUPPORTED',
      'device_not_supported',
      'DAA: secure hardware is unavailable for this operation',
    ],
    [
      'KEY_INVALIDATED',
      'key_invalidated',
      'DAA: the device key was invalidated and cannot be recovered',
    ],
  ])('maps the device-state code %s to %s with a canned message', (code, kind, message) => {
    const err = mapNativeError(
      Object.assign(new Error('KeyPermanentlyInvalidatedException: Key permanently invalidated'), {
        code,
      }),
    )
    expect(err.detail).toEqual({ kind })
    expect(err.message).toBe(message)
  })

  it('maps a dismissed prompt to user_cancelled, not to a credential or authentication failure', () => {
    const cancelled = mapNativeError(
      Object.assign(new Error('LAErrorUserCancel -2'), { code: 'USER_CANCELLED' }),
    )
    expect(cancelled.detail).toEqual({ kind: 'user_cancelled' })
    expect(cancelled.message).not.toMatch(/LAError/)
    expect(cancelled.cause).toBeInstanceOf(Error)
  })

  // iOS async rejections reach JS without the native code, wrapped by Expo; the
  // iOS module tags the innermost message with the code instead.
  function expoWrapped(tagged: string, code?: string): Error {
    const err = new Error(
      `Calling the 'signDeviceAuthorization' function has failed\n→ Caused by: ${tagged}`,
    )
    return code === undefined ? err : Object.assign(err, { code })
  }

  it.each([
    ['USER_CANCELLED', 'user_cancelled'],
    ['USER_AUTH_REQUIRED', 'local_user_authentication_required'],
    ['NOT_INITIALIZED', 'device_not_initialized'],
    ['DEVICE_LOCK_NOT_SET', 'device_lock_not_set'],
    ['DEVICE_NOT_SUPPORTED', 'device_not_supported'],
  ])('reads the [%s] tag from an Expo-wrapped iOS rejection with no code', (code, kind) => {
    const err = mapNativeError(expoWrapped(`[${code}] canned native reason`))
    expect(err.detail).toEqual({ kind })
    expect(err.message).not.toMatch(/canned native reason|Calling the/)
  })

  it('reads the tag when Expo leaves its own ERR_FUNCTION_CALL code', () => {
    const err = mapNativeError(
      expoWrapped('[USER_CANCELLED] User authentication was cancelled', 'ERR_FUNCTION_CALL'),
    )
    expect(err.detail).toEqual({ kind: 'user_cancelled' })
  })

  it('prefers a known code over a tag', () => {
    const err = mapNativeError(expoWrapped('[USER_CANCELLED] x', 'USER_AUTH_REQUIRED'))
    expect(err.detail).toEqual({ kind: 'local_user_authentication_required' })
  })

  it.each([
    ['an unknown tag', expoWrapped('[SOMETHING_ELSE] x')],
    [
      'a tag that is not on the innermost cause',
      new Error('[USER_CANCELLED] outer\n→ Caused by: x'),
    ],
    ['a tag that is not at the start', expoWrapped('reason [USER_CANCELLED]')],
    ['a lower-case tag', expoWrapped('[user_cancelled] x')],
  ])('falls back to contract_violation for %s', (_label, native) => {
    expect(mapNativeError(native).detail).toEqual({ kind: 'contract_violation' })
  })

  it('passes an already-structured DaaError through unchanged', () => {
    const original = contractViolation('already mapped')
    expect(mapNativeError(original)).toBe(original)
  })

  it('retains the cause but does not export it through serialization', () => {
    const native = Object.assign(
      new Error('AndroidKeyStore: KM_ERROR_KEY_USER_NOT_AUTHENTICATED'),
      {
        code: 'X',
        nativeStackAndroid: ['at com.example.Keystore.sign'],
      },
    )
    const err = mapNativeError(native)
    expect(isDaaError(err)).toBe(true)
    expect(err.cause).toBe(native) // available to a host that deliberately inspects
    // The raw native internals must not reach a serialized/exported form.
    expect(JSON.stringify(err)).not.toMatch(/KM_ERROR|nativeStackAndroid/)
  })
})
