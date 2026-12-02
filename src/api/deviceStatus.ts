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

import { contractViolation, isDaaError } from '../errors'
import type { DeviceStatus } from '../models/DeviceStatus'
import type { DaaTransport } from '../transport/DaaTransport'
import { isUuid } from '../validation/uuid'
import { toDeviceStatus } from '../wire/deviceStatusPayload'
import { readResource } from './resourceRequest'

/** The add-a-device routes of one AuthKey: this prefix, then its `authKeyId`. */
export const DEVICE_PATH_PREFIX = '/v1/accounts/auth/devices/'

/** How often `watchDeviceStatus` reads the status while nothing fails. */
export const POLL_INTERVAL_MS = 5_000
/** The longest wait between reads after errors, and during a cool-down. */
export const MAX_POLL_INTERVAL_MS = 30_000
/** Retryable failures in a row after which `watchDeviceStatus` gives up. */
export const MAX_CONSECUTIVE_ERRORS = 10

/** The statuses in which the request can still change; any other ends a watch. */
const WAITING_STATUSES: ReadonlySet<DeviceStatus['status']> = new Set([
  'pending_approval',
  'pending_activation',
])

/**
 * `GET /v1/accounts/auth/devices/{authKeyId}`. A transport throw must already
 * be a `transport` DaaError (the caller wraps the transport).
 *
 * `authKeyId` may come in either case (Swift's `uuidString` is uppercase); it
 * is lowercased before it goes into the path and before the response's
 * `authKeyId`, which DAA writes lowercase, is compared with it.
 */
export async function readDeviceStatus(
  transport: DaaTransport,
  authKeyId: string,
): Promise<DeviceStatus> {
  if (!isUuid(authKeyId)) {
    throw contractViolation('authKeyId must be a UUID')
  }
  const id = authKeyId.toLowerCase()
  const status = await readResource({
    transport,
    path: DEVICE_PATH_PREFIX + id,
    decode: toDeviceStatus,
  })
  if (status.authKeyId.toLowerCase() !== id) {
    throw contractViolation('the device status names a different AuthKey')
  }
  return status
}

/**
 * Read the status until it is no longer `pending_approval` or
 * `pending_activation`, and resolve with that status.
 *
 * Only DAA's answer ends the watch: DAA reports `expired` once `expiresAt`
 * passes on its clock, so this device's clock, which may be wrong, never
 * decides when the request is over. Reads every 5 s while `pending_approval`.
 * During `pending_activation` it reads at `readyAt`, but at least every 30 s,
 * since the cool-down can last hours. After a failure marked `retryable`
 * (`transport`, or `api` with `429`/`5xx`) the wait doubles, up to 30 s, and after 10 in a
 * row it rejects with the last one; any other failure rejects at once. Each
 * wait after a failure is a random time between half of that and all of it, so
 * watches that failed together (a gateway outage) don't all retry together.
 *
 * `onStatus` is called with the first status and with every change; if it
 * throws, the watch rejects with that error. Aborting `signal` stops the watch
 * at once, also during a read, and rejects with the signal's `reason` (an
 * `Error` when the runtime's `AbortSignal` has none); a read that answers
 * after the abort is ignored, and `onStatus` is not called for it.
 */
export async function watchDeviceStatus(
  transport: DaaTransport,
  args: {
    readonly authKeyId: string
    readonly onStatus?: (status: DeviceStatus) => void
    readonly signal?: AbortSignal
  },
): Promise<DeviceStatus> {
  const { authKeyId, onStatus, signal } = args
  let last: DeviceStatus | null = null
  let errors = 0
  let errorWait = POLL_INTERVAL_MS
  for (;;) {
    let status: DeviceStatus
    try {
      status = await untilAborted(() => readDeviceStatus(transport, authKeyId), signal)
    } catch (err) {
      if (signal?.aborted === true) {
        throw abortReason(signal)
      }
      errors += 1
      if (!isRetryable(err) || errors >= MAX_CONSECUTIVE_ERRORS) {
        throw err
      }
      errorWait = Math.min(errorWait * 2, MAX_POLL_INTERVAL_MS)
      await sleep(jittered(errorWait), signal)
      continue
    }
    // The abort can land after the read settled but before this resumes; the
    // app has cancelled by then, so it gets no status and no result.
    if (signal?.aborted === true) {
      throw abortReason(signal)
    }
    errors = 0
    errorWait = POLL_INTERVAL_MS
    if (last === null || !sameStatus(last, status)) {
      onStatus?.(status)
    }
    last = status
    if (!WAITING_STATUSES.has(status.status)) {
      return status
    }
    await sleep(nextRead(status), signal)
  }
}

/** A random time between half of `ms` and all of it. */
function jittered(ms: number): number {
  return Math.round(ms / 2 + Math.random() * (ms / 2))
}

function nextRead(status: DeviceStatus): number {
  if (status.status !== 'pending_activation') {
    return POLL_INTERVAL_MS
  }
  const untilReady = Date.parse(status.readyAt) - Date.now()
  // The decoder checks `readyAt`'s shape, not its calendar (`2026-13-24…`
  // passes), and JS engines differ in what `Date.parse` accepts. A NaN would
  // make the timer fire at once and the watch poll without pause; read every
  // 30 s instead and let DAA's status end the cool-down.
  if (!Number.isFinite(untilReady)) {
    return MAX_POLL_INTERVAL_MS
  }
  return Math.min(Math.max(untilReady, POLL_INTERVAL_MS), MAX_POLL_INTERVAL_MS)
}

function sameStatus(a: DeviceStatus, b: DeviceStatus): boolean {
  return JSON.stringify(a) === JSON.stringify(b)
}

// `retryable` decides for both kinds: a transport that throws its own
// `DaaError` with `retryable: false` has said a retry cannot help.
function isRetryable(err: unknown): boolean {
  return (
    isDaaError(err) &&
    (err.detail.kind === 'transport' || err.detail.kind === 'api') &&
    err.detail.retryable
  )
}

// Only `aborted` and the abort event: older React Native `AbortSignal`
// polyfills have neither `throwIfAborted()` nor always a `reason`.
function abortReason(signal: AbortSignal): unknown {
  return signal.reason ?? new Error('DAA: watchDeviceStatus was aborted')
}

/**
 * `start()`, or a rejection as soon as `signal` aborts, whichever comes first.
 * Nothing starts once `signal` has aborted, and a result that arrives after
 * the abort is dropped; the caller checks `signal.aborted` to tell the two
 * rejections apart. The abort listener is in place before `start()` runs, so
 * an abort during `start()` itself (say, inside the transport's `send`) is
 * not missed.
 */
function untilAborted<T>(start: () => Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (signal === undefined) {
    return start()
  }
  if (signal.aborted) {
    return Promise.reject(abortReason(signal))
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(abortReason(signal))
    signal.addEventListener('abort', onAbort, { once: true })
    let promise: Promise<T>
    try {
      promise = start()
    } catch (err: unknown) {
      signal.removeEventListener('abort', onAbort)
      reject(err)
      return
    }
    promise.then(
      (value) => {
        signal.removeEventListener('abort', onAbort)
        if (signal.aborted) {
          reject(abortReason(signal))
        } else {
          resolve(value)
        }
      },
      (err: unknown) => {
        signal.removeEventListener('abort', onAbort)
        reject(err)
      },
    )
  })
}

function sleep(ms: number, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal === undefined) {
      setTimeout(resolve, ms)
      return
    }
    if (signal.aborted) {
      reject(abortReason(signal))
      return
    }
    const onAbort = () => {
      clearTimeout(timer)
      reject(abortReason(signal))
    }
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    signal.addEventListener('abort', onAbort, { once: true })
  })
}
