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

import type { DeviceStatus } from '../models/DeviceStatus'
import { isUuid } from '../validation/uuid'
import { requiredDateTime } from './instant'
import { asObject, MalformedPayloadError, optionalString, requiredString } from './payload'

/** Decode the status route's `data`. An unknown `status` is kept as `unrecognized`. */
export function toDeviceStatus(value: unknown): DeviceStatus {
  const payload = asObject(value, 'payload')
  const authKeyId = requiredUuid(payload, 'authKeyId')
  const status = requiredString(payload, 'status')
  switch (status) {
    case 'pending_approval':
    case 'expired':
      return Object.freeze({
        status,
        authKeyId,
        requestId: requiredUuid(payload, 'requestId'),
        expiresAt: requiredDateTime(payload, 'expiresAt'),
      })
    case 'denied':
    case 'cancelled':
      return Object.freeze({ status, authKeyId, requestId: requiredUuid(payload, 'requestId') })
    case 'pending_activation':
      return Object.freeze({
        status,
        authKeyId,
        ...optionalRequestId(payload),
        readyAt: requiredDateTime(payload, 'readyAt'),
      })
    case 'active':
      return Object.freeze({ status, authKeyId, ...optionalRequestId(payload) })
    default:
      // Preserved, not refused: DAA may add a status before this SDK knows it.
      return Object.freeze({ status: 'unrecognized', authKeyId, rawValue: status })
  }
}

function optionalRequestId(payload: Record<string, unknown>): { requestId?: string } {
  return optionalString(payload, 'requestId') === null
    ? {}
    : { requestId: requiredUuid(payload, 'requestId') }
}

function requiredUuid(payload: Record<string, unknown>, name: string): string {
  const value = requiredString(payload, name)
  if (!isUuid(value)) {
    throw new MalformedPayloadError(name)
  }
  return value
}
