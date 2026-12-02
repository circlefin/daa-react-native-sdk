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
import { contractViolation } from '../errors'
import { isUuid } from '../validation/uuid'
import type { AuthKeyRegistration } from './SecureKey'

// Both identifiers are UUIDs on the wire (the DeviceContext decoder already
// requires it) and native rejects anything else; checking here fails closed on
// both platforms the same way, before the bridge is reached. Shared by the
// native and in-memory stores so both reject a bad argument with the same
// error, without the in-memory double importing the native store.
export function assertRegistration(registration: AuthKeyRegistration): AuthKeyRegistration {
  if (
    !isRecord(registration) ||
    typeof registration.authKeyId !== 'string' ||
    typeof registration.ownerBindingId !== 'string' ||
    !isUuid(registration.authKeyId) ||
    !isUuid(registration.ownerBindingId)
  ) {
    throw contractViolation('AuthKey registration identifiers must be UUIDs')
  }
  return registration
}
