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

import { isUuid } from '../validation/uuid'
import { requiredDateTime } from './instant'
import { asObject, MalformedPayloadError, requiredString } from './payload'

// Decoder for Prepare's `201` `data` payload.
//
// The `PreparedSocialLogin` body is loginRequestId, oidcNonce, oidcState, and
// expiresAt. Extra response members are ignored.

const OIDC_VALUE_MIN = 32
const OIDC_VALUE_MAX = 256

export type SocialLoginRequestPayload = Readonly<{
  loginRequestId: string
  oidcNonce: string
  oidcState: string
  /** ISO-8601, normalised when the service sends epoch milliseconds instead. */
  expiresAt: string
}>

function requiredUuid(payload: Record<string, unknown>, name: string): string {
  const value = requiredString(payload, name)
  if (!isUuid(value)) {
    throw new MalformedPayloadError(name)
  }
  return value
}

function requiredOidcValue(payload: Record<string, unknown>, name: string): string {
  const value = requiredString(payload, name)
  if (value.length < OIDC_VALUE_MIN || value.length > OIDC_VALUE_MAX) {
    throw new MalformedPayloadError(name)
  }
  return value
}

/** Map a Prepare success payload onto the fields the SDK keeps. */
export function toSocialLoginRequest(value: unknown): SocialLoginRequestPayload {
  const payload = asObject(value, 'payload')
  return {
    loginRequestId: requiredUuid(payload, 'loginRequestId'),
    oidcNonce: requiredOidcValue(payload, 'oidcNonce'),
    oidcState: requiredOidcValue(payload, 'oidcState'),
    // The service sends this as epoch milliseconds; the decoder also accepts
    // ISO-8601. See `instant.ts`.
    expiresAt: requiredDateTime(payload, 'expiresAt'),
  }
}
