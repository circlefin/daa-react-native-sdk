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

/**
 * A new device's add-a-device status, as the status route
 * (`GET /v1/accounts/auth/devices/{authKeyId}`) reports it.
 *
 * - `pending_approval`: waiting for an existing device, until `expiresAt`.
 * - `pending_activation`: approved, in the account's cool-down until
 *   `readyAt`. The key can't sign yet.
 * - `active`: the key can sign.
 * - `denied`: the user declined it with Not me on another device. The key
 *   can't ask again; see `DaaClient.forgetLocalKey`.
 * - `expired`: nobody approved it before `expiresAt`.
 * - `cancelled`: DAA closed the request, for example because another new
 *   device was waiting at the same time.
 * - `unrecognized`: a status this SDK version doesn't know, as DAA sent it in
 *   `rawValue`. DAA may add statuses before every app updates, so this is not
 *   an error; treat it as "can't tell yet" and don't act on the key.
 *
 * These are DAA's own spellings (lowercase), unlike
 * `DeviceRegistrationResult.status` (`'PENDING_APPROVAL'`), which is this
 * SDK's result type for `complete()`.
 *
 * `requestId` is the add-a-device request; a key that never had one (a first
 * device) reads as `active` without it.
 */
export type DeviceStatus = Readonly<
  | { status: 'pending_approval'; authKeyId: string; requestId: string; expiresAt: string }
  | { status: 'pending_activation'; authKeyId: string; requestId?: string; readyAt: string }
  | { status: 'active'; authKeyId: string; requestId?: string }
  | { status: 'denied' | 'cancelled'; authKeyId: string; requestId: string }
  | { status: 'expired'; authKeyId: string; requestId: string; expiresAt: string }
  | { status: 'unrecognized'; authKeyId: string; rawValue: string }
>
