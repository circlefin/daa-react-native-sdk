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
import { contractViolation } from '../errors'
import { REDACTED } from './redaction'

// A contract execution that has been serialized and Owner-authorized once, and
// can be sent — and re-sent — exactly as authorized.
//
// DAA identifies an accepted execution by its idempotency key and the SHA-256
// of the exact request body, and requires the originally accepted Owner
// authorization on a replay. A retry that re-serialized the body, or that
// signed a fresh `X-Device-Authorization` with a new `jti`, would be a
// different request: a `409` at best, a second Owner approval at worst. So the
// SDK separates the two steps. `ContractExecutionsClient.prepare` serializes
// and signs exactly once; `submit` sends those bytes and that header, unchanged,
// as many times as the caller needs to learn the outcome.
//
// The authorization expires five minutes after it is signed, and that does not
// make a prepared execution useless. An exact replay of a request DAA already
// accepted returns the stored execution even after the JWS has expired. One DAA
// never accepted is refused, and the recovery is a new execution with a new
// idempotency key — never a fresh signature over the old one. `submit`
// therefore never checks expiry and never signs.

/**
 * A prepared execution in a form an app can store across a restart.
 *
 * `body` is the exact signed request body, base64url-encoded so the bytes
 * survive storage unchanged. `authorization` is the compact Owner JWS bound to
 * those bytes. It authorizes this one request only, but store the record as
 * you would any credential-bearing value, and delete it once the execution is
 * terminal.
 */
export type PersistedContractExecution = Readonly<{
  version: 1
  body: string
  authorization: string
}>

/** The redacted shape `JSON.stringify(prepared)` produces. */
export type PreparedContractExecutionRendering = {
  readonly idempotencyKey: string
  readonly body: string
  readonly authorization: string
}

type PreparedParts = Readonly<{ bodyBytes: Uint8Array; authorization: string }>

// Module-private, so the bytes and the header are reachable only by the
// client that sends them and by `toPersisted`, never through a property a
// logger or a spread would walk.
const PARTS = new WeakMap<PreparedContractExecution, PreparedParts>()

/**
 * A serialized, Owner-authorized contract execution request.
 *
 * Send it with `ContractExecutionsClient.submit`. After a transport failure, a
 * `5xx`, or an app restart, submit the same instance (or the one
 * `ContractExecutionsClient.restore` rebuilds from {@link toPersisted}) again:
 * the retry carries identical bytes and the identical authorization.
 *
 * Not constructible by a consumer: exported from `index.ts` as a type only.
 */
export class PreparedContractExecution {
  /** The request's idempotency key, which is also the JWS `idempotency_key` claim. */
  readonly idempotencyKey: string

  /** @internal Constructed only by `ContractExecutionsClient`. */
  constructor(fields: { idempotencyKey: string; bodyBytes: Uint8Array; authorization: string }) {
    this.idempotencyKey = fields.idempotencyKey
    PARTS.set(
      this,
      Object.freeze({
        // A private copy, so neither the caller of the constructor nor a
        // reader of `toPersisted` can change the bytes a later retry sends.
        bodyBytes: fields.bodyBytes.slice(),
        authorization: fields.authorization,
      }),
    )
    Object.freeze(this)
  }

  /** The record to store for a retry after restart. See {@link PersistedContractExecution}. */
  toPersisted(): PersistedContractExecution {
    const parts = preparedParts(this)
    return Object.freeze({
      version: 1 as const,
      body: toBase64Url(parts.bodyBytes),
      authorization: parts.authorization,
    })
  }

  /** The key renders; the body and the authorization do not. */
  toJSON(): PreparedContractExecutionRendering {
    return { idempotencyKey: this.idempotencyKey, body: REDACTED, authorization: REDACTED }
  }

  /** The key prints; the body and the authorization do not. */
  toString(): string {
    return `PreparedContractExecution(idempotencyKey=${this.idempotencyKey}, body=${REDACTED}, authorization=${REDACTED})`
  }
}

/** @internal The exact bytes and header a prepared execution sends. A copy of the bytes. */
export function preparedParts(prepared: PreparedContractExecution): PreparedParts {
  const parts = PARTS.get(prepared)
  if (parts === undefined) {
    throw contractViolation('not a PreparedContractExecution this SDK prepared or restored')
  }
  return Object.freeze({ bodyBytes: parts.bodyBytes.slice(), authorization: parts.authorization })
}
