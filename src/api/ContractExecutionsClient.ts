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

import { deviceAuthorizationProfile, jwsSegmentJson } from '../auth/deviceAuthorization'
import { fromBase64Url, toBase64Url } from '../crypto/base64url'
import { serializeBody } from '../crypto/serialization'
import { sha256 } from '../crypto/sha256'
import { contractViolation } from '../errors'
import type { AbiParameter, ContractExecution } from '../models/ContractExecution'
import type {
  ContractExecutionBlockchain,
  CreateContractExecutionRequest,
} from '../models/CreateContractExecutionRequest'
import {
  PreparedContractExecution,
  preparedParts,
  type PersistedContractExecution,
} from '../models/PreparedContractExecution'
import type { DaaTransport } from '../transport/DaaTransport'
import { requireBodyObject, requireKnownProperties } from '../validation/requestBody'
import { isUuid, isUuidV4 } from '../validation/uuid'
import { toContractExecution } from '../wire/contractExecutionPayload'
import { readResource } from './resourceRequest'
import { authorizeSignedPost, postAuthorizedResource, type DaaUserSigning } from './signedResource'

/**
 * `GET /v1/accounts/contractExecutions/{id}` — the public path, as for
 * transfers. The create path is the registry's `canonical_path`, which
 * `postAuthorizedResource` resolves; it is not chosen here.
 */
const CONTRACT_EXECUTION_PATH_PREFIX = '/v1/accounts/contractExecutions/'

/**
 * The properties of each arm of the registry's `contract_execution` `oneOf`,
 * in the order it names them. This is the order the signed bytes use, so it
 * does not vary with how a caller wrote its literal.
 */
const COMMON_PROPERTIES = Object.freeze([
  'idempotencyKey',
  'accountId',
  'blockchain',
  'contractAddress',
  'amount',
])
const RAW_PROPERTIES = Object.freeze([...COMMON_PROPERTIES, 'callData'])
const ABI_PROPERTIES = Object.freeze([
  ...COMMON_PROPERTIES,
  'abiFunctionSignature',
  'abiParameters',
])

const BLOCKCHAINS: readonly ContractExecutionBlockchain[] = Object.freeze([
  'ETH',
  'ARB',
  'CBASE',
  'OP',
  'UNI',
  'ARC',
])

const EVM_ADDRESS = /^0x[0-9a-fA-F]{40}$/
const ZERO_ADDRESS = /^0x0{40}$/
const CALL_DATA = /^0x(?:[0-9a-fA-F]{2})+$/
const MAX_CALL_DATA_BYTES = 16384

/**
 * Whole native-asset units: no sign, exponent, or leading integer zero; at
 * most 20 integer and 18 fractional digits. DAA enforces the chain's own,
 * possibly smaller, precision at runtime.
 */
const NATIVE_AMOUNT = /^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?$/

/**
 * The canonical ABI signature grammar DAA enforces: an ASCII identifier, then elementary types — `address`,
 * `bool`, `string`, `bytes`, `bytes1`..`bytes32`, `int8`..`int256` and
 * `uint8`..`uint256` in steps of eight — each with at most seven `[]` or
 * `[N]` dimensions, `N` from 1 to 1024 without leading zeros. No whitespace,
 * names, aliases, tuples, `function`, or fixed-point types.
 *
 * This is syntax only. Which array forms are enabled is a runtime capability
 * that DAA checks and can widen without an SDK release, so the SDK does not
 * pin that list.
 */
const ELEMENTARY_TYPE =
  '(?:address|bool|string|bytes(?:[1-9]|[12][0-9]|3[0-2])?|u?int(?:8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256))'
const ARRAY_DIMENSIONS = '(?:\\[(?:[1-9][0-9]{0,2}|10[01][0-9]|102[0-4])?\\]){0,7}'
const ABI_TYPE = ELEMENTARY_TYPE + ARRAY_DIMENSIONS
const ABI_SIGNATURE = new RegExp(
  `^[A-Za-z_$][A-Za-z0-9_$]*\\((?:${ABI_TYPE}(?:,${ABI_TYPE})*)?\\)$`,
)
const MAX_SIGNATURE_LENGTH = 1000
/** Every property either arm can carry; none may come from the prototype chain. */
const ALL_PROPERTIES = Object.freeze([...RAW_PROPERTIES, 'abiFunctionSignature', 'abiParameters'])

/** The outer parameter array is depth one, as DAA counts it. */
const MAX_PARAMETER_DEPTH = 8
/** Every element of every array in the tree counts, arrays included, as DAA counts it. */
const MAX_PARAMETER_VALUES = 1024

/** DAA's limit on the exact request body, checked before anything is signed. */
const MAX_BODY_BYTES = 65536

/**
 * Owner-authorized contract execution from a self-custody account, plus its
 * read.
 *
 * A create is two steps because a retry must be exact. {@link prepare}
 * validates the request, serializes it **once**, and signs one
 * `X-Device-Authorization` over those bytes. {@link submit} sends that pair,
 * unchanged, and is what to call again after a transport failure, a `5xx`, an
 * unreadable response, or an app restart ({@link restore} rebuilds the pair
 * from what `PreparedContractExecution.toPersisted` stored).
 *
 * There is deliberately no one-call `create`. Its prepared value would not
 * outlive a failed call, so the only retry left to the caller would be a new
 * signature over the same body — a different `jti`, which DAA answers with
 * `409` rather than the stored execution.
 *
 * The Owner authorization is the approval for this operation; there is no
 * separate strong-customer-authentication step on this route.
 *
 * Not constructible by a consumer: exported from `index.ts` as a type only, and
 * the `#transport` field makes the type nominal.
 */
export class ContractExecutionsClient {
  readonly #transport: DaaTransport
  readonly #signing: DaaUserSigning

  /** @internal Constructed only through the internal user-client factory. */
  constructor(transport: DaaTransport, signing: DaaUserSigning) {
    this.#transport = transport
    this.#signing = signing
    Object.freeze(this)
  }

  /**
   * Read one contract execution. Poll this until the status is `complete` or
   * `failed`; it is the authoritative outcome.
   *
   * @param contractExecutionId The service-assigned UUID. A value that is not
   *   UUID-formatted is rejected locally.
   * @throws DaaError with `detail.kind === 'contract_violation'` for a rejected
   *   id or a response the SDK cannot read; `api` for a status other than
   *   `200` (an unknown or inaccessible execution is `404`); `transport` if the
   *   consumer's transport throws.
   */
  async get(contractExecutionId: string): Promise<ContractExecution> {
    if (!isUuid(contractExecutionId)) {
      throw contractViolation('contractExecutionId must be a UUID')
    }
    return readResource({
      transport: this.#transport,
      path: CONTRACT_EXECUTION_PATH_PREFIX + contractExecutionId,
      decode: toContractExecution,
    })
  }

  /**
   * Validate, serialize once, and Owner-authorize a contract execution, without
   * sending it.
   *
   * Store the result (see `PreparedContractExecution.toPersisted`) before the
   * first {@link submit} if the app must survive a restart mid-request.
   *
   * @throws DaaError with `detail.kind === 'contract_violation'` for a request
   *   the registry schema or DAA would reject — including a fee, gas, or other
   *   unknown property, and an `abiParameters` count that does not match the
   *   signature — and for an AuthKey that is not yet registered. Nothing is
   *   signed for a rejected request.
   */
  async prepare(request: CreateContractExecutionRequest): Promise<PreparedContractExecution> {
    const body = serializedContractExecutionBody(request)
    const bodyBytes = body.bytes
    const authorization = await authorizeSignedPost({
      operation: 'contract_execution',
      authKey: await this.#signing.resolveAuthKey(),
      authKeyId: this.#signing.authKeyId,
      bodyBytes,
    })
    return new PreparedContractExecution({
      idempotencyKey: body.idempotencyKey,
      bodyBytes,
      authorization,
    })
  }

  /**
   * Send a prepared execution exactly as it was authorized.
   *
   * Safe to repeat: every call sends identical bytes and the identical
   * authorization. DAA answers `201` for a new execution and `200` with the
   * stored execution for an exact replay — including a replay after the
   * authorization has expired — and both resolve here. A replay of a request
   * DAA never accepted, once its authorization has expired, is refused; the
   * recovery is a new execution with a new idempotency key, not a retry.
   *
   * @throws DaaError with `detail.kind === 'contract_violation'` for a prepared
   *   value authorized by a different AuthKey than this user client's, for a
   *   rejected, expired, or replayed authorization DAA did not accept, and for
   *   a response the SDK cannot read — DAA may have accepted that request, so
   *   submit the same value again or poll; never prepare it again under a new
   *   key; `clock_skew` when DAA refused the authorization because the device
   *   clock was more than 60 seconds off when {@link prepare} signed it — DAA
   *   did not accept it, and resubmitting sends the same authorization, so
   *   correct the device time and treat it like an expired authorization: a
   *   new execution with a new idempotency key; `idempotency_conflict` for a `409` with
   *   `IDEMPOTENCY_KEY_REUSED`; `api` for any other status (retryable for `429`
   *   and `5xx`: submit the same value again); `transport` if the consumer's
   *   transport throws (retryable: submit the same value again).
   */
  async submit(prepared: PreparedContractExecution): Promise<ContractExecution> {
    const { bodyBytes, authorization } = preparedParts(prepared)
    if (authorizationKeyId(authorization) !== this.#signing.authKeyId) {
      throw contractViolation(
        'the prepared contract execution was authorized by a different AuthKey',
      )
    }
    return postAuthorizedResource({
      transport: this.#transport,
      operation: 'contract_execution',
      bodyBytes,
      authorization,
      expectedStatuses: [201, 200],
      decode: toContractExecution,
    })
  }

  /**
   * Rebuild a prepared execution from `PreparedContractExecution.toPersisted`.
   *
   * The record is checked, not trusted: the body must be one {@link prepare}
   * would have produced, byte for byte, and the authorization must be a
   * compact ES256 `contract_execution` authorization over exactly that body
   * and its idempotency key. This is the integrity of a stored record, not
   * verification: the signature is DAA's to check. Its expiry is deliberately
   * not checked — see {@link submit}.
   *
   * @throws DaaError with `detail.kind === 'contract_violation'` for a record
   *   that fails any of those checks.
   */
  restore(persisted: PersistedContractExecution): PreparedContractExecution {
    requireBodyObject(persisted, 'persisted contract execution')
    requireKnownProperties(
      persisted,
      ['version', 'body', 'authorization'],
      'persisted contract execution',
    )
    const { version, body, authorization } = persisted
    if (version !== 1 || typeof body !== 'string' || typeof authorization !== 'string') {
      throw contractViolation('persisted contract execution is not a version 1 record')
    }

    let bodyBytes: Uint8Array
    let parsed: unknown
    try {
      bodyBytes = fromBase64Url(body)
      parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bodyBytes))
    } catch {
      throw contractViolation('persisted contract execution body is not UTF-8 JSON')
    }
    const projected = serializedContractExecutionBody(parsed as CreateContractExecutionRequest)
    if (!sameBytes(projected.bytes, bodyBytes)) {
      throw contractViolation('persisted contract execution body is not one the SDK prepared')
    }
    requireAuthorizationBinding(authorization, bodyBytes, projected.idempotencyKey)

    return new PreparedContractExecution({
      idempotencyKey: projected.idempotencyKey,
      bodyBytes,
      authorization,
    })
  }
}

/** Validate, project, and serialize once, within DAA's body limit. */
function serializedContractExecutionBody(request: CreateContractExecutionRequest): {
  bytes: Uint8Array
  idempotencyKey: string
} {
  const body = createContractExecutionBody(request)
  const bytes = serializeBody(body.value)
  if (bytes.length > MAX_BODY_BYTES) {
    throw contractViolation('contract execution request body exceeds 65536 bytes')
  }
  return { bytes, idempotencyKey: body.idempotencyKey }
}

/**
 * Project a validated request onto the registry's `contract_execution` shape.
 *
 * Each caller property is read exactly once, into the returned value, so a
 * getter cannot pass validation with one value and serialize another. Returned
 * rather than serialized here so {@link ContractExecutionsClient.prepare} holds
 * the one byte slice it signs.
 */
function createContractExecutionBody(request: CreateContractExecutionRequest): {
  value: object
  idempotencyKey: string
} {
  requireBodyObject(request, 'contract execution request')
  const record = request as Record<string, unknown>
  // `Object.keys` (which the unknown-property check reads, as `JSON.stringify`
  // does) cannot see an inherited property, but a plain read can. Refusing one
  // keeps "present" meaning the same thing to every check below.
  for (const name of ALL_PROPERTIES) {
    if (name in record && !Object.prototype.hasOwnProperty.call(record, name)) {
      throw contractViolation(`contract execution request property "${name}" must be its own`)
    }
  }
  const hasCallData = Object.prototype.hasOwnProperty.call(record, 'callData')
  const hasAbi =
    Object.prototype.hasOwnProperty.call(record, 'abiFunctionSignature') ||
    Object.prototype.hasOwnProperty.call(record, 'abiParameters')
  if (hasCallData === hasAbi) {
    throw contractViolation(
      'contract execution request needs exactly one of callData or abiFunctionSignature with abiParameters',
    )
  }
  requireKnownProperties(
    request,
    hasCallData ? RAW_PROPERTIES : ABI_PROPERTIES,
    'contract execution request',
  )

  const idempotencyKey = record['idempotencyKey']
  const accountId = record['accountId']
  const blockchain = record['blockchain']
  const contractAddress = record['contractAddress']
  const hasAmount = Object.prototype.hasOwnProperty.call(record, 'amount')
  const amount = record['amount']

  if (typeof idempotencyKey !== 'string' || !isUuidV4(idempotencyKey)) {
    throw contractViolation('idempotencyKey must be a UUID v4')
  }
  if (typeof accountId !== 'string' || !isUuid(accountId)) {
    throw contractViolation('accountId must be a UUID')
  }
  if (typeof blockchain !== 'string' || !(BLOCKCHAINS as readonly string[]).includes(blockchain)) {
    throw contractViolation(`blockchain must be one of ${BLOCKCHAINS.join(', ')}`)
  }
  if (
    typeof contractAddress !== 'string' ||
    !EVM_ADDRESS.test(contractAddress) ||
    ZERO_ADDRESS.test(contractAddress)
  ) {
    throw contractViolation('contractAddress must be a non-zero 0x-prefixed 20-byte address')
  }
  // An omitted amount is not sent, and `undefined` is not an omission: it is a
  // present property that `JSON.stringify` would silently drop, so the caller
  // could not tell which body it signed.
  if (hasAmount && (typeof amount !== 'string' || !NATIVE_AMOUNT.test(amount))) {
    throw contractViolation('amount must be a non-negative decimal string, e.g. "0.1"')
  }

  const common = {
    idempotencyKey,
    accountId,
    blockchain,
    contractAddress,
    ...(hasAmount ? { amount } : {}),
  }

  if (hasCallData) {
    return { value: { ...common, callData: callDataOf(record['callData']) }, idempotencyKey }
  }

  const abiFunctionSignature = record['abiFunctionSignature']
  const abiParameters = record['abiParameters']
  if (
    typeof abiFunctionSignature !== 'string' ||
    abiFunctionSignature.length > MAX_SIGNATURE_LENGTH ||
    !ABI_SIGNATURE.test(abiFunctionSignature)
  ) {
    throw contractViolation(
      'abiFunctionSignature must be a canonical signature such as approve(address,uint256)',
    )
  }
  if (!Array.isArray(abiParameters)) {
    throw contractViolation('abiParameters must be an array; use [] for no arguments')
  }
  if (abiParameters.length !== argumentCount(abiFunctionSignature)) {
    throw contractViolation('abiParameters must have one value per signature argument')
  }
  return {
    value: {
      ...common,
      abiFunctionSignature,
      abiParameters: abiParametersOf(abiParameters, 1, { values: 0 }),
    },
    idempotencyKey,
  }
}

/**
 * Top-level argument count of a signature that already matched
 * {@link ABI_SIGNATURE}. Tuples are outside that grammar, so a comma always
 * separates two top-level types.
 */
function argumentCount(signature: string): number {
  const inner = signature.slice(signature.indexOf('(') + 1, -1)
  return inner === '' ? 0 : inner.split(',').length
}

function callDataOf(callData: unknown): string {
  if (typeof callData !== 'string' || !CALL_DATA.test(callData)) {
    throw contractViolation('callData must be 0x-prefixed, even-length hex of at least one byte')
  }
  if ((callData.length - 2) / 2 > MAX_CALL_DATA_BYTES) {
    throw contractViolation('callData must be at most 16384 bytes')
  }
  return callData
}

/** A validated copy of one array level of the parameter tree. */
function abiParametersOf(
  values: readonly unknown[],
  depth: number,
  total: { values: number },
): AbiParameter[] {
  if (depth > MAX_PARAMETER_DEPTH) {
    throw contractViolation('abiParameters may nest at most eight array levels')
  }
  const copy: AbiParameter[] = []
  for (const value of values) {
    total.values += 1
    if (total.values > MAX_PARAMETER_VALUES) {
      throw contractViolation('abiParameters may hold at most 1024 values in total')
    }
    copy.push(abiParameterOf(value, depth, total))
  }
  return copy
}

function abiParameterOf(value: unknown, depth: number, total: { values: number }): AbiParameter {
  if (typeof value === 'string' || typeof value === 'boolean') {
    return value
  }
  if (typeof value === 'number') {
    // A safe integer is the only number whose `JSON.stringify` spelling is the
    // value the caller wrote. `-0` is safe but spells `0`, which is the same
    // integer, so it is not a change of meaning.
    if (!Number.isSafeInteger(value)) {
      throw contractViolation(
        'abiParameters numbers must be safe integers; pass larger integers as decimal strings',
      )
    }
    return value
  }
  if (Array.isArray(value)) {
    return abiParametersOf(value, depth + 1, total)
  }
  throw contractViolation(
    'abiParameters values must be strings, booleans, safe integers, or arrays of those',
  )
}

/** The `kid` of a compact JWS this SDK produced, or `null` if it cannot be read. */
function authorizationKeyId(authorization: string): string | null {
  const header = jwsSegmentJson(authorization, 0)
  return header !== null && typeof header['kid'] === 'string' ? header['kid'] : null
}

/**
 * Check that a restored authorization is the `contract_execution` one for
 * these exact bytes. This is integrity of a stored record, not verification:
 * the signature itself is DAA's to check.
 */
function requireAuthorizationBinding(
  authorization: string,
  bodyBytes: Uint8Array,
  idempotencyKey: string,
): void {
  const profile = deviceAuthorizationProfile('contract_execution')
  const header = jwsSegmentJson(authorization, 0)
  const claims = jwsSegmentJson(authorization, 1)
  if (
    header === null ||
    claims === null ||
    header['alg'] !== 'ES256' ||
    authorizationKeyId(authorization) === null ||
    !isJoseEs256Signature(authorization.split('.')[2] ?? '') ||
    claims['discriminator'] !== profile.discriminator ||
    claims['schema_version'] !== profile.schemaVersion ||
    claims['method'] !== profile.method ||
    claims['canonical_path'] !== profile.canonicalPath ||
    claims['idempotency_key'] !== idempotencyKey ||
    claims['body_sha256'] !== toBase64Url(sha256(bodyBytes))
  ) {
    throw contractViolation('persisted contract execution authorization does not match its body')
  }
}

/** A base64url segment that decodes to the 64-byte `R || S` ES256 signature. */
function isJoseEs256Signature(segment: string): boolean {
  try {
    return fromBase64Url(segment).length === 64
  } catch {
    return false
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false
  }
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      return false
    }
  }
  return true
}
