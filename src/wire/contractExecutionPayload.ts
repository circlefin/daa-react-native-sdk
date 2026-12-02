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
  type AbiParameter,
  ContractExecution,
  type ContractExecutionErrorCode,
  type ContractExecutionInvocation,
  type ContractExecutionSource,
  type ContractExecutionStatus,
} from '../models/ContractExecution'
import { optionalMoney, requiredMoney } from './moneyPayload'
import {
  asObject,
  MalformedPayloadError,
  optionalString,
  requiredString,
  unrecognized,
} from './payload'

/**
 * Wire payload -> public `ContractExecution` model, and the required/optional
 * line.
 *
 * The service omits null fields, so an absent `transactionHash`, `networkFee`,
 * or `errorCode` is the ordinary "not known yet" / "not failed" case and
 * decodes to `null`. The invocation is required in exactly one mode: a
 * response carrying both or neither is not one the service produces, and is
 * rejected rather than guessed at.
 */

// `Map` rather than an object literal, for the reason `wire/transferPayload.ts`
// gives: a wire value spelled like an `Object.prototype` member must not be
// "recognised".
const STATUSES = new Map<string, ContractExecutionStatus>([
  ['pending', Object.freeze({ kind: 'pending' })],
  ['complete', Object.freeze({ kind: 'complete' })],
  ['failed', Object.freeze({ kind: 'failed' })],
])

const ERROR_CODES = new Map<string, ContractExecutionErrorCode>([
  ['authorization_failed', Object.freeze({ kind: 'authorization_failed' })],
  ['execution_denied', Object.freeze({ kind: 'execution_denied' })],
  ['insufficient_funds', Object.freeze({ kind: 'insufficient_funds' })],
  ['insufficient_network_fee', Object.freeze({ kind: 'insufficient_network_fee' })],
  ['blockchain_error', Object.freeze({ kind: 'blockchain_error' })],
  ['contract_execution_failed', Object.freeze({ kind: 'contract_execution_failed' })],
])

function toStatus(raw: string): ContractExecutionStatus {
  return STATUSES.get(raw) ?? unrecognized(raw)
}

/** Present only when the status is `failed`; absent is `null`, not `unrecognized`. */
function toErrorCode(raw: string | null): ContractExecutionErrorCode | null {
  if (raw === null) {
    return null
  }
  return ERROR_CODES.get(raw) ?? unrecognized(raw)
}

function toSource(value: unknown): ContractExecutionSource {
  const payload = asObject(value, 'source')
  const type = requiredString(payload, 'type', 'source.type')
  if (type !== 'account') {
    return unrecognized(type)
  }
  return Object.freeze({
    kind: 'account' as const,
    accountId: requiredString(payload, 'id', 'source.id'),
  })
}

/**
 * One ABI input as the service echoes it: the stored request's own values.
 *
 * The service accepted only strings, booleans, safe JSON integers, and nested
 * arrays of those, so anything else — and in particular a JSON number that is
 * not a safe integer, which `JSON.parse` has already rounded — is malformed
 * rather than passed on as a value the Owner never authorized.
 */
function toAbiParameter(value: unknown): AbiParameter {
  if (typeof value === 'string' || typeof value === 'boolean') {
    return value
  }
  if (typeof value === 'number' && Number.isSafeInteger(value)) {
    return value
  }
  if (Array.isArray(value)) {
    return Object.freeze(value.map(toAbiParameter))
  }
  throw new MalformedPayloadError('abiParameters')
}

function toInvocation(payload: Record<string, unknown>): ContractExecutionInvocation {
  const callData = optionalString(payload, 'callData')
  const abiFunctionSignature = optionalString(payload, 'abiFunctionSignature')
  const abiParameters = payload['abiParameters']
  const hasAbiParameters = abiParameters !== undefined && abiParameters !== null

  if (callData !== null && abiFunctionSignature === null && !hasAbiParameters) {
    return Object.freeze({ kind: 'raw' as const, callData })
  }
  if (callData === null && abiFunctionSignature !== null && Array.isArray(abiParameters)) {
    return Object.freeze({
      kind: 'abi' as const,
      abiFunctionSignature,
      abiParameters: Object.freeze(abiParameters.map(toAbiParameter)),
    })
  }
  throw new MalformedPayloadError('invocation')
}

/**
 * Map a decoded `ContractExecution` payload onto the public model.
 *
 * @throws MalformedPayloadError
 */
export function toContractExecution(value: unknown): ContractExecution {
  const payload = asObject(value, 'contractExecution')

  return new ContractExecution({
    id: requiredString(payload, 'id'),
    status: toStatus(requiredString(payload, 'status')),
    errorCode: toErrorCode(optionalString(payload, 'errorCode')),
    source: toSource(payload['source']),
    custodyType: requiredString(payload, 'custodyType'),
    blockchain: requiredString(payload, 'blockchain'),
    contractAddress: requiredString(payload, 'contractAddress'),
    invocation: toInvocation(payload),
    amount: requiredMoney(payload, 'amount'),
    networkFee: optionalMoney(payload, 'networkFee'),
    transactionHash: optionalString(payload, 'transactionHash'),
    createDate: requiredString(payload, 'createDate'),
    updateDate: requiredString(payload, 'updateDate'),
  })
}
