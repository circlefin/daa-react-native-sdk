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

import { inspect } from 'node:util'
import type { ContractExecution } from '../models/ContractExecution'
import { toContractExecution } from '../wire/contractExecutionPayload'
import { MalformedPayloadError } from '../wire/payload'

/**
 * Decoding tests for the contract execution model, through the real parse and
 * mapping. The payloads are the shapes a poll returns at each outcome the
 * service documents: pending, success, a pre-signing proof rejection, a policy
 * denial, and an included revert that keeps its hash and fee.
 */

const ID = '44444444-4444-4444-8444-444444444444'
const ACCOUNT_ID = '22222222-2222-4222-8222-222222222222'
const CONTRACT = '0x1111111111111111111111111111111111111111'
const SPENDER = '0x3333333333333333333333333333333333333333'
const HASH = '0x' + 'ab'.repeat(32)
const CALL_DATA =
  '0x095ea7b3000000000000000000000000333333333333333333333333333333333333333300000000000000000000000000000000000000000000000000000000000f4240'

const COMMON =
  `"id":"${ID}","source":{"type":"account","id":"${ACCOUNT_ID}"},"custodyType":"self",` +
  `"blockchain":"ETH","contractAddress":"${CONTRACT}",` +
  '"createDate":"2026-10-21T15:00:00Z","updateDate":"2026-10-21T15:01:00Z"'
const ABI = `"abiFunctionSignature":"approve(address,uint256)","abiParameters":["${SPENDER}","1000000"]`
const ZERO = '"amount":{"amount":"0","currency":"ETH"}'

function decode(fields: string): ContractExecution {
  return toContractExecution(JSON.parse(`{${fields}}`) as unknown)
}

describe('polling outcomes', () => {
  it('decodes a pending ABI execution with no hash, fee, or error', () => {
    const execution = decode(`${COMMON},"status":"pending",${ABI},${ZERO}`)

    expect(execution.status).toEqual({ kind: 'pending' })
    expect(execution.errorCode).toBeNull()
    expect(execution.transactionHash).toBeNull()
    expect(execution.networkFee).toBeNull()
    expect(execution.source).toEqual({ kind: 'account', accountId: ACCOUNT_ID })
    expect(execution.custodyType).toBe('self')
    expect(execution.amount.amount).toBe('0')
    expect(execution.invocation).toEqual({
      kind: 'abi',
      abiFunctionSignature: 'approve(address,uint256)',
      abiParameters: [SPENDER, '1000000'],
    })
  })

  it('decodes a complete raw execution with its hash and network fee', () => {
    const execution = decode(
      `${COMMON},"status":"complete","callData":"${CALL_DATA}",` +
        '"amount":{"amount":"0.1","currency":"ETH"},' +
        `"transactionHash":"${HASH}","networkFee":{"amount":"0.000021","currency":"ETH"}`,
    )

    expect(execution.status).toEqual({ kind: 'complete' })
    expect(execution.invocation).toEqual({ kind: 'raw', callData: CALL_DATA })
    expect(execution.amount.amount).toBe('0.1')
    expect(execution.transactionHash).toBe(HASH)
    expect(execution.networkFee?.amount).toBe('0.000021')
    expect(execution.networkFee?.currency).toBe('ETH')
  })

  it('decodes a proof rejection before signing, with no invented hash or fee', () => {
    const execution = decode(
      `${COMMON},"status":"failed","errorCode":"authorization_failed",${ABI},${ZERO}`,
    )

    expect(execution.status).toEqual({ kind: 'failed' })
    expect(execution.errorCode).toEqual({ kind: 'authorization_failed' })
    expect(execution.transactionHash).toBeNull()
    expect(execution.networkFee).toBeNull()
  })

  it('decodes a policy denial as distinct from a proof rejection', () => {
    const execution = decode(
      `${COMMON},"status":"failed","errorCode":"execution_denied",${ABI},${ZERO}`,
    )
    expect(execution.errorCode).toEqual({ kind: 'execution_denied' })
  })

  it('keeps the hash and the fee of a reverted call', () => {
    const execution = decode(
      `${COMMON},"status":"failed","errorCode":"blockchain_error",${ABI},${ZERO},` +
        `"transactionHash":"${HASH}","networkFee":{"amount":"0.000042","currency":"ETH"}`,
    )

    expect(execution.errorCode).toEqual({ kind: 'blockchain_error' })
    expect(execution.transactionHash).toBe(HASH)
    expect(execution.networkFee?.amount).toBe('0.000042')
  })

  it('decodes every documented error code', () => {
    for (const code of [
      'authorization_failed',
      'execution_denied',
      'insufficient_funds',
      'insufficient_network_fee',
      'blockchain_error',
      'contract_execution_failed',
    ]) {
      expect(
        decode(`${COMMON},"status":"failed","errorCode":"${code}",${ABI},${ZERO}`).errorCode,
      ).toEqual({ kind: code })
    }
  })

  it('degrades a status, error code, or source added later to unrecognized', () => {
    const execution = decode(
      `"id":"${ID}","source":{"type":"wallet","id":"w-1"},"custodyType":"self",` +
        `"blockchain":"FUTURECHAIN","contractAddress":"${CONTRACT}",` +
        '"createDate":"2026-10-21T15:00:00Z","updateDate":"2026-10-21T15:01:00Z",' +
        `"status":"cancelled","errorCode":"provider_timeout",${ABI},${ZERO},"extra":{"a":1}`,
    )

    expect(execution.status).toEqual({ kind: 'unrecognized', rawValue: 'cancelled' })
    expect(execution.errorCode).toEqual({ kind: 'unrecognized', rawValue: 'provider_timeout' })
    expect(execution.source).toEqual({ kind: 'unrecognized', rawValue: 'wallet' })
    expect(execution.blockchain).toBe('FUTURECHAIN')
  })
})

describe('ABI parameter precision', () => {
  it('keeps large integer strings, safe integers, booleans, and nesting exactly', () => {
    const execution = decode(
      `${COMMON},"status":"pending",${ZERO},` +
        '"abiFunctionSignature":"f(uint256,int64,bool,uint256[][2],string)",' +
        '"abiParameters":["115792089237316195423570985008687907853269984665640564039457584007913129639935",' +
        '9007199254740991,true,[["1","2"],[]],"9"]',
    )

    expect(execution.invocation).toEqual({
      kind: 'abi',
      abiFunctionSignature: 'f(uint256,int64,bool,uint256[][2],string)',
      abiParameters: [
        '115792089237316195423570985008687907853269984665640564039457584007913129639935',
        9007199254740991,
        true,
        [['1', '2'], []],
        '9',
      ],
    })
    expect(Object.isFrozen(execution.invocation)).toBe(true)
  })

  it('decodes an ABI call with no arguments', () => {
    const execution = decode(
      `${COMMON},"status":"pending",${ZERO},"abiFunctionSignature":"ping()","abiParameters":[]`,
    )
    expect(execution.invocation).toEqual({
      kind: 'abi',
      abiFunctionSignature: 'ping()',
      abiParameters: [],
    })
  })

  it('rejects a parameter the service never accepts', () => {
    for (const value of ['9007199254740993', '1.5', 'null', '{"a":1}']) {
      expect(() =>
        decode(
          `${COMMON},"status":"pending",${ZERO},` +
            `"abiFunctionSignature":"f(uint256)","abiParameters":[${value}]`,
        ),
      ).toThrow(MalformedPayloadError)
    }
  })
})

describe('required fields and the invocation', () => {
  it('rejects a response with both invocation modes, or neither', () => {
    expect(() => decode(`${COMMON},"status":"pending",${ZERO}`)).toThrow(MalformedPayloadError)
    expect(() =>
      decode(`${COMMON},"status":"pending",${ZERO},${ABI},"callData":"${CALL_DATA}"`),
    ).toThrow(MalformedPayloadError)
    expect(() =>
      decode(
        `${COMMON},"status":"pending",${ZERO},"abiFunctionSignature":"approve(address,uint256)"`,
      ),
    ).toThrow(MalformedPayloadError)
  })

  it('rejects a response missing any guaranteed field', () => {
    const fields: Record<string, unknown> = JSON.parse(
      `{${COMMON},"status":"pending",${ABI},${ZERO}}`,
    )
    for (const name of [
      'id',
      'status',
      'source',
      'custodyType',
      'blockchain',
      'contractAddress',
      'amount',
      'createDate',
      'updateDate',
    ]) {
      const copy = { ...fields }
      delete copy[name]
      expect(() => toContractExecution(copy)).toThrow(MalformedPayloadError)
    }
  })
})

describe('redaction', () => {
  const execution = decode(
    `${COMMON},"status":"failed","errorCode":"blockchain_error",${ABI},` +
      `"amount":{"amount":"0.5","currency":"ETH"},"transactionHash":"${HASH}",` +
      '"networkFee":{"amount":"0.000042","currency":"ETH"}',
  )

  it('keeps the call, the hash, and both amounts off the object as own properties', () => {
    expect(Object.getOwnPropertyNames(execution).sort()).toEqual(
      [
        'id',
        'status',
        'errorCode',
        'source',
        'custodyType',
        'blockchain',
        'createDate',
        'updateDate',
      ].sort(),
    )
  })

  it('renders identifiers, states, and the mode only', () => {
    const rendered = JSON.stringify(execution) + String(execution) + inspect(execution)
    for (const secret of [CONTRACT, SPENDER, '1000000', HASH, '0.5', '0.000042']) {
      expect(rendered).not.toContain(secret)
    }
    expect(JSON.parse(JSON.stringify(execution)).invocation).toEqual({
      kind: 'abi',
      inputs: '<redacted>',
    })
  })
})
