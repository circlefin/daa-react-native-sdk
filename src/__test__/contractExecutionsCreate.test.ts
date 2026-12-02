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

import type { ContractExecutionsClient } from '../api/ContractExecutionsClient'
import { createDaaUserClient } from '../api/DaaUserClient'
import { DEVICE_AUTHORIZATION_HEADER } from '../auth/deviceAuthorization'
import { fromBase64Url, toBase64Url } from '../crypto/base64url'
import { sha256 } from '../crypto/sha256'
import { isDaaError, type DaaSdkError } from '../errors'
import type { CreateContractExecutionRequest } from '../models/CreateContractExecutionRequest'
import type { PersistedContractExecution } from '../models/PreparedContractExecution'
import type { DaaHttpRequest, DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'
import { registeredAuthKey, signingFor, unregisteredAuthKey } from './userClientSigning'

/**
 * The signed contract execution create, end to end through the client:
 * prepare, submit, retries, and restore. The read is covered in
 * `contractExecutionsClient.test.ts`. Same discipline as
 * `transfersCreate.test.ts`: every wire fact is a literal rather than the
 * constant the production code reads.
 */

const IDEMPOTENCY_KEY = '22222222-2222-4222-a222-222222222222'
const ACCOUNT_ID = '33333333-3333-4333-8333-333333333333'
const EXECUTION_ID = '44444444-4444-4444-8444-444444444444'
const AUTH_KEY_ID = '11111111-1111-4111-8111-111111111111'
const CONTRACT = '0x1111111111111111111111111111111111111111'
const SPENDER = '0x3333333333333333333333333333333333333333'
const CALL_DATA =
  '0x095ea7b3000000000000000000000000333333333333333333333333333333333333333300000000000000000000000000000000000000000000000000000000000f4240'

const ABI_REQUEST: CreateContractExecutionRequest = {
  idempotencyKey: IDEMPOTENCY_KEY,
  accountId: ACCOUNT_ID,
  blockchain: 'ETH',
  contractAddress: CONTRACT,
  abiFunctionSignature: 'approve(address,uint256)',
  abiParameters: [SPENDER, '1000000'],
}

const RAW_REQUEST: CreateContractExecutionRequest = {
  idempotencyKey: IDEMPOTENCY_KEY,
  accountId: ACCOUNT_ID,
  blockchain: 'ETH',
  contractAddress: CONTRACT,
  callData: CALL_DATA,
}

const EXECUTION =
  `{"id":"${EXECUTION_ID}","status":"pending","source":{"type":"account","id":"${ACCOUNT_ID}"},` +
  `"custodyType":"self","blockchain":"ETH","contractAddress":"${CONTRACT}",` +
  `"abiFunctionSignature":"approve(address,uint256)","abiParameters":["${SPENDER}","1000000"],` +
  '"amount":{"amount":"0","currency":"ETH"},' +
  '"createDate":"2026-10-21T15:00:00Z","updateDate":"2026-10-21T15:00:00Z"}'

function bytes(text: string): Uint8Array {
  return new TextEncoder().encode(text)
}

function respond(status: number, payload = EXECUTION): DaaHttpResponse {
  return {
    status,
    headers: { 'X-Request-Id': 'req-ce' },
    bodyBytes: bytes(`{"data":${payload}}`),
  }
}

function serviceError(status: number, code: number): DaaHttpResponse {
  return {
    status,
    headers: { 'X-Request-Id': 'req-ce' },
    bodyBytes: bytes(JSON.stringify({ code, message: 'refused' })),
  }
}

/** Answers each send with the next scripted step; a thrown step rejects the send. */
class ScriptedTransport implements DaaTransport {
  readonly sent: DaaHttpRequest[] = []

  constructor(private readonly steps: Array<DaaHttpResponse | Error>) {}

  async send(request: DaaHttpRequest): Promise<DaaHttpResponse> {
    this.sent.push(request)
    const step = this.steps[this.sent.length - 1]
    if (step === undefined) {
      throw new Error('unscripted send')
    }
    if (step instanceof Error) {
      throw step
    }
    return step
  }
}

async function clientFor(steps: Array<DaaHttpResponse | Error>, authKeyId = AUTH_KEY_ID) {
  const transport = new ScriptedTransport(steps)
  const signing = signingFor(await registeredAuthKey(), authKeyId)
  const user = createDaaUserClient(transport, 'production', signing)
  return { user, executions: user.contractExecutions, transport, signing }
}

function text(request: DaaHttpRequest | undefined): string {
  if (request?.bodyBytes == null) throw new Error('no body was sent')
  return new TextDecoder().decode(request.bodyBytes)
}

function claimsOf(request: DaaHttpRequest | undefined): Record<string, unknown> {
  const compact = request?.headers[DEVICE_AUTHORIZATION_HEADER]
  if (compact === undefined) throw new Error('missing device authorization')
  return JSON.parse(new TextDecoder().decode(fromBase64Url(compact.split('.')[1] ?? '')))
}

async function detailOf(operation: Promise<unknown> | (() => unknown)): Promise<DaaSdkError> {
  try {
    await (typeof operation === 'function' ? operation() : operation)
  } catch (err) {
    if (isDaaError(err)) return err.detail
    throw err
  }
  throw new Error('expected the operation to fail')
}

/** The two steps a caller runs for a first attempt. */
async function prepareAndSubmit(
  executions: ContractExecutionsClient,
  request: CreateContractExecutionRequest,
) {
  return executions.submit(await executions.prepare(request))
}

/** A one-argument signature, for tests about the parameter tree rather than arity. */
const ONE_ARGUMENT = { ...ABI_REQUEST, abiFunctionSignature: 'f(uint256[])' }

describe('the signed request', () => {
  it('posts the registry path with the contract_execution discriminator', async () => {
    const { executions, transport } = await clientFor([respond(201)])

    await prepareAndSubmit(executions, ABI_REQUEST)

    const request = transport.sent[0]
    expect(request?.method).toBe('POST')
    expect(request?.path).toBe('/v1/accounts/contractExecutions')
    expect(request?.query).toBeNull()
    expect(request?.headers['Content-Type']).toBe('application/json')
    expect(claimsOf(request)).toMatchObject({
      canonical_path: '/v1/accounts/contractExecutions',
      method: 'POST',
      discriminator: 'contract_execution',
      schema_version: 1,
      aud: 'circle-digital-asset-accounts',
      idempotency_key: IDEMPOTENCY_KEY,
      body_sha256: toBase64Url(sha256(request?.bodyBytes ?? new Uint8Array())),
    })
  })

  it('sends the ABI arm in registry order, whatever order the caller wrote', async () => {
    const { executions, transport } = await clientFor([respond(201)])

    await prepareAndSubmit(executions, {
      abiParameters: [SPENDER, '1000000'],
      abiFunctionSignature: 'approve(address,uint256)',
      contractAddress: CONTRACT,
      blockchain: 'ETH',
      accountId: ACCOUNT_ID,
      idempotencyKey: IDEMPOTENCY_KEY,
    })

    expect(text(transport.sent[0])).toBe(
      `{"idempotencyKey":"${IDEMPOTENCY_KEY}","accountId":"${ACCOUNT_ID}","blockchain":"ETH",` +
        `"contractAddress":"${CONTRACT}","abiFunctionSignature":"approve(address,uint256)",` +
        `"abiParameters":["${SPENDER}","1000000"]}`,
    )
  })

  it('sends the raw arm with its exact call data', async () => {
    const { executions, transport } = await clientFor([respond(201)])

    await prepareAndSubmit(executions, { ...RAW_REQUEST, amount: '0.1' })

    expect(text(transport.sent[0])).toBe(
      `{"idempotencyKey":"${IDEMPOTENCY_KEY}","accountId":"${ACCOUNT_ID}","blockchain":"ETH",` +
        `"contractAddress":"${CONTRACT}","amount":"0.1","callData":"${CALL_DATA}"}`,
    )
  })

  it('does not insert an omitted amount, and sends an explicit zero as written', async () => {
    const omitted = await clientFor([respond(201)])
    await prepareAndSubmit(omitted.executions, ABI_REQUEST)
    expect(text(omitted.transport.sent[0])).not.toContain('"amount"')

    const zero = await clientFor([respond(201)])
    await prepareAndSubmit(zero.executions, { ...ABI_REQUEST, amount: '0' })
    expect(text(zero.transport.sent[0])).toContain('"amount":"0"')
    expect(text(zero.transport.sent[0])).not.toBe(text(omitted.transport.sent[0]))
  })

  it('sends [] for a function with no arguments', async () => {
    const { executions, transport } = await clientFor([respond(201)])

    await prepareAndSubmit(executions, {
      ...ABI_REQUEST,
      abiFunctionSignature: 'ping()',
      abiParameters: [],
    })

    expect(text(transport.sent[0])).toContain('"abiFunctionSignature":"ping()","abiParameters":[]')
  })

  it('preserves large integer strings, safe integers, booleans, and nesting exactly', async () => {
    const { executions, transport } = await clientFor([respond(201)])
    const max = '115792089237316195423570985008687907853269984665640564039457584007913129639935'

    await prepareAndSubmit(executions, {
      ...ABI_REQUEST,
      abiFunctionSignature: 'f(uint256,int64,bool,uint256[][2],string)',
      abiParameters: [max, Number.MAX_SAFE_INTEGER, true, [['1', '2'], []], '9'],
    })

    expect(text(transport.sent[0])).toContain(
      `"abiParameters":["${max}",9007199254740991,true,[["1","2"],[]],"9"]`,
    )
  })

  it('reads each caller property once, so a getter cannot sign one value and send another', async () => {
    const { executions, transport } = await clientFor([respond(201)])
    let reads = 0
    const request = { ...ABI_REQUEST } as Record<string, unknown>
    Object.defineProperty(request, 'contractAddress', {
      enumerable: true,
      get: () => {
        reads += 1
        return reads === 1 ? CONTRACT : SPENDER
      },
    })

    await prepareAndSubmit(executions, request as CreateContractExecutionRequest)

    expect(reads).toBe(1)
    expect(text(transport.sent[0])).toContain(`"contractAddress":"${CONTRACT}"`)
  })

  it('decodes the 201 acceptance', async () => {
    const { executions } = await clientFor([respond(201)])
    const execution = await prepareAndSubmit(executions, ABI_REQUEST)
    expect(execution.id).toBe(EXECUTION_ID)
    expect(execution.status).toEqual({ kind: 'pending' })
  })
})

describe('local validation', () => {
  async function rejected(request: unknown): Promise<void> {
    const { executions, transport, signing } = await clientFor([respond(201)])
    const detail = await detailOf(executions.prepare(request as CreateContractExecutionRequest))
    expect(detail.kind).toBe('contract_violation')
    // Refused before anything is signed or sent.
    expect(signing.resolutions()).toBe(0)
    expect(transport.sent).toHaveLength(0)
  }

  it('requires exactly one invocation mode', async () => {
    await rejected({ ...ABI_REQUEST, callData: CALL_DATA })
    const neither = {
      idempotencyKey: IDEMPOTENCY_KEY,
      accountId: ACCOUNT_ID,
      blockchain: 'ETH',
      contractAddress: CONTRACT,
    }
    await rejected(neither)
    await rejected({ ...neither, abiParameters: [] })
    await rejected({ ...neither, abiFunctionSignature: 'ping()' })
  })

  it('rejects public fee, gas, and nonce options', async () => {
    for (const option of ['feeLevel', 'gasLimit', 'gasPrice', 'maxFee', 'priorityFee', 'nonce']) {
      await rejected({ ...ABI_REQUEST, [option]: 'HIGH' })
    }
  })

  it('rejects the legacy source wrapper and other unknown properties', async () => {
    await rejected({ ...ABI_REQUEST, source: { type: 'account', id: ACCOUNT_ID } })
    await rejected({ ...RAW_REQUEST, custodyType: 'self' })
  })

  it('requires one parameter per signature argument', async () => {
    await rejected({ ...ABI_REQUEST, abiParameters: [] })
    await rejected({ ...ABI_REQUEST, abiParameters: [SPENDER] })
    await rejected({ ...ABI_REQUEST, abiParameters: [SPENDER, '1', '2'] })
    await rejected({ ...ABI_REQUEST, abiFunctionSignature: 'ping()', abiParameters: ['x'] })
    // A nested array is one argument, however many values it holds.
    const nested = await clientFor([])
    await expect(
      nested.executions.prepare({
        ...ABI_REQUEST,
        abiFunctionSignature: 'f(uint256[][2],bool)',
        abiParameters: [[['1'], ['2', '3']], true],
      }),
    ).resolves.toBeDefined()
  })

  it('accepts canonical signatures', async () => {
    const argumentsOf = (signature: string): number =>
      signature.endsWith('()') ? 0 : signature.split(',').length
    for (const signature of [
      'approve(address,uint256)',
      'ping()',
      '$_f9(bytes1,bytes32,int8,uint248,string,bytes,bool)',
      'f(uint256[],uint256[2],uint256[][2],address[1024])',
      'f(uint8[][][][][][][])',
    ]) {
      const { executions } = await clientFor([respond(201)])
      await expect(
        executions.prepare({
          ...ABI_REQUEST,
          abiFunctionSignature: signature,
          abiParameters: Array.from({ length: argumentsOf(signature) }, () => '1'),
        }),
      ).resolves.toBeDefined()
    }
  })

  it('rejects non-canonical signatures rather than repairing them', async () => {
    for (const signature of [
      'approve(address spender,uint256 amount)',
      'approve(address, uint256)',
      ' approve(address,uint256)',
      'approve(address,uint)',
      'f(int)',
      'f(byte)',
      'f(fixed128x18)',
      'f(ufixed)',
      'f((uint256,address))',
      'f(function)',
      'f(uint7)',
      'f(uint264)',
      'f(bytes0)',
      'f(bytes33)',
      'f(uint256[0])',
      'f(uint256[01])',
      'f(uint256[1025])',
      'f(uint8[][][][][][][][])',
      'f(uint256) returns (bool)',
      '9f(uint256)',
      'f(uint256',
      'f(address,)',
      'f(' + 'uint256,'.repeat(125) + 'uint256)',
    ]) {
      await rejected({ ...ABI_REQUEST, abiFunctionSignature: signature })
    }
  })

  it('rejects parameter values outside the JSON subset', async () => {
    for (const value of [null, { a: 1 }, 1.5, Number.MAX_SAFE_INTEGER + 2, Number.NaN, undefined]) {
      await rejected({ ...ONE_ARGUMENT, abiParameters: [value] })
    }
    await rejected({ ...ABI_REQUEST, abiParameters: 'not-an-array' })
  })

  it('enforces the depth and total-value limits as DAA counts them', async () => {
    // `levels` arrays in all, counting the outer parameter array as level one.
    const nest = (levels: number): unknown[] => {
      let value: unknown[] = ['1']
      for (let i = 1; i < levels; i++) value = [value]
      return value
    }
    // The outer parameter array plus seven nested arrays: depth eight, the limit.
    const deepest = await clientFor([respond(201)])
    await expect(
      deepest.executions.prepare({ ...ONE_ARGUMENT, abiParameters: nest(8) as never }),
    ).resolves.toBeDefined()
    await rejected({ ...ONE_ARGUMENT, abiParameters: nest(9) })

    const atLimit = await clientFor([respond(201)])
    await expect(
      atLimit.executions.prepare({
        ...ONE_ARGUMENT,
        abiParameters: [Array.from({ length: 1023 }, () => '1')],
      }),
    ).resolves.toBeDefined()
    await rejected({ ...ONE_ARGUMENT, abiParameters: [Array.from({ length: 1024 }, () => '1')] })
  })

  it('checks call data shape and size, and refuses empty call data', async () => {
    for (const callData of ['0x', '0x0', 'deadbeef', '0xzz', '0x' + 'ab'.repeat(16385)]) {
      await rejected({ ...RAW_REQUEST, callData })
    }
    for (const callData of ['0x01', '0x' + 'ab'.repeat(16384)]) {
      const { executions } = await clientFor([respond(201)])
      await expect(executions.prepare({ ...RAW_REQUEST, callData })).resolves.toBeDefined()
    }
  })

  it('checks the native amount grammar and refuses null, numbers, and undefined', async () => {
    for (const amount of [
      null,
      0.1,
      undefined,
      '-1',
      '1e3',
      '01',
      '.5',
      '1.',
      '0.' + '1'.repeat(19),
      '1' + '0'.repeat(20),
    ]) {
      await rejected({ ...ABI_REQUEST, amount })
    }
    for (const amount of [
      '9'.repeat(20),
      '0.' + '1'.repeat(18),
      '9'.repeat(20) + '.' + '9'.repeat(18),
    ]) {
      const { executions } = await clientFor([])
      await expect(executions.prepare({ ...ABI_REQUEST, amount })).resolves.toBeDefined()
    }
  })

  it('refuses an amount or invocation inherited rather than its own', async () => {
    await rejected(Object.assign(Object.create({ amount: '1' }), ABI_REQUEST))
    const { callData, ...raw } = RAW_REQUEST
    await rejected(Object.assign(Object.create({ callData }), raw))
  })

  it('checks identifiers, chain, and target address', async () => {
    await rejected({ ...ABI_REQUEST, idempotencyKey: '22222222-2222-1222-a222-222222222222' })
    await rejected({ ...ABI_REQUEST, accountId: 'acct-1' })
    await rejected({ ...ABI_REQUEST, blockchain: 'BASE' })
    await rejected({ ...ABI_REQUEST, contractAddress: '0x' + '0'.repeat(40) })
    await rejected({ ...ABI_REQUEST, contractAddress: '0x1234' })
  })

  it('accepts a body of exactly 65536 bytes and refuses one byte more, before signing', async () => {
    // One string argument padded so the serialized body lands on the limit.
    const sized = (bytes: number): CreateContractExecutionRequest => {
      const base = { ...ABI_REQUEST, abiFunctionSignature: 'f(string)', abiParameters: [''] }
      const overhead = new TextEncoder().encode(JSON.stringify(base)).length
      return { ...base, abiParameters: ['x'.repeat(bytes - overhead)] }
    }
    const { executions } = await clientFor([])
    await expect(executions.prepare(sized(65536))).resolves.toBeDefined()
    await rejected(sized(65537))
  })

  it('refuses an AuthKey that is not yet registered', async () => {
    const transport = new ScriptedTransport([respond(201)])
    const user = createDaaUserClient(
      transport,
      'production',
      signingFor(await unregisteredAuthKey(), AUTH_KEY_ID),
    )
    const detail = await detailOf(prepareAndSubmit(user.contractExecutions, ABI_REQUEST))
    expect(detail.kind).toBe('contract_violation')
    expect(transport.sent).toHaveLength(0)
  })
})

describe('exact retries', () => {
  it('resends identical bytes and authorization after a transport failure', async () => {
    const { executions, transport, signing } = await clientFor([
      new Error('socket hang up'),
      respond(200),
    ])
    const prepared = await executions.prepare(ABI_REQUEST)

    const failure = await detailOf(executions.submit(prepared))
    expect(failure).toEqual({ kind: 'transport', retryable: true, idempotencyKey: IDEMPOTENCY_KEY })

    const execution = await executions.submit(prepared)
    expect(execution.id).toBe(EXECUTION_ID)
    expect(transport.sent).toHaveLength(2)
    expect(transport.sent[1]?.bodyBytes).toEqual(transport.sent[0]?.bodyBytes)
    expect(transport.sent[1]?.headers).toEqual(transport.sent[0]?.headers)
    expect(signing.resolutions()).toBe(1)
  })

  it('resends identical bytes and authorization after a 503', async () => {
    const { executions, transport } = await clientFor([serviceError(503, 1), respond(201)])
    const prepared = await executions.prepare(RAW_REQUEST)

    expect(await detailOf(executions.submit(prepared))).toMatchObject({
      kind: 'api',
      httpStatus: 503,
      retryable: true,
    })
    await executions.submit(prepared)

    expect(transport.sent[1]?.bodyBytes).toEqual(transport.sent[0]?.bodyBytes)
    expect(transport.sent[1]?.headers).toEqual(transport.sent[0]?.headers)
  })

  it('reuses the stored body and evidence after a restart', async () => {
    const first = await clientFor([new Error('app killed')])
    const prepared = await first.executions.prepare({ ...ABI_REQUEST, amount: '0' })
    await detailOf(first.executions.submit(prepared))
    const stored = JSON.stringify(prepared.toPersisted())

    // A new process: a fresh user client for the same AuthKey.
    const second = await clientFor([respond(200)])
    const restored = second.executions.restore(JSON.parse(stored) as PersistedContractExecution)
    await second.executions.submit(restored)

    expect(restored.idempotencyKey).toBe(IDEMPOTENCY_KEY)
    expect(second.transport.sent[0]?.bodyBytes).toEqual(first.transport.sent[0]?.bodyBytes)
    expect(second.transport.sent[0]?.headers).toEqual(first.transport.sent[0]?.headers)
    expect(second.signing.resolutions()).toBe(0)
  })

  it('replays an accepted execution after the authorization expires, without signing again', async () => {
    const now = jest.spyOn(Date, 'now')
    try {
      now.mockReturnValue(Date.UTC(2026, 9, 21, 15, 0, 0))
      const { executions, transport, signing } = await clientFor([
        new Error('lost response'),
        respond(200),
      ])
      const prepared = await executions.prepare(ABI_REQUEST)
      await detailOf(executions.submit(prepared))

      // An hour later: far past the five-minute authorization lifetime.
      now.mockReturnValue(Date.UTC(2026, 9, 21, 16, 0, 0))
      const execution = await executions.submit(prepared)

      expect(execution.id).toBe(EXECUTION_ID)
      expect(transport.sent[1]?.headers).toEqual(transport.sent[0]?.headers)
      expect(signing.resolutions()).toBe(1)
    } finally {
      now.mockRestore()
    }
  })

  it('surfaces a refused expired authorization rather than signing a fresh one', async () => {
    const { executions, transport, signing } = await clientFor([serviceError(400, 420031)])
    const prepared = await executions.prepare(ABI_REQUEST)

    expect((await detailOf(executions.submit(prepared))).kind).toBe('contract_violation')
    expect(transport.sent).toHaveLength(1)
    expect(signing.resolutions()).toBe(1)
  })

  it('marks 429 retryable and another 4xx not, without signing again', async () => {
    const { executions, transport, signing } = await clientFor([
      serviceError(429, 1),
      serviceError(400, 2),
    ])
    const prepared = await executions.prepare(ABI_REQUEST)

    expect(await detailOf(executions.submit(prepared))).toMatchObject({
      kind: 'api',
      httpStatus: 429,
      retryable: true,
    })
    expect(await detailOf(executions.submit(prepared))).toMatchObject({
      kind: 'api',
      httpStatus: 400,
      retryable: false,
    })
    expect(transport.sent[1]?.headers).toEqual(transport.sent[0]?.headers)
    expect(signing.resolutions()).toBe(1)
  })

  it('reports an unreadable success as contract_violation that a resubmit of the same value reconciles', async () => {
    for (const status of [201, 200]) {
      const { executions, transport, signing } = await clientFor([
        respond(status, `{"id":"${EXECUTION_ID}"}`),
        respond(200),
      ])
      const prepared = await executions.prepare(ABI_REQUEST)

      // DAA may have accepted it: the detail carries the request id to trace.
      expect(await detailOf(executions.submit(prepared))).toEqual({
        kind: 'contract_violation',
        correlationId: 'req-ce',
      })
      const execution = await executions.submit(prepared)

      expect(execution.id).toBe(EXECUTION_ID)
      expect(transport.sent[1]?.bodyBytes).toEqual(transport.sent[0]?.bodyBytes)
      expect(transport.sent[1]?.headers).toEqual(transport.sent[0]?.headers)
      expect(signing.resolutions()).toBe(1)
    }
  })

  it('maps IDEMPOTENCY_KEY_REUSED on a 409 to idempotency_conflict', async () => {
    const { executions } = await clientFor([serviceError(409, 420034)])
    expect(await detailOf(prepareAndSubmit(executions, ABI_REQUEST))).toMatchObject({
      kind: 'idempotency_conflict',
      idempotencyKey: IDEMPOTENCY_KEY,
    })
  })

  it('refuses to submit an execution authorized by a different AuthKey', async () => {
    const first = await clientFor([])
    const prepared = await first.executions.prepare(ABI_REQUEST)
    const other = await clientFor([respond(201)], '99999999-9999-4999-8999-999999999999')

    expect((await detailOf(other.executions.submit(prepared))).kind).toBe('contract_violation')
    expect(other.transport.sent).toHaveLength(0)
  })

  it('refuses a value it did not prepare', async () => {
    const { executions, transport } = await clientFor([respond(201)])
    const forged = { idempotencyKey: IDEMPOTENCY_KEY } as never
    expect((await detailOf(executions.submit(forged))).kind).toBe('contract_violation')
    expect(transport.sent).toHaveLength(0)
  })

  it('stops preparing and submitting once the user client is closed', async () => {
    const { user, executions, transport } = await clientFor([respond(201)])
    const prepared = await executions.prepare(ABI_REQUEST)
    user.close()

    expect((await detailOf(executions.prepare(ABI_REQUEST))).kind).toBe('contract_violation')
    expect((await detailOf(executions.submit(prepared))).kind).toBe('contract_violation')
    expect(transport.sent).toHaveLength(0)
  })
})

describe('restore', () => {
  async function stored(request = ABI_REQUEST): Promise<PersistedContractExecution> {
    const { executions } = await clientFor([])
    return (await executions.prepare(request)).toPersisted()
  }

  async function restored(persisted: unknown) {
    const { executions } = await clientFor([])
    return executions.restore(persisted as PersistedContractExecution)
  }

  async function refused(persisted: unknown): Promise<void> {
    const detail = await detailOf(() => restored(persisted))
    expect(detail.kind).toBe('contract_violation')
  }

  function json(segment: string): Record<string, unknown> {
    return JSON.parse(new TextDecoder().decode(fromBase64Url(segment)))
  }

  function encode(value: object): string {
    return toBase64Url(bytes(JSON.stringify(value)))
  }

  /**
   * Re-encode a stored record with one change, keeping everything else
   * consistent: a changed body gets a matching `body_sha256`, so the only
   * thing wrong with the result is the change under test. `restore` checks a
   * stored record's integrity, not the signature, so the re-encoded segments
   * need no new signature.
   */
  function reencoded(
    record: PersistedContractExecution,
    change: {
      body?: string
      header?: (header: Record<string, unknown>) => Record<string, unknown>
      claims?: (claims: Record<string, unknown>) => Record<string, unknown>
      signature?: string
    },
  ): PersistedContractExecution {
    const [header = '', claims = '', signature = ''] = record.authorization.split('.')
    const body = change.body === undefined ? fromBase64Url(record.body) : bytes(change.body)
    const nextClaims = { ...json(claims), body_sha256: toBase64Url(sha256(body)) }
    return {
      version: 1,
      body: toBase64Url(body),
      authorization: [
        encode((change.header ?? ((h) => h))(json(header))),
        encode((change.claims ?? ((c) => c))(nextClaims)),
        change.signature ?? signature,
      ].join('.'),
    }
  }

  function bodyOf(record: PersistedContractExecution): string {
    return new TextDecoder().decode(fromBase64Url(record.body))
  }

  it('accepts a consistent record and sends it unchanged', async () => {
    const record = await stored()
    const consistent = reencoded(record, {})
    const prepared = await restored(consistent)
    expect(prepared.idempotencyKey).toBe(IDEMPOTENCY_KEY)
    expect(prepared.toPersisted()).toEqual(consistent)
  })

  it('refuses a body changed after it was authorized', async () => {
    const record = await stored()
    await refused({
      ...record,
      body: toBase64Url(bytes(bodyOf(record).replace('1000000', '9999999'))),
    })
  })

  it('refuses a body the SDK would not have produced, even with a matching hash', async () => {
    const record = await stored()
    const parsed = JSON.parse(bodyOf(record)) as Record<string, unknown>
    const reordered = JSON.stringify(Object.fromEntries(Object.entries(parsed).reverse()))
    await refused(reencoded(record, { body: reordered }))
    await refused(reencoded(record, { body: bodyOf(record).replace('{"', '{ "') }))
  })

  it('refuses a body over 65536 bytes, even when consistent', async () => {
    const record = await stored()
    const padded = JSON.stringify({
      ...ABI_REQUEST,
      abiFunctionSignature: 'f(string)',
      abiParameters: ['x'.repeat(65536)],
    })
    await refused(reencoded(record, { body: padded }))
  })

  it('refuses an authorization over another body', async () => {
    const record = await stored()
    const other = await stored({ ...ABI_REQUEST, amount: '1' })
    await refused({ ...record, authorization: other.authorization })
  })

  it('refuses each claim that does not bind this operation and body', async () => {
    const record = await stored()
    const claim = (name: string, value: unknown) =>
      reencoded(record, { claims: (c) => ({ ...c, [name]: value }) })
    await refused(claim('idempotency_key', '99999999-9999-4999-8999-999999999999'))
    await refused(claim('discriminator', 'transfer'))
    await refused(claim('canonical_path', '/v1/accounts/transfers'))
    await refused(claim('method', 'GET'))
    await refused(claim('schema_version', 2))
    await refused(claim('body_sha256', toBase64Url(sha256(bytes('{}')))))
  })

  it('refuses a malformed or unsigned compact JWS', async () => {
    const record = await stored()
    await refused(
      reencoded(record, {
        // `undefined` is dropped by JSON.stringify: the header has no `kid`.
        header: (h) => ({ ...h, kid: undefined }),
      }),
    )
    await refused(reencoded(record, { header: (h) => ({ ...h, alg: 'none' }) }))
    await refused(reencoded(record, { signature: '' }))
    await refused(reencoded(record, { signature: '!!!' }))
    await refused(reencoded(record, { signature: toBase64Url(new Uint8Array(63)) }))
    await refused(reencoded(record, { signature: toBase64Url(new Uint8Array(65)) }))
    const [header, claims] = record.authorization.split('.')
    await refused({ ...record, authorization: `${header}.${claims}` })
    await refused({ ...record, authorization: `${header}.!!!.sig` })
    await refused({ ...record, authorization: 'not.a.jws' })
  })

  it('refuses an unknown record version or shape', async () => {
    const record = await stored()
    await refused({ ...record, version: 2 })
    await refused({ ...record, extra: true })
    await refused({ ...record, body: '***' })
    await refused(null)
  })
})

describe('redaction of a prepared execution', () => {
  it('renders the key only', async () => {
    const { executions } = await clientFor([])
    const prepared = await executions.prepare(ABI_REQUEST)
    const { authorization, body } = prepared.toPersisted()

    const rendered = JSON.stringify(prepared) + String(prepared)
    expect(rendered).toContain(IDEMPOTENCY_KEY)
    expect(rendered).not.toContain(authorization)
    expect(rendered).not.toContain(body)
    expect(rendered).not.toContain(SPENDER)
    expect(Object.keys(prepared)).toEqual(['idempotencyKey'])
  })
})
