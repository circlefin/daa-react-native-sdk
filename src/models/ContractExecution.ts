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

import type { Money } from './Money'
import { REDACTED } from './redaction'

// A DAA contract execution, as `POST /v1/accounts/contractExecutions` and
// `GET /v1/accounts/contractExecutions/{id}` report it.
//
// Same posture as `Transfer`: closed-set fields are discriminated unions on
// `kind`, so a value the service adds later degrades to `unrecognized` instead
// of failing the whole read. The invocation, target address, and transaction
// hash are held behind `#` private fields and redacted from every default
// rendering — the call inputs can carry recipient addresses and amounts.

/**
 * Where an execution is in its lifecycle.
 *
 * `pending` covers every state before a final provider result, including a
 * submission whose outcome is still being recovered: a timeout is not a
 * failure. Poll {@link ContractExecutionsClient.get} until `complete` or
 * `failed`.
 */
export type ContractExecutionStatus =
  | { readonly kind: 'pending' }
  /** Terminal: the provider reported final success. */
  | { readonly kind: 'complete' }
  /** Terminal: see {@link ContractExecutionErrorCode}. */
  | { readonly kind: 'failed' }
  | { readonly kind: 'unrecognized'; readonly rawValue: string | null }

/**
 * Why an execution failed, present only when the status is `failed`.
 *
 * - `authorization_failed`: DAA rejected the Owner proof before the
 *   call was signed. No hash or fee.
 * - `execution_denied`: the Owner proof was valid but execution or fee policy
 *   denied the call. No hash or fee.
 * - `insufficient_funds`: the account could not fund the native `amount`.
 * - `insufficient_network_fee`: the provider could not fund the network fee.
 * - `blockchain_error`: the call was included and reverted. The hash and the
 *   fee it cost are retained.
 * - `contract_execution_failed`: any other definitive failure.
 *
 * An open set, like every other closed set here: a code this SDK has not
 * shipped for reads as `unrecognized`, not as a failed decode.
 */
export type ContractExecutionErrorCode =
  | { readonly kind: 'authorization_failed' }
  | { readonly kind: 'execution_denied' }
  | { readonly kind: 'insufficient_funds' }
  | { readonly kind: 'insufficient_network_fee' }
  | { readonly kind: 'blockchain_error' }
  | { readonly kind: 'contract_execution_failed' }
  | { readonly kind: 'unrecognized'; readonly rawValue: string | null }

/** The executing account. */
export type ContractExecutionSource =
  | {
      readonly kind: 'account'
      /** Named `accountId` (the wire spells it `id`) so it is not confused with the execution's own `id`. */
      readonly accountId: string
    }
  | { readonly kind: 'unrecognized'; readonly rawValue: string | null }

/**
 * One ABI input value: a string, a boolean, a safe integer, or an array of
 * those.
 *
 * Integers that do not fit in a JavaScript safe integer — most `uint256`
 * values — are decimal **strings**. A JSON number outside
 * `Number.MIN_SAFE_INTEGER..Number.MAX_SAFE_INTEGER` is refused in either
 * direction, because `JSON.parse` and `JSON.stringify` round it before any
 * code here can see it, and the rounded value is not the one the Owner
 * authorized. An integer-looking string stays a string; the SDK never
 * converts between the two.
 */
export type AbiParameter = string | number | boolean | readonly AbiParameter[]

/**
 * The accepted invocation, in the mode it was requested in. DAA never converts
 * one mode to the other and never returns encoded call data for an ABI request.
 */
export type ContractExecutionInvocation =
  | { readonly kind: 'raw'; readonly callData: string }
  | {
      readonly kind: 'abi'
      readonly abiFunctionSignature: string
      readonly abiParameters: readonly AbiParameter[]
    }

/** The redacted shape `JSON.stringify(execution)` produces. */
export type ContractExecutionRendering = {
  readonly id: string
  readonly status: ContractExecutionStatus
  readonly errorCode: ContractExecutionErrorCode | null
  readonly source: ContractExecutionSource
  readonly custodyType: string
  readonly blockchain: string
  readonly contractAddress: string
  readonly invocation: { readonly kind: 'raw' | 'abi'; readonly inputs: string }
  readonly amount: { readonly amount: string; readonly currency: string }
  readonly networkFee: { readonly amount: string; readonly currency: string } | null
  readonly transactionHash: string | null
  readonly createDate: string
  readonly updateDate: string
}

/**
 * A DAA contract execution.
 *
 * **Guaranteed fields** are `id`, `status`, `source`, `custodyType`,
 * `blockchain`, `contractAddress`, the invocation, `amount`, `createDate`, and
 * `updateDate`. `amount` is the native value attached to the call — zero when
 * the request omitted it — and on a failed execution it describes what was
 * requested, not what moved. `transactionHash` and `networkFee` are present
 * once known, including for a reverted call; `networkFee` is the actual chain
 * cost, not what the customer is billed. `errorCode` is present only when the
 * status is `failed`.
 *
 * `blockchain` and `custodyType` are plain strings on a read, for the reason
 * `Account.blockchain` is: a later service value must not make the execution
 * unreadable. `blockchain` is the service's chain name exactly as sent, which
 * need not be the request's spelling of the same chain (Base is `CBASE` in a
 * request); compare chains through the account, not by string.
 *
 * **No default rendering prints the call.** `contractAddress`, the invocation,
 * `transactionHash`, and both amounts sit behind prototype accessors; `toJSON`
 * and `toString` report only identifiers, states, and the invocation mode.
 *
 * Not constructible by a consumer: exported from `index.ts` as a type only, and
 * the `#` private fields make the type nominal.
 */
export class ContractExecution {
  readonly id: string
  readonly status: ContractExecutionStatus
  readonly errorCode: ContractExecutionErrorCode | null
  readonly source: ContractExecutionSource
  readonly custodyType: string
  readonly blockchain: string
  readonly createDate: string
  readonly updateDate: string
  readonly #contractAddress: string
  readonly #invocation: ContractExecutionInvocation
  readonly #amount: Money
  readonly #networkFee: Money | null
  readonly #transactionHash: string | null

  /** @internal Constructed only by the SDK's response decoder. */
  constructor(fields: {
    readonly id: string
    readonly status: ContractExecutionStatus
    readonly errorCode: ContractExecutionErrorCode | null
    readonly source: ContractExecutionSource
    readonly custodyType: string
    readonly blockchain: string
    readonly contractAddress: string
    readonly invocation: ContractExecutionInvocation
    readonly amount: Money
    readonly networkFee: Money | null
    readonly transactionHash: string | null
    readonly createDate: string
    readonly updateDate: string
  }) {
    this.id = fields.id
    this.status = fields.status
    this.errorCode = fields.errorCode
    this.source = fields.source
    this.custodyType = fields.custodyType
    this.blockchain = fields.blockchain
    this.createDate = fields.createDate
    this.updateDate = fields.updateDate
    this.#contractAddress = fields.contractAddress
    this.#invocation = fields.invocation
    this.#amount = fields.amount
    this.#networkFee = fields.networkFee
    this.#transactionHash = fields.transactionHash
    Object.freeze(this)
  }

  /** The target contract address, exactly as the service sent it. */
  get contractAddress(): string {
    return this.#contractAddress
  }

  /** The accepted invocation. Deeply frozen. */
  get invocation(): ContractExecutionInvocation {
    return this.#invocation
  }

  /** Native value attached to the call; zero when the request omitted it. */
  get amount(): Money {
    return this.#amount
  }

  /** Actual network cost once known, including for a reverted call; otherwise `null`. */
  get networkFee(): Money | null {
    return this.#networkFee
  }

  /** On-chain transaction hash once known, including for a reverted call; otherwise `null`. */
  get transactionHash(): string | null {
    return this.#transactionHash
  }

  /** Identifiers, states, and the invocation mode render; the call itself does not. */
  toJSON(): ContractExecutionRendering {
    return {
      id: this.id,
      status: this.status,
      errorCode: this.errorCode,
      source: this.source,
      custodyType: this.custodyType,
      blockchain: this.blockchain,
      contractAddress: REDACTED,
      invocation: { kind: this.#invocation.kind, inputs: REDACTED },
      amount: this.#amount.toJSON(),
      networkFee: this.#networkFee === null ? null : this.#networkFee.toJSON(),
      transactionHash: this.#transactionHash === null ? null : REDACTED,
      createDate: this.createDate,
      updateDate: this.updateDate,
    }
  }

  /** Identifiers, states, and the invocation mode print; the call itself does not. */
  toString(): string {
    return (
      `ContractExecution(id=${this.id}, status=${this.status.kind}, ` +
      `errorCode=${this.errorCode === null ? 'null' : this.errorCode.kind}, ` +
      `blockchain=${this.blockchain}, invocation=${this.#invocation.kind}, ` +
      `amount=${this.#amount.toString()}, createDate=${this.createDate}, ` +
      `updateDate=${this.updateDate})`
    )
  }
}
