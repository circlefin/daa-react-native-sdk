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

import type { AbiParameter } from './ContractExecution'

// The body of a signed contract execution create.
//
// Shaped from the Owner-authorization registry's `contract_execution` entry,
// for the reason `CreateAccountRequest` sets out: the registry is what DAA
// validates the signed bytes against, so it decides what may be sent.
// The registry entry is a `oneOf` of two arms — raw `callData`, or
// `abiFunctionSignature` plus `abiParameters` — and both arms are
// `additionalProperties: false`. There is deliberately no fee, gas, or nonce
// field: DAA selects the execution fee policy itself, and a caller-supplied
// fee option is rejected rather than dropped.

/**
 * The EVM chains the registry's `contract_execution` schema names.
 *
 * A closed set here, unlike `Account.blockchain` on a read, because this is a
 * request: the registry types `blockchain` as this exact enum, so a value
 * outside it cannot be signed into a body DAA accepts. The set is an
 * upper bound; DAA still checks that the chain is enabled for the account and
 * environment, and that it is the account's own chain.
 */
export type ContractExecutionBlockchain = 'ETH' | 'ARB' | 'CBASE' | 'OP' | 'UNI' | 'ARC'

/** Fields both invocation modes share, in the registry's order. */
type CreateContractExecutionCommon = Readonly<{
  /**
   * UUID v4 identifying this execution attempt. Persist it with the prepared
   * execution and never reuse it with different body bytes — the authorization
   * JWS carries this same value as its `idempotency_key` claim.
   */
  idempotencyKey: string
  /** The self-custody DAA account that executes the call. A UUID. */
  accountId: string
  /** Must be the account's own chain. It does not select a network. */
  blockchain: ContractExecutionBlockchain
  /** Target contract: `0x` and 40 hex digits, not the zero address. */
  contractAddress: string
  /**
   * Native value attached to the call, in whole native-asset units (ETH, or
   * native USD on Arc), as a decimal string such as `"0.1"`.
   *
   * Optional. Omitted, it is **not sent**: DAA treats an absent value as zero,
   * and an absent value and an explicit `"0"` are different signed bodies.
   * This is never an ERC-20 quantity (that is an ABI argument) and never the
   * network fee.
   */
  amount?: string
}>

/** Raw mode: the exact call data to submit. */
export type CreateContractExecutionRawRequest = CreateContractExecutionCommon &
  Readonly<{
    /** `0x`-prefixed, even-length hex; at least one and at most 16384 bytes. */
    callData: string
    abiFunctionSignature?: never
    abiParameters?: never
  }>

/** ABI mode: a canonical function signature and its inputs. */
export type CreateContractExecutionAbiRequest = CreateContractExecutionCommon &
  Readonly<{
    /**
     * Canonical Solidity signature, such as `approve(address,uint256)`: no
     * whitespace, parameter names, aliases (`uint`, `int`, `byte`), tuples, or
     * fixed-point types. A non-canonical spelling is rejected, never repaired.
     */
    abiFunctionSignature: string
    /** Inputs in signature order; `[]` for a function with no arguments. */
    abiParameters: readonly AbiParameter[]
    callData?: never
  }>

/**
 * Body for creating a contract execution: exactly one invocation mode.
 *
 * Every field is checked before the body is serialized, and the serialized
 * bytes are the ones signed and sent. An unrecognized property — including a
 * fee or gas option — is rejected rather than dropped.
 */
export type CreateContractExecutionRequest =
  CreateContractExecutionRawRequest | CreateContractExecutionAbiRequest
