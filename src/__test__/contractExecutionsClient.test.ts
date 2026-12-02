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

import { createDaaUserClient } from '../api/DaaUserClient'
import { DEVICE_AUTHORIZATION_HEADER } from '../auth/deviceAuthorization'
import { isDaaError, type DaaSdkError } from '../errors'
import type { DaaHttpRequest, DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'
import { NO_SIGNING } from './userClientSigning'

/**
 * The contract execution read, through the client. The response decoding
 * itself is covered by `contractExecutionPayload.test.ts`.
 */

const ACCOUNT_ID = '33333333-3333-4333-8333-333333333333'
const EXECUTION_ID = '44444444-4444-4444-8444-444444444444'
const CONTRACT = '0x1111111111111111111111111111111111111111'

const EXECUTION =
  `{"id":"${EXECUTION_ID}","status":"pending","source":{"type":"account","id":"${ACCOUNT_ID}"},` +
  `"custodyType":"self","blockchain":"ETH","contractAddress":"${CONTRACT}",` +
  '"callData":"0x095ea7b3","amount":{"amount":"0","currency":"ETH"},' +
  '"createDate":"2026-10-21T15:00:00Z","updateDate":"2026-10-21T15:00:00Z"}'

function bytes(text: string): Uint8Array {
  return new TextEncoder().encode(text)
}

class RecordingTransport implements DaaTransport {
  readonly sent: DaaHttpRequest[] = []

  constructor(private readonly response: DaaHttpResponse) {}

  async send(request: DaaHttpRequest): Promise<DaaHttpResponse> {
    this.sent.push(request)
    return this.response
  }
}

function clientFor(response: DaaHttpResponse) {
  const transport = new RecordingTransport(response)
  // A read must never sign: NO_SIGNING throws if the AuthKey is resolved.
  const executions = createDaaUserClient(transport, 'production', NO_SIGNING).contractExecutions
  return { executions, transport }
}

async function detailOf(operation: Promise<unknown>): Promise<DaaSdkError> {
  try {
    await operation
  } catch (err) {
    if (isDaaError(err)) return err.detail
    throw err
  }
  throw new Error('expected the operation to fail')
}

describe('get', () => {
  it('reads one execution at its public path, unsigned', async () => {
    const { executions, transport } = clientFor({
      status: 200,
      headers: { 'X-Request-Id': 'req-ce' },
      bodyBytes: bytes(`{"data":${EXECUTION}}`),
    })

    const execution = await executions.get(EXECUTION_ID)

    expect(execution.id).toBe(EXECUTION_ID)
    expect(execution.invocation).toEqual({ kind: 'raw', callData: '0x095ea7b3' })
    expect(transport.sent[0]).toMatchObject({
      method: 'GET',
      path: `/v1/accounts/contractExecutions/${EXECUTION_ID}`,
      query: null,
      bodyBytes: null,
    })
    expect(transport.sent[0]?.headers[DEVICE_AUTHORIZATION_HEADER]).toBeUndefined()
  })

  it('reports an unknown or inaccessible execution as a 404', async () => {
    const { executions } = clientFor({
      status: 404,
      headers: { 'X-Request-Id': 'req-ce' },
      bodyBytes: bytes(JSON.stringify({ code: 3, message: 'not found' })),
    })
    expect(await detailOf(executions.get(EXECUTION_ID))).toMatchObject({
      kind: 'api',
      httpStatus: 404,
      retryable: false,
    })
  })

  it('rejects an id that is not a UUID without sending', async () => {
    const { executions, transport } = clientFor({ status: 200, headers: {}, bodyBytes: null })
    expect((await detailOf(executions.get('../transfers'))).kind).toBe('contract_violation')
    expect(transport.sent).toHaveLength(0)
  })

  it('stops reading once the user client is closed', async () => {
    const transport = new RecordingTransport({ status: 200, headers: {}, bodyBytes: null })
    const user = createDaaUserClient(transport, 'production', NO_SIGNING)
    user.close()
    expect((await detailOf(user.contractExecutions.get(EXECUTION_ID))).kind).toBe(
      'contract_violation',
    )
    expect(transport.sent).toHaveLength(0)
  })
})
