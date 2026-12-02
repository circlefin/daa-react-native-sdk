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
import { authorizeExactRequest, DEVICE_AUTHORIZATION_HEADER } from '../auth/deviceAuthorization'
import { fromBase64Url, toBase64Url } from '../crypto/base64url'
import { sha256 } from '../crypto/sha256'
import { isDaaError, type DaaSdkError } from '../errors'
import { NativeSecureKeyStore } from '../securekey/NativeSecureKey'
import type { NativeSecureKeyBridge } from '../securekey/NativeSecureKeyBridge'
import type { DeviceApprovalSigning, OwnerAuthKey } from '../securekey/SecureKey'
import type { DaaHttpRequest, DaaHttpResponse, DaaTransport } from '../transport/DaaTransport'
import {
  registeredAuthKey,
  signingFor,
  TEST_AUTH_KEY_ID,
  TEST_CLIENT_ENTITY_ID,
  TEST_REGISTRATION,
} from './userClientSigning'

/**
 * An existing device approves a new one with the code the user
 * typed. The vector is the native SDKs' known answer: thumbprint 0x01 x 32,
 * nonce 0x02 x 32, secret 0x03 x 32 seal to `jZT-…ZpZ4` and show `032286`.
 */

const THUMBPRINT = toBase64Url(new Uint8Array(32).fill(1))
const CODE_NONCE = toBase64Url(new Uint8Array(32).fill(2))
const CODE_SECRET_BYTES = new Uint8Array(32).fill(3)
const CODE_SECRET = toBase64Url(CODE_SECRET_BYTES)
const CODE_SEAL = 'jZT-TzOnRkZ4dk1uj_uELeABX5i9Ceu4KOFwfQbZpZ4'
const CODE = '032286'
const REQUEST_ID = 'c91e4b2a-7d3f-4e1a-8b6c-2f9d0e1a3b4c'
const NEW_AUTH_KEY_ID = '99999999-8888-4777-8666-555555555555'
const READY_AT = '2026-11-25T12:00:00Z'
const LIST_PATH = '/v1/accounts/auth/devices'
const APPROVAL_PATH = '/v1/accounts/auth/deviceApprovals'

class ScriptedTransport implements DaaTransport {
  readonly sent: DaaHttpRequest[] = []

  /** An `Error` entry is thrown, as a transport does when the response is lost. */
  constructor(private readonly responses: (DaaHttpResponse | Error)[]) {}

  async send(request: DaaHttpRequest): Promise<DaaHttpResponse> {
    this.sent.push(request)
    const response = this.responses[this.sent.length - 1]
    if (response === undefined) {
      throw new Error(`unexpected request ${request.method} ${request.path}`)
    }
    if (response instanceof Error) {
      throw response
    }
    return response
  }
}

const LOST = new Error('connection reset after the request was sent')

function ok(data: unknown, headers: Record<string, string> = {}): DaaHttpResponse {
  return {
    status: 200,
    headers,
    bodyBytes: new TextEncoder().encode(JSON.stringify({ data })),
  }
}

function refused(status: number, code: number, requestId = 'req-1'): DaaHttpResponse {
  return {
    status,
    headers: { 'X-Request-Id': requestId },
    bodyBytes: new TextEncoder().encode(JSON.stringify({ code, message: 'refused' })),
  }
}

function pendingEntry(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    requestId: REQUEST_ID,
    authKeyId: NEW_AUTH_KEY_ID,
    deviceName: 'iPhone 15 Pro',
    platform: 'ios',
    createDate: '2026-11-24T12:00:00Z',
    expiresAt: '2026-11-24T12:10:00Z',
    publicKeyThumbprint: THUMBPRINT,
    codeSeal: CODE_SEAL,
    codeNonce: CODE_NONCE,
    codeSecret: CODE_SECRET,
    ...overrides,
  }
}

function deviceList(...pendingRequests: unknown[]): DaaHttpResponse {
  return ok({ devices: [], pendingRequests })
}

const APPROVED = ok({
  authKeyId: NEW_AUTH_KEY_ID,
  requestId: REQUEST_ID,
  status: 'pending_activation',
  readyAt: READY_AT,
})

/** The registered in-memory key, with every signing call recorded. */
async function recordingKey(): Promise<{
  key: OwnerAuthKey
  approvals: DeviceApprovalSigning[]
  plainSigns: () => number
}> {
  const key = await registeredAuthKey()
  const approvals: DeviceApprovalSigning[] = []
  let plain = 0
  return {
    key: {
      publicKeySpkiBase64Url: () => key.publicKeySpkiBase64Url(),
      thumbprint: () => key.thumbprint(),
      resolution: () => key.resolution(),
      acknowledgeRegistration: (r) => key.acknowledgeRegistration(r),
      signRegistrationDeviceAuthorization: (m) => key.signRegistrationDeviceAuthorization(m),
      signExactBytes: async (m) => {
        plain += 1
        return key.signExactBytes(m)
      },
      signDeviceApproval: async (m, approval) => {
        approvals.push(approval)
        return key.signExactBytes(m)
      },
    },
    approvals,
    plainSigns: () => plain,
  }
}

async function failure(promise: Promise<unknown>): Promise<DaaSdkError> {
  try {
    await promise
  } catch (err) {
    if (isDaaError(err)) {
      return err.detail
    }
    throw err
  }
  throw new Error('expected a DaaError')
}

function claimsOf(request: DaaHttpRequest): Record<string, unknown> {
  const compact = request.headers[DEVICE_AUTHORIZATION_HEADER] ?? ''
  const payload = compact.split('.')[1] ?? ''
  return JSON.parse(new TextDecoder().decode(fromBase64Url(payload))) as Record<string, unknown>
}

function userFor(transport: DaaTransport, key: OwnerAuthKey) {
  return createDaaUserClient(transport, 'sandbox', signingFor(key, TEST_AUTH_KEY_ID))
}

describe('approveDevice', () => {
  it('reads the request, signs approve_device over the exact body, and returns the cool-down', async () => {
    const transport = new ScriptedTransport([deviceList(pendingEntry()), APPROVED])
    const { key, approvals, plainSigns } = await recordingKey()

    const status = await userFor(transport, key).approveDevice({
      requestId: REQUEST_ID,
      typedCode: '032 286',
    })

    expect(status).toEqual({
      status: 'pending_activation',
      authKeyId: NEW_AUTH_KEY_ID,
      requestId: REQUEST_ID,
      readyAt: READY_AT,
    })

    const [list, approval] = transport.sent
    expect(list).toMatchObject({
      method: 'GET',
      path: LIST_PATH,
      query: `clientEntityId=${TEST_CLIENT_ENTITY_ID}`,
      bodyBytes: null,
    })
    expect(list?.headers[DEVICE_AUTHORIZATION_HEADER]).toBeUndefined()

    expect(approval?.method).toBe('POST')
    expect(approval?.path).toBe(APPROVAL_PATH)
    expect(approval?.query).toBeNull()
    const bodyBytes = approval?.bodyBytes ?? new Uint8Array()
    const body = JSON.parse(new TextDecoder().decode(bodyBytes)) as Record<string, unknown>
    expect(Object.keys(body).sort()).toEqual(
      [
        'codeNonce',
        'codeSeal',
        'idempotencyKey',
        'publicKeyThumbprint',
        'requestId',
        'targetAuthKeyId',
      ].sort(),
    )
    expect(body).toMatchObject({
      requestId: REQUEST_ID,
      targetAuthKeyId: NEW_AUTH_KEY_ID,
      publicKeyThumbprint: THUMBPRINT,
      codeSeal: CODE_SEAL,
      codeNonce: CODE_NONCE,
    })

    const claims = claimsOf(approval as DaaHttpRequest)
    expect(claims).toMatchObject({
      discriminator: 'approve_device',
      schema_version: 1,
      method: 'POST',
      canonical_path: APPROVAL_PATH,
      idempotency_key: body['idempotencyKey'],
      body_sha256: toBase64Url(sha256(bodyBytes)),
    })

    // The approval seam, not the plain one, with the bytes that were sent.
    expect(plainSigns()).toBe(0)
    expect(approvals).toHaveLength(1)
    expect(approvals[0]?.requestBody).toEqual(bodyBytes)
    expect(approvals[0]?.codeSecret).toEqual(CODE_SECRET_BYTES)
    expect(approvals[0]?.enteredCode).toBe('032 286')
  })

  it.each(['032286', '032-286', ' 032 286 '])('accepts %j', async (typedCode) => {
    const transport = new ScriptedTransport([deviceList(pendingEntry()), APPROVED])
    const { key } = await recordingKey()
    await expect(
      userFor(transport, key).approveDevice({ requestId: REQUEST_ID, typedCode }),
    ).resolves.toMatchObject({ status: 'pending_activation' })
  })

  it.each(['032287', '32286', '0322860', '032.286', ''])(
    'refuses %j before any signature or approval is sent',
    async (typedCode) => {
      const transport = new ScriptedTransport([deviceList(pendingEntry())])
      const { key, approvals, plainSigns } = await recordingKey()

      expect(
        await failure(userFor(transport, key).approveDevice({ requestId: REQUEST_ID, typedCode })),
      ).toEqual({ kind: 'matching_code_mismatch' })
      expect(transport.sent).toHaveLength(1)
      expect(approvals).toHaveLength(0)
      expect(plainSigns()).toBe(0)
    },
  )

  it('skips entries that cannot name a request before its own', async () => {
    const transport = new ScriptedTransport([
      deviceList(null, 'x', [], { requestId: 42 }, {}, pendingEntry()),
      APPROVED,
    ])
    const { key } = await recordingKey()
    await expect(
      userFor(transport, key).approveDevice({ requestId: REQUEST_ID, typedCode: CODE }),
    ).resolves.toMatchObject({ status: 'pending_activation' })
  })

  it('finds the request whatever the case of its id, among other requests', async () => {
    const other = pendingEntry({
      requestId: '11111111-1111-4111-8111-000000000000',
      codeSeal: 'not a seal',
    })
    const transport = new ScriptedTransport([deviceList(other, pendingEntry()), APPROVED])
    const { key } = await recordingKey()
    await expect(
      userFor(transport, key).approveDevice({
        requestId: REQUEST_ID.toUpperCase(),
        typedCode: CODE,
      }),
    ).resolves.toMatchObject({ status: 'pending_activation' })
  })

  it('is not ready until the new device has sent its code secret', async () => {
    const transport = new ScriptedTransport([deviceList(pendingEntry({ codeSecret: null }))])
    const { key, approvals } = await recordingKey()
    expect(
      await failure(
        userFor(transport, key).approveDevice({ requestId: REQUEST_ID, typedCode: CODE }),
      ),
    ).toEqual({ kind: 'device_approval_not_ready' })
    expect(transport.sent).toHaveLength(1)
    expect(approvals).toHaveLength(0)
  })

  it.each([
    ['not in the list', deviceList()],
    ['no pendingRequests', ok({ devices: [] })],
  ])('is invalid when the request is %s', async (_name, list) => {
    const transport = new ScriptedTransport([list])
    const { key, approvals } = await recordingKey()
    expect(
      await failure(
        userFor(transport, key).approveDevice({ requestId: REQUEST_ID, typedCode: CODE }),
      ),
    ).toEqual({ kind: 'device_approval_invalid' })
    expect(approvals).toHaveLength(0)
  })

  it('refuses a secret that does not open the seal', async () => {
    const transport = new ScriptedTransport([
      deviceList(pendingEntry({ codeSecret: toBase64Url(new Uint8Array(32).fill(4)) })),
    ])
    const { key, approvals } = await recordingKey()
    expect(
      await failure(
        userFor(transport, key).approveDevice({ requestId: REQUEST_ID, typedCode: CODE }),
      ),
    ).toMatchObject({ kind: 'contract_violation' })
    expect(approvals).toHaveLength(0)
  })

  it.each([
    ['codeSecret', 'AAAA'],
    ['codeNonce', 'short'],
    ['publicKeyThumbprint', 42],
    ['authKeyId', 'not-a-uuid'],
  ])('refuses its request with a malformed %s', async (field, value) => {
    const transport = new ScriptedTransport([deviceList(pendingEntry({ [field]: value }))])
    const { key, approvals } = await recordingKey()
    expect(
      await failure(
        userFor(transport, key).approveDevice({ requestId: REQUEST_ID, typedCode: CODE }),
      ),
    ).toMatchObject({ kind: 'contract_violation' })
    expect(approvals).toHaveLength(0)
  })

  it.each([
    [420117, 'device_approval_invalid'],
    [420120, 'device_approval_busy'],
  ] as const)('maps a 409 with %d to %s', async (code, kind) => {
    const transport = new ScriptedTransport([deviceList(pendingEntry()), refused(409, code)])
    const { key } = await recordingKey()
    expect(
      await failure(
        userFor(transport, key).approveDevice({ requestId: REQUEST_ID, typedCode: CODE }),
      ),
    ).toEqual({ kind, correlationId: 'req-1' })
  })

  it('leaves another 409 code, and these codes on another status, to the common mapping', async () => {
    const { key } = await recordingKey()
    const keyConflict = new ScriptedTransport([deviceList(pendingEntry()), refused(409, 420121)])
    expect(
      await failure(
        userFor(keyConflict, key).approveDevice({ requestId: REQUEST_ID, typedCode: CODE }),
      ),
    ).toEqual({ kind: 'api', httpStatus: 409, daaStatusCode: 420121, retryable: false })

    const wrongStatus = new ScriptedTransport([deviceList(pendingEntry()), refused(400, 420117)])
    expect(
      await failure(
        userFor(wrongStatus, key).approveDevice({ requestId: REQUEST_ID, typedCode: CODE }),
      ),
    ).toEqual({ kind: 'api', httpStatus: 400, daaStatusCode: 420117, retryable: false })
  })

  it('refuses a result about another key, and keeps the body so a retry gets the saved result', async () => {
    const otherKey = ok({
      authKeyId: '22222222-2222-4222-8222-222222222222',
      status: 'pending_activation',
      readyAt: READY_AT,
    })
    // DAA committed the approval, so the request is no longer in the list:
    // only a resend of the same body can recover the result.
    const transport = new ScriptedTransport([deviceList(pendingEntry()), otherKey, APPROVED])
    const { key } = await recordingKey()
    const user = userFor(transport, key)

    expect(
      await failure(user.approveDevice({ requestId: REQUEST_ID, typedCode: CODE })),
    ).toMatchObject({ kind: 'contract_violation' })
    const status = await user.approveDevice({ requestId: REQUEST_ID, typedCode: CODE })

    expect(status.authKeyId).toBe(NEW_AUTH_KEY_ID)
    expect(transport.sent.map((r) => `${r.method} ${r.path}`)).toEqual([
      `GET ${LIST_PATH}`,
      `POST ${APPROVAL_PATH}`,
      `POST ${APPROVAL_PATH}`,
    ])
    expect(transport.sent[2]?.bodyBytes).toEqual(transport.sent[1]?.bodyBytes)
  })

  it('fails closed, before sending, on a key that cannot sign an approval', async () => {
    const transport = new ScriptedTransport([deviceList(pendingEntry())])
    const key = await registeredAuthKey()
    const withoutApproval: OwnerAuthKey = {
      publicKeySpkiBase64Url: () => key.publicKeySpkiBase64Url(),
      thumbprint: () => key.thumbprint(),
      resolution: () => key.resolution(),
      acknowledgeRegistration: (r) => key.acknowledgeRegistration(r),
      signRegistrationDeviceAuthorization: (m) => key.signRegistrationDeviceAuthorization(m),
      signExactBytes: (m) => key.signExactBytes(m),
    }
    expect(
      await failure(
        userFor(transport, withoutApproval).approveDevice({
          requestId: REQUEST_ID,
          typedCode: CODE,
        }),
      ),
    ).toMatchObject({ kind: 'contract_violation' })
    expect(transport.sent).toHaveLength(1)
  })

  it.each([
    [{ requestId: 'nope', typedCode: CODE }],
    [{ requestId: REQUEST_ID, typedCode: 32286 }],
    [null],
  ])('refuses bad arguments before reading anything: %j', async (args) => {
    const transport = new ScriptedTransport([])
    const { key } = await recordingKey()
    expect(await failure(userFor(transport, key).approveDevice(args as never))).toMatchObject({
      kind: 'contract_violation',
    })
    expect(transport.sent).toHaveLength(0)
  })

  it('is refused once the client is closed', async () => {
    const transport = new ScriptedTransport([])
    const { key } = await recordingKey()
    const user = userFor(transport, key)
    user.close()
    expect(
      await failure(user.approveDevice({ requestId: REQUEST_ID, typedCode: CODE })),
    ).toMatchObject({ kind: 'contract_violation' })
    expect(transport.sent).toHaveLength(0)
  })

  it('keeps nothing when close() runs while the device list is being read', async () => {
    let answerList: (response: DaaHttpResponse) => void = () => {}
    const sent: DaaHttpRequest[] = []
    const transport: DaaTransport = {
      send: (request) => {
        sent.push(request)
        return new Promise((resolve) => {
          answerList = resolve
        })
      },
    }
    const { key, approvals } = await recordingKey()
    const user = userFor(transport, key)

    const first = user.approveDevice({ requestId: REQUEST_ID, typedCode: CODE })
    user.close()
    answerList(deviceList(pendingEntry()))
    expect(await failure(first)).toMatchObject({ kind: 'contract_violation' })

    // A kept body would answer a wrong code with matching_code_mismatch.
    expect(
      await failure(user.approveDevice({ requestId: REQUEST_ID, typedCode: '000000' })),
    ).toMatchObject({ kind: 'contract_violation' })
    expect(sent).toHaveLength(1)
    expect(approvals).toHaveLength(0)
  })
})

describe('approveDevice after DAA may have committed', () => {
  it.each([
    ['a lost response', LOST, { kind: 'transport', retryable: true }],
    ['a 503', refused(503, 0), { kind: 'api', httpStatus: 503, retryable: true }],
    // A gateway 401 on the retry, then fresh credentials: still not an answer
    // about the approval, so the body must survive it.
    ['a gateway 401', refused(401, 0), { kind: 'api', httpStatus: 401, retryable: false }],
  ] as const)(
    'after %s, signs the same body again without rereading the list and returns the saved result',
    async (_name, firstAnswer, firstFailure) => {
      // DAA committed the first approval and dropped the request from the list,
      // so only a resend of the same body can learn what happened.
      const transport = new ScriptedTransport([deviceList(pendingEntry()), firstAnswer, APPROVED])
      const { key, approvals } = await recordingKey()
      const user = userFor(transport, key)

      expect(
        await failure(user.approveDevice({ requestId: REQUEST_ID, typedCode: CODE })),
      ).toMatchObject(firstFailure)
      const status = await user.approveDevice({ requestId: REQUEST_ID, typedCode: '032-286' })

      expect(status.authKeyId).toBe(NEW_AUTH_KEY_ID)
      expect(transport.sent.map((r) => `${r.method} ${r.path}`)).toEqual([
        `GET ${LIST_PATH}`,
        `POST ${APPROVAL_PATH}`,
        `POST ${APPROVAL_PATH}`,
      ])
      const [, first, retry] = transport.sent
      expect(retry?.bodyBytes).toEqual(first?.bodyBytes)
      // A fresh authorization: DAA matches the body and approver, not the jti.
      expect(claimsOf(retry as DaaHttpRequest)['jti']).not.toEqual(
        claimsOf(first as DaaHttpRequest)['jti'],
      )
      expect(approvals.map((a) => a.requestBody)).toEqual([first?.bodyBytes, first?.bodyBytes])
    },
  )

  it('after a busy account, signs the same body again and DAA runs it', async () => {
    // DAA lost a race with another writer and saved nothing for this body, so
    // the resend is a fresh approval of the same body.
    const transport = new ScriptedTransport([
      deviceList(pendingEntry()),
      refused(409, 420120),
      APPROVED,
    ])
    const { key } = await recordingKey()
    const user = userFor(transport, key)

    expect(await failure(user.approveDevice({ requestId: REQUEST_ID, typedCode: CODE }))).toEqual({
      kind: 'device_approval_busy',
      correlationId: 'req-1',
    })
    const status = await user.approveDevice({ requestId: REQUEST_ID, typedCode: CODE })

    expect(status.authKeyId).toBe(NEW_AUTH_KEY_ID)
    expect(transport.sent.map((r) => `${r.method} ${r.path}`)).toEqual([
      `GET ${LIST_PATH}`,
      `POST ${APPROVAL_PATH}`,
      `POST ${APPROVAL_PATH}`,
    ])
    const [, first, retry] = transport.sent
    expect(retry?.bodyBytes).toEqual(first?.bodyBytes)
    expect(claimsOf(retry as DaaHttpRequest)['jti']).not.toEqual(
      claimsOf(first as DaaHttpRequest)['jti'],
    )
  })

  it('still checks the typed code against the kept approval', async () => {
    const transport = new ScriptedTransport([deviceList(pendingEntry()), LOST])
    const { key } = await recordingKey()
    const user = userFor(transport, key)

    await failure(user.approveDevice({ requestId: REQUEST_ID, typedCode: CODE }))
    expect(
      await failure(user.approveDevice({ requestId: REQUEST_ID, typedCode: '032287' })),
    ).toEqual({ kind: 'matching_code_mismatch' })
    expect(transport.sent).toHaveLength(2)
  })

  it('starts over from the device list once DAA has answered', async () => {
    const transport = new ScriptedTransport([
      deviceList(pendingEntry()),
      refused(409, 420117),
      deviceList(),
    ])
    const { key } = await recordingKey()
    const user = userFor(transport, key)

    expect(
      await failure(user.approveDevice({ requestId: REQUEST_ID, typedCode: CODE })),
    ).toMatchObject({ kind: 'device_approval_invalid' })
    expect(await failure(user.approveDevice({ requestId: REQUEST_ID, typedCode: CODE }))).toEqual({
      kind: 'device_approval_invalid',
    })
    expect(transport.sent[2]).toMatchObject({ method: 'GET', path: LIST_PATH })
  })

  it('after a refusal DAA coded, resends the same body until DAA says the request is gone', async () => {
    // A fresh read would rebuild these same bytes (only the idempotencyKey
    // differs, and DAA doesn't use it for an approval), so DAA's verdict on the
    // current state is the same either way. Once the request is decided or
    // expires, DAA answers DEVICE_APPROVAL_INVALID and the body is dropped.
    const transport = new ScriptedTransport([
      deviceList(pendingEntry()),
      refused(409, 420121),
      refused(409, 420117),
      deviceList(),
    ])
    const { key } = await recordingKey()
    const user = userFor(transport, key)

    expect(
      await failure(user.approveDevice({ requestId: REQUEST_ID, typedCode: CODE })),
    ).toMatchObject({ kind: 'api', httpStatus: 409, daaStatusCode: 420121 })
    expect(
      await failure(user.approveDevice({ requestId: REQUEST_ID, typedCode: CODE })),
    ).toMatchObject({ kind: 'device_approval_invalid' })
    expect(await failure(user.approveDevice({ requestId: REQUEST_ID, typedCode: CODE }))).toEqual({
      kind: 'device_approval_invalid',
    })
    expect(transport.sent.map((r) => `${r.method} ${r.path}`)).toEqual([
      `GET ${LIST_PATH}`,
      `POST ${APPROVAL_PATH}`,
      `POST ${APPROVAL_PATH}`,
      `GET ${LIST_PATH}`,
    ])
    expect(transport.sent[2]?.bodyBytes).toEqual(transport.sent[1]?.bodyBytes)
  })

  it('keeps nothing for a typed code the first read refused', async () => {
    const transport = new ScriptedTransport([
      deviceList(pendingEntry()),
      deviceList(pendingEntry()),
      APPROVED,
    ])
    const { key } = await recordingKey()
    const user = userFor(transport, key)

    expect(
      await failure(user.approveDevice({ requestId: REQUEST_ID, typedCode: '000000' })),
    ).toEqual({ kind: 'matching_code_mismatch' })
    await user.approveDevice({ requestId: REQUEST_ID, typedCode: CODE })
    expect(transport.sent[1]).toMatchObject({ method: 'GET', path: LIST_PATH })
  })
})

describe('the approve_device authorization', () => {
  it('needs an approval, and no other operation takes one', async () => {
    const key = await registeredAuthKey()
    const bodyBytes = new TextEncoder().encode('{}')
    const approval = { codeSecret: CODE_SECRET_BYTES, enteredCode: CODE }

    await expect(
      authorizeExactRequest({
        authKey: key,
        authKeyId: TEST_AUTH_KEY_ID,
        operation: 'approve_device',
        bodyBytes,
      }),
    ).rejects.toMatchObject({ detail: { kind: 'contract_violation' } })
    await expect(
      authorizeExactRequest({
        authKey: key,
        authKeyId: TEST_AUTH_KEY_ID,
        operation: 'transfer',
        bodyBytes,
        approval,
      }),
    ).rejects.toMatchObject({ detail: { kind: 'contract_violation' } })
  })
})

describe('NativeSecureKeyStore.signDeviceApproval', () => {
  function bridge(
    signDeviceApproval?: NativeSecureKeyBridge['signDeviceApproval'],
  ): NativeSecureKeyBridge {
    return {
      resolveOrCreate: async () => 'existing',
      publicKeySpkiBase64Url: async () => '',
      acknowledgeRegistration: async () => undefined,
      resolveExisting: async () => TEST_REGISTRATION,
      forgetLocalKey: async () => undefined,
      sign: async () => {
        throw new Error('the plain seam must not sign an approval')
      },
      signRegistrationDeviceAuthorization: async () => {
        throw new Error('not this seam')
      },
      ...(signDeviceApproval === undefined ? {} : { signDeviceApproval }),
    }
  }

  const identity = {
    appId: 'app-123',
    environment: 'sandbox',
    clientEntityId: TEST_CLIENT_ENTITY_ID,
  } as const
  const approval: DeviceApprovalSigning = {
    requestBody: new TextEncoder().encode('{"a":1}'),
    codeSecret: CODE_SECRET_BYTES,
    enteredCode: '032 286',
  }

  it('passes the exact bytes, body, secret and typed code to native', async () => {
    const calls: unknown[][] = []
    const store = new NativeSecureKeyStore(
      bridge(async (...args) => {
        calls.push(args)
        return toBase64Url(new Uint8Array(64).fill(7))
      }),
    )
    const key = await store.resolveOrCreate(identity)
    const message = new TextEncoder().encode('header.payload')

    const signature = await key.signDeviceApproval?.(message, approval)

    expect(signature).toEqual(new Uint8Array(64).fill(7))
    expect(calls).toHaveLength(1)
    const [alias, input, body, secret, code] = calls[0] ?? []
    expect(typeof alias).toBe('string')
    expect(input).toBe(toBase64Url(message))
    expect(body).toBe(toBase64Url(approval.requestBody))
    expect(secret).toBe(CODE_SECRET)
    expect(code).toBe('032 286')
  })

  it('maps native MATCHING_CODE_MISMATCH to matching_code_mismatch', async () => {
    const store = new NativeSecureKeyStore(
      bridge(async () => {
        throw Object.assign(new Error('[MATCHING_CODE_MISMATCH] wrong code'), {
          code: 'MATCHING_CODE_MISMATCH',
        })
      }),
    )
    const key = await store.resolveOrCreate(identity)
    expect(
      await failure(key.signDeviceApproval?.(new Uint8Array(1), approval) ?? Promise.resolve()),
    ).toEqual({ kind: 'matching_code_mismatch' })
  })

  it('maps a dismissed prompt to user_cancelled', async () => {
    const store = new NativeSecureKeyStore(
      bridge(async () => {
        throw Object.assign(new Error('cancelled'), { code: 'USER_CANCELLED' })
      }),
    )
    const key = await store.resolveOrCreate(identity)
    expect(
      await failure(key.signDeviceApproval?.(new Uint8Array(1), approval) ?? Promise.resolve()),
    ).toEqual({ kind: 'user_cancelled' })
  })

  it('fails closed when the native module has no approval seam', async () => {
    const store = new NativeSecureKeyStore(bridge())
    const key = await store.resolveOrCreate(identity)
    expect(
      await failure(key.signDeviceApproval?.(new Uint8Array(1), approval) ?? Promise.resolve()),
    ).toMatchObject({ kind: 'contract_violation' })
  })
})
