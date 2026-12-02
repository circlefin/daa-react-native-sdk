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
  newRegistrationCodeVerifier,
  registrationCodeChallengeS256,
} from '../auth/registrationCodeVerifier'
import {
  defaultRegistrationFlowKeyProvider,
  releaseQuietly,
  type RegistrationFlowKeyProvider,
} from '../auth/RegistrationFlowKey'
import { randomUuidV4 } from '../crypto/random'
import { serializeBody } from '../crypto/serialization'
import { contractViolation } from '../errors'
import { PreparedSocialLogin } from '../models/PreparedSocialLogin'
import { createAppOwnerKeys, type AppOwnerKeys } from '../securekey/ownerAuthKeyResolver'
import type { AppKeyIdentity, OwnerAuthKey, SecureKeyStore } from '../securekey/SecureKey'
import type { DaaTransport } from '../transport/DaaTransport'
import { toSocialLoginRequest } from '../wire/socialLoginRequestPayload'
import { loginStepFailure } from './loginFailure'
import { decodeResourceResponse } from './resourceRequest'

/**
 * `POST /v1/accounts/auth/loginRequests` — the contract's `prepareSocialLogin`
 * operation, on the **public** path — the form a consumer's transport is
 * handed, as for every other client here.
 *
 * There is no `/social/` segment. The contract path is
 * `/v1/accounts/auth/loginRequests` (camelCase), and its sibling
 * Social Session call is `/v1/accounts/auth/sessions`.
 */
const PREPARE_SOCIAL_LOGIN_PATH = '/v1/accounts/auth/loginRequests'

/**
 * Uppercase provider key, matching `PrepareSocialLoginRequest.provider`
 * (`^[A-Z][A-Z0-9_]*$`, `maxLength: 64`). Providers are application-registry
 * keys such as `GOOGLE` or `APPLE`, not raw issuer URLs.
 */
const PROVIDER = /^[A-Z][A-Z0-9_]{0,63}$/

/**
 * Unpadded Base64URL of a 91-byte P-256 SPKI is always 122 characters, and the
 * contract pins `registrationFlowPublicKey` to exactly that length. The charset
 * is the one this SDK's Base64URL codec emits.
 */
const FLOW_PUBLIC_KEY = /^[A-Za-z0-9_-]{122}$/

/** `registrationCodeChallenge` is an unpadded Base64URL SHA-256 digest: 43 characters. */
const CODE_CHALLENGE = /^[A-Za-z0-9_-]{43}$/

/**
 * The social-login entry point: `AuthClient`.
 *
 * Login is split into three calls — Prepare, Social Session, Device
 * Registration Complete. Prepare lives here; Session and Complete live on the
 * values Prepare returns (`PreparedSocialLogin.completeSocialSession`,
 * `PendingDeviceRegistration.complete`).
 *
 * Prepare does not touch an AuthKey. AuthKey selection happens only after
 * the Social Session response, via the injected store (tests) or the native
 * store (production).
 *
 * Not constructible by a consumer: exported from `index.ts` as a type only, and
 * the `#transport` field makes the type nominal.
 */
export class AuthClient {
  readonly #transport: DaaTransport
  readonly #registrationFlowKeys: RegistrationFlowKeyProvider
  readonly #ownerKeys: AppOwnerKeys
  readonly #addDeviceApproval: boolean

  /** @internal Constructed only through `DaaClient`. */
  constructor(args: {
    transport: DaaTransport
    /**
     * Defaults to native `DaaRegistrationFlowKey` via the Expo module. Injectable
     * so tests can substitute; not reachable from `DaaSdkConfiguration`, so a
     * consumer cannot substitute the key that proves its own registration handoff.
     */
    registrationFlowKeys?: RegistrationFlowKeyProvider
    /**
     * AuthKey store used after Social Session. Tests inject `./testing`'s
     * in-memory store; production leaves this unset and the resolver builds
     * `NativeSecureKeyStore` on first selection, because `DaaClient`
     * construction does not require the Expo `DaaSecureKey` module.
     */
    secureKeys?: SecureKeyStore
    /**
     * The consumer's app-level identity (`appId`, `environment`) — NOT the full
     * `OwnerKeyIdentity`: the Owner (`clientEntityId`) is not known until Social
     * Session responds, so it is supplied per call rather than here. Required
     * before AuthKey selection.
     */
    identity?: AppKeyIdentity
    /**
     * The key operations `DaaClient` shares between login, `forUser` and
     * `restore`, so all reach one store and one in-flight `resolveOrCreate` map
     * for this identity. Unset, this client builds its own from
     * `identity`/`secureKeys` — which is what a test constructing `AuthClient`
     * directly wants, since it has no second holder to share with.
     */
    ownerKeys?: AppOwnerKeys
    /** `DaaSdkConfiguration.addDeviceApproval`; off when unset. */
    addDeviceApproval?: boolean
  }) {
    this.#transport = args.transport
    this.#registrationFlowKeys = args.registrationFlowKeys ?? defaultRegistrationFlowKeyProvider()
    this.#ownerKeys =
      args.ownerKeys ?? createAppOwnerKeys(args.identity ?? null, args.secureKeys ?? null)
    this.#addDeviceApproval = args.addDeviceApproval ?? false
    Object.freeze(this)
  }

  /**
   * Start one social-login attempt.
   *
   * The SDK owns the body `idempotencyKey`. Each call mints a new one and
   * serializes the body once for that request; the key is kept on the returned
   * `PreparedSocialLogin` so an ambiguous in-process retry can resend identical
   * bytes. Durable persistence across a restart is not implemented — see
   * `models/PreparedSocialLogin.ts`.
   *
   * @throws DaaError with `detail.kind === 'contract_violation'` for a rejected
   *   provider, unusable local key material, a missing native DaaRegistration
   *   module, a response the SDK cannot read, and (with the correlation id)
   *   `LOGIN_REQUEST_CONSUMED` (`420039`); `login_request_expired` for `410`;
   *   `idempotency_conflict` for a `409` with `IDEMPOTENCY_KEY_REUSED`
   *   (`420034`); and `api` for any other status besides the documented `201`,
   *   including any other `409`.
   *   Whatever the consumer's transport throws is rethrown unchanged.
   */
  async prepareSocialLogin(input: { provider: string }): Promise<PreparedSocialLogin> {
    if (typeof input !== 'object' || input === null || Array.isArray(input)) {
      throw contractViolation('prepareSocialLogin input must be an object')
    }
    if (typeof input.provider !== 'string' || !PROVIDER.test(input.provider)) {
      throw contractViolation(
        'provider must be an uppercase identity-provider key of at most 64 characters',
      )
    }
    const provider = input.provider

    // Ordering: verifier and flow key exist BEFORE Prepare is sent.
    const registrationCodeVerifier = newRegistrationCodeVerifier()
    const registrationCodeChallenge = registrationCodeChallengeS256(registrationCodeVerifier)
    if (!CODE_CHALLENGE.test(registrationCodeChallenge)) {
      throw contractViolation(
        'registration code challenge must be a 43-character unpadded Base64URL SHA-256 digest',
      )
    }
    const registrationFlowKey = await this.#registrationFlowKeys.generate()
    try {
      const registrationFlowPublicKey = await registrationFlowKey.publicKeySpkiBase64Url()
      if (!FLOW_PUBLIC_KEY.test(registrationFlowPublicKey)) {
        throw contractViolation(
          'registration-flow public key must be a 122-character unpadded Base64URL P-256 SPKI',
        )
      }

      const idempotencyKey = newIdempotencyKey()
      // Serialized once. These are the bytes that go on the wire, and the bytes an
      // exact retry has to reproduce; nothing downstream re-serializes them.
      //
      // idempotencyKey + provider are required; challenge and flow key are
      // optional. The service rejects unknown members with `400`, so
      // `registrationCodeChallengeMethod` is not sent. Always send challenge +
      // flow key; hold the verifier for Complete.
      const bodyBytes = serializeBody({
        idempotencyKey,
        provider,
        registrationCodeChallenge,
        registrationFlowPublicKey,
      })
      const response = await this.#transport.send({
        method: 'POST',
        path: PREPARE_SOCIAL_LOGIN_PATH,
        query: null,
        headers: { 'Content-Type': 'application/json' },
        bodyBytes,
      })

      const failure = loginStepFailure(response, idempotencyKey)
      if (failure !== null) {
        throw failure
      }

      const prepared = decodeResourceResponse({
        response,
        expectedStatus: 201,
        decode: toSocialLoginRequest,
      })
      return new PreparedSocialLogin({
        loginRequestId: prepared.loginRequestId,
        oidcNonce: prepared.oidcNonce,
        oidcState: prepared.oidcState,
        expiresAt: prepared.expiresAt,
        registrationCodeVerifier,
        registrationFlowKey,
        idempotencyKey,
        transport: this.#transport,
        resolveAuthKey: (clientEntityId: string) => this.#resolveAuthKey(clientEntityId),
        hasRegisteredAuthKey: (clientEntityId: string) =>
          this.#hasRegisteredAuthKey(clientEntityId),
        addDeviceApproval: this.#addDeviceApproval,
      })
    } catch (error) {
      // Keep the key on a successful PreparedSocialLogin — Complete still needs
      // the private half. A failed attempt has no holder, so drop the native
      // cache entry rather than leaking it for the process lifetime.
      await releaseQuietly(registrationFlowKey)
      throw error
    }
  }

  /**
   * Select or create the installation AuthKey only after Social Session.
   * Prepare never calls this.
   *
   * `clientEntityId` namespaces the key per Owner. The caller —
   * `PreparedSocialLogin.completeSocialSession` — passes the Social Session
   * response's OWN echo of `clientEntityId`, not the value the application
   * supplied to that call, because the response is the server-confirmed one.
   *
   * Private, and it stays private — with an ECMAScript `#` private field, not
   * TypeScript's `private` keyword, which is erased at build time and would
   * leave an ordinary callable method on the prototype. `AuthClient` is
   * reachable from a consumer as `DaaClient.auth`, so a merely
   * compile-time-private method here would hand out an `OwnerAuthKey` — and
   * with it `signExactBytes` — which is the generic signing surface this SDK
   * does not have. `forUser` reaches the same key through the resolver
   * `DaaClient` owns, not through this client.
   */
  async #resolveAuthKey(clientEntityId: string): Promise<OwnerAuthKey> {
    return this.#ownerKeys.resolveOrCreate(clientEntityId)
  }

  /**
   * Whether this device holds an AuthKey Circle registered for
   * `clientEntityId`. Read-only: it never creates a key and never prompts.
   * Answers a boolean, not the key, for the same reason as
   * {@link #resolveAuthKey}.
   */
  async #hasRegisteredAuthKey(clientEntityId: string): Promise<boolean> {
    return (await this.#ownerKeys.resolveExisting(clientEntityId)) !== null
  }
}

function newIdempotencyKey(): string {
  return randomUuidV4()
}
