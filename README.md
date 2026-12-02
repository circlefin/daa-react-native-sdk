# @circle-fin/daa-react-native-sdk

React Native SDK for **Digital Asset Accounts (DAA)** — attested authentication
and self-custody DAA API access.

Login is a three-call ceremony — Prepare, Social Session, Device Registration
Complete. Tests can finish the ceremony with `./testing`.

## Features

- `DaaClient` + `DaaSdkConfiguration`, including the closed `keyPolicy`
  (`DEVICE_KEY_POLICY`: hardware-backed, per-signature user verification).
- Injected `DaaTransport` boundary (`DaaHttpRequest` / `DaaHttpResponse`) — the
  SDK never embeds a service credential.
- Deterministic **exact-byte** body serialization (serialize once, sign/send the
  same immutable bytes).
- **Registered-device authorization**: compact ES256 JWS in
  `X-Device-Authorization` (`authorizeExactRequest` / `postSignedResource`).
  Not on the public `.` entry. Tests use the `./testing` in-memory store;
  production `signExactBytes` reaches Expo `signDeviceAuthorization`. Account,
  transfer, and withdrawal `create`, and contract execution `prepare`, are
  wired through it.
- The DAA **Owner-key** interfaces (P-256 / ES256) on the public entry. No
  generic signing API. The concrete WebCrypto-backed in-memory **test double**
  is exported only from the `./testing` subpath and fails closed in a React
  Native release bundle.
- `DaaSdkError` model.
- Typed reads for accounts, account limits/usage, deposit addresses, deposits,
  transfers, withdrawals, self-custody contract executions, and wire/ACH fiat
  accounts (plus their receiving instructions) behind `DaaUserClient`, plus unsigned deposit-address
  create-or-resolve and the Owner-authorized `accounts.create` /
  `transfers.create` / `withdrawals.create`, and self-custody contract
  execution (`contractExecutions`, below).
  Every signed create takes its request shape from the Owner-authorization
  registry, rejects a property it does not name before anything is signed, and
  fails closed until the AuthKey carries Circle's registration acknowledgement.
  Account, deposit-address, deposit, transfer, and withdrawal listings return
  trusted pages: navigation accepts only same-origin links for the originating
  collection and preserves the API's opaque query exactly.
  `accountLimits.get(accountId, query?)` reads
  `GET /v1/accounts/{accountId}/limits/usage`; the public API reference
  ([list-account-limits-usage](https://developers.circle.com/api-reference/digital-asset-accounts/all/list-account-limits-usage))
  is its contract. `usd_cents` and `count` values are returned
  unconverted:

  ```ts
  const usage = await daaUserClient.accountLimits.get('1000662322', {
    operation: 'withdrawal',
    window: 'P30D',
  })
  for (const item of usage.items) {
    console.log(item.operation.kind, item.effectiveThreshold, item.usagePercent)
  }
  ```

  Response models are exported as **types only**: every instance a caller holds
  came from a response the SDK decoded. Reached through `DaaClient.forUser(context)`,
  which opens only for an `ACTIVE` `DaaUserContext` from Device Registration
  Complete.

- `contractExecutions` — Owner-authorized contract calls from a self-custody
  account, in ABI mode (`abiFunctionSignature` + `abiParameters`, one value
  per signature argument) or raw mode (`callData`), with an optional native
  `amount`. There are no fee or gas options: DAA manages execution fees. A
  create is two steps so that a retry is exact: `prepare` serializes the body
  once and signs one authorization; `submit` sends that pair unchanged, and is
  what to call again after a transport failure, a `429` or `5xx`, or a
  restart (`toPersisted` / `restore`). DAA answers
  an exact replay with the stored execution, even after the authorization has
  expired. Never prepare the same intent again under a new idempotency key
  after a failed submit: DAA may already have accepted the first. The one
  exception is `clock_skew`, which means DAA refused the authorization because
  the device clock was off when `prepare` signed it: correct the device time,
  then prepare a new execution, as for an expired authorization. Poll `get`
  for the outcome. Signing on a device needs `DaaSdk` 0.8.0 and
  `daa-android-sdk` 0.7.0 or later (this package pins `DaaSdk` 0.9.0 and
  `daa-android-sdk` 0.8.0); older native SDKs refuse the `contract_execution`
  operation.

  ```ts
  // App-provided: newUuidV4() (React Native has no crypto.randomUUID),
  // a durable `store`, `sleep(ms)`, and the `token` / `spender` addresses.
  const prepared = await daaUserClient.contractExecutions.prepare({
    idempotencyKey: newUuidV4(),
    accountId,
    blockchain: 'ETH',
    contractAddress: token,
    abiFunctionSignature: 'approve(address,uint256)',
    abiParameters: [spender, '1000000'],
  })
  await store.save(prepared.toPersisted()) // survives a restart mid-request

  let execution
  for (;;) {
    try {
      execution = await daaUserClient.contractExecutions.submit(prepared)
      break
    } catch (err) {
      const retryable = isDaaError(err) && 'retryable' in err.detail && err.detail.retryable
      // Resubmitting this same prepared value is always safe: it sends identical
      // bytes, so DAA returns the stored execution or refuses it again. That
      // includes a contract_violation for a response the SDK could not read,
      // which DAA may still have accepted. Never prepare the intent again.
      if (!retryable) throw err
      await sleep(2000) // resubmit the same prepared value, never a new key
    }
  }
  while (execution.status.kind === 'pending') {
    await sleep(2000)
    execution = await daaUserClient.contractExecutions.get(execution.id)
  }
  await store.delete(prepared.idempotencyKey) // terminal: the record is done

  if (execution.status.kind === 'failed') {
    // authorization_failed / execution_denied: refused before signing, no hash.
    // blockchain_error: included and reverted; transactionHash and networkFee
    // are still reported.
    console.log(execution.errorCode?.kind, execution.transactionHash, execution.networkFee)
  }
  ```

  Account activity reports these as `type.kind === 'contract_execution'` rows
  with a `contractExecution` summary (`id`, `blockchain`, `contractAddress`,
  `functionSelector`); the full call is read with `get`.

- `DaaUserClient.refreshContext()` and `.close()` — the lifecycle methods.
  `refreshContext` is a signed `get_device_context` read
  (`GET /v1/accounts/auth/context`), not an unsigned one: it carries a fresh
  `X-Device-Authorization` over the empty body byte array and decodes the same
  `DeviceContext` that Device Registration Complete produces. This SDK holds
  no retained context object and no cancellable in-flight work, so `close()`
  refuses all further work through this instance: `refreshContext`,
  every signed `create` on `accounts` / `transfers` / `withdrawals`,
  `contractExecutions.prepare` and `submit`, every
  unsigned read, the unsigned `depositAddresses.create`, and `next()` /
  `previous()` on a previously returned `Page` fail closed with
  `contract_violation` afterward. A request already sent completes. The
  registered AuthKey itself is untouched.
- `DaaClient.restore({ clientEntityId })` and `DaaClient.forgetLocalKey({ clientEntityId })`
  — session restore after an app restart, and the explicit local key delete.
  See [Restoring a session](#restoring-a-session-after-an-app-restart).
- `DaaClient.getDeviceStatus({ authKeyId })` and `DaaClient.watchDeviceStatus({ authKeyId, onStatus, signal })`
  — the add-a-device status of a new AuthKey waiting for approval. See
  [Following an add-a-device request](#following-an-add-a-device-request).
- `AuthClient.prepareSocialLogin` — the Prepare call. Mints a registration code
  verifier and an ephemeral P-256 registration-flow key, then
  `POST /v1/accounts/auth/loginRequests` with the S256 challenge and the flow
  public key. It touches **no AuthKey**: AuthKey selection comes after the
  Social Session response, so nothing at Prepare reads the secure-key store.
  Returns a `PreparedSocialLogin` (`loginRequestId`, `oidcNonce`, `oidcState`,
  `expiresAt`). `oidcNonce` and `oidcState` are not authenticated by the SDK:
  bind the provider redirect with your app's own OAuth `state`, and carry
  `oidcState` inside or next to it. `completeSocialSession` posts
  `POST /v1/accounts/auth/sessions` and selects the AuthKey only after that
  response. It takes the provider `idToken` **and** the `clientEntityId` of an
  end user the application's own backend has already onboarded: the service
  requires that field and Circle never creates the entity, so an application
  onboards first and passes the id here.
  `PendingDeviceRegistration.complete` sends Device Registration
  Complete (`POST /v1/accounts/auth/keys`, `type: "deviceKey"`) with
  `X-Registration-Flow-Authorization` and
  `X-Device-Authorization` over the exact body bytes, with `codeSeal` when
  `addDeviceApproval` is on (see [Adding a device](#adding-a-device)).

### Adding a device

Adding a device is off by default: set `addDeviceApproval: true` in the
`DaaClient` configuration to turn it on. The switch is temporary and becomes
the default once every DAA environment runs enclave 0.1.93 and returns the
request's `codeSeal`.

**Keep it off in production for now.** If the app restarts after it sent the
code secret, signing in again returns that request, sealed with a secret the
app no longer has (see below). This SDK reports that code as unavailable, but
only when DAA's `pending_approval` answer carries the request's `codeSeal`;
without it, the app would show a code that can't match. Turn it on in this
order for each environment:

1. DAA runs enclave 0.1.93 or later and returns `codeSeal` with
   `pending_approval`. Older enclaves refuse the `codeSeal` the switch adds to
   every registration, first devices included.
2. Turn on `addDeviceApproval`. Until DAA turns on device approval, the seal is
   ignored and every device still comes back `ACTIVE`.
3. DAA turns on device approval. From then on, DAA refuses a new device on an
   existing account whose registration has no `codeSeal`, so an app with the
   switch off can't add a second device there (the error arrives as `api`).

With it on, the SDK asks before it creates a key on a new device. When DAA
says a new device would wait for approval (the Session's `deviceApproval`) and
this device has no key Circle registered for the end user,
`completeSocialSession` creates no key and returns `confirmationRequired: true`.
Ask the user whether to add this device, and call `complete()` with
`confirmAddDevice: true` only if they confirm. If they don't, call
`prepared.abandon()` (the `PreparedSocialLogin` this sign-in started from):
nothing was created or sent, but dropping `pending` alone keeps this sign-in's
native flow key until the app exits.

A key that is waiting for approval isn't registered on the device yet, and
the SDK can't tell it from no key without creating one, so it reports
`confirmationRequired` for it too. Save the waiting request's `authKeyId` when
`complete()` returns `PENDING_APPROVAL` (you need it to follow the request
anyway), and check it before asking:

```ts
const pending = await prepared.completeSocialSession({ idToken, clientEntityId })
if (pending.confirmationRequired && !(await isWaitingForApproval(appUserId))) {
  if (pending.deviceApproval?.hasActiveDevice === false) {
    // None of the user's devices can approve this one now (for example, they
    // are all in their cool-down), so DAA would refuse a new key with
    // device_approval_unavailable. Tell the user; don't offer to add it.
    await prepared.abandon()
    return showNoDeviceCanApprove()
  }
  if (!(await askAddThisDevice())) {
    await prepared.abandon()
    return
  }
}
// A waiting request resumes without asking: DAA returns it, with the same code.
const result = await pending.complete({ confirmAddDevice: true })

async function isWaitingForApproval(appUserId: string): Promise<boolean> {
  // Saved as `daa.pendingRequest.<appUserId>` when complete() returned
  // PENDING_APPROVAL.
  const saved = await appStorage.get(`daa.pendingRequest.${appUserId}`)
  if (saved === undefined) return false
  const status = await client.getDeviceStatus({ authKeyId: saved.authKeyId })
  return status.status === 'pending_approval'
}
```

`confirmAddDevice` is ignored when `confirmationRequired` is `false`, so the
same `complete()` call works for every device. Without it when
`confirmationRequired` is `true`, `complete()` throws `contract_violation` and
nothing is created or sent.

What a sign-in does with the key already on the device:

| Key on this device                                           | Ask the user                               | `complete()`                                                                                               |
| ------------------------------------------------------------ | ------------------------------------------ | ---------------------------------------------------------------------------------------------------------- |
| None                                                         | Yes                                        | Creates key B. `PENDING_APPROVAL`, or `ACTIVE` where DAA doesn't add keys as waiting yet                   |
| None, and `hasActiveDevice` is `false`                       | No: tell them no device can approve it now | Usually `device_approval_unavailable` (`api` 409 `420080` for an account with a passkey)                   |
| Active                                                       | No (`confirmationRequired` is `false`)     | `ACTIVE`                                                                                                   |
| Approved, in its cool-down                                   | No (`confirmationRequired` is `false`)     | `PENDING_ACTIVATION` (see [Signing in again during the cool-down](#signing-in-again-during-the-cool-down)) |
| Waiting for approval (`getDeviceStatus`: `pending_approval`) | No: resume                                 | The same request, `PENDING_APPROVAL` with the same code                                                    |
| Request expired or cancelled                                 | Yes                                        | A new request for the same key, `PENDING_APPROVAL`                                                         |
| Declined with Not me (`denied`)                              | Ask whether to start over                  | `device_denied` until the app calls `forgetLocalKey` (see below)                                           |

`deviceApproval` is a hint read when the Session was answered, not the
outcome: `complete()` returns whatever DAA decides.

If creating the key fails after the user confirmed (for example
`device_lock_not_set` when the phone has no passcode), `complete()` throws that
error and this registration is used up: sign in again once the user fixed it.

When `complete()` returns `status: 'PENDING_APPROVAL'`:

1. Call `await pendingApproval.sendCodeSecret()`. DAA then sends the
   `account.device.pending` webhook, so your backend can prompt the other
   device. On a retryable error (`transport`, or `api` with `429`/`5xx`) call it
   again: DAA accepts the same secret again and re-sends the webhook. A
   `contract_violation` means this `pendingApproval` is no longer the key's
   latest request and nothing was sent: use the `pendingApproval` of the later
   sign-in, or, if that sign-in failed or got no answer, sign in again.
   `matching_code_unavailable` means this device can't show the code for this
   request and nothing was sent (see below).
2. Show `pendingApproval.getMatchingCode()` on this device (as `482 913`) and
   tell the user to approve on their other device, where they type the code.
   This device's key can't sign until then, and the request expires at
   `pendingApproval.expiresAt`.
3. Follow the request with `client.watchDeviceStatus` until it ends (see
   [Following an add-a-device request](#following-an-add-a-device-request)).

If registration fails with `device_denied`, the user declined this device with
Not me, and this key can't ask again. As with a `denied` status, ask the user
whether to start over; only if they confirm, call `forgetLocalKey` and sign in
again with a new key. The SDK never deletes the key itself.

The code secret is kept with the device key (Keychain on iOS, Keystore on
Android) until it is sent. If the user signs in again before `expiresAt`, in
the same app session or after a restart, DAA returns the same request and
`getMatchingCode()` returns the same code. `sendCodeSecret()` deletes the
secret from that storage before it sends it, so it is never sealed into
another request, and keeps it in memory only. So after a restart that follows
the send, DAA still returns the same request, sealed with the sent secret, and
no code this device shows could match: `getMatchingCode()` and
`sendCodeSecret()` throw `matching_code_unavailable` and nothing is sent. Tell
the user to wait until `pendingApproval.expiresAt` and sign in again, which
opens a new request this device can show the code for.

Registration can also fail with `device_registration_limit` (too many
add-a-device requests recently; `retryAfterSeconds` when DAA sends it),
`device_denied` (the user declined this device with Not me),
`device_approval_conflict` (another new device was waiting, so both must sign
in again) or `device_approval_unavailable` (no active device can approve this
one). A `complete()` that takes longer than two minutes, prompt and transport
included, fails with `transport` (`retryable: false`), so a transport that
never answers can't hold the next sign-in with the same key.

### Signing in again during the cool-down

After the user approves a device, the account has a cool-down before that
device may sign. If the user signs in on it again before then, `complete()`
returns `status: 'PENDING_ACTIVATION'` with the key's `authKeyId` and
`readyAt`, and no context: nothing can sign before `readyAt`. The SDK stores
the key's identifiers, so once the cool-down ends one `restore` gets the
context without another login.

There is no context to read `clientEntityId` from, so store
`pending.clientEntityId` (the `PendingDeviceRegistration` you called
`complete()` on) as you would `context.clientEntityId`, and store `authKeyId`
and `readyAt` too:

```ts
if (result.status === 'PENDING_ACTIVATION') {
  await appStorage.set(`daa.clientEntityId.${appUserId}`, pending.clientEntityId)
  await appStorage.set(`daa.coolDown.${appUserId}`, {
    authKeyId: result.authKeyId,
    readyAt: result.readyAt,
  })
  // Show "This device is ready at <readyAt>".
  const status = await client.watchDeviceStatus({ authKeyId: result.authKeyId, signal })
  if (status.status === 'active') {
    const restored = await client.restore({ clientEntityId: pending.clientEntityId })
  }
  // Any other status: the key won't become active. Don't call restore.
}
```

After an app restart before `readyAt`, don't call `restore` yet: it shows the
authentication prompt and fails with `device_pending`. Wait until `readyAt`,
or until `client.getDeviceStatus({ authKeyId })` is `active`, then call it.

### Approving a new device

On the user's existing device, when your backend pushes the
`account.device.pending` webhook's `requestId`, show a screen where the user
types the code the new device shows, then:

```ts
const status = await user.approveDevice({ requestId, typedCode })
// status.status === 'pending_activation' until status.readyAt
```

The SDK reads the request from the device list
(`GET /v1/accounts/auth/devices`), checks the typed code (spaces and dashes are
ignored), and only then asks for Face ID or the fingerprint, whose prompt shows
the code. It fails with `matching_code_mismatch` when the code is wrong (nothing
was signed; let the user type it again), `device_approval_not_ready` when the
new device hasn't sent its code secret yet (try again in a few seconds),
`device_approval_invalid` when the request is no longer waiting (expired,
decided on another device, or cancelled), `device_approval_busy` when the
account changed meanwhile (call it again; the user sees the prompt again), and
`user_cancelled` when the user dismisses the prompt (the request keeps
waiting).

After a `transport` failure, a retryable `api` error, a `401` (once your
credentials are refreshed) or a `contract_violation`, call `approveDevice`
again on the same `DaaUserClient` with the same `requestId`. It signs the same
approval body again, so the user sees the prompt again, and DAA returns its
saved result if the first call went through. Another `4xx` is DAA refusing the
approval, and calling again gets the same answer. Calling it with a new client
after a restart reads the device list, where an approved request is gone, so it
fails with `device_approval_invalid`;
check the device list for the new device instead. After
`device_approval_busy`, calling again also re-signs the same body: DAA saved
nothing for it, so it runs the approval again. Wait for one call to finish
before calling again for the same request; two calls at once each show the
prompt.

### When saving the registration fails

After DAA answers `ACTIVE` (or `PENDING_ACTIVATION`), `complete()` saves the
`authKeyId` and `ownerBindingId` it returned next to the key on the device. If
that save fails (for example a Keychain or Keystore write error), or doesn't
finish within the two-minute deadline, `complete()` throws
`registration_not_saved` (`transport` for the deadline). The device is
registered with Circle, but until the save succeeds, session restore can't find
the key and a new login with it is refused. Call `complete()` on the same
`PendingDeviceRegistration` again: it sends nothing, retries only the save, and
on success returns the same result. Don't start a new login and don't delete
the key for this error. If the user signed in again with the same key and that
newer registration answered first, the retry throws `contract_violation` and
saves nothing: use the newer result.
If the save that missed the deadline finished on its own before the retry, the
retry throws `contract_violation` ("already been consumed"): the identifiers
are saved, so don't delete the key; `DaaClient.restore` finds it.

If the save fails because the key is gone (`key_invalidated`, or
`device_not_initialized` when it is no longer on the device), `complete()`
throws that kind instead and keeps nothing to retry: handle it as that kind
says. If the app deleted the key (`forgetLocalKey`) and signed in again with a
new one, the retry throws `contract_violation` and saves nothing. Any other
failure of the save, including one the user can fix such as a missing screen
lock, comes as `registration_not_saved` with the native kind on `cause`.

Prepare mints the verifier and flow key through the Expo `DaaRegistration`
module (`DaaSecureRandom` / `DaaRegistrationFlowKey` in the native SDKs), not
through `DaaSecureKey` and not through host WebCrypto. A React Native host
missing that module fails closed with `contract_violation` when minting.
Node tests inject a fake in `jest.setup.js`.

The Expo `DaaSecureKey` module (`ios/`, `android/`, `expo-module.config.json`)
delegates Owner AuthKey operations to the native SDKs, and
`resolveNativeBridge()` loads it via `requireOptionalNativeModule` — failing
closed in Node and Jest where no native module exists.
`X-Device-Authorization` is minted in TypeScript (`authorizeExactRequest`);
production `signExactBytes` reaches Expo `signDeviceAuthorization`.

### Following an add-a-device request

When DAA adds a new device's AuthKey as waiting for approval on an existing
device, follow the request with its `authKeyId`:

```ts
const outcome = await client.watchDeviceStatus({ authKeyId, onStatus, signal })
```

`watchDeviceStatus` reads `GET /v1/accounts/auth/devices/{authKeyId}` every
5 s and resolves with `active`, `denied`, `expired` or `cancelled` (DAA reports
`expired` itself once the request's `expiresAt` passes). `pending_activation`
means approved but in the account's cool-down until `readyAt`; the watch keeps
going until `active`. A status this SDK version doesn't know resolves as
`unrecognized`: don't act on the key. Run one watch per `authKeyId`: pass a
`signal` and abort it when the user leaves the screen, so a screen that is
opened again doesn't leave the old watch reading too. Save `authKeyId` so that after a restart one
`client.getDeviceStatus({ authKeyId })` tells you where the request stands.

If the status is `denied`, the user declined this device with Not me, and
this key can't ask again. Ask the user whether to start over; only if they
confirm, call `forgetLocalKey` and sign in again with a new key. The SDK never
deletes the key itself, and no other status is a reason to.

## Restoring a session after an app restart

`DaaUserContext` lives in memory only. After a restart, restore it from the
AuthKey this device already registered — one biometric or device-credential
prompt, no new social login:

```ts
// Stored by the app, keyed by its own user id, when that user last completed
// login: `result.context.clientEntityId`.
const clientEntityId = await appStorage.get(`daa.clientEntityId.${appUserId}`)

const restored = await daa.restore({ clientEntityId })
if (restored.status === 'ACTIVE') {
  const user = daa.forUser(restored.context)
  // ...
} else {
  // 'no_local_key': no registered key on this device for that user. Offer
  // sign-in (auth.prepareSocialLogin) when the user chooses it.
}
```

`restore` reads the stored registration without creating a key, signs one
`GET /v1/accounts/auth/context` with it, and returns an `ACTIVE` context only if
Circle confirms the same AuthKey. Run it while the app is in the foreground: iOS
cannot show the authentication prompt during a background launch.

Rules for the app:

1. **Never fall back automatically.** A thrown error from `restore` is an error,
   not "no key". Do not start a social login in response to it, and never
   delete the key automatically. Only the `no_local_key` result means there is
   nothing to restore.
2. **Handle credential rejection on every signed write**, not only on restore.
   A rejected device authorization (`contract_violation`) can come from
   `restore`, `refreshContext`, or any signed
   `create`. Surface it to the user; do not delete the key or re-enroll
   automatically.
3. **For a `contract_violation` from `restore`, keep the key and offer
   sign-in.** It covers a revoked or unknown AuthKey (the service
   answers `403` with DAA status `420036`), identifiers that no longer match,
   and a response the SDK cannot read. Signing in again re-registers the same
   key and records fresh identifiers, so the next restore works. A key the
   service has revoked cannot re-register; once the user confirms, remove it
   with `forgetLocalKey` (below) so the next sign-in registers a new key. Log
   `err.detail.correlationId` when present for support. One exception on iOS:
   a prompt that the system or the app interrupted (for example the app left
   the foreground during the prompt) also arrives as `contract_violation`
   today, while Android reports it as `user_cancelled`. If the app left the
   foreground while `restore` was running, call `restore` again once it is
   back in the foreground before offering sign-in.
4. **`clock_skew` is not a sign-in case.** DAA refused the authorization
   because the device clock is off, and a new login would fail the same way.
   Keep the key, ask the user to correct the device time, then call `restore`
   again.
5. **`user_cancelled` is not a sign-in case either.** The user dismissed the
   authentication prompt; nothing was sent and the key is untouched. Do not
   start a social login: let the user call `restore` again when they choose.
6. **`device_pending` is not a sign-in case.** The key was approved and is in
   the account's cool-down (see
   [Signing in again during the cool-down](#signing-in-again-during-the-cool-down)).
   Keep the key, don't start a social login, and call `restore` again once
   the device status is `active`.
7. **Store `clientEntityId` exactly as `DaaUserContext.clientEntityId` returns
   it** (a lowercase UUID), keyed by your own user id, and clear it when that
   user signs out or the app switches users, so a restore can only ever target
   the user who is actually signed in to your app. The key slot is derived
   from those exact characters, so `restore` accepts only the lowercase form:
   an uppercase copy fails with `contract_violation` rather than reporting
   `no_local_key`. Login is unaffected: it names the key from the service's
   lowercase echo, not from your input.

`forgetLocalKey({ clientEntityId })` deletes this device's key for that user. Use
it only on an explicit user action, such as "remove this device", confirming
the removal of a key Circle has revoked, or confirming a fresh start after this
new device was declined (a `denied` status, see
[Following an add-a-device request](#following-an-add-a-device-request), or a
`device_denied` registration error). It is local only and does not revoke
the key with Circle, and the next sign-in registers a new key.

## Installing

```
yarn add @circle-fin/daa-react-native-sdk
```

### The native SDKs are separate artifacts

This package bridges to two native SDKs published as coordinates rather than
vendoring them. The
tarball ships `DaaReactNativeSdk.podspec` and `android/build.gradle`, which only
_declare_ the native dependencies — installing from npm does not fetch them. The
host app's own CocoaPods and Gradle resolve them at build time.

**iOS.** `daa-ios-sdk` is a CocoaPods spec source, not published to the public
trunk. Add it alongside the CDN in your `Podfile`, then `pod install`:

```ruby
source 'https://github.com/circlefin/daa-ios-sdk.git'
source 'https://cdn.cocoapods.org/'
```

**Android.** `com.circle.daa:daa-android-sdk` is published to GitHub Packages,
which needs a GitHub token even for public packages. Add a `maven {}` block to
your app's root `build.gradle`, sourced from the environment so nothing is
committed:

```gradle
allprojects {
    repositories {
        // ...your existing repositories
        maven {
            url System.getenv('DAA_ANDROID_MAVEN_URL')
            credentials {
                username System.getenv('DAA_ANDROID_MAVEN_USERNAME')
                password System.getenv('DAA_ANDROID_MAVEN_PASSWORD')
            }
        }
    }
}
```

| Variable                     | Value                                                    |
| ---------------------------- | -------------------------------------------------------- |
| `DAA_ANDROID_MAVEN_URL`      | `https://maven.pkg.github.com/circlefin/daa-android-sdk` |
| `DAA_ANDROID_MAVEN_USERNAME` | your GitHub username                                     |
| `DAA_ANDROID_MAVEN_PASSWORD` | a GitHub PAT with `read:packages` scope                  |

### Upgrading to `DaaSdk` 0.9.0 and `daa-android-sdk` 0.8.0

- **Device registration needs these native versions.** Device Registration
  Complete now goes to `POST /v1/accounts/auth/keys`, and both of its proofs
  name `register_device_key` version 3. Earlier native releases refuse to sign
  them, so `complete()` fails on the device before it sends a request. This
  package pins these versions. If your app overrides the native pins, do not
  resolve anything older.
- **The add-a-device code secret survives an app restart.** `complete()` keeps
  it with the device key through native `codeSecret()` / `deleteCodeSecret()`,
  new in these releases, so a sign-in after a restart shows the same code for
  a request still waiting, until the secret is sent. A custom `SecureKeyStore`
  whose `OwnerAuthKey` lacks both optional methods keeps the secret in memory
  as before; one with only one of them fails `complete()` with
  `contract_violation`.

### Upgrading for adding a device

- **Off until you set `addDeviceApproval: true`.** Nothing below changes
  until you do. Turn it on after DAA runs enclave 0.1.93 or later (older
  enclaves refuse `codeSeal`, first devices included) and before DAA turns on
  device approval (which refuses a second device without `codeSeal`); see
  [Adding a device](#adding-a-device).
- **`complete()` has a new result, `PENDING_APPROVAL`.** A new device on an
  account that already has an active one now gets
  `{ status: 'PENDING_APPROVAL', pendingApproval }`, which has no `context`.
  Check `result.status` before reading `result.context`, and show the matching
  code (see [Adding a device](#adding-a-device)). The key can't sign until the
  user approves it on their other device.
- **Ask before adding the device.** When DAA says a new device would wait
  for approval and this device has no registered key,
  `completeSocialSession` creates no key and returns
  `confirmationRequired: true`; `complete()` then needs
  `confirmAddDevice: true`, passed after the user confirms, and throws
  `contract_violation` without it (see [Adding a device](#adding-a-device)).
- **Four new error kinds from `complete()`.** `device_registration_limit`,
  `device_denied`, `device_approval_conflict` and
  `device_approval_unavailable` used to arrive as `api` errors.
- **`registration_not_saved` from `complete()`.** DAA registered the device
  but saving its identifiers on the device failed; call `complete()` again
  (see [When saving the registration fails](#when-saving-the-registration-fails)).
  A native failure of that save used to arrive as its own kind; now only
  `key_invalidated` and `device_not_initialized` still do, and every other one
  is `registration_not_saved` with the original on `cause`.
- **`matching_code_unavailable` from `getMatchingCode()` and
  `sendCodeSecret()`.** The request was sealed with a code secret this device
  no longer has, such as after an app restart that followed the send (see
  [Adding a device](#adding-a-device)).

### Upgrading for session restore

- **Session restore needs `DaaSdk` 0.7.0+ and `daa-android-sdk` 0.6.0+.**
  `DaaClient.restore()` calls the native `resolveExisting()` and the
  identifier-recording `acknowledgeRegistration`, which earlier native
  releases do not have. This package pins versions that have them.
- **The first restore after upgrading returns `no_local_key`.** A key
  registered by an earlier version has no recorded `authKeyId` or
  `ownerBindingId`. The user signs in once more with the same key; restore
  works from then on.

### Upgrading: AuthKey registration record

- **iOS cannot roll back below `DaaSdk` 0.7.0, and Android cannot roll back
  below `daa-android-sdk` 0.6.0.** Device Registration Complete now records
  the AuthKey's `authKeyId` and `ownerBindingId` beside the key, and earlier
  native releases can no longer read a key recorded that way: they fail
  closed on every acknowledged key. On iOS, an app and its extensions that
  share a Keychain access group must upgrade together.

### Upgrading to `DaaSdk` 0.5.1 and `daa-android-sdk` 0.5.0

- **The biometric prompt text belongs to the native SDKs.** Face ID, Touch ID
  and the Android BiometricPrompt show text that the native SDK sets from the
  operation being signed, for example `Authorizing: transfer`. The text is
  English only. Your app cannot set or change it.
- **iOS apps that share Keychain items may lose their AuthKey.** The AuthKey now
  lives in your app's own application-identifier Keychain group
  (`<App ID prefix>.<bundle identifier>`). Before, it lived in the first group
  of your `keychain-access-groups` entitlement. If you use Keychain Sharing and
  a shared group is first in that list, the SDK does not find the AuthKey that
  an earlier version created. `resolveOrCreate` returns `"created"`, and the
  device must register again. Apps without Keychain Sharing, and apps that list
  their own group first, are not affected.
- **iOS fails closed when the AuthKey Keychain group cannot be resolved.** If
  the SDK cannot resolve your app's own group, for example in a background
  launch before the first unlock after boot, the call throws instead of running
  an unscoped Keychain query. Nothing is cached, so a later call tries again.
- **Android needs an Auth Tab browser for a custom-scheme enrollment
  redirect.** A custom-scheme `redirectUri` for `enroll` now runs only in an
  Auth Tab. On a device with no allowed browser that offers one, `enroll`
  rejects with a `ScaError` whose `code` is `Unsupported` and whose `reason` is
  `InsecureRedirect`, and nothing opens. An `https` App Link is not affected,
  and `approve` already refuses a custom scheme.

## Layout

```
src/
  index.ts               Public surface — `.` (types + client + serialization)
  testing.ts             `./testing` subpath — in-memory secure-key test double
  DaaClient.ts           Root client + configuration
  api/                   AuthClient, DaaUserClient + typed resource clients
  auth/                  Login-attempt material (registration-flow key, verifier)
  models/                Typed account, page, address, deposit, transfer, withdrawal, contract-execution, fiat-account (wire/ACH), money, and prepared-login models
  wire/                  Response decoding: `data` envelope, payload mapping
  transport/             Injected transport boundary
  crypto/                Exact-byte serialization, Base64URL, SHA-256, JWK thumbprint, native-backed CSPRNG
  securekey/             DAA Owner-key interfaces + in-memory & native-bridge stores
  errors.ts              DaaSdkError model + DaaError
DaaReactNativeSdk.podspec  Declares the DaaSdk CocoaPods dependency
android/build.gradle       Declares the com.circle.daa:daa-android-sdk dependency
ios/                       Expo DaaSecureKey + DaaRegistration Swift modules
android/src/               Expo DaaSecureKey + DaaRegistration Kotlin modules
expo-module.config.json    Expo autolinking
```

## Develop

```bash
yarn install
yarn test         # unit tests (jest + ts-jest)
yarn check:type   # tsc --noEmit
```

## References

- Reporting a security vulnerability: [`SECURITY.md`](./SECURITY.md)
- Contributing: [`CONTRIBUTING.md`](./CONTRIBUTING.md)

## License

[Apache License 2.0](LICENSE)
