// Copyright (c) 2026, Circle Internet Group, Inc. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import DaaSdk
import ExpoModulesCore

// Stable `code` values for mapNativeError. Reasons are canned — never copy
// Keychain / Secure Enclave text into the JS message.
//
// Every function this module exposes is async, and an async function's
// rejection reaches JS without the exception's code (Expo wraps it as
// "Calling the '…' function has failed → Caused by: …"), so each reason also
// starts with its code in brackets. mapNativeError reads that tag from the
// innermost cause when no known code survives — the same rule DaaSca uses
// (see DaaScaExceptions.swift).

private func secureKeyReason(_ code: String, _ detail: String) -> String {
  "[\(code)] \(detail)"
}

internal final class UserAuthRequiredException: Exception, @unchecked Sendable {
  override var code: String { "USER_AUTH_REQUIRED" }
  override var reason: String { secureKeyReason(code, "User authentication is required") }
}

// The user dismissed the LocalAuthentication prompt. Kept distinct from
// USER_AUTH_REQUIRED: a cancel is the user's choice, not a credential problem,
// and the TypeScript side reports it as `user_cancelled`.
internal final class UserCancelledException: Exception, @unchecked Sendable {
  override var code: String { "USER_CANCELLED" }
  override var reason: String { secureKeyReason(code, "User authentication was cancelled") }
}

internal final class NotInitializedException: Exception, @unchecked Sendable {
  override var code: String { "NOT_INITIALIZED" }
  override var reason: String { secureKeyReason(code, "Secure key is not initialized") }
}

// No passcode is set, so no device key can be created. The user fixes it in
// Settings; retrying does not help.
internal final class DeviceLockNotSetException: Exception, @unchecked Sendable {
  override var code: String { "DEVICE_LOCK_NOT_SET" }
  override var reason: String { secureKeyReason(code, "The device has no passcode set") }
}

// No Secure Enclave on this device (or simulator runtime), so it can never hold
// a device key.
internal final class DeviceNotSupportedException: Exception, @unchecked Sendable {
  override var code: String { "DEVICE_NOT_SUPPORTED" }
  override var reason: String { secureKeyReason(code, "The device has no secure hardware for a device key") }
}

// The typed matching code is not the code the approval body and code secret
// produce. Checked before the Face ID / Touch ID prompt; the user can type it
// again.
internal final class MatchingCodeMismatchException: Exception, @unchecked Sendable {
  override var code: String { "MATCHING_CODE_MISMATCH" }
  override var reason: String { secureKeyReason(code, "The typed code is not the matching code") }
}

internal final class ContractViolationException: Exception, @unchecked Sendable {
  override var code: String { "CONTRACT_VIOLATION" }
  override var reason: String { secureKeyReason(code, "Native secure-key operation failed") }
}

internal func mappedSecureKeyException(_ error: Error) -> Exception {
  if let exception = error as? Exception {
    return exception
  }
  guard let keyError = error as? DaaSecureKeyError else {
    return ContractViolationException()
  }
  switch keyError {
  case .userCancelled:
    return UserCancelledException()
  case .authenticationFailed, .deviceLocked:
    return UserAuthRequiredException()
  case .devicePasscodeNotSet:
    return DeviceLockNotSetException()
  case .secureEnclaveUnavailable:
    return DeviceNotSupportedException()
  case .keyNotFound, .resolutionRequired:
    return NotInitializedException()
  case .matchingCodeMismatch:
    return MatchingCodeMismatchException()
  case .invalidAppID,
       .invalidKeychainAccessGroup,
       .invalidSigningInput,
       .keyCreationFailed,
       .keyAccessFailed,
       .keychainEntitlementMissing,
       .keyMetadataUnavailable,
       .keyMetadataVersionUnsupported,
       .protectionMismatch,
       .publicKeyUnavailable,
       .operationCancelled,
       .signingAlgorithmUnavailable,
       .signingFailed,
       .authKeyRegistrationRequired,
       // protectionUnavailable is thrown for a DeviceUnlocked-protected key
       // signing a consequential operation — DeviceUnlocked itself is gated
       // behind @_spi, which this bridge never imports, so this is unreachable
       // from RN, same as the other cases in this bucket.
       // authKeyThumbprintMismatch is thrown when a registration device
       // proof's header jwk is not the signing key's own (its RFC 7638
       // thumbprint differs) — an upstream contract violation, not something
       // to retry.
       .protectionUnavailable,
       .authKeyThumbprintMismatch:
    return ContractViolationException()
  }
}
