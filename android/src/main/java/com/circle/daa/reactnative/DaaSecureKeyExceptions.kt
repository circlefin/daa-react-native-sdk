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

package com.circle.daa.reactnative

import com.circle.daa.sdk.DaaSecureKeyError
import com.circle.daa.sdk.DaaSecureKeyException
import expo.modules.kotlin.exception.CodedException

internal class UserAuthRequiredException :
    CodedException("USER_AUTH_REQUIRED", "User authentication is required", null)

// The user dismissed the BiometricPrompt. Kept distinct from
// USER_AUTH_REQUIRED: a cancel is the user's choice, not a credential problem,
// and the TypeScript side reports it as `user_cancelled`.
internal class UserCancelledException :
    CodedException("USER_CANCELLED", "User authentication was cancelled", null)

internal class NotInitializedException :
    CodedException("NOT_INITIALIZED", "Secure key is not initialized", null)

// No screen lock, or (StrongBiometricNotEnrolled) a screen lock but no
// fingerprint or face enrolled, so no device key can be created. The user
// fixes it in Settings; retrying does not help.
internal class DeviceLockNotSetException :
    CodedException("DEVICE_LOCK_NOT_SET", "The device has no screen lock or biometric set up", null)

// Usually no hardware-backed keystore or biometric hardware, so this device can
// never hold a device key. daa-android-sdk 0.7.0 also reports
// SecureHardwareUnavailable for temporary failures (BIOMETRIC_ERROR_HW_UNAVAILABLE,
// a keystore ProviderException), so this is not always permanent.
internal class DeviceNotSupportedException :
    CodedException("DEVICE_NOT_SUPPORTED", "Secure hardware is unavailable for this operation", null)

// Android invalidated the key, for example after a new fingerprint or face was
// enrolled, all were removed, or the screen lock was removed. The key cannot
// sign again. It stays in the keystore and nothing here can delete it, so a new
// key today needs a reinstall or cleared app data, then a new registration.
internal class KeyInvalidatedException :
    CodedException("KEY_INVALIDATED", "The device key was invalidated and cannot be recovered", null)

// The typed matching code is not the code the approval body and code secret
// produce. Checked before the BiometricPrompt; the user can type it again.
internal class MatchingCodeMismatchException :
    CodedException("MATCHING_CODE_MISMATCH", "The typed code is not the matching code", null)

internal class ContractViolationException(
    message: String = "Native secure-key operation failed",
) : CodedException("CONTRACT_VIOLATION", message, null)

internal fun mappedSecureKeyException(error: Throwable): CodedException {
    if (error is CodedException) {
        return error
    }
    val keyError =
        if (error is DaaSecureKeyException) {
            error.error
        } else {
            return ContractViolationException()
        }
    return when (keyError) {
        DaaSecureKeyError.UserCancelled -> UserCancelledException()
        DaaSecureKeyError.AuthenticationFailed,
        -> UserAuthRequiredException()
        DaaSecureKeyError.DeviceCredentialNotSet,
        DaaSecureKeyError.StrongBiometricNotEnrolled,
        -> DeviceLockNotSetException()
        DaaSecureKeyError.SecureHardwareUnavailable -> DeviceNotSupportedException()
        DaaSecureKeyError.KeyInvalidated -> KeyInvalidatedException()
        DaaSecureKeyError.KeyNotFound,
        DaaSecureKeyError.ResolutionRequired,
        -> NotInitializedException()
        DaaSecureKeyError.MatchingCodeMismatch -> MatchingCodeMismatchException()
        DaaSecureKeyError.InvalidAppId,
        DaaSecureKeyError.InvalidSigningInput,
        DaaSecureKeyError.AuthKeyRegistrationRequired,
        DaaSecureKeyError.KeyCreationFailed,
        DaaSecureKeyError.KeyAccessFailed,
        DaaSecureKeyError.KeyMetadataUnavailable,
        DaaSecureKeyError.KeyMetadataVersionUnsupported,
        DaaSecureKeyError.ProtectionMismatch,
        DaaSecureKeyError.ProtectionUnavailable,
        DaaSecureKeyError.PublicKeyUnavailable,
        DaaSecureKeyError.SigningAlgorithmUnavailable,
        DaaSecureKeyError.SigningFailed,
        DaaSecureKeyError.SigningInputExpired,
        // Thrown when a registration device proof's header `jwk` is not the
        // signing key's own (its RFC 7638 thumbprint differs). An upstream
        // contract violation, not something to retry — the same mapping the
        // Swift bridge gives `authKeyThumbprintMismatch`.
        DaaSecureKeyError.AuthKeyThumbprintMismatch,
        -> ContractViolationException()
    }
}
