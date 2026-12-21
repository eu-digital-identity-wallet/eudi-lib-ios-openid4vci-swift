/*
 * Copyright (c) 2023 European Commission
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
import Foundation

public enum CredentialIssuanceError: Error, LocalizedError {
  case pushedAuthorizationRequestFailed(error: String, errorDescription: String?)
  case accessTokenRequestFailed(error: String, errorDescription: String?)
  case responseUnparsable(String)
  case invalidIssuanceRequest(String)
  case cryptographicSuiteNotSupported(String)
  case cryptographicBindingMethodNotSupported
  case proofTypeNotSupported
  case cryptographicAlgorithmNotSupported
  
  case issuerDoesNotSupportEncryptedResponses
  case responseEncryptionAlgorithmNotSupportedByIssuer
  case responseEncryptionMethodNotSupportedByIssuer
  case responseCompressionMethodNotSupportedByIssuer
  case responseEncryptionRequiresRequestEncryption
  case responseEncryptionRequiredByIssuerButSpecMissing
  case responseEncryptionRequiredByIssuerButPlaintextReceived
  case responseEncryptionRequestedButPlaintextReceived
  case responseEncryptionRequiredByWalletButNotSupportedByIssuer
  case responseEncryptionRequiredByWalletButSpecMissing
  
  case requestEncryptionNotSupportedByIssuer
  case requestEncryptionAlgorithmNotSupportedByIssuer
  case requestEncryptionMethodNotSupportedByIssuer
  case requestCompressionMethodNotSupportedByIssuer
  case requestEncryptionRequiredByIssuer
  
  case invalidToken
  case requestFailed(code: Int, error: String, errorDescription: String?)
  case invalidTransactionId
  case unsupportedCredentialType
  case unsupportedCredentialFormat
  case invalidEncryptionParameters
  case invalidProof(errorDescription: String?)
  case invalidNonce(errorDescription: String?)
  case deferredCredentialIssuancePending(interval: TimeInterval?)
  case notificationFailed(reason: String)
  case proofTypeKeyAttestationRequired
  case combinationOfBindingKeys
  
  case proofTypesNotSupportedByCredentialConfiguration
  case proofTypeNotSupportedByWalletPolicy
  case issuerMetadataNoAttestedProofType
  case bindingKeyNotAttestationCapable
  case noMatchingAlgorithmForProofType
  case keyIndexOutOfBounds(index: UInt, available: Int)
  case missingKid
  case invalidKid(expected: String, actual: String)
  case batchProofsShareBindingKey
  case duplicateAttestedKeys

  public var errorDescription: String? {
    switch self {
    case .pushedAuthorizationRequestFailed(_, let errorDescription),
        .accessTokenRequestFailed(_, let errorDescription),
        .invalidProof(let errorDescription):
      return errorDescription
    case .invalidNonce(let errorDescription):
      return errorDescription ?? "The proof uses an invalid c_nonce"
    case .requestFailed(let code, let error, let errorDescription):
      return "Issuance request failed with code: \(code). Error: \(error). \(errorDescription ?? "N/A")"
    case .responseUnparsable(let details):
      return "Response is unparsable. Details: \(details)"
    case .invalidIssuanceRequest(let details):
      return "Invalid issuance request. Details: \(details)"
    case .cryptographicSuiteNotSupported(let name):
      return "Cryptographic suite not supported: \(name)"
    case .cryptographicBindingMethodNotSupported:
      return "Cryptographic binding method not supported."
    case .proofTypeNotSupported:
      return "Proof type not supported"
    case .cryptographicAlgorithmNotSupported:
      return "Cryptographic algorithm not supported."
    case .issuerDoesNotSupportEncryptedResponses:
      return "Issuer does not support encrypted responses."
    case .responseEncryptionAlgorithmNotSupportedByIssuer:
      return "Response encryption algorithm not supported by issuer."
    case .responseEncryptionMethodNotSupportedByIssuer:
      return "Response encryption method not supported by issuer."
    case .responseCompressionMethodNotSupportedByIssuer:
      return "Response compression method not supported by issuer."
    case .responseEncryptionRequiresRequestEncryption:
      return "Response encryption requires request encryption to be configured."
    case .responseEncryptionRequiredByIssuerButSpecMissing:
      return "Issuer requires response encryption but the wallet could not build a response encryption spec."
    case .responseEncryptionRequiredByIssuerButPlaintextReceived:
      return "Issuer advertises credential_response_encryption as required but returned a plaintext response."
    case .responseEncryptionRequestedButPlaintextReceived:
      return "The wallet asked for an encrypted credential response but the issuer returned a plaintext response."
    case .responseEncryptionRequiredByWalletButNotSupportedByIssuer:
      return "Wallet requires credential response encryption but the issuer does not support it."
    case .responseEncryptionRequiredByWalletButSpecMissing:
      return "Wallet requires credential response encryption but no response encryption spec could be built from the issuer's and the wallet's supported algorithms and methods."
    
    case .requestEncryptionNotSupportedByIssuer:
      return "Encrypted request not supported by issuer."
    case .requestEncryptionAlgorithmNotSupportedByIssuer:
      return "Requested encryption algorithm not supported by issuer."
    case .requestEncryptionMethodNotSupportedByIssuer:
      return "Requested encryption method not supported by issuer."
    case .requestCompressionMethodNotSupportedByIssuer:
      return "Requested compression method not supported by issuer."
    case .requestEncryptionRequiredByIssuer:
      return "Request encryption is required by the issuer."
    
    case .invalidToken:
      return "Invalid token."
    case .invalidTransactionId:
      return "Invalid transaction ID."
    case .unsupportedCredentialType:
      return "Unsupported credential type."
    case .unsupportedCredentialFormat:
      return "Unsupported credential format."
    case .invalidEncryptionParameters:
      return "Invalid encryption parameters."
    case .deferredCredentialIssuancePending(let interval):
      if let interval = interval {
        return "Deferred credential issuance pending. Retry in \(interval) seconds."
      } else {
        return "Deferred credential issuance pending."
      }
    case .notificationFailed(let reason):
      return "Notification failed: \(reason)"
    case .proofTypeKeyAttestationRequired:
      return "Proof type key attestation required."
    case .combinationOfBindingKeys:
      return "Combination of binding keys"
    case .proofTypesNotSupportedByCredentialConfiguration:
      return "Credential configuration does not support proof types required by wallet policy."
    case .proofTypeNotSupportedByWalletPolicy:
      return "The credential configuration requires a proof type that is not supported by the wallet's policy."
    case .issuerMetadataNoAttestedProofType:
      return "Issuer metadata does not advertise an attested proof type. Device-bound attestations require either proof_type 'attestation' or proof_type 'jwt' with key_attestation in the protected header."
    case .bindingKeyNotAttestationCapable:
      return "The binding key is not attestation-capable but the credential configuration or wallet policy requires key attestation."
    case .noMatchingAlgorithmForProofType:
      return "No matching cryptographic algorithm found between wallet policy and credential configuration for the required proof type."
    case .keyIndexOutOfBounds(let index, let available):
      return "Key index \(index) is out of bounds. Key attestation contains \(available) attested key(s). it requires kid='0' referencing the first key."
    case .missingKid:
      return "JWT proof header is missing 'kid' claim. It requires kid='0' for JWT proof with key attestation."
    case .invalidKid(let expected, let actual):
      return "JWT proof header 'kid' must be '\(expected)', found '\(actual)'."
    case .batchProofsShareBindingKey:
      return "Batch credential request contains proofs that share the same binding key. Each credential in a batch must use distinct cryptographic material (OpenID4VCI §8)."
    case .duplicateAttestedKeys:
      return "Key attestation contains duplicate keys in the attested_keys array. Each attested key must be unique."
    }
  }
}
