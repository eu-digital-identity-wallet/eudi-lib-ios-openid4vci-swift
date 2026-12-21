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
import JOSESwift

/// A protocol defining the operations required for an issuer in the credential issuance process.
public protocol IssuerType: RefreshAccessToken {
  
  /// Initiates an authorization request using a credential offer.
  ///
  /// - Parameters:
  ///   - credentialOffer: The credential offer containing necessary details for authorization.
  ///   - additionalAuthorizationParameters: custom OAuth/OpenID authorization request parameters to be included in the Authorization Request or Pushed Authorization Request (PAR) (optional)
  /// - Returns: ``AuthorizationRequested`` with state denoting that the pushed authorization request has been placed successfully and response processed.
  /// - Throws: An error if the ``AuthorizationRequested`` creation fails.
  func prepareAuthorizationRequest(
    credentialOffer: CredentialOffer,
    additionalAuthorizationParameters: [String: String]?
  ) async throws -> AuthorizationRequested
  
  /// Authorizes a request using a pre-authorization code.
  ///
  /// - Parameters:
  ///   - credentialOffer: The credential offer used for authorization.
  ///   - authorizationCode: The pre-authorization code provided by the issuer.
  ///   - client: The client making the authorization request.
  ///   - transactionCode: An optional transaction code, if applicable.
  ///   - authorizationDetailsInTokenRequest: Additional authorization details for the token request.
  /// - Returns: A result containing either an `AuthorizedRequest` if authorization succeeds or an `Error` otherwise.
  func authorizeWithPreAuthorizationCode(
    credentialOffer: CredentialOffer,
    authorizationCode: IssuanceAuthorization,
    client: Client,
    transactionCode: String?,
    authorizationDetailsInTokenRequest: AuthorizationDetailsInTokenRequest
  ) async throws -> AuthorizedRequest
  
  /// Completes the authorization process using an authorization code.
  ///
  /// - Parameters:
  ///   - authorizationCode: The unauthorized request containing the authorization code.
  ///   - authorizationDetailsInTokenRequest: Additional authorization details for the token request.
  ///   - issuerFromRedirect: The `iss` parameter received on the authorization response. MUST be provided when `OpenId4VCIConfig.authResponseIssChecking` is `.required`,
  ///     or `.ifSupported` and the AS advertised `authorization_response_iss_parameter_supported: true`.
  ///     Ignored when the policy is `.never`.
  /// - Returns: A result containing either an `AuthorizedRequest` if successful or an `Error` otherwise.
  func authorizeWithAuthorizationCode(
    serverState: String,
    request: AuthorizationRequested,
    authorizationCode: AuthorizationCode,
    authorizationDetailsInTokenRequest: AuthorizationDetailsInTokenRequest,
    grant: Grants,
    issuerFromRedirect: URL?
  ) async throws -> AuthorizedRequest
  
  /// Requests credential issuance after authorization.
  ///
  /// - Parameters:
  ///   - request: The authorized request to proceed with credential issuance.
  ///   - bindingKeys: A list of binding keys used for secure binding of the credential.
  ///   - requestPayload: The payload required for the credential issuance.
  ///   - responseEncryptionSpecProvider: A closure providing the encryption specifications for the response.
  /// - Returns: A result containing either a `SubmittedRequest` if successful or an `Error` otherwise.
  func requestCredential(
    request: AuthorizedRequest,
    bindingKeys: [BindingKey],
    requestPayload: IssuanceRequestPayload,
    responseEncryptionSpecProvider: @Sendable (_ issuerResponseEncryptionMetadata: CredentialResponseEncryption) -> IssuanceResponseEncryptionSpec?
  ) async throws -> SubmittedRequest
  
  /// Requests a deferred credential issuance.
  ///
  /// - Parameters:
  ///   - request: The authorized request for credential issuance.
  ///   - transactionId: The transaction ID associated with the request.
  ///   - dPopNonce: An optional nonce for DPoP security.
  /// - Returns: A result containing either a `DeferredCredentialIssuanceResponse` if successful or an `Error` otherwise.
  func requestDeferredCredential(
    request: AuthorizedRequest,
    transactionId: TransactionId,
    dPopNonce: Nonce?
  ) async throws -> DeferredCredentialIssuanceResponse
  
  /// Sends a notification related to the credential issuance process.
  ///
  /// - Parameters:
  ///   - authorizedRequest: The authorized request linked to the notification.
  ///   - notification: The notification object to send.
  ///   - dPopNonce: An optional nonce for DPoP security.
  /// - Returns: A result containing either `Void` if successful or an `Error` otherwise.
  func notify(
    authorizedRequest: AuthorizedRequest,
    notification: NotificationObject,
    dPopNonce: Nonce?
  ) async throws
  
  /// Refreshes an authorized request.
  ///
  /// - Parameters:
  ///   - clientId: The ID of the client requesting a refresh.
  ///   - authorizedRequest: The existing authorized request to be refreshed.
  ///   - dPopNonce: An optional nonce for DPoP security.
  /// - Returns: A result containing either a new `AuthorizedRequest` if successful or an `Error` otherwise.
  func refresh(
    clientId: String,
    authorizedRequest: AuthorizedRequest,
    dPopNonce: Nonce?
  ) async throws -> AuthorizedRequest
  
  /// Refreshes an authorized request.
  ///
  /// - Parameters:
  ///   - clientId: The Client requesting a refresh.
  ///   - authorizedRequest: The existing authorized request to be refreshed.
  ///   - dPopNonce: An optional nonce for DPoP security.
  /// - Returns: A result containing either a new `AuthorizedRequest` if successful or an `Error` otherwise.
  func refresh(
    client: Client,
    authorizedRequest: AuthorizedRequest,
    dPopNonce: Nonce?
  ) async throws -> AuthorizedRequest
  
  /// Sets the deferred response encryption specification to be used for issuance responses.
  ///
  /// - Parameter deferredResponseEncryptionSpec:
  ///   The encryption specification that defines how deferred issuance responses
  ///   should be encrypted. Pass `nil` to clear the existing specification.
  func setDeferredResponseEncryptionSpec(
    _ deferredResponseEncryptionSpec: IssuanceResponseEncryptionSpec?
  ) async
}

public actor Issuer: IssuerType {
  
  public var deferredResponseEncryptionSpec: IssuanceResponseEncryptionSpec?
  
  public let authorizationServerMetadata: IdentityAndAccessManagementMetadata
  public let issuerMetadata: CredentialIssuerMetadata
  public let config: OpenId4VCIConfig
  
  private let authorizeIssuance: AuthorizeIssuanceType
  private let authorizer: AuthorizationServerClientType
  private let nonceEndpointClient: NonceEndpointClientType?
  private let issuanceRequester: IssuanceRequesterType
  private let deferredIssuanceRequester: IssuanceRequesterType
  private let notifyIssuer: NotifyIssuerType
  private let challenger: ChallengeEndpointClientType?
  
  func encryptionSpec() throws -> EncryptionSpec? {
    try Self.createRequestEncryptionSpec(
      issuerMetadata.credentialRequestEncryption,
      walletConfig: config.encryptionSupportConfig
    )
  }
  
  public init(
    authorizationServerMetadata: IdentityAndAccessManagementMetadata,
    issuerMetadata: CredentialIssuerMetadata,
    config: OpenId4VCIConfig,
    dpopConstructor: DPoPConstructorType? = nil,
    session: Networking
  ) throws {
    self.authorizationServerMetadata = authorizationServerMetadata
    self.issuerMetadata = issuerMetadata
    self.config = config
    
    if let challengeEndpoint = authorizationServerMetadata.challengeEndpointURI {
      challenger = ChallengeEndpointClient(poster: Poster(session: session), challengeEndpoint: challengeEndpoint)
    } else {
      challenger = nil
    }
    
    if config.requireDpop {
      guard let dpopAlgs = authorizationServerMetadata.dpopSigningAlgValuesSupported,
            !dpopAlgs.isEmpty else {
        throw ValidationError.dpopRequired
      }
    }
    
    authorizer = try AuthorizationServerClient(
      challenger: challenger,
      parPoster: Poster(session: session),
      tokenPoster: Poster(session: session),
      config: config,
      authorizationServerMetadata: authorizationServerMetadata,
      credentialIssuerIdentifier: issuerMetadata.credentialIssuerIdentifier,
      dpopConstructor: config.requireDpop ? dpopConstructor : nil
    )
    
    authorizeIssuance = AuthorizeIssuance(
      config: config,
      authorizer: authorizer,
      challenger: challenger,
      issuerMetadata: issuerMetadata
    )
    
    try? config.client.ensureSupportedByAuthorizationServer(
      self.authorizationServerMetadata
    )
    
    issuanceRequester = IssuanceRequester(
      issuerMetadata: issuerMetadata,
      poster: Poster(session: session),
      dpopConstructor: dpopConstructor
    )
    
    deferredIssuanceRequester = IssuanceRequester(
      issuerMetadata: issuerMetadata,
      poster: Poster(session: session),
      dpopConstructor: dpopConstructor
    )

    notifyIssuer = NotifyIssuer(
      issuerMetadata: issuerMetadata,
      poster: Poster(session: session),
      dpopConstructor: dpopConstructor
    )

    if let nonceEndpoint = issuerMetadata.nonceEndpoint {
      nonceEndpointClient = NonceEndpointClient(nonceEndpoint: nonceEndpoint)
    } else {
      nonceEndpointClient = nil
    }
  }

  public init(
    authorizationServerMetadata: IdentityAndAccessManagementMetadata,
    issuerMetadata: CredentialIssuerMetadata,
    config: OpenId4VCIConfig,
    parPoster: PostingType = Poster(),
    tokenPoster: PostingType = Poster(),
    requesterPoster: PostingType = Poster(),
    deferredRequesterPoster: PostingType = Poster(),
    notificationPoster: PostingType = Poster(),
    challengePoster: PostingType = Poster(),
    noncePoster: PostingType = Poster(),
    dpopConstructor: DPoPConstructorType? = nil
  ) throws {
    self.authorizationServerMetadata = authorizationServerMetadata
    self.issuerMetadata = issuerMetadata
    self.config = config

    if let challengeEndpoint = authorizationServerMetadata.challengeEndpointURI {
      challenger = ChallengeEndpointClient(
        poster: challengePoster,
        challengeEndpoint: challengeEndpoint
      )
    } else {
      challenger = nil
    }

    // Symmetric to the session-based initializer: refuse to construct an Issuer against an AS
    // that advertises no DPoP algorithms when the wallet requires DPoP.
    if config.requireDpop {
      guard let dpopAlgs = authorizationServerMetadata.dpopSigningAlgValuesSupported,
            !dpopAlgs.isEmpty else {
        throw ValidationError.dpopRequired
      }
    }

    authorizer = try AuthorizationServerClient(
      challenger: challenger,
      parPoster: parPoster,
      tokenPoster: tokenPoster,
      config: config,
      authorizationServerMetadata: authorizationServerMetadata,
      credentialIssuerIdentifier: issuerMetadata.credentialIssuerIdentifier,
      dpopConstructor: config.requireDpop ? dpopConstructor : nil
    )
    
    authorizeIssuance = AuthorizeIssuance(
      config: config,
      authorizer: authorizer,
      challenger: challenger,
      issuerMetadata: issuerMetadata
    )
    
    try? config.client.ensureSupportedByAuthorizationServer(
      self.authorizationServerMetadata
    )
    
    issuanceRequester = IssuanceRequester(
      issuerMetadata: issuerMetadata,
      poster: requesterPoster,
      dpopConstructor: dpopConstructor
    )
    
    deferredIssuanceRequester = IssuanceRequester(
      issuerMetadata: issuerMetadata,
      poster: deferredRequesterPoster,
      dpopConstructor: dpopConstructor
    )

    notifyIssuer = NotifyIssuer(
      issuerMetadata: issuerMetadata,
      poster: notificationPoster,
      dpopConstructor: dpopConstructor
    )
    
    if let nonceEndpoint = issuerMetadata.nonceEndpoint {
      nonceEndpointClient = NonceEndpointClient(
        poster: noncePoster,
        nonceEndpoint: nonceEndpoint
      )
    } else {
      nonceEndpointClient = nil
    }
  }
  
  /// Builds an `Issuer` for the given resolved `CredentialOffer` and, when
  /// `config.registrationCertificatePolicy` is set, enforces the WRP Registration
  /// Certificate policy first via `IssuanceAuthorizer`.
  ///
  /// - Returns: An `IssuerResolutionResult` pairing the constructed `Issuer`
  ///   with any warnings produced by the policy validator (empty dict means a
  ///   clean pass).
  /// - Throws: `WRPRCError` when the WRPRC is missing / multiple / WRPAC missing,
  ///   or when the policy validator returned `.notGranted`.
  public static func make(
    credentialOffer: CredentialOffer,
    config: OpenId4VCIConfig,
    dpopConstructor: DPoPConstructorType? = nil,
    session: Networking
  ) async throws -> IssuerResolutionResult {

    let warnings: [String: [PolicyViolation]]
    if let policy = config.registrationCertificatePolicy {
      let authorizer = IssuanceAuthorizer(policy: policy)
      warnings = try await authorizer.authorize(credentialOffer: credentialOffer)
    } else {
      warnings = [:]
    }

    let issuer = try Issuer(
      authorizationServerMetadata: credentialOffer.authorizationServerMetadata,
      issuerMetadata: credentialOffer.credentialIssuerMetadata,
      config: config,
      dpopConstructor: dpopConstructor,
      session: session
    )

    return IssuerResolutionResult(issuer: issuer, warnings: warnings)
  }

  public func setDeferredResponseEncryptionSpec(_ deferredResponseEncryptionSpec: IssuanceResponseEncryptionSpec?) async {
    self.deferredResponseEncryptionSpec = deferredResponseEncryptionSpec
  }
  
  public func prepareAuthorizationRequest(
    credentialOffer: CredentialOffer,
    additionalAuthorizationParameters: [String: String]? = nil
  ) async throws -> AuthorizationRequested {
    try await authorizeIssuance.prepareAuthorizationRequest(
      credentialOffer: credentialOffer,
      additionalAuthorizationParameters: additionalAuthorizationParameters
    )
  }
  
  public func authorizeWithPreAuthorizationCode(
    credentialOffer: CredentialOffer,
    authorizationCode: IssuanceAuthorization,
    client: Client,
    transactionCode: String?,
    authorizationDetailsInTokenRequest: AuthorizationDetailsInTokenRequest = .doNotInclude
  ) async throws -> AuthorizedRequest {
    try await authorizeIssuance.authorizeWithPreAuthorizationCode(
      credentialOffer: credentialOffer,
      authorizationCode: authorizationCode,
      client: client,
      transactionCode: transactionCode,
      authorizationDetailsInTokenRequest: authorizationDetailsInTokenRequest
    )
  }
  
  public func authorizeWithAuthorizationCode(
    serverState: String,
    request: AuthorizationRequested,
    authorizationCode: AuthorizationCode,
    authorizationDetailsInTokenRequest: AuthorizationDetailsInTokenRequest = .doNotInclude,
    grant: Grants,
    issuerFromRedirect: URL? = nil
  ) async throws -> AuthorizedRequest {

    if serverState != request.state {
      throw ValidationError.stateMismatch(serverState, request.state)
    }

    try Self.validateIssuer(
      issuerFromRedirect,
      for: request,
      policy: config.authResponseIssChecking
    )

    return try await authorizeIssuance.authorizeWithAuthorizationCode(
      grant: grant,
      request: request,
      authorizationCode: authorizationCode,
      authorizationDetailsInTokenRequest: authorizationDetailsInTokenRequest
    )
  }

  /// Binds the authorization response to the authorization server the wallet
  /// originally targeted, according to the wallet's `AuthorizationResponseIssChecking` policy.
  /// Unless the policy is `.never`, the `iss` parameter is mandatory when `request.issParameterRequired`
  /// is set, and whenever one is received it must match the expected issuer.
  static func validateIssuer(
    _ issuerFromRedirect: URL?,
    for request: AuthorizationRequested,
    policy: AuthorizationResponseIssChecking
  ) throws {
    if case .never = policy {
      return
    }

    guard let issuerFromRedirect else {
      if request.issParameterRequired {
        throw ValidationError.issParameterRequiredButMissing(
          expected: request.expectedIssuer?.absoluteString ?? "unknown"
        )
      }
      return
    }

    guard let expectedIssuer = request.expectedIssuer else {
      throw ValidationError.error(
        reason: "Received `iss` parameter but authorization request has no expected issuer to validate against"
      )
    }

    
    if issuerFromRedirect.absoluteString != expectedIssuer.absoluteString {
      throw ValidationError.issMismatch(
        expected: expectedIssuer.absoluteString,
        actual: issuerFromRedirect.absoluteString
      )
    }
  }

  public func requestCredential(
    request: AuthorizedRequest,
    bindingKeys: [BindingKey],
    requestPayload: IssuanceRequestPayload,
    responseEncryptionSpecProvider: @Sendable (_ issuerResponseEncryptionMetadata: CredentialResponseEncryption) -> IssuanceResponseEncryptionSpec?
  ) async throws -> SubmittedRequest {

    let encryptionSpec = try encryptionSpec()

    do {
      return try await placeCredentialRequest(
        request: request,
        bindingKeys: bindingKeys,
        requestPayload: requestPayload,
        encryptionSpec: encryptionSpec,
        responseEncryptionSpecProvider: responseEncryptionSpecProvider
      )
    } catch CredentialIssuanceError.invalidNonce where nonceEndpointClient != nil {
      // OpenID4VCI 1.0 section 8.3.1.2: retry once with a fresh c_nonce and new proofs.
      return try await placeCredentialRequest(
        request: request,
        bindingKeys: bindingKeys,
        requestPayload: requestPayload,
        encryptionSpec: encryptionSpec,
        responseEncryptionSpecProvider: responseEncryptionSpecProvider
      )
    }
  }

  private func placeCredentialRequest(
    request: AuthorizedRequest,
    bindingKeys: [BindingKey],
    requestPayload: IssuanceRequestPayload,
    encryptionSpec: EncryptionSpec?,
    responseEncryptionSpecProvider: (_ issuerResponseEncryptionMetadata: CredentialResponseEncryption) -> IssuanceResponseEncryptionSpec?
  ) async throws -> SubmittedRequest {
    switch requestPayload {
    case .identifierBased(
      let credentialConfigurationIdentifier,
      let credentialIdentifier
    ):
      return try await identifierBasedRequest(
        authorizedRequest: request,
        token: request.accessToken,
        bindingKeys: bindingKeys,
        credentialIdentifier: credentialIdentifier,
        issuancePayload: requestPayload,
        credentialConfigurationIdentifier: credentialConfigurationIdentifier,
        encryptionSpec: encryptionSpec,
        responseEncryptionSpecProvider: responseEncryptionSpecProvider
      )
      
    case .configurationBased(
      let credentialConfigurationIdentifier
    ):
      return try await formatBasedRequest(
        authorizedRequest: request,
        token: request.accessToken,
        bindingKeys: bindingKeys,
        credentialConfigurationIdentifier: credentialConfigurationIdentifier,
        issuancePayload: requestPayload,
        encryptionSpec: encryptionSpec,
        responseEncryptionSpecProvider: responseEncryptionSpecProvider
      )
    }
  }
  
  /// Requests credential issuance, negotiating response encryption from the issuer's metadata and
  /// the wallet's `OpenId4VCIConfig.encryptionSupportConfig`.
  ///
  /// This is the config-driven counterpart of
  /// `requestCredential(request:bindingKeys:requestPayload:responseEncryptionSpecProvider:)`.
  ///
  /// - Parameters:
  ///   - request: The authorized request.
  ///   - bindingKeys: The binding keys used for proof generation.
  ///   - requestPayload: The payload required for the credential issuance.
  /// - Returns: A `SubmittedRequest`.
  public func requestCredential(
    request: AuthorizedRequest,
    bindingKeys: [BindingKey],
    requestPayload: IssuanceRequestPayload
  ) async throws -> SubmittedRequest {
    
    let walletConfig = config.encryptionSupportConfig
    return try await requestCredential(
      request: request,
      bindingKeys: bindingKeys,
      requestPayload: requestPayload,
      responseEncryptionSpecProvider: { issuerResponseEncryptionMetadata in
        Self.createResponseEncryptionSpec(
          issuerResponseEncryptionMetadata,
          walletConfig: walletConfig
        )
      }
    )
  }
}

internal extension Issuer {
  
  private func requestIssuance(
    token: IssuanceAccessToken,
    dPopNonce: Nonce?,
    requestEncryptionSpec: EncryptionSpec?,
    issuanceRequestSupplier: () async throws -> CredentialIssuanceRequest
  ) async throws -> SubmittedRequest {
    let credentialRequest = try await issuanceRequestSupplier()
    switch credentialRequest {
    case .single(let single, let encryptionSpec):
      self.deferredResponseEncryptionSpec = encryptionSpec
      let credentialIssuanceResponse = try await issuanceRequester.placeIssuanceRequest(
        accessToken: token,
        request: single,
        dPopNonce: dPopNonce,
        maxRetries: Constants.MAX_RETRIES,
        encryptionSpec: requestEncryptionSpec
      )
      
      return .success(
        response: credentialIssuanceResponse
      )
    }
  }
  
  func handleIssuanceError(
    _ error: Error
  ) -> Result<SubmittedRequest, Error> {
    if let issuanceError = error as? CredentialIssuanceError {
      switch issuanceError {
      case .invalidProof(
        let errorDescription
      ):
        return .success(
          .invalidProof(
            errorDescription: errorDescription
          )
        )
      default: return .failure(
        ValidationError.error(
          reason: error.localizedDescription
        )
      )
      }
    } else {
      return .failure(
        ValidationError.error(
          reason: error.localizedDescription
        )
      )
    }
  }
  
  func formatBasedRequest(
    authorizedRequest: AuthorizedRequest,
    token: IssuanceAccessToken,
    bindingKeys: [BindingKey] = [],
    credentialConfigurationIdentifier: CredentialConfigurationIdentifier,
    issuancePayload: IssuanceRequestPayload,
    encryptionSpec: EncryptionSpec?,
    responseEncryptionSpecProvider: (_ issuerResponseEncryptionMetadata: CredentialResponseEncryption) -> IssuanceResponseEncryptionSpec?
  ) async throws -> SubmittedRequest {
    
    guard let supportedCredential = issuerMetadata
      .credentialsSupported[credentialConfigurationIdentifier] else {
      throw ValidationError.error(reason: "Invalid Supported credential for requestSingle")
    }

    try config.proofTypesPolicy.validateIssuerMetadata(
      credentialConfiguration: supportedCredential
    )

    for bindingKey in bindingKeys {
      try config.proofTypesPolicy.validate(
        credentialConfiguration: supportedCredential,
        bindingKey: bindingKey
      )
    }
    
    let proofs = try await obtainProofs(
      authorizedRequest: authorizedRequest,
      batchCredentialIssuance: issuerMetadata.batchCredentialIssuance,
      bindingKeys: bindingKeys,
      supportedCredential: supportedCredential
    )
    
    return try await requestIssuance(
      token: token,
      dPopNonce: proofs.dPopNonce ?? authorizedRequest.dPopNonce,
      requestEncryptionSpec: encryptionSpec
    ) {
      return try supportedCredential.toIssuanceRequest(
        requester: issuanceRequester,
        proofs: proofs.actualProofs,
        issuancePayload: issuancePayload,
        requestEncryptionSpec: encryptionSpec,
        walletResponseEncryptionPolicy: config.encryptionSupportConfig.credentialResponseEncryptionPolicy,
        responseEncryptionSpecProvider: responseEncryptionSpecProvider
      )
    }
  }
  
  func identifierBasedRequest(
    authorizedRequest: AuthorizedRequest,
    token: IssuanceAccessToken,
    bindingKeys: [BindingKey] = [],
    credentialIdentifier: CredentialIdentifier,
    issuancePayload: IssuanceRequestPayload,
    credentialConfigurationIdentifier: CredentialConfigurationIdentifier,
    encryptionSpec: EncryptionSpec?,
    responseEncryptionSpecProvider: (_ issuerResponseEncryptionMetadata: CredentialResponseEncryption) -> IssuanceResponseEncryptionSpec?
  ) async throws -> SubmittedRequest {
    
    guard let supportedCredential = issuerMetadata
      .credentialsSupported[credentialConfigurationIdentifier] else {
      throw ValidationError.error(reason: "Invalid Supported credential for requestSingle")
    }
    
    try Self.validateRequestPayload(
      requestPayload: issuancePayload,
      authorizationDetails: authorizedRequest.credentialIdentifiers ?? [:]
    )
    
    try config.proofTypesPolicy.validateIssuerMetadata(
      credentialConfiguration: supportedCredential
    )
    
    for bindingKey in bindingKeys {
      try config.proofTypesPolicy.validate(
        credentialConfiguration: supportedCredential,
        bindingKey: bindingKey
      )
    }
    
    let proofs = try await obtainProofs(
      authorizedRequest: authorizedRequest,
      batchCredentialIssuance: issuerMetadata.batchCredentialIssuance,
      bindingKeys: bindingKeys,
      supportedCredential: supportedCredential
    )
    
    return try await requestIssuance(
      token: token,
      dPopNonce: proofs.dPopNonce ?? authorizedRequest.dPopNonce,
      requestEncryptionSpec: encryptionSpec
    ) {
      return try supportedCredential.toIssuanceRequest(
        requester: issuanceRequester,
        proofs: proofs.actualProofs,
        issuancePayload: issuancePayload,
        requestEncryptionSpec: encryptionSpec,
        walletResponseEncryptionPolicy: config.encryptionSupportConfig.credentialResponseEncryptionPolicy,
        responseEncryptionSpecProvider: responseEncryptionSpecProvider
      )
    }
  }
  
  func obtainProofs(
    authorizedRequest: AuthorizedRequest,
    batchCredentialIssuance: BatchCredentialIssuance?,
    bindingKeys: [BindingKey],
    supportedCredential: CredentialSupported
  ) async throws -> (actualProofs: [Proof], dPopNonce: Nonce?) {
    // Validate binding keys don't share cryptographic material early (OpenID4VCI §8)
    // This check runs regardless of whether proofs are required by the issuer
    if !bindingKeys.isEmpty {
      try validateNoDuplicateBindingKeys(bindingKeys)
    }

    let proofsRequired = proofsRequirement(credentialSupported: supportedCredential)
    switch proofsRequired {
    case .proofNotRequired:
      return ([], nil)
    default:
      let cNonce = try await nonceEndpointClient?.getNonce().get()
      
      try await validateBindingKeys(
        credentialSpec: supportedCredential,
        bindingKeys: bindingKeys
      )
      
      let proofs = try await calculateProofs(
        bindingKeys: bindingKeys,
        supportedCredential: supportedCredential,
        omitIss: authorizedRequest.grantType == .preAuthorizationCode || authorizedRequest.grantType == .both,
        nonce: cNonce?.nonce.cNonce
      )
      switch proofs.count {
      case .zero:
        return (proofs, cNonce?.dPoPNonce)
      case 1:
        return (proofs, cNonce?.dPoPNonce)
      default:
        // Determine effective batch size: reuse policy > batch_credential_issuance
        let selectedPolicy = try? CredentialReusePolicyValidator.selectMatchingPolicy(
          issuerPolicy: supportedCredential.credentialReusePolicy,
          walletSupported: config.supportedCredentialReusePolicies
        )
        
        let effectiveBatchSize = CredentialReusePolicyValidator.determineBatchSize(
          selectedPolicy: selectedPolicy,
          issuerBatchSize: batchCredentialIssuance?.batchSize
        )
        
        if let batchSize = effectiveBatchSize,
           proofs.count > batchSize {
          throw ValidationError.issuerBatchSizeLimitExceeded(batchSize)
        }
        return (proofs, cNonce?.dPoPNonce)
      }
    }
  }
  
  private func validateBindingKeys(
    credentialSpec: CredentialSupported,
    bindingKeys: [BindingKey]
  ) async throws {

    if let first = bindingKeys.first {
      let allSameCase = bindingKeys.allSatisfy { $0 == first }
      guard allSameCase else {
        throw CredentialIssuanceError.combinationOfBindingKeys
      }
    }

    let keyAttestationRequirement = credentialSpec.proofTypesSupported?["jwt"]?.keyAttestationRequirement
    switch keyAttestationRequirement {
    case .required, .requiredNoConstraints:
      if bindingKeys.filter({ key in
        switch key {
        case .jwtKeyAttestation, .attestation:
          true
        default: false
        }
      }).isEmpty {
        throw CredentialIssuanceError.proofTypeKeyAttestationRequired
      }
    default: break
    }
  }
  
  private func calculateProofs(
    bindingKeys: [BindingKey],
    supportedCredential: CredentialSupported,
    omitIss: Bool,
    nonce: String?
  ) async throws -> [Proof] {
    /// Filter for keys we care about
    let eligibleKeys = bindingKeys.filter {
      switch $0 {
      case .jwt, .jwtKeyAttestation, .attestation: true
      default: false
      }
    }

    /// Grab the first attestation function, if any
    let attestationFunction = bindingKeys
      .first(where: { $0.isAttestationCapable })?
      .attestationFunction

    /// Resolve the attestation JWT once; if we have a function
    let attestationJwt = try await attestationFunction?(nonce)

    /// For .jwtKeyAttestation keys, validate that different key indices are used
    try validateNoDuplicateKeyAttestationIndices(eligibleKeys, attestationJwt: attestationJwt)

    /// Build proofs — propagate any construction error rather than dropping the key silently.
    var proofs: [Proof] = []
    for key in eligibleKeys {
      let proof = try await key.toSupportedProof(
        issuanceRequester: issuanceRequester,
        credentialSpec: supportedCredential,
        keyAttestationJwt: attestationJwt,
        cNonce: nonce,
        omitIss: omitIss
      )
      proofs.append(proof)
    }
    return proofs
  }

  /// Validates that no two binding keys share the same public key.
  /// For `.jwt` keys, compares the JWK thumbprints.
  private func validateNoDuplicateBindingKeys(_ bindingKeys: [BindingKey]) throws {
    // Check for duplicate .jwt keys by comparing JWK thumbprints
    var seenThumbprints = Set<String>()
    for key in bindingKeys {
      if let publicKey = key.publicKey,
         let thumbprint = try? publicKey.thumbprint() {
        if seenThumbprints.contains(thumbprint) {
          throw CredentialIssuanceError.batchProofsShareBindingKey
        }
        seenThumbprints.insert(thumbprint)
      }
    }
  }

  /// Validates that `.jwtKeyAttestation` keys don't use the same key index,
  /// which would mean they share the same underlying key from the attestation.
  private func validateNoDuplicateKeyAttestationIndices(
    _ bindingKeys: [BindingKey],
    attestationJwt: KeyAttestationJWT?
  ) throws {
    // If no attestation, nothing to validate for key attestation indices
    guard attestationJwt != nil else { return }

    var seenIndices = Set<UInt>()
    for key in bindingKeys {
      if let keyIndex = key.keyAttestationIndex {
        if seenIndices.contains(keyIndex) {
          throw CredentialIssuanceError.batchProofsShareBindingKey
        }
        seenIndices.insert(keyIndex)
      }
    }
  }
  
  private func proofsRequirement(
    credentialSupported: CredentialSupported
  ) -> CredentialProofsRequirement {
    if credentialSupported.supportsProofTypes() == false {
      return .proofNotRequired
    } else if nonceEndpointClient == nil {
      return .proofRequiredWithoutCNonce
    }
    return .proofRequiredWithCNonce
  }
  
  static func validateRequestPayload(
    requestPayload: IssuanceRequestPayload,
    authorizationDetails: [CredentialConfigurationIdentifier: [CredentialIdentifier]]
  ) throws {
    
    if !authorizationDetails.isEmpty {
      let authorizedIdentifiers =
      authorizationDetails[requestPayload.credentialConfigurationIdentifier]
      
      guard let authorizedIdentifiers, !authorizedIdentifiers.isEmpty else {
        throw ValidationError.error(
          reason: "No credential identifiers authorized for \(requestPayload.credentialConfigurationIdentifier)"
        )
      }
      
      guard case let .identifierBased(_, credentialIdentifier) = requestPayload else {
        throw ValidationError.error(
          reason: "Authorization details of type `openid_credential` require usage of credential identifiers in the credential request"
        )
      }
      
      guard authorizedIdentifiers.contains(credentialIdentifier) else {
        throw ValidationError.error(
          reason: "Credential identifier \(credentialIdentifier.value) is not among the authorized identifiers: \(authorizedIdentifiers)"
        )
      }
      
    } else {
      
      guard case .configurationBased = requestPayload else {
        throw ValidationError.error(
          reason: "Issuance request payload must be of type configurationBased when no credential identifiers are authorized"
        )
      }
    }
  }
}

public extension Issuer {
  
  static func createDeferredIssuer(
    deferredCredentialEndpoint: CredentialIssuerEndpoint?,
    credentialRequestEncryption: CredentialRequestEncryption? = nil,
    deferredRequesterPoster: PostingType,
    config: OpenId4VCIConfig
  ) throws -> Issuer {
    try Issuer(
      authorizationServerMetadata: .oauth(
        .init(
          authorizationEndpoint: Constants.url,
          tokenEndpoint: Constants.url,
          pushedAuthorizationRequestEndpoint: Constants.url
        )
      ),
      issuerMetadata: .init(
        deferredCredentialEndpoint: deferredCredentialEndpoint,
        credentialRequestEncryption: credentialRequestEncryption
      ),
      config: config,
      deferredRequesterPoster: deferredRequesterPoster
    )
  }
  
  /// Negotiates the response encryption spec from the issuer's metadata using
  /// `EncryptionSupportConfig.default`. Prefer `responseEncryptionSpec(privateKeyData:)` or the
  /// overload taking a `walletConfig`, which honour the wallet's configuration.
  static func createResponseEncryptionSpec(
    _ issuerResponseEncryptionMetadata: CredentialResponseEncryption,
    privateKeyData: Data? = nil
  ) -> IssuanceResponseEncryptionSpec? {
    switch issuerResponseEncryptionMetadata {
    case .notSupported:
      return createResponseEncryptionSpec(
        algorithmsSupported: [.init(.ECDH_ES)],
        encryptionMethodsSupported: [.init(.A128GCM)],
        walletConfig: .default,
        privateKeyData: privateKeyData
      )
    default:
      return createResponseEncryptionSpec(
        issuerResponseEncryptionMetadata,
        walletConfig: .default,
        privateKeyData: privateKeyData
      )
    }
  }
  
  /// Negotiates the response encryption spec from the issuer's metadata and the wallet's configuration.
  ///
  /// The issuer's preference order is preserved, and the first algorithm / encryption method the wallet also supports wins.
  ///
  /// - Parameters:
  ///   - issuerResponseEncryptionMetadata: The issuer's `credential_response_encryption` metadata.
  ///   - walletConfig: The wallet's encryption configuration.
  ///   - privateKeyData: Optional external representation of a previously generated private key, used
  ///     to rebuild the same spec for a deferred credential request. When `nil` a fresh key is generated.
  /// - Returns: The spec, or `nil` when the issuer does not support response encryption or no mutually
  ///   supported algorithm / method exists.
  static func createResponseEncryptionSpec(
    _ issuerResponseEncryptionMetadata: CredentialResponseEncryption,
    walletConfig: EncryptionSupportConfig,
    privateKeyData: Data? = nil
  ) -> IssuanceResponseEncryptionSpec? {
    switch issuerResponseEncryptionMetadata {
    case .notSupported:
      return nil
    case let .required(algorithmsSupported, encryptionMethodsSupported, _),
         let .notRequired(algorithmsSupported, encryptionMethodsSupported, _):
      return createResponseEncryptionSpec(
        algorithmsSupported: algorithmsSupported,
        encryptionMethodsSupported: encryptionMethodsSupported,
        walletConfig: walletConfig,
        privateKeyData: privateKeyData
      )
    }
  }
  
  /// Builds a response encryption spec using `EncryptionSupportConfig.default`.
  /// Prefer the overload taking a `walletConfig`.
  static func createResponseEncryptionSpecFrom(
    algorithmsSupported: [JWEAlgorithm],
    encryptionMethodsSupported: [JOSEEncryptionMethod],
    compressionMethodsSupported: [CompressionAlgorithm]? = nil,
    privateKeyData: Data? = nil
  ) -> IssuanceResponseEncryptionSpec? {
    createResponseEncryptionSpec(
      algorithmsSupported: algorithmsSupported,
      encryptionMethodsSupported: encryptionMethodsSupported,
      walletConfig: .default,
      privateKeyData: privateKeyData
    )
  }
  
  /// Builds a response encryption spec from the issuer's supported algorithms / methods and the
  /// wallet's configuration. See `createResponseEncryptionSpec(_:walletConfig:privateKeyData:)`.
  static func createResponseEncryptionSpec(
    algorithmsSupported: [JWEAlgorithm],
    encryptionMethodsSupported: [JOSEEncryptionMethod],
    walletConfig: EncryptionSupportConfig,
    privateKeyData: Data? = nil
  ) -> IssuanceResponseEncryptionSpec? {
    
    guard let encryptionMethod = encryptionMethodsSupported.first(where: walletConfig.supports(method:)) else {
      return nil
    }
    
    for algorithm in algorithmsSupported {
      let keyMaterial: (privateKey: SecKey, jwk: JWK)?
      if let ecConfig = walletConfig.ecConfig, ecConfig.supports(algorithm) {
        keyMaterial = ecKeyMaterial(for: algorithm, config: ecConfig, privateKeyData: privateKeyData)
      } else if let rsaConfig = walletConfig.rsaConfig, rsaConfig.supports(algorithm) {
        keyMaterial = rsaKeyMaterial(for: algorithm, config: rsaConfig, privateKeyData: privateKeyData)
      } else {
        keyMaterial = nil
      }
      
      if let keyMaterial {
        return IssuanceResponseEncryptionSpec(
          jwk: keyMaterial.jwk,
          privateKey: keyMaterial.privateKey,
          algorithm: algorithm,
          encryptionMethod: encryptionMethod
        )
      }
    }
    return nil
  }
  
  /// Selects the request encryption spec from the issuer's `credential_request_encryption` metadata
  /// and the wallet's configuration: the first issuer-advertised encryption method the wallet supports,
  /// and the first issuer JWK whose key family / algorithm the wallet is willing to use.
  ///
  /// - Returns: The spec, or `nil` when the issuer does not support request encryption or no mutually
  ///   supported JWK / method exists.
  /// - Throws: When an issuer JWK is of a key type unusable for asymmetric encryption.
  static func createRequestEncryptionSpec(
    _ issuerRequestEncryptionMetadata: CredentialRequestEncryption?,
    walletConfig: EncryptionSupportConfig
  ) throws -> EncryptionSpec? {
    switch issuerRequestEncryptionMetadata {
    case let .required(jwks, encryptionMethodsSupported, _),
         let .notRequired(jwks, encryptionMethodsSupported, _):
      guard let encryptionMethod = encryptionMethodsSupported.first(where: walletConfig.supports(method:)) else {
        return nil
      }
      for jwk in jwks {
        let spec = try EncryptionSpec(
          recipientKey: jwk,
          encryptionMethod: encryptionMethod
        )
        if walletConfig.supports(algorithm: spec.algorithm) {
          return spec
        }
      }
      return nil
    case .notSupported, .none:
      return nil
    }
  }
  
  /// Negotiates the response encryption spec for this issuer from its metadata and the wallet's
  /// `OpenId4VCIConfig.encryptionSupportConfig`.
  ///
  /// - Parameter privateKeyData: Optional external representation of a previously generated private
  ///   key, used to rebuild the same spec for a deferred credential request.
  nonisolated func responseEncryptionSpec(
    privateKeyData: Data? = nil
  ) -> IssuanceResponseEncryptionSpec? {
    Self.createResponseEncryptionSpec(
      issuerMetadata.credentialResponseEncryption,
      walletConfig: config.encryptionSupportConfig,
      privateKeyData: privateKeyData
    )
  }
  
  private static func ecKeyMaterial(
    for algorithm: JWEAlgorithm,
    config: EcConfig,
    privateKeyData: Data?
  ) -> (privateKey: SecKey, jwk: JWK)? {
    let privateKey: SecKey?
    if let privateKeyData {
      privateKey = try? KeyController.generateECPrivateKey(with: privateKeyData, curve: config.ecKeyCurve)
    } else {
      privateKey = try? KeyController.generateECDHPrivateKey(curve: config.ecKeyCurve)
    }
    guard
      let privateKey,
      let publicKey = try? KeyController.generateECDHPublicKey(from: privateKey),
      let jwk = try? ECPublicKey(
        publicKey: publicKey,
        additionalParameters: responseEncryptionJWKParameters(for: algorithm)
      )
    else {
      return nil
    }
    return (privateKey, jwk)
  }
  
  private static func rsaKeyMaterial(
    for algorithm: JWEAlgorithm,
    config: RsaConfig,
    privateKeyData: Data?
  ) -> (privateKey: SecKey, jwk: JWK)? {
    let privateKey: SecKey?
    if let privateKeyData {
      privateKey = try? KeyController.generateRSAPrivateKey(with: privateKeyData)
    } else {
      privateKey = try? KeyController.generateRSAPrivateKey(keySizeInBits: config.rcaKeySize)
    }
    guard
      let privateKey,
      let publicKey = try? KeyController.generateRSAPublicKey(from: privateKey),
      let jwk = try? RSAPublicKey(
        publicKey: publicKey,
        additionalParameters: responseEncryptionJWKParameters(for: algorithm)
      )
    else {
      return nil
    }
    return (privateKey, jwk)
  }
  
  private static func responseEncryptionJWKParameters(for algorithm: JWEAlgorithm) -> [String: String] {
    [
      "use": "enc",
      "kid": UUID().uuidString,
      "alg": algorithm.name
    ]
  }
  
  func requestDeferredCredential(
    request: AuthorizedRequest,
    transactionId: TransactionId,
    dPopNonce: Nonce?
  ) async throws -> DeferredCredentialIssuanceResponse {

    let encryptionSpec = try encryptionSpec()

    return try await deferredIssuanceRequester.placeDeferredCredentialRequest(
      accessToken: request.accessToken,
      transactionId: transactionId,
      dPopNonce: dPopNonce,
      maxRetries: Constants.MAX_RETRIES,
      issuanceResponseEncryptionSpec: deferredResponseEncryptionSpec,
      encryptionSpec: encryptionSpec
    )
  }
  
  func notify(
    authorizedRequest: AuthorizedRequest,
    notification: NotificationObject,
    dPopNonce: Nonce?
  ) async throws {
    try await notifyIssuer.notify(
      authorizedRequest: authorizedRequest,
      notification: notification,
      dPopNonce: dPopNonce
    )
  }
  
  func refresh(
    clientId: String,
    authorizedRequest: AuthorizedRequest,
    dPopNonce: Nonce? = nil
  ) async throws -> AuthorizedRequest {
    if let refreshToken = authorizedRequest.refreshToken {
        let (accessToken, newRefreshToken, _, _, _, _) = try await authorizer.refreshAccessToken(
          clientId: clientId,
          refreshToken: refreshToken,
          dpopNonce: dPopNonce,
          maxRetries: Constants.MAX_RETRIES
        )
        return authorizedRequest.replacing(
            accessToken: accessToken,
            refreshToken: newRefreshToken,
            timeStamp: Date().timeIntervalSinceReferenceDate
          )
    }
    
    return authorizedRequest
  }
  
  func refresh(
    client: Client,
    authorizedRequest: AuthorizedRequest,
    dPopNonce: Nonce?
  ) async throws -> AuthorizedRequest {
    if let refreshToken = authorizedRequest.refreshToken {
      let (accessToken, refreshToken, _, _, _, _) = try await authorizer.refreshAccessToken(
        client: client,
        refreshToken: refreshToken,
        dpopNonce: dPopNonce,
        maxRetries: Constants.MAX_RETRIES
      )
      return authorizedRequest.replacing(
        accessToken: accessToken,
        refreshToken: refreshToken,
        timeStamp: Date().timeIntervalSinceReferenceDate
      )
    }
    return authorizedRequest
  }

  /// Refreshes the access token using the issuer's configured client.
  /// - Parameters:
  ///   - authorizedRequest: The authorized request containing the tokens to refresh.
  ///   - dPopNonce: An optional nonce for DPoP (Demonstrating Proof-of-Possession).
  /// - Returns: A new `AuthorizedRequest` with refreshed tokens if successful,
  ///            or the original request if refresh is not possible.
  /// - Throws: An error if the token refresh request fails.
  func refresh(
    authorizedRequest: AuthorizedRequest,
    dPopNonce: Nonce?
  ) async throws -> AuthorizedRequest {
    try await refresh(
      client: config.client,
      authorizedRequest: authorizedRequest,
      dPopNonce: dPopNonce
    )
  }
}

internal extension Client {

  private static let ATTEST_JWT_CLIENT_AUTH = "attest_jwt_client_auth"

  func ensureSupportedByAuthorizationServer(_ authorizationServerMetadata: IdentityAndAccessManagementMetadata) throws {

    switch self {
    case .attested(_, let alg, _, let popJwtSpec, _):
      let tokenEndpointAuthMethods = authorizationServerMetadata.tokenEndpointAuthMethods
      guard tokenEndpointAuthMethods.contains(Self.ATTEST_JWT_CLIENT_AUTH) else {
        throw ValidationError.error(reason: "\(Self.ATTEST_JWT_CLIENT_AUTH) not supported by authorization server")
      }

      let supportedAttestationAlgs = authorizationServerMetadata.clientAttestationSigningAlgValuesSupported
      guard supportedAttestationAlgs.contains(where: { $0.name == alg.name }) else {
        throw ValidationError.error(
          reason: "\(alg.name) Client Attestation JWS Algorithm not supported by Authorization Server"
        )
      }

      let supportedPopAlgs = authorizationServerMetadata.clientAttestationPopSigningAlgValuesSupported
      let popAlgName = popJwtSpec.signingAlgorithm.rawValue
      guard supportedPopAlgs.contains(where: { $0.name == popAlgName }) else {
        throw ValidationError.error(
          reason: "\(popAlgName) Client Attestation POP JWS Algorithm not supported by Authorization Server"
        )
      }

    default:
      break
    }
  }
}
