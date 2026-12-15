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
import SwiftyJSON
@preconcurrency import JOSESwift

let OPENID_CREDENTIAL = "openid_credential"

package extension ResponseWithHeaders {
  func dpopNonce() -> Nonce? {
    if let nonceValue = headers.value(forCaseInsensitiveKey: Constants.DPOP_NONCE_HEADER) as? String {
      return Nonce(value: nonceValue)
    }
    return nil
  }

  /// Extracts a fresh attestation challenge from the
  /// `OAuth-Client-Attestation-Challenge` response header
  func attestationChallenge() -> Nonce? {
    if let value = headers.value(forCaseInsensitiveKey: Constants.OAUTH_CLIENT_ATTESTATION_CHALLENGE) as? String, !value.isEmpty {
      return Nonce(value: value)
    }
    return nil
  }
}

/// A protocol defining the interface for an authorization server client.
/// This client is responsible for handling authorization requests, token exchanges, and refresh flows.
protocol AuthorizationServerClientType: Sendable {
  
  /// Generates a URL for initiating the authorization request (non-PAR flow).
  ///
  /// - Parameters:
  ///   - scopes: The requested authorization scopes.
  ///   - credentialConfigurationIdentifiers: Identifiers for the credential configurations.
  ///   - state: A unique state parameter
  ///   - issuerState: Optional issuer-specific state parameter.
  ///   - bindingMethod: How to bind the Authorization Code to the DPoP key (RFC 9449 §10.1).
  ///                    When `.dpopHeader` is used without PAR, it falls back to `.dpopJkt`.
  ///   - additionalAuthorizationParameters: custom OAuth/OpenID authorization request parameters to be included in the Authorization Request or Pushed Authorization Request (PAR)
  /// - Returns: a tuple containing `PKCEVerifier` and an authorization URL.
  /// - Throws: An error if operation fails.
  func authorizationRequestUrl(
    scopes: [Scope],
    credentialConfigurationIdentifiers: [CredentialConfigurationIdentifier],
    state: String,
    issuerState: String?,
    bindingMethod: AuthorizationCodeDPoPBindingMethod,
    additionalAuthorizationParameters: [String: String]
  ) async throws -> (PKCEVerifier, AuthorizationCodeURL)
  
  /// Submits a pushed authorization request (PAR).
  ///
  /// - Parameters:
  ///   - bindingMethod: How to bind the Authorization Code to the DPoP key (RFC 9449 §10.1).
  ///   - scopes: The requested authorization scopes.
  ///   - credentialConfigurationIdentifiers: Identifiers for the credential configurations.
  ///   - state: A unique state parameter
  ///   - issuerState: Optional issuer-specific state parameter.
  ///   - resource: An optional resource identifier.
  ///   - dpopNonce: An optional nonce for DPoP (Demonstrating Proof-of-Possession).
  ///   - challenge: An optional attestation challenge.
  ///   - maxRetries: Maximum number of retry attempts after nonce-related errors.
  ///   - additionalAuthorizationParameters: custom OAuth/OpenID authorization request parameters to be included in the Authorization Request or Pushed Authorization Request (PAR)
  /// - Returns: a tuple containing `PKCEVerifier`, an authorization URL and an optional nonce.
  /// - Throws: An error if operation fails.
  /// See [RFC7636](https://www.rfc-editor.org/rfc/rfc7636.html) for more information
  /// See [RFC9126](https://www.rfc-editor.org/rfc/rfc9126) for more information
  /// See [RFC9449 §10.1](https://www.rfc-editor.org/rfc/rfc9449#section-10.1) for DPoP binding methods
  func submitPushedAuthorizationRequest(
    bindingMethod: AuthorizationCodeDPoPBindingMethod,
    scopes: [Scope],
    credentialConfigurationIdentifiers: [CredentialConfigurationIdentifier],
    state: String,
    issuerState: String?,
    resource: String?,
    dpopNonce: Nonce?,
    challenge: Nonce?,
    maxRetries: Int,
    additionalAuthorizationParameters: [String: String]
  ) async throws -> (PKCEVerifier, AuthorizationCodeURL, Nonce?)
  
  /// Requests an access token using an authorization code.
  ///
  /// - Parameters:
  ///   - authorizationCode: The authorization code received from the authorization server.
  ///   - codeVerifier: The PKCE code verifier.
  ///   - identifiers: Identifiers for the credential configurations.
  ///   - dpopNonce: An optional nonce for DPoP.
  ///   - challenge: An optional challenge
  ///   - maxRetries: Maximum number of retry attempts after recoverable errors.
  /// - Returns: A result containing the access token, refresh token, authorization details, token type, expiration time, and an optional nonce, or an error if the operation fails.
  func requestAccessTokenAuthFlow(
    authorizationCode: AuthorizationCode,
    codeVerifier: String,
    identifiers: [CredentialConfigurationIdentifier],
    dpopNonce: Nonce?,
    challenge: Nonce?,
    maxRetries: Int
  ) async throws -> (
    IssuanceAccessToken,
    IssuanceRefreshToken,
    AuthorizationDetailsIdentifiers?,
    TokenType?,
    Int?,
    Nonce?
  )
  
  /// Requests an access token using a pre-authorized code.
  ///
  /// - Parameters:
  ///   - preAuthorizedCode: The pre-authorized code provided by the authorization server.
  ///   - txCode: An optional transaction code.
  ///   - client: The client making the request.
  ///   - transactionCode: An optional transaction code string.
  ///   - identifiers: Identifiers for the credential configurations.
  ///   - dpopNonce: An optional nonce for DPoP.
  ///   - challenge: An optional challenge
  ///   - maxRetries: Maximum number of retry attempts after nonce-related errors.
  /// - Returns: A result containing the access token, refresh token, authorization details, expiration time, and an optional nonce, or an error if the operation fails.
  func requestAccessTokenPreAuthFlow(
    preAuthorizedCode: String,
    txCode: TxCode?,
    client: Client,
    transactionCode: String?,
    identifiers: [CredentialConfigurationIdentifier],
    dpopNonce: Nonce?,
    challenge: Nonce?,
    maxRetries: Int
  ) async throws -> (
    IssuanceAccessToken,
    IssuanceRefreshToken,
    AuthorizationDetailsIdentifiers?,
    Int?,
    Nonce?
  )
  
  /// Refreshes an access token using a refresh token.
  ///
  /// - Parameters:
  ///   - clientId: The client ID used for authentication.
  ///   - refreshToken: The refresh token issued previously.
  ///   - dpopNonce: An optional nonce for DPoP.
  ///   - maxRetries: Maximum number of retry attempts after nonce-related errors.
  /// - Returns: A result containing the new access token, authorization details, token type, expiration time, and an optional nonce, or an error if the operation fails.
  func refreshAccessToken(
    clientId: String,
    refreshToken: IssuanceRefreshToken,
    dpopNonce: Nonce?,
    maxRetries: Int
  ) async throws -> (
    IssuanceAccessToken,
    IssuanceRefreshToken?,
    AuthorizationDetailsIdentifiers?,
    TokenType?,
    Int?,
    Nonce?
  )
  
  /// Refreshes an access token using a refresh token.
  ///
  /// - Parameters:
  ///   - client: The client used for authentication.
  ///   - refreshToken: The refresh token issued previously.
  ///   - dpopNonce: An optional nonce for DPoP.
  ///   - maxRetries: Maximum number of retry attempts after nonce-related errors.
  /// - Returns: A result containing the new access token, authorization details, token type, expiration time, and an optional nonce, or an error if the operation fails.
  func refreshAccessToken(
    client: Client,
    refreshToken: IssuanceRefreshToken,
    dpopNonce: Nonce?,
    maxRetries: Int
  ) async throws -> (
    IssuanceAccessToken,
    IssuanceRefreshToken?,
    AuthorizationDetailsIdentifiers?,
    TokenType?,
    Int?,
    Nonce?
  )
  
}

internal actor AuthorizationServerClient: AuthorizationServerClientType {
  
  public let config: OpenId4VCIConfig
  public let service: AuthorisationServiceType
  public let parPoster: PostingType
  public let tokenPoster: PostingType
  public let parEndpoint: URL?
  public let authorizationEndpoint: URL?
  public let tokenEndpoint: URL
  public let redirectionURI: URL
  public let client: Client
  public let authorizationServerMetadata: IdentityAndAccessManagementMetadata
  public let credentialIssuerIdentifier: CredentialIssuerId
  public let dpopConstructor: DPoPConstructorType?
  public let challenger: ChallengeEndpointClientType?
  
  static let responseType = "code"
  static let grantAuthorizationCode = "authorization_code"
  static let grantPreauthorizationCode = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
  
  public init(
    service: AuthorisationServiceType = AuthorisationService(),
    challenger: ChallengeEndpointClientType?,
    parPoster: PostingType = Poster(),
    tokenPoster: PostingType = Poster(),
    config: OpenId4VCIConfig,
    authorizationServerMetadata: IdentityAndAccessManagementMetadata,
    credentialIssuerIdentifier: CredentialIssuerId,
    dpopConstructor: DPoPConstructorType? = nil
  ) throws {
    self.service = service
    self.challenger = challenger
    
    self.parPoster = parPoster
    self.tokenPoster = tokenPoster
    self.config = config
    
    self.authorizationServerMetadata = authorizationServerMetadata
    self.credentialIssuerIdentifier = credentialIssuerIdentifier

    guard let authFlowRedirectionURI = config.authFlowRedirectionURI else {
      throw ValidationError.error(
        reason: "authFlowRedirectionURI is required for authorization code flow"
      )
    }
    self.redirectionURI = authFlowRedirectionURI
    self.client = config.client
    
    self.dpopConstructor = dpopConstructor
    
    switch authorizationServerMetadata {
    case .oidc(let data):
      
      if let tokenEndpoint = data.tokenEndpoint, let url = URL(string: tokenEndpoint) {
        self.tokenEndpoint = url
      } else {
        throw ValidationError.error(reason: "Invalid token endpoint")
      }
      
      if let authorizationEndpoint = data.authorizationEndpoint, let url = URL(string: authorizationEndpoint) {
        self.authorizationEndpoint = url
      } else {
        self.authorizationEndpoint = nil
      }
      
      if let pushedAuthorizationRequestEndpoint = data.pushedAuthorizationRequestEndpoint, let url = URL(string: pushedAuthorizationRequestEndpoint) {
        self.parEndpoint = url
      } else {
        self.parEndpoint = nil
      }
      
    case .oauth(let data):
      
      if let tokenEndpoint = data.tokenEndpoint, let url = URL(string: tokenEndpoint) {
        self.tokenEndpoint = url
      } else {
        throw ValidationError.error(reason: "Invalid token endpoint")
      }
      
      if let authorizationEndpoint = data.authorizationEndpoint, let url = URL(string: authorizationEndpoint) {
        self.authorizationEndpoint = url
      } else {
        self.authorizationEndpoint = nil
      }
      
      if let pushedAuthorizationRequestEndpoint = data.pushedAuthorizationRequestEndpoint, let url = URL(string: pushedAuthorizationRequestEndpoint) {
        self.parEndpoint = url
      } else {
        self.parEndpoint = nil
      }
    }
  }
  
  public func authorizationRequestUrl(
    scopes: [Scope],
    credentialConfigurationIdentifiers: [CredentialConfigurationIdentifier],
    state: String,
    issuerState: String?,
    bindingMethod: AuthorizationCodeDPoPBindingMethod,
    additionalAuthorizationParameters: [String: String]
  ) async throws -> (PKCEVerifier, AuthorizationCodeURL) {

    guard !scopes.isEmpty || !credentialConfigurationIdentifiers.isEmpty else {
      throw ValidationError.error(
        reason: "Both scopes and credential configuration identifiers are missing or empty. Cannot submit par"
      )
    }

    let codeVerifier = PKCEGenerator.codeVerifier() ?? ""
    let verifier = try PKCEVerifier(
      codeVerifier: codeVerifier,
      codeVerifierMethod: CodeChallenge.sha256.rawValue
    )

    let scopeValue = scopes.isEmpty ? nil : scopes.map { $0.value }.joined(separator: " ").appending(" ").appending(Constants.OPENID_SCOPE)

    // For non-PAR flow, .dpopHeader falls back to .dpopJkt since DPoP header cannot be used
    // Include dpop_jkt when binding method is .dpopJkt or .dpopHeader (fallback)
    let dpopJkt: String? = if bindingMethod != .none, let dpopConstructor {
      try dpopConstructor.jwkThumbprint()
    } else {
      nil
    }

    let authRequest = AuthorizationRequest(
      responseType: Self.responseType,
      clientId: config.client.id,
      redirectUri: redirectionURI.absoluteString,
      scope: scopeValue,
      credentialConfigurationIds: toAuthorizationDetail(credentialConfigurationIds: credentialConfigurationIdentifiers),
      state: state,
      codeChallenge: PKCEGenerator.generateCodeChallenge(codeVerifier: codeVerifier),
      codeChallengeMethod: CodeChallenge.sha256.rawValue,
      dpopJkt: dpopJkt,
      issuerState: issuerState
    )
            
    let queryParameters = try authRequest.toDictionary().convertToDictionaryOfStrings(
      excludingKeys: [
        "credential_configuration_ids"
      ]
    ).merging(additionalAuthorizationParameters) { current, _ in current }
    
    guard let urlWithParams = authorizationEndpoint?.appendingQueryParameters(
      queryParameters
    ) else {
      throw ValidationError.invalidUrl(parEndpoint?.absoluteString ?? "")
    }

    let authorizationCodeURL = try AuthorizationCodeURL(
      urlString: urlWithParams.absoluteString
    )

    return (verifier, authorizationCodeURL)
  }
  
  public func submitPushedAuthorizationRequest(
    bindingMethod: AuthorizationCodeDPoPBindingMethod,
    scopes: [Scope],
    credentialConfigurationIdentifiers: [CredentialConfigurationIdentifier],
    state: String,
    issuerState: String?,
    resource: String? = nil,
    dpopNonce: Nonce? = nil,
    challenge: Nonce? = nil,
    maxRetries: Int = Constants.MAX_RETRIES,
    additionalAuthorizationParameters: [String: String]
  ) async throws -> (PKCEVerifier, AuthorizationCodeURL, Nonce?) {

    guard !scopes.isEmpty || !credentialConfigurationIdentifiers.isEmpty else {
      throw ValidationError.error(
        reason: "Both scopes and credential configuration identifiers are missing or empty. Cannot submit par"
      )
    }

    let scopeValue: String? = scopes.isEmpty ? nil : scopes.map { $0.value }.joined(separator: " ")

    let codeVerifier = PKCEGenerator.codeVerifier() ?? ""

    // Compute dpop_jkt when using .dpopJkt binding method
    let dpopJkt: String? = if bindingMethod == .dpopJkt, let dpopConstructor {
      try dpopConstructor.jwkThumbprint()
    } else {
      nil
    }

    let authRequest: AuthorizationRequest = .init(
      responseType: Self.responseType,
      clientId: config.client.id,
      redirectUri: redirectionURI.absoluteString,
      scope: scopeValue,
      credentialConfigurationIds: toAuthorizationDetail(
        credentialConfigurationIds: credentialConfigurationIdentifiers
      ),
      state: state,
      codeChallenge: PKCEGenerator.generateCodeChallenge(
        codeVerifier: codeVerifier
      ),
      codeChallengeMethod: CodeChallenge.sha256.rawValue,
      resource: resource,
      dpopJkt: dpopJkt,
      issuerState: issuerState
    )

    do {
      guard let parEndpoint = parEndpoint else {
        throw ValidationError.error(
          reason: "Missing PAR endpoint"
        )
      }

      let clientAttestation = try await generateClientAttestationIfNeeded(
        clock: Clock(),
        authServerId: URL(
          string: authorizationServerMetadata.issuer ?? ""
        ),
        challenge: challenge
      )

      let clientAttestationHeaders = clientAttestationHeaders(
        clientAttestation: clientAttestation
      )

      let tokenHeaders = try await tokenEndPointHeaders(
        bindingMethod: bindingMethod,
        url: parEndpoint,
        dpopNonce: dpopNonce
      )
        
      let parameters = try authRequest.toDictionary().convertToDictionaryOfStrings(
          excludingKeys: ["credential_configuration_ids"]
      ).merging(additionalAuthorizationParameters) { current, _ in current }
      
      let response: ResponseWithHeaders<PushedAuthorizationRequestResponse> = try await service.formPost(
        poster: parPoster,
        url: parEndpoint,
        headers: clientAttestationHeaders + tokenHeaders,
        parameters: parameters
      )

      if let freshChallenge = response.attestationChallenge() {
        await challenger?.setChallenge(freshChallenge)
      }

      switch response.body {
      case .success(let requestURI, _):
        let verifier = try PKCEVerifier(
          codeVerifier: codeVerifier,
          codeVerifierMethod: CodeChallenge.sha256.rawValue
        )

        let queryParams = [
          AuthorizationCodeURL.PARAM_CLIENT_ID: config.client.id,
          AuthorizationCodeURL.PARAM_REQUEST_URI: requestURI
        ]

        guard let urlWithParams = authorizationEndpoint?.appendingQueryParameters(queryParams) else {
          throw ValidationError.invalidUrl(parEndpoint.absoluteString)
        }

        let authorizationCodeURL = try AuthorizationCodeURL(
          urlString: urlWithParams.absoluteString
        )

        return (verifier, authorizationCodeURL, response.dpopNonce())

      case .failure(let error, let errorDescription):
        throw CredentialIssuanceError.pushedAuthorizationRequestFailed(
          error: error,
          errorDescription: errorDescription
        )
      }
    } catch PostError.useDpopNonce(let nonce, let freshChallenge) {
      guard maxRetries > 0 else {
        throw ValidationError.retryFailedAfterDpopNonce
      }

      return try await submitPushedAuthorizationRequest(
        bindingMethod: bindingMethod,
        scopes: scopes,
        credentialConfigurationIdentifiers: credentialConfigurationIdentifiers,
        state: state,
        issuerState: issuerState,
        resource: resource,
        dpopNonce: nonce,
        challenge: freshChallenge ?? challenge,
        maxRetries: maxRetries - 1,
        additionalAuthorizationParameters: additionalAuthorizationParameters
      )
    } catch PostError.useAttestationNonce(let challenge) {
      guard maxRetries > 0 else {
        throw ValidationError.retryFailedAfterDpopNonce
      }

      return try await submitPushedAuthorizationRequest(
        bindingMethod: bindingMethod,
        scopes: scopes,
        credentialConfigurationIdentifiers: credentialConfigurationIdentifiers,
        state: state,
        issuerState: issuerState,
        resource: resource,
        dpopNonce: dpopNonce,
        challenge: challenge,
        maxRetries: maxRetries - 1,
        additionalAuthorizationParameters: additionalAuthorizationParameters
      )
    }
  }
  
  public func requestAccessTokenAuthFlow(
    authorizationCode: AuthorizationCode,
    codeVerifier: String,
    identifiers: [CredentialConfigurationIdentifier],
    dpopNonce: Nonce?,
    challenge: Nonce?,
    maxRetries: Int = Constants.MAX_RETRIES
  ) async throws -> (
    IssuanceAccessToken,
    IssuanceRefreshToken,
    AuthorizationDetailsIdentifiers?,
    TokenType?,
    Int?,
    Nonce?
  ) {
    let parameters: JSON = authCodeFlow(
      authorizationCode: authorizationCode,
      redirectionURI: redirectionURI,
      clientId: client.id,
      codeVerifier: codeVerifier,
      identifiers: identifiers
    )
    
    do {
      let clientAttestation = try await generateClientAttestationIfNeeded(
        clock: Clock(),
        authServerId: URL(
          string: authorizationServerMetadata.issuer ?? ""
        ),
        challenge: challenge
      )

      let clientAttestationHeaders = clientAttestationHeaders(
        clientAttestation: clientAttestation
      )

      let tokenHeaders = try await tokenEndPointHeaders(
        url: tokenEndpoint,
        dpopNonce: dpopNonce
      )

      let response: ResponseWithHeaders<AccessTokenRequestResponse> = try await service.formPost(
        poster: tokenPoster,
        url: tokenEndpoint,
        headers: clientAttestationHeaders + tokenHeaders,
        parameters: parameters.toDictionary().convertToDictionaryOfStrings()
      )

      if let freshChallenge = response.attestationChallenge() {
        await challenger?.setChallenge(freshChallenge)
      }

      switch response.body {
      case .success(let tokenType, let accessToken, let refreshToken, let refreshTokenExpiresIn, let authorizationExpiresIn, let expiresIn, _, let identifiers):
        try ensureDpopIfRequired(tokenType: tokenType)
        return (
            try .init(
              accessToken: accessToken,
              tokenType: .init(
                value: tokenType
              )
            ),
            try .init(
              refreshToken: refreshToken,
              expiresIn: .init(seconds: refreshTokenExpiresIn),
              authorizationExpiresIn: .init(seconds: authorizationExpiresIn)
            ),
            identifiers,
            TokenType(
              value: tokenType
            ),
            expiresIn,
            response.dpopNonce()
          )
      case .failure(let error, let errorDescription):
        throw CredentialIssuanceError.pushedAuthorizationRequestFailed(
          error: error,
          errorDescription: errorDescription
        )
      }
    } catch PostError.useDpopNonce(let nonce, let freshChallenge) {
      guard maxRetries > 0 else {
        throw ValidationError.retryFailedAfterDpopNonce
      }

      return try await requestAccessTokenAuthFlow(
        authorizationCode: authorizationCode,
        codeVerifier: codeVerifier,
        identifiers: identifiers,
        dpopNonce: nonce,
        challenge: freshChallenge ?? challenge,
        maxRetries: maxRetries - 1
      )
    } catch PostError.useAttestationNonce(let challenge) {
      guard maxRetries > 0 else {
        throw ValidationError.retryFailedAfterDpopNonce
      }

      return try await requestAccessTokenAuthFlow(
        authorizationCode: authorizationCode,
        codeVerifier: codeVerifier,
        identifiers: identifiers,
        dpopNonce: dpopNonce,
        challenge: challenge,
        maxRetries: maxRetries - 1
      )
    } catch PostError.networkError(let error) {
      guard maxRetries > 0 else {
        throw PostError.networkError(error)
      }

      return try await requestAccessTokenAuthFlow(
        authorizationCode: authorizationCode,
        codeVerifier: codeVerifier,
        identifiers: identifiers,
        dpopNonce: dpopNonce,
        challenge: challenge,
        maxRetries: maxRetries - 1
      )
    }
  }
  
  public func refreshAccessToken(
    clientId: String,
    refreshToken: IssuanceRefreshToken,
    dpopNonce: Nonce?,
    maxRetries: Int = Constants.MAX_RETRIES
  ) async throws -> (
    IssuanceAccessToken,
	  IssuanceRefreshToken?,
    AuthorizationDetailsIdentifiers?,
    TokenType?,
    Int?,
    Nonce?
  ) {
    
    let parameters: JSON = JSON([
      Constants.CLIENT_ID_PARAM: clientId,
      Constants.GRANT_TYPE_PARAM: Constants.REFRESH_TOKEN,
      Constants.REFRESH_TOKEN_PARAM: refreshToken.refreshToken
    ].compactMapValues { $0 })
    
    do {
      let response: ResponseWithHeaders<AccessTokenRequestResponse> = try await service.formPost(
        poster: tokenPoster,
        url: tokenEndpoint,
        headers: try tokenEndPointHeaders(
          url: tokenEndpoint,
          dpopNonce: dpopNonce
        ),
        parameters: parameters.toDictionary().convertToDictionaryOfStrings()
      )

      if let freshChallenge = response.attestationChallenge() {
        await challenger?.setChallenge(freshChallenge)
      }

      switch response.body {
      case .success(
        let tokenType,
        let accessToken,
        let refreshToken,
        let refreshTokenExpiresIn,
        let authorizationExpiresIn,
        let expiresIn,
        _,
        let identifiers
      ):
        try ensureDpopIfRequired(tokenType: tokenType)
        return (
          try .init(
            accessToken: accessToken,
            tokenType: .init(
              value: tokenType
            ),
            expiresIn: TimeInterval(expiresIn)
          ),
          try .init(
            refreshToken: refreshToken,
            expiresIn: TimeInterval(refreshTokenExpiresIn ?? .zero),
            authorizationExpiresIn: .init(seconds: authorizationExpiresIn)
          ),
          identifiers,
          .init(
            value: tokenType
          ),
          expiresIn,
          response.dpopNonce()
        )
      case .failure(let error, let errorDescription):
        throw CredentialIssuanceError.pushedAuthorizationRequestFailed(
          error: error,
          errorDescription: errorDescription
        )
      }
    } catch PostError.useDpopNonce(let nonce, let freshChallenge) {
      guard maxRetries > 0 else {
        throw ValidationError.retryFailedAfterDpopNonce
      }

      if let freshChallenge {
        await challenger?.setChallenge(freshChallenge)
      }

      return try await refreshAccessToken(
        clientId: clientId,
        refreshToken: refreshToken,
        dpopNonce: nonce,
        maxRetries: maxRetries - 1
      )
    }
  }
  
  public func refreshAccessToken(
    client: Client,
    refreshToken: IssuanceRefreshToken,
    dpopNonce: Nonce?,
    maxRetries: Int = Constants.MAX_RETRIES
  ) async throws -> (
    IssuanceAccessToken,
	  IssuanceRefreshToken?,
    AuthorizationDetailsIdentifiers?,
    TokenType?,
    Int?,
    Nonce?
  ) {
    return try await refreshAccessToken(
      client: client,
      refreshToken: refreshToken,
      dpopNonce: dpopNonce,
      challenge: nil,
      maxRetries: maxRetries
    )
  }

  private func refreshAccessToken(
    client: Client,
    refreshToken: IssuanceRefreshToken,
    dpopNonce: Nonce?,
    challenge: Nonce?,
    maxRetries: Int
  ) async throws -> (
    IssuanceAccessToken,
	  IssuanceRefreshToken?,
    AuthorizationDetailsIdentifiers?,
    TokenType?,
    Int?,
    Nonce?
  ) {
    let parameters: JSON = JSON([
      Constants.CLIENT_ID_PARAM: client.id,
      Constants.GRANT_TYPE_PARAM: Constants.REFRESH_TOKEN,
      Constants.REFRESH_TOKEN_PARAM: refreshToken.refreshToken
    ].compactMapValues { $0 })
    
    let (attestationHeaders, _, challengeDpopNonce) = try await makeAttestationHeadersIfNeeded(
      for: client,
      clock: Clock(),
      challenge: challenge
    )
    
    do {
      let headers = try await tokenEndPointHeaders(url: tokenEndpoint, dpopNonce: dpopNonce ?? challengeDpopNonce) + attestationHeaders
      let response: ResponseWithHeaders<AccessTokenRequestResponse> = try await service.formPost(
        poster: tokenPoster,
        url: tokenEndpoint,
        headers: headers,
        parameters: parameters.toDictionary().convertToDictionaryOfStrings()
      )
      
      if let freshChallenge = response.attestationChallenge() {
        await challenger?.setChallenge(freshChallenge)
      }

      switch response.body {
      case .success(
        let tokenType,
        let accessToken,
        let refreshToken,
        let refreshTokenExpiresIn,
        let authorizationExpiresIn,
        let expiresIn,
        _,
        let identifiers
      ):
        try ensureDpopIfRequired(tokenType: tokenType)
        return (
          try IssuanceAccessToken(
            accessToken: accessToken,
            tokenType: .init(
              value: tokenType
            ),
            expiresIn: TimeInterval(expiresIn)
          ),
			try IssuanceRefreshToken(
				refreshToken: refreshToken,
        expiresIn: .init(seconds: refreshTokenExpiresIn),
        authorizationExpiresIn: .init(seconds: authorizationExpiresIn)
			),
        identifiers,
        TokenType(
          value: tokenType
        ),
        expiresIn,
        response.dpopNonce()
      )
      case .failure(let error, let errorDescription):
        throw CredentialIssuanceError.pushedAuthorizationRequestFailed(
          error: error,
          errorDescription: errorDescription
        )
      }
    } catch PostError.useDpopNonce(let nonce, let freshChallenge) {
      guard maxRetries > 0 else {
        throw ValidationError.retryFailedAfterDpopNonce
      }

      return try await refreshAccessToken(
        client: client,
        refreshToken: refreshToken,
        dpopNonce: nonce,
        challenge: freshChallenge ?? challenge,
        maxRetries: maxRetries - 1
      )
    } catch PostError.useAttestationNonce(let challenge) {
      guard maxRetries > 0 else {
        throw ValidationError.retryFailedAfterDpopNonce
      }

      return try await refreshAccessToken(
        client: client,
        refreshToken: refreshToken,
        dpopNonce: dpopNonce ?? challengeDpopNonce,
        challenge: challenge,
        maxRetries: maxRetries - 1
      )
    }
  }
  
  public func requestAccessTokenPreAuthFlow(
    preAuthorizedCode: String,
    txCode: TxCode?,
    client: Client,
    transactionCode: String?,
    identifiers: [CredentialConfigurationIdentifier],
    dpopNonce: Nonce?,
    challenge: Nonce?,
    maxRetries: Int = Constants.MAX_RETRIES
  ) async throws -> (
    IssuanceAccessToken,
    IssuanceRefreshToken,
    AuthorizationDetailsIdentifiers?,
    Int?,
    Nonce?
  ) {
      let parameters: JSON = try await preAuthCodeFlow(
        preAuthorizedCode: preAuthorizedCode,
        txCode: txCode,
        client: client,
        transactionCode: transactionCode,
        identifiers: identifiers
      )
      
      do {
        let clientAttestation = try await generateClientAttestationIfNeeded(
          clock: Clock(),
          authServerId: URL(
            string: authorizationServerMetadata.issuer ?? ""
          ),
          challenge: challenge
        )

        let clientAttestationHeaders = clientAttestationHeaders(
          clientAttestation: clientAttestation
        )
        
        let tokenHeaders = try await tokenEndPointHeaders(
          url: tokenEndpoint,
          dpopNonce: dpopNonce
        )
        
        let response: ResponseWithHeaders<AccessTokenRequestResponse> = try await service.formPost(
          poster: tokenPoster,
          url: tokenEndpoint,
          headers: clientAttestationHeaders + tokenHeaders,
          parameters: parameters.toDictionary().convertToDictionaryOfStrings()
        )
        
        if let freshChallenge = response.attestationChallenge() {
          await challenger?.setChallenge(freshChallenge)
        }

        switch response.body {
        case .success(
          let tokenType,
          let accessToken,
          let refreshToken,
          let refreshTokenExpiresIn,
          let authorizationExpiresIn,
          let expiresIn,
          _,
          let identifiers
        ):
          try ensureDpopIfRequired(tokenType: tokenType)
          return (
              try .init(
                accessToken: accessToken,
                tokenType: .init(
                  value: tokenType
                )
              ),
              try .init(
                refreshToken: refreshToken,
                expiresIn: .init(seconds: refreshTokenExpiresIn),
                authorizationExpiresIn: .init(seconds: authorizationExpiresIn)
              ),
              identifiers,
              expiresIn,
              dpopNonce
            )
        case .failure(let error, let errorDescription):
          throw CredentialIssuanceError.pushedAuthorizationRequestFailed(
            error: error,
            errorDescription: errorDescription
          )
        }
      } catch PostError.useDpopNonce(let nonce, let freshChallenge) {
            guard maxRetries > 0 else {
              throw ValidationError.retryFailedAfterDpopNonce
            }

            return try await requestAccessTokenPreAuthFlow(
              preAuthorizedCode: preAuthorizedCode,
              txCode: txCode,
              client: client,
              transactionCode: transactionCode,
              identifiers: identifiers,
              dpopNonce: nonce,
              challenge: freshChallenge ?? challenge,
              maxRetries: maxRetries - 1
            )
      } catch PostError.useAttestationNonce(let challenge) {
            guard maxRetries > 0 else {
              throw ValidationError.retryFailedAfterDpopNonce
            }

            return try await requestAccessTokenPreAuthFlow(
              preAuthorizedCode: preAuthorizedCode,
              txCode: txCode,
              client: client,
              transactionCode: transactionCode,
              identifiers: identifiers,
              dpopNonce: dpopNonce,
              challenge: challenge,
              maxRetries: maxRetries - 1
            )
      }
    }
  
  func toAuthorizationDetail(
    credentialConfigurationIds: [CredentialConfigurationIdentifier]
  ) -> [AuthorizationDetail] {
    credentialConfigurationIds.compactMap { id in
      var locations: [String] = []
      if credentialIssuerIdentifier.url.absoluteString != authorizationServerMetadata.issuer {
        locations.append(credentialIssuerIdentifier.url.absoluteString)
      }
      
      return .init(
        type: .init(
          type: OPENID_CREDENTIAL
        ),
        locations: locations,
        credentialConfigurationId: id.value
      )
    }
  }
}

private extension AuthorizationServerClient {
  
  func clientAttestationHeaders(
    clientAttestation: (ClientAttestationJWT, ClientAttestationPoPJWT, JWK, SigningKeyProxy)?
  ) -> [String: String] {
    guard let clientAttestation = clientAttestation else {
      return [:]
    }
    
    return [
      Constants.OAUTH_CLIENT_ATTESTATION: clientAttestation.0.value,
      Constants.OAUTH_CLIENT_ATTESTATION_POP: clientAttestation.1.jws.compactSerializedString
    ]
  }
  
  func generateClientAttestationIfNeeded(
    clock: ClockType,
    authServerId: URL?,
    challenge: Nonce?
  ) async throws -> (ClientAttestationJWT, ClientAttestationPoPJWT, JWK, SigningKeyProxy)? {
    switch client {
    case .public:
      return nil
    case .attested(_, _, let jwk, let spec, let provider):
      guard let clientAttestationPoPBuilder = config.clientAttestationPoPBuilder else {
        return nil
      }
      
      guard let authServerId = authServerId else {
        return nil
      }
      
      let (attestationJWT, signingKeyProxy) = try await provider(authServerId)
      let popJWT = try await clientAttestationPoPBuilder.buildAttestationPoPJWT(
        for: client,
        algorithm: spec.signingAlgorithm,
        clock: clock,
        authServerId: authServerId,
        challenge: challenge?.value
      )
      
      return (attestationJWT, popJWT, jwk, signingKeyProxy)
    }
  }
  
  private func makeAttestationHeadersIfNeeded(
    for client: Client,
    clock: ClockType,
    challenge: Nonce?
  ) async throws -> ([String: String], SigningKeyProxy?, Nonce?) {
    guard let clientAttestationPoPBuilder = config.clientAttestationPoPBuilder else {
      if config.requireClientAttestation {
        throw ValidationError.clientAttestationRequired(reason: "no clientAttestationPoPBuilder configured on OpenId4VCIConfig")
      }
      return ([:], nil, nil)
    }

    guard
      let issuer = authorizationServerMetadata.issuer,
      let authServerId = URL(string: issuer)
    else {
      if config.requireClientAttestation {
        throw ValidationError.clientAttestationRequired(reason: "authorization server metadata has no valid issuer to audience the PoP JWT to")
      }
      return ([:], nil, nil)
    }

    guard let provider = client.provider() else {
      if config.requireClientAttestation {
        throw ValidationError.clientAttestationRequired(reason: "client is not attestation-capable (no provider)")
      }
      return ([:], nil, nil)
    }

    guard let spec = client.spec() else {
      if config.requireClientAttestation {
        throw ValidationError.clientAttestationRequired(reason: "client is not attestation-capable (no PoP spec)")
      }
      return ([:], nil, nil)
    }

    let fetchedChallenge: (challenge: Nonce, dpopNonce: Nonce?)? = if challenge == nil {
      try await challenger?.getChallenge()
    } else {
      nil
    }

    let (attestationJWT, signingKey) = try await provider(authServerId)

    let popJWT = try await clientAttestationPoPBuilder.buildAttestationPoPJWT(
      for: client,
      algorithm: spec.signingAlgorithm,
      clock: clock,
      authServerId: authServerId,
      challenge: (challenge ?? fetchedChallenge?.challenge)?.value
    )

    return ([
      Constants.OAUTH_CLIENT_ATTESTATION: attestationJWT.value,
      Constants.OAUTH_CLIENT_ATTESTATION_POP: popJWT.jws.compactSerializedString
    ], signingKey, fetchedChallenge?.dpopNonce)
  }
  
  func tokenEndPointHeaders(
    bindingMethod: AuthorizationCodeDPoPBindingMethod = .dpopHeader,
    url: URL?,
    dpopNonce: Nonce? = nil
  ) async throws -> [String: String] {
    // Only include DPoP header when using .dpopHeader binding method
    if let dpopConstructor, let url, bindingMethod == .dpopHeader {
      let jwt = try await dpopConstructor.jwt(
        endpoint: url,
        accessToken: nil,
        nonce: dpopNonce
      )
      return [Constants.DPOP: jwt]
    } else {
      return [:]
    }
  }

  /// Rejects an access token that is not DPoP-bound when the wallet requires DPoP, so that an
  /// authorization server cannot silently downgrade the wallet to a Bearer token (CWE-757).
  /// `TokenType(value:)` maps any value other than `DPoP` (including a missing one) to `.bearer`.
  func ensureDpopIfRequired(tokenType: String?) throws {
    guard config.requireDpop else {
      return
    }
    if TokenType(value: tokenType) != .dpop {
      throw ValidationError.dpopRequiredButNotIssued(tokenType: tokenType)
    }
  }

  func authCodeFlow(
    authorizationCode: AuthorizationCode,
    redirectionURI: URL,
    clientId: String,
    codeVerifier: String,
    identifiers: [CredentialConfigurationIdentifier]
  ) -> JSON {
    
    var params: [String: String?] = [
      Constants.GRANT_TYPE_PARAM: Self.grantAuthorizationCode,
      Constants.AUTHORIZATION_CODE_PARAM: authorizationCode.value,
      Constants.REDIRECT_URI_PARAM: redirectionURI.absoluteString,
      Constants.CLIENT_ID_PARAM: clientId,
      Constants.CODE_VERIFIER_PARAM: codeVerifier
    ]
    
    appendAuthorizationDetailsIfValid(
      to: &params,
      identifiers: identifiers,
      type: .init(type: OPENID_CREDENTIAL)
    )
    
    return JSON(params.filter { $0.value != nil })
  }
  
  func preAuthCodeFlow(
    preAuthorizedCode: String,
    txCode: TxCode?,
    client: Client,
    transactionCode: String?,
    identifiers: [CredentialConfigurationIdentifier]
  ) async throws -> JSON {
    var params: [String: String?] = [
      Constants.CLIENT_ID_PARAM: client.id,
      Constants.GRANT_TYPE_PARAM: Constants.GRANT_TYPE_PARAM_VALUE,
      Constants.PRE_AUTHORIZED_CODE_PARAM: preAuthorizedCode
    ]
    
    if txCode != nil {
      params[Constants.TX_CODE_PARAM] = transactionCode
    }
    
    appendAuthorizationDetailsIfValid(
      to: &params,
      identifiers: identifiers,
      type: .init(type: OPENID_CREDENTIAL)
    )
    
    return JSON(params.filter { $0.value != nil })
  }
  
  func appendAuthorizationDetailsIfValid(
    to params: inout [String: String?],
    identifiers: [CredentialConfigurationIdentifier],
    type: AuthorizationType
  ) {
    
    guard !identifiers.isEmpty else { return }
    
    let formParameterString = identifiers
      .convertToAuthorizationDetails(withType: type)
      .toFormParameterString()
    
    if let formParameterString = formParameterString, !formParameterString.isEmpty {
      params[Constants.AUTHORIZATION_DETAILS] = formParameterString
    }
  }
}

extension Array where Element == CredentialConfigurationIdentifier {
  func convertToAuthorizationDetails(withType type: AuthorizationType) -> [AuthorizationDetail] {
    return self.map { identifier in
      AuthorizationDetail(
        type: type,
        locations: [],
        credentialConfigurationId: identifier.value
      )
    }
  }
}

extension Array where Element == AuthorizationDetail {
  func toFormParameterString() -> String? {
    let encoder = JSONEncoder()
    encoder.outputFormatting = .sortedKeys
    
    do {
      let jsonData = try encoder.encode(self.map(OpenIdCredentialAuthorizationDetail.init))
      // Return plain JSON. FormPost form-encodes every value when it builds
      // the request body, so encoding here would encode it twice (#421).
      return String(data: jsonData, encoding: .utf8)
    } catch {}
    return nil
  }
}

/// Wire format of an `openid_credential` authorization detail
/// (OpenID4VCI 1.0, section 5.1.1 and RFC 9396).
private struct OpenIdCredentialAuthorizationDetail: Encodable {
  let type: String
  let credentialConfigurationId: String
  let locations: [String]?

  init(_ detail: AuthorizationDetail) {
    type = detail.type.type
    credentialConfigurationId = detail.credentialConfigurationId
    locations = detail.locations.isEmpty ? nil : detail.locations
  }

  enum CodingKeys: String, CodingKey {
    case type
    case credentialConfigurationId = "credential_configuration_id"
    case locations
  }
}
