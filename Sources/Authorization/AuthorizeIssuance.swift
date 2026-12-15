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

protocol AuthorizeIssuanceType: Sendable {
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
  ///   - grant: Grants used to authorize the request.
  ///   - request: The request that needs authorization.
  ///   - authorizationCode: The unauthorized request containing the authorization code.
  ///   - authorizationDetailsInTokenRequest: Additional authorization details for the token request.
  /// - Returns: A result containing either an `AuthorizedRequest` if successful or an `Error` otherwise.
  func authorizeWithAuthorizationCode(
    grant: Grants,
    request: AuthorizationRequested,
    authorizationCode: AuthorizationCode,
    authorizationDetailsInTokenRequest: AuthorizationDetailsInTokenRequest
  ) async throws -> AuthorizedRequest
}

internal actor AuthorizeIssuance: AuthorizeIssuanceType {
  
  let config: OpenId4VCIConfig
  let authorizer: AuthorizationServerClientType
  let challenger: ChallengeEndpointClientType?
  let issuerMetadata: CredentialIssuerMetadata
  
  init(
    config: OpenId4VCIConfig,
    authorizer: AuthorizationServerClientType,
    challenger: ChallengeEndpointClientType?,
    issuerMetadata: CredentialIssuerMetadata
  ) {
    self.config = config
    self.authorizer = authorizer
    self.challenger = challenger
    self.issuerMetadata = issuerMetadata
  }
  
  func prepareAuthorizationRequest(
    credentialOffer: CredentialOffer,
    additionalAuthorizationParameters: [String: String]?
  ) async throws -> AuthorizationRequested {
    
    let issuerState: String? = getIssuerState(from: credentialOffer)
    let (scopes, identifiers) = try scopesAndCredentialConfigurationIds(
      credentialOffer: credentialOffer
    )

    let parUsage = config.parUsage
    let bindingMethod = config.authorizationCodeDPoPBindingMethod

    // Determine if PAR should be used based on wallet policy and server support
    let serverSupportsPar = credentialOffer.authorizationServerMetadata.authorizationServerSupportsPar
    let usePar: Bool
    switch parUsage {
    case .never:
      usePar = false
    case .ifSupported:
      usePar = serverSupportsPar
    case .required:
      guard credentialOffer.authorizationServerMetadata.pushedAuthorizationRequestEndpointURI != nil else {
        throw ValidationError.parRequired
      }
      usePar = true
    }

    let state = StateValue().value

    let asMetadata = credentialOffer.authorizationServerMetadata
    let expectedIssuer = asMetadata.issuer.flatMap { URL(string: $0) }
    let issSupported = asMetadata.authorizationResponseIssParameterSupported
    let issRequired: Bool
    switch config.authResponseIssChecking {
    case .never:
      issRequired = false
    case .ifSupported:
      issRequired = issSupported
    case .required:
      // Fail before the user is redirected to an AS that will never send `iss`.
      guard issSupported else {
        throw ValidationError.issParameterNotSupported(issuer: asMetadata.issuer ?? "unknown")
      }
      issRequired = true
    }

    if usePar {
      return try await handlePARAuthorization(
        bindingMethod: bindingMethod,
        credentialOffer: credentialOffer,
        scopes: scopes,
        credentialConfigurationIdentifiers: identifiers,
        issuerState: issuerState,
        state: state,
        expectedIssuer: expectedIssuer,
        issRequired: issRequired,
        additionalAuthorizationParameters: additionalAuthorizationParameters
      )

    } else {
      return try await handleStandardAuthorization(
        bindingMethod: bindingMethod,
        scopes: scopes,
        credentialConfigurationIdentifiers: credentialOffer.credentialConfigurationIdentifiers,
        issuerState: issuerState,
        state: state,
        expectedIssuer: expectedIssuer,
        issRequired: issRequired,
        additionalAuthorizationParameters: additionalAuthorizationParameters
      )
    }
  }
  
  func authorizeWithPreAuthorizationCode(
    credentialOffer: CredentialOffer,
    authorizationCode: IssuanceAuthorization,
    client: Client,
    transactionCode: String?,
    authorizationDetailsInTokenRequest: AuthorizationDetailsInTokenRequest
  ) async throws -> AuthorizedRequest {
    switch authorizationCode {
    case .preAuthorizationCode(let authorisation, let txCode):
        if let transactionCode, let txCode {
          if let length = txCode.length, length != transactionCode.count {
            throw ValidationError.error(
              reason: "Expected transaction code length is \(length) but code of length \(transactionCode.count) passed"
            )
          }
        }
        
        let credConfigIdsAsAuthDetails: [CredentialConfigurationIdentifier] = switch authorizationDetailsInTokenRequest {
        case .doNotInclude: []
        case .include(let filter): credentialOffer.credentialConfigurationIdentifiers.filter(filter)
        }
        
        let challenge = try? await challenger?.getChallenge()
        let (
            accessToken,
            refreshToken,
            identifiers,
            expiresIn,
            dPopNonce
          ) = try await authorizer.requestAccessTokenPreAuthFlow(
            preAuthorizedCode: authorisation,
            txCode: txCode,
            client: client,
            transactionCode: transactionCode,
            identifiers: credConfigIdsAsAuthDetails,
            dpopNonce: challenge?.dpopNonce,
            challenge: challenge?.challenge,
            maxRetries: Constants.MAX_RETRIES
        )
        
          return AuthorizedRequest(
              accessToken: try .init(
                accessToken: accessToken.accessToken,
                tokenType: accessToken.tokenType,
                expiresIn: expiresIn?.asTimeInterval ?? .zero
              ),
              refreshToken: try .init(
                refreshToken: refreshToken.refreshToken,
                authorizationExpiresIn: refreshToken.authorizationExpiresIn
              ),
              credentialIdentifiers: identifiers,
              timeStamp: Date().timeIntervalSinceReferenceDate,
              dPopNonce: dPopNonce,
              grantType: .init(grant: credentialOffer.grants)
            )
    default:
      throw ValidationError.error(
        reason: "Invalid issuance authorisation, pre authorisation supported only"
      )
    }
  }
  
  func authorizeWithAuthorizationCode(
    grant: Grants,
    request: AuthorizationRequested,
    authorizationCode: AuthorizationCode,
    authorizationDetailsInTokenRequest: AuthorizationDetailsInTokenRequest
  ) async throws -> AuthorizedRequest {
    let credConfigIdsAsAuthDetails: [CredentialConfigurationIdentifier] = switch authorizationDetailsInTokenRequest {
    case .doNotInclude: []
    case .include(let filter): request.configurationIds.filter(filter)
    }
    
    let challenge = try? await challenger?.getChallenge()
    let response: (
      accessToken: IssuanceAccessToken,
      refreshToken: IssuanceRefreshToken,
      identifiers: AuthorizationDetailsIdentifiers?,
      tokenType: TokenType?,
      expiresIn: Int?,
      dPopNonce: Nonce?
    ) = try await authorizer.requestAccessTokenAuthFlow(
      authorizationCode: authorizationCode,
      codeVerifier: request.pkceVerifier.codeVerifier,
      identifiers: credConfigIdsAsAuthDetails,
      dpopNonce: challenge?.dpopNonce ?? request.dpopNonce,
      challenge: challenge?.challenge,
      maxRetries: Constants.MAX_RETRIES
    )
    
    return AuthorizedRequest(
      accessToken: try .init(
        accessToken: response.accessToken.accessToken,
        tokenType: response.tokenType,
        expiresIn: TimeInterval(response.expiresIn ?? .zero)
      ),
      refreshToken: try .init(
        refreshToken: response.refreshToken.refreshToken,
        authorizationExpiresIn: response.refreshToken.authorizationExpiresIn
      ),
      credentialIdentifiers: response.identifiers,
      timeStamp: Date().timeIntervalSinceReferenceDate,
      dPopNonce: response.dPopNonce,
      grantType: .init(grant: grant)
    )
  }
}

private extension AuthorizeIssuance {
  func scopesAndCredentialConfigurationIds(credentialOffer: CredentialOffer) throws -> ([Scope], [CredentialConfigurationIdentifier]) {
    var scopes = [Scope]()
    var configurationIdentifiers = [CredentialConfigurationIdentifier]()
    
    func credentialConfigurationById(id: CredentialConfigurationIdentifier) throws -> CredentialSupported {
      let issuerMetadata = credentialOffer.credentialIssuerMetadata
      return try unwrapOrThrow(issuerMetadata.credentialsSupported[id], error: ValidationError.error(reason: "\(id) was not found within issuer metadata"))
    }
    
    for id in credentialOffer.credentialConfigurationIdentifiers {
      let credentialConfiguration = try credentialConfigurationById(id: id)
      switch config.authorizeIssuanceConfig {
      case .favorScopes:
        if let scope = credentialConfiguration.getScope() {
          scopes.append(
            try Scope(
              scope
            )
          )
        } else {
          configurationIdentifiers.append(id)
        }
      case .authorizationDetails:
        configurationIdentifiers.append(id)
      }
    }
    return (scopes, configurationIdentifiers)
  }
  
  private func getIssuerState(from offer: CredentialOffer) -> String? {
    switch offer.grants {
    case .authorizationCode(let code),
         .both(let code, _):
      return code.issuerState
    default:
      return nil
    }
  }
  
  private func handlePARAuthorization(
    bindingMethod: AuthorizationCodeDPoPBindingMethod,
    credentialOffer: CredentialOffer,
    scopes: [Scope],
    credentialConfigurationIdentifiers: [CredentialConfigurationIdentifier],
    issuerState: String?,
    state: String,
    expectedIssuer: URL?,
    issRequired: Bool,
    additionalAuthorizationParameters: [String: String]? = nil
  ) async throws -> AuthorizationRequested {
      let resource: String? = issuerMetadata.authorizationServers.map { _ in
        credentialOffer.credentialIssuerIdentifier.url.absoluteString
      }

      let challenge = try? await challenger?.getChallenge()

      let result: (
        verifier: PKCEVerifier,
        code: AuthorizationCodeURL,
        dPopNonce: Nonce?
      ) = try await authorizer.submitPushedAuthorizationRequest(
        bindingMethod: bindingMethod,
        scopes: scopes,
        credentialConfigurationIdentifiers: credentialConfigurationIdentifiers,
        state: state,
        issuerState: issuerState,
        resource: resource,
        dpopNonce: challenge?.dpopNonce,
        challenge: challenge?.challenge,
        maxRetries: Constants.MAX_RETRIES,
        additionalAuthorizationParameters: additionalAuthorizationParameters ?? [:]
      )

      return AuthorizationRequested(
            credentials: try credentialConfigurationIdentifiers.map {
              try CredentialIdentifier(value: $0.value)
            },
            authorizationCodeURL: result.code,
            pkceVerifier: result.verifier,
            state: state,
            configurationIds: credentialConfigurationIdentifiers,
            dpopNonce: result.dPopNonce,
            expectedIssuer: expectedIssuer,
            issParameterRequired: issRequired
        )
  }

  private func handleStandardAuthorization(
    bindingMethod: AuthorizationCodeDPoPBindingMethod,
    scopes: [Scope],
    credentialConfigurationIdentifiers: [CredentialConfigurationIdentifier],
    issuerState: String?,
    state: String,
    expectedIssuer: URL?,
    issRequired: Bool,
    additionalAuthorizationParameters: [String: String]? = nil
  ) async throws -> AuthorizationRequested {
      let result: (
        verifier: PKCEVerifier,
        code: AuthorizationCodeURL
      ) = try await authorizer.authorizationRequestUrl(
        scopes: scopes,
        credentialConfigurationIdentifiers: credentialConfigurationIdentifiers,
        state: state,
        issuerState: issuerState,
        bindingMethod: bindingMethod,
        additionalAuthorizationParameters: additionalAuthorizationParameters ?? [:]
      )

      return AuthorizationRequested(
        credentials: try credentialConfigurationIdentifiers.map {
            try CredentialIdentifier(value: $0.value)
        },
        authorizationCodeURL: result.code,
        pkceVerifier: result.verifier,
        state: state,
        configurationIds: credentialConfigurationIdentifiers,
        expectedIssuer: expectedIssuer,
        issParameterRequired: issRequired
      )
  }
}
