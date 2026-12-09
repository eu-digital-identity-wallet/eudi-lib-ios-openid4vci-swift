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
import XCTest
import JOSESwift

@testable import OpenID4VCI

class IssuanceAuthorizationTest: XCTestCase {
  
  let config: OpenId4VCIConfig = .init(
    client: attestionClient,
    authFlowRedirectionURI: URL(string: "urn:ietf:wg:oauth:2.0:oob")!,
    authorizeIssuanceConfig: .favorScopes
  )
  
  func testPushAuthorizationCodeRequestPlacementSuccessful() async throws {
    
    // Given
    guard let offer = await TestsConstants.createMockCredentialOffer() else {
      XCTAssert(false, "Unable to resolve credential offer")
      return
    }
    
    // When
    let issuer = try Issuer(
      authorizationServerMetadata: offer.authorizationServerMetadata,
      issuerMetadata: offer.credentialIssuerMetadata,
      config: config,
      parPoster: Poster(
        session: NetworkingMock(
          path: "pushed_authorization_request_response",
          extension: "json"
        )
      ),
      dpopConstructor: dpopConstructor(
        algorithms: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported
      )
    )
    
    // Then
    do {
    let parRequested: AuthorizationRequested = try await issuer.prepareAuthorizationRequest(
      credentialOffer: offer,
      additionalAuthorizationParameters: nil
    )
      let requestUrl = parRequested.authorizationCodeURL.url.queryParameters["request_uri"]
      XCTAssertNotNil(requestUrl)
      XCTAssertEqual(
        Set(parRequested.authorizationCodeURL.url.queryParameters.keys),
        [AuthorizationCodeURL.PARAM_CLIENT_ID, AuthorizationCodeURL.PARAM_REQUEST_URI]
      )
    } catch {
      XCTAssert(false, "parRequested failed")
    }
  }
  
  func testPushAuthorizationCodeRequestPlacementFailed() async throws {
    
    // Given
    guard let offer = await TestsConstants.createMockCredentialOffer() else {
      XCTAssert(false, "Unable to resolve credential offer")
      return
    }
    
    // When
    let issuer = try Issuer(
      authorizationServerMetadata: offer.authorizationServerMetadata,
      issuerMetadata: offer.credentialIssuerMetadata,
      config: config,
      parPoster: Poster(
        session: NetworkingMock(
          path: "test",
          extension: "json"
        )
      ),
      dpopConstructor: dpopConstructor(
        algorithms: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported
      )
    )
    
    // Then
    do {
    _ = try await issuer.prepareAuthorizationRequest(
      credentialOffer: offer,
      additionalAuthorizationParameters: nil
    )
    
      XCTAssert(false, "Expected failure")
    } catch {
      XCTAssertTrue(true, error.localizedDescription)
    }
  }
  
  func testAccessTokenAcquisitionNoProofRequiredSuccess() async throws {
    
    // Given
    guard let offer = await TestsConstants.createMockCredentialOffer() else {
      XCTAssert(false, "Unable to resolve credential offer")
      return
    }
    
    // When
    let issuer = try Issuer(
      authorizationServerMetadata: offer.authorizationServerMetadata,
      issuerMetadata: offer.credentialIssuerMetadata,
      config: config,
      parPoster: Poster(
        session: NetworkingMock(
          path: "pushed_authorization_request_response",
          extension: "json"
        )
      ),
      tokenPoster: Poster(
        session: NetworkingMock(
          path: "access_token_request_response_no_proof",
          extension: "json"
        )
      ),
      dpopConstructor: dpopConstructor(
        algorithms: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported
      )
    )
    
    do {
      let authorizedRequest = try await issuer.authorizeWithAuthorizationCode(
        serverState: TestsConstants.unAuthorizedRequest.state,
        request: TestsConstants.unAuthorizedRequest,
        authorizationCode: try AuthorizationCode(value: "MZqG9bsQ8UALhsGNlY39Yw=="),
        grant: offer.grants!
      )
      
        XCTAssert(true, "Got access token: \(authorizedRequest.accessToken)")
      
    } catch {
      XCTAssert(false, error.localizedDescription)
    }
  }
  
  func testAccessTokenAcquisitionProofRequiredSuccess() async throws {
    
    // Given
    guard let offer = await TestsConstants.createMockCredentialOffer() else {
      XCTAssert(false, "Unable to resolve credential offer")
      return
    }
    
    // When
    let issuer = try Issuer(
      authorizationServerMetadata: offer.authorizationServerMetadata,
      issuerMetadata: offer.credentialIssuerMetadata,
      config: config,
      parPoster: Poster(
        session: NetworkingMock(
          path: "pushed_authorization_request_response",
          extension: "json"
        )
      ),
      tokenPoster: Poster(
        session: NetworkingMock(
          path: "access_token_request_response",
          extension: "json"
        )
      ),
      dpopConstructor: dpopConstructor(
        algorithms: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported
      )
    )
    
    do {
      let authorizedRequest = try await issuer.authorizeWithAuthorizationCode(
        serverState: TestsConstants.unAuthorizedRequest.state,
        request: TestsConstants.unAuthorizedRequest,
        authorizationCode: try AuthorizationCode(value: "MZqG9bsQ8UALhsGNlY39Yw=="),
        grant: offer.grants!
      )
      
        XCTAssert(true, "Got access token: \(authorizedRequest.accessToken)")
    } catch {
      XCTAssert(false, error.localizedDescription)
    }
  }
  
  func testAccessTokenAcquisitionProofRequiredFailure() async throws {
    
    // Given
    guard let offer = await TestsConstants.createMockCredentialOffer() else {
      XCTAssert(false, "Unable to resolve credential offer")
      return
    }
    
    // When
    let issuer = try Issuer(
      authorizationServerMetadata: offer.authorizationServerMetadata,
      issuerMetadata: offer.credentialIssuerMetadata,
      config: config,
      parPoster: Poster(
        session: NetworkingMock(
          path: "pushed_authorization_request_response",
          extension: "json"
        )
      ),
      tokenPoster: Poster(
        session: NetworkingMock(
          path: "test",
          extension: "json"
        )
      ),
      dpopConstructor: dpopConstructor(
        algorithms: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported
      )
    )
    
    do {
      _ = try await issuer.authorizeWithAuthorizationCode(
        serverState: TestsConstants.unAuthorizedRequest.state,
        request: TestsConstants.unAuthorizedRequest,
        authorizationCode: try AuthorizationCode(value: "MZqG9bsQ8UALhsGNlY39Yw=="),
        grant: offer.grants!
      )
        XCTAssert(false, "Did not expect success")
    } catch {
      XCTAssert(true, "Got expected failure: \(error.localizedDescription)")
    }
  }
  
  func testSuccessfulAuthorizationWithPreAuthorizationCodeFlow() async throws {
    
    // Given
    guard let offer = await TestsConstants.createMockPreAuthCredentialOffer() else {
      XCTAssert(false, "Unable to resolve credential offer")
      return
    }
    
    // When
    let issuer = try Issuer(
      authorizationServerMetadata: offer.authorizationServerMetadata,
      issuerMetadata: offer.credentialIssuerMetadata,
      config: config,
      parPoster: Poster(
        session: NetworkingThrowingMock()
      ),
      tokenPoster: Poster(
        session: NetworkingMock(
          path: "access_token_request_response_no_proof",
          extension: "json"
        )
      ),
      dpopConstructor: dpopConstructor(
        algorithms: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported
      )
    )
    
    let grants = offer.grants
    var code: Grants.PreAuthorizedCode!
    switch grants {
    case .preAuthorizedCode(let preAuthorizedCode):
      code = preAuthorizedCode
    case .both(_, let preAuthorizedCode):
      code = preAuthorizedCode
    default:
      XCTAssert(false, "Unexpected grant type")
    }
    
    do {
    let request: AuthorizedRequest = try await issuer.authorizeWithPreAuthorizationCode(
      credentialOffer: offer,
      authorizationCode: try .init(
        preAuthorizationCode: code.preAuthorizedCode,
        txCode: code.txCode
      ),
      client: attestionClient,
      transactionCode: "123456"
    )
    
      XCTAssert(true, "Got access token: \(request.accessToken)")
    } catch {
      XCTAssert(false, error.localizedDescription)
    }
  }

  func testSuccessfulAuthorizationWithPreAuthorizationCodeFlowWhenTxCodeHasNoLength() async throws {

    // Given
    guard let offer = await TestsConstants.createMockPreAuthCredentialOffer() else {
      XCTAssert(false, "Unable to resolve credential offer")
      return
    }

    // When
    let issuer = try Issuer(
      authorizationServerMetadata: offer.authorizationServerMetadata,
      issuerMetadata: offer.credentialIssuerMetadata,
      config: config,
      parPoster: Poster(
        session: NetworkingThrowingMock()
      ),
      tokenPoster: Poster(
        session: NetworkingMock(
          path: "access_token_request_response_no_proof",
          extension: "json"
        )
      ),
      dpopConstructor: dpopConstructor(
        algorithms: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported
      )
    )

    do {
      _ = try await issuer.authorizeWithPreAuthorizationCode(
        credentialOffer: offer,
        authorizationCode: try .init(
          preAuthorizationCode: "1234-1234",
          txCode: .init(inputMode: .numeric, length: nil, description: nil)
        ),
        client: attestionClient,
        transactionCode: "12345"
      )
    } catch {
      XCTFail(error.localizedDescription)
    }
  }

  func testAuthorizationWithPreAuthorizationCodeFlowFailsWhenTxCodeLengthDiffers() async throws {

    // Given
    guard let offer = await TestsConstants.createMockPreAuthCredentialOffer() else {
      XCTAssert(false, "Unable to resolve credential offer")
      return
    }

    // When
    let issuer = try Issuer(
      authorizationServerMetadata: offer.authorizationServerMetadata,
      issuerMetadata: offer.credentialIssuerMetadata,
      config: config,
      parPoster: Poster(
        session: NetworkingThrowingMock()
      ),
      tokenPoster: Poster(
        session: NetworkingMock(
          path: "access_token_request_response_no_proof",
          extension: "json"
        )
      ),
      dpopConstructor: dpopConstructor(
        algorithms: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported
      )
    )

    do {
      _ = try await issuer.authorizeWithPreAuthorizationCode(
        credentialOffer: offer,
        authorizationCode: try .init(
          preAuthorizationCode: "1234-1234",
          txCode: .init(inputMode: .numeric, length: 4, description: nil)
        ),
        client: attestionClient,
        transactionCode: "12345"
      )
      XCTFail("Expected a transaction code length error")
    } catch ValidationError.error(let reason) {
      XCTAssertEqual(reason, "Expected transaction code length is 4 but code of length 5 passed")
    }
  }
  
  func testThirdPartyIssuerSuccessfulAuthorizationWithPreAuthorizationCodeFlow() async throws {
    
    /// Replace the url string below with the one you can generate here: https://trial.authlete.net/api/offer/issue
    /// login/pass: inga (for both)
    /// Credential Configuration IDs: Just leave "IdentityCredential"
    /// Authorization Code Grant: unchecked
    /// Pre-Authorized Code Grant: check
    ///   Value: 12345
    ///   Input Mode: numeric
    ///   Description: "hello world"
    ///
    /// Submit
    ///
    let urlString = """
    """
    
    if urlString.isEmpty {
      XCTExpectFailure()
      XCTAssert(false, "urlString cannot be empty")
      return
    }
    
    let resolver = CredentialOfferRequestResolver()
    let resolution = await resolver
      .resolve(
        source: try .init(
          urlString: urlString
        ),
        policy: .ignoreSigned
      )
    
    let offer: CredentialOffer = try resolution.get()
    let issuerMetadata = offer.credentialIssuerMetadata
    let issuer = try Issuer(
      authorizationServerMetadata: offer.authorizationServerMetadata,
      issuerMetadata: issuerMetadata,
      config: config,
      dpopConstructor: dpopConstructor(
        algorithms: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported
      )
    )
    
    let grants = offer.grants
    var code: Grants.PreAuthorizedCode!
    switch grants {
    case .preAuthorizedCode(let preAuthorizedCode):
      code = preAuthorizedCode
    case .both(_, let preAuthorizedCode):
      code = preAuthorizedCode
    default:
      XCTAssert(false, "Unexpected grant type")
    }
    
    let privateKey = try KeyController.generateRSAPrivateKey()
    let publicKey = try KeyController.generateRSAPublicKey(from: privateKey)
    
    let alg = JWSAlgorithm(.RS256)
    let _ = try RSAPublicKey(
      publicKey: publicKey,
      additionalParameters: [
        "alg": alg.name,
        "use": "sig",
        "kid": UUID().uuidString
      ])
    
    let bindingKey: BindingKey = .jwtKeyAttestation(
      algorithm: alg,
      keyAttestationJWT: { _ in
        try .init(jws: .init(compactSerialization: TestsConstants.ketAttestationJWT))
      },
      privateKey: .secKey(privateKey),
      issuer: "218232426"
    )
    
    let payload: IssuanceRequestPayload = .configurationBased(
      credentialConfigurationIdentifier: try CredentialConfigurationIdentifier(
        value: "org.iso.18013.5.1.mDL"
      )
    )
    
    do {
    let request: AuthorizedRequest = try await issuer.authorizeWithPreAuthorizationCode(
      credentialOffer: offer,
      authorizationCode: try .init(
        preAuthorizationCode: code.preAuthorizedCode,
        txCode: code.txCode
      ),
      client: attestionClient,
      transactionCode: "12345"
    )
    
    let requestSingleResult: SubmittedRequest = try await issuer.requestCredential(
      request: request,
      bindingKeys: [bindingKey],
      requestPayload: payload,
      responseEncryptionSpecProvider: {
        Issuer.createResponseEncryptionSpec($0)
      }
    )

      switch requestSingleResult {
      case .success(let response):
        print(response.credentialResponses.map { try! $0.toDictionary() })
        XCTAssertTrue(true)
      default:
        XCTAssert(false, "Unexpected request type")
      }
    } catch {
      XCTAssert(false, error.localizedDescription)
    }
  }
  
  func testThirdPartyIssuerSuccessfulAuthorizationWithPreAuthorizationCodeFlowAttested() async throws {
    
    /// Replace the url string below with the one you can generate here: https://trial.authlete.net/api/offer/issue
    /// login/pass: inga (for both)
    /// Credential Configuration IDs: Just leave "IdentityCredential"
    /// Authorization Code Grant: unchecked
    /// Pre-Authorized Code Grant: check
    ///   Value: 12345
    ///   Input Mode: numeric
    ///   Description: "hello world"
    ///
    /// Submit
    ///
    let urlString = """
    """
    
    if urlString.isEmpty {
      XCTExpectFailure()
      XCTAssert(false, "urlString cannot be empty")
      return
    }
    
    let privateKey = try KeyController.generateRSAPrivateKey()
    let publicKey = try KeyController.generateRSAPublicKey(from: privateKey)
    let privateKeyProxy: SigningKeyProxy = .secKey(privateKey)
    
    let alg = JWSAlgorithm(.RS256)
    let _ = try RSAPublicKey(
      publicKey: publicKey,
      additionalParameters: [
        "alg": alg.name,
        "use": "sig",
        "kid": UUID().uuidString
      ])
    
    let bindingKey: BindingKey = .jwtKeyAttestation(
      algorithm: alg,
      keyAttestationJWT: { _ in
        try .init(jws: .init(compactSerialization: TestsConstants.ketAttestationJWT))
      },
      privateKey: privateKeyProxy,
      issuer: "track2_full"
    )
    
    let resolver = CredentialOfferRequestResolver()
    let resolution = await resolver
      .resolve(
        source: try .init(
          urlString: urlString
        ),
        policy: .ignoreSigned
      )
    
    let attestationConfig: OpenId4VCIConfig = .init(
      client: attestionClient,
      authFlowRedirectionURI: URL(string: "urn:ietf:wg:oauth:2.0:oob")!,
      authorizeIssuanceConfig: .favorScopes,
      clientAttestationPoPBuilder: DefaultClientAttestationPoPBuilder()
    )
    
    let offer: CredentialOffer = try resolution.get()
    let issuerMetadata = offer.credentialIssuerMetadata
    let issuer = try Issuer(
      authorizationServerMetadata: offer.authorizationServerMetadata,
      issuerMetadata: issuerMetadata,
      config: attestationConfig,
      dpopConstructor: dpopConstructor(
        algorithms: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported
      )
    )
    
    let grants = offer.grants
    var code: Grants.PreAuthorizedCode!
    switch grants {
    case .preAuthorizedCode(let preAuthorizedCode):
      code = preAuthorizedCode
    case .both(_, let preAuthorizedCode):
      code = preAuthorizedCode
    default:
      XCTAssert(false, "Unexpected grant type")
    }
    
    do {
    let request: AuthorizedRequest = try await issuer.authorizeWithPreAuthorizationCode(
      credentialOffer: offer,
      authorizationCode: try .init(
        preAuthorizationCode: code.preAuthorizedCode,
        txCode: code.txCode
      ),
      client: attestationConfig.client,
      transactionCode: "12345",
      authorizationDetailsInTokenRequest: .include(filter: { _ in true })
    )
    
      let payload: IssuanceRequestPayload = .configurationBased(
        credentialConfigurationIdentifier: try CredentialConfigurationIdentifier(
          value: "org.iso.18013.5.1.mDL"
        )
      )
      
      let requestSingleResult: SubmittedRequest = try await issuer.requestCredential(
        request: request,
        bindingKeys: [bindingKey],
        requestPayload: payload,
        responseEncryptionSpecProvider: {
          Issuer.createResponseEncryptionSpec($0)
        }
      )

        switch requestSingleResult {
        case .success(let response):
          print(response.credentialResponses.map { try! $0.toDictionary() })
          XCTAssertTrue(true)
        default:
          XCTAssert(false, "Unexpected request type")
        }
    } catch {
      XCTAssert(false, error.localizedDescription)
    }
  }
  
  func testTestIssuerSuccessfulAuthorizationWithPreAuthorizationCodeFlow() async throws {

    /// Replace the url string below with the one you can generate here: https://dev.tester.issuer.eudiw.dev/
    let urlString = """
    """

    if urlString.isEmpty {
      XCTExpectFailure()
      XCTAssert(false, "urlString cannot be empty")
      return
    }

    let resolver = CredentialOfferRequestResolver()
    let resolution = await resolver
      .resolve(
        source: try .init(
          urlString: urlString
        ),
        policy: .ignoreSigned
      )

    let offer: CredentialOffer = try resolution.get()
    let issuerMetadata = offer.credentialIssuerMetadata
    let issuer = try Issuer(
      authorizationServerMetadata: offer.authorizationServerMetadata,
      issuerMetadata: issuerMetadata,
      config: config,
      dpopConstructor: dpopConstructor(
        algorithms: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported
      )
    )

    let grants = offer.grants
    var code: Grants.PreAuthorizedCode!
    switch grants {
    case .preAuthorizedCode(let preAuthorizedCode):
      code = preAuthorizedCode
    case .both(_, let preAuthorizedCode):
      code = preAuthorizedCode
    default:
      XCTAssert(false, "Unexpected grant type")
    }

    let privateKey = try KeyController.generateECDHPrivateKey()
    let publicKey = try KeyController.generateECDHPublicKey(from: privateKey)

    let alg = JWSAlgorithm(.ES256)
    let _ = try ECPublicKey(
      publicKey: publicKey,
      additionalParameters: [
        "alg": alg.name,
        "use": "sig",
        "kid": UUID().uuidString
    ])

    let bindingKey: BindingKey = .jwtKeyAttestation(
      algorithm: alg,
      keyAttestationJWT: { _ in
        try .init(jws: .init(compactSerialization: TestsConstants.ketAttestationJWT))
      },
      privateKey: .secKey(privateKey),
      issuer: "218232426"
    )
    
    let payload: IssuanceRequestPayload = .configurationBased(
      credentialConfigurationIdentifier: try CredentialConfigurationIdentifier(
        value: offer.credentialConfigurationIdentifiers.first!.value
      )
    )
    
    do {
    /// Change the transaction code with the one obtained https://dev.tester.issuer.eudiw.dev/
    let request: AuthorizedRequest = try await issuer.authorizeWithPreAuthorizationCode(
      credentialOffer: offer,
      authorizationCode: try .init(
        preAuthorizationCode: code.preAuthorizedCode,
        txCode: code.txCode
      ),
      client: attestionClient,
      transactionCode: "12345"
    )

    let requestSingleResult: SubmittedRequest = try await issuer.requestCredential(
      request: request,
      bindingKeys: [bindingKey],
      requestPayload: payload,
      responseEncryptionSpecProvider: {
        Issuer.createResponseEncryptionSpec($0)
    })

      switch requestSingleResult {
      case .success(let response):
        print(response.credentialResponses.map { try! $0.toDictionary() })
        XCTAssertTrue(true)
      default:
        XCTAssert(false, "Unexpected request type")
      }
    } catch {
      XCTAssert(false, error.localizedDescription)
    }
  }

  func testThirdPartyIssuerSuccessfulAuthorizationWithPreAuthorizationCodeFlowWithDPoP() async throws {
    
    /// Replace the url string below with the one you can generate here: https://trial.authlete.net/api/offer/issue
    /// login/pass: inga (for both)
    /// Credential Configuration IDs: Just leave "IdentityCredential"
    /// Authorization Code Grant: unchecked
    /// Pre-Authorized Code Grant: check
    ///   Value: 12345
    ///   Input Mode: numeric
    ///   Description: "hello world"
    ///
    /// Submit
    ///
    let urlString = """
    """
    
    if urlString.isEmpty {
      XCTExpectFailure()
      XCTAssert(false, "urlString cannot be empty")
      return
    }
    
    let resolver = CredentialOfferRequestResolver()
    let resolution = await resolver
      .resolve(
        source: try .init(
          urlString: urlString
        ),
        policy: .ignoreSigned
      )
    
    let privateKey = try KeyController.generateECDHPrivateKey()
    let publicKey = try KeyController.generateECDHPublicKey(from: privateKey)
    
    let alg = JWSAlgorithm(.ES256)
    let _ = try ECPublicKey(
      publicKey: publicKey,
      additionalParameters: [
        "alg": alg.name,
        "use": "sig",
        "kid": UUID().uuidString
      ])
    
    let offer: CredentialOffer = try resolution.get()
    let issuerMetadata = offer.credentialIssuerMetadata
    let issuer = try Issuer(
      authorizationServerMetadata: offer.authorizationServerMetadata,
      issuerMetadata: issuerMetadata,
      config: config,
      dpopConstructor: dpopConstructor(
        algorithms: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported
      )
    )
    
    let grants = offer.grants
    var code: Grants.PreAuthorizedCode!
    switch grants {
    case .preAuthorizedCode(let preAuthorizedCode):
      code = preAuthorizedCode
    case .both(_, let preAuthorizedCode):
      code = preAuthorizedCode
    default:
      XCTAssert(false, "Unexpected grant type")
    }
    
    let bindingKey: BindingKey = .jwtKeyAttestation(
      algorithm: alg,
      keyAttestationJWT: { _ in
        try .init(jws: .init(compactSerialization: TestsConstants.ketAttestationJWT))
      },
      privateKey: .secKey(privateKey),
      issuer: "218232426"
    )
    
    let payload: IssuanceRequestPayload = .configurationBased(
      credentialConfigurationIdentifier: try CredentialConfigurationIdentifier(
        value: "IdentityCredential"
      )
    )
    
    do {
    let request: AuthorizedRequest = try await issuer.authorizeWithPreAuthorizationCode(
      credentialOffer: offer,
      authorizationCode: try .init(
        preAuthorizationCode: code.preAuthorizedCode,
        txCode: code.txCode
      ),
      client: attestionClient,
      transactionCode: "12345"
    )
    
    let requestSingleResult: SubmittedRequest = try await issuer.requestCredential(
      request: request,
      bindingKeys: [bindingKey],
      requestPayload: payload,
      responseEncryptionSpecProvider: {
        Issuer.createResponseEncryptionSpec($0)
      })
    
      switch requestSingleResult {
      case .success(let response):
        print(response.credentialResponses.map { try! $0.toDictionary() })
        XCTAssertTrue(true)
      default:
        XCTAssert(false, "Unexpected request type")
      }
    } catch {
      XCTAssert(false, error.localizedDescription)
    }
  }
}
