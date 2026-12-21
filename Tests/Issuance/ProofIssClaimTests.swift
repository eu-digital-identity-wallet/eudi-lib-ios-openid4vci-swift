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

/// The `iss` of the jwt proof sent to the Credential Endpoint is the configured client's id, and is
/// omitted only for anonymous access in the Pre-Authorized Code Flow (OpenID4VCI 1.0 Appendix F.1, #418).
/// The offer lists both grants, so the flow actually used decides.
final class ProofIssClaimTests: XCTestCase {

  func testPreAuthorizedCodeWithAttestedClient_sendsClientIdAsIss() async throws {
    let issuer = try await proofIss(client: try attestedClient(id: "attested-client"), flow: .preAuthorizedCode)
    XCTAssertEqual(issuer, "attested-client")
  }

  func testPreAuthorizedCodeWithPublicClient_omitsIss() async throws {
    let issuer = try await proofIss(client: .public(id: "public-client"), flow: .preAuthorizedCode)
    XCTAssertNil(issuer)
  }

  func testAuthorizationCodeWithPublicClient_sendsClientIdAsIss() async throws {
    let issuer = try await proofIss(client: .public(id: "public-client"), flow: .authorizationCode)
    XCTAssertEqual(issuer, "public-client")
  }

  // MARK: - Helpers

  private enum Flow {
    case preAuthorizedCode, authorizationCode
  }

  /// Runs issuance with `client` through `flow` and returns the `iss` of the proof that was sent.
  private func proofIss(client: Client, flow: Flow) async throws -> String? {
    let networking = ProofCapturingNetworking()
    let config = OpenId4VCIConfig(
      client: client,
      authFlowRedirectionURI: URL(string: "wallet://callback")!,
      requirePAR: .never,
      proofTypesPolicy: .acceptAll(supportedAlgorithms: [.init(.ES256)]),
      requireDpop: false,
      supportedGrants: .both
    )

    let resolver = CredentialOfferRequestResolver(
      fetcher: Fetcher(session: networking),
      credentialIssuerMetadataResolver: CredentialIssuerMetadataResolver(
        fetcher: MetadataFetcher(rawFetcher: RawDataFetcher(session: networking))
      ),
      authorizationServerMetadataResolver: AuthorizationServerMetadataResolver(
        oidcFetcher: Fetcher(session: networking),
        oauthFetcher: Fetcher(session: networking)
      )
    )
    let offer = try await resolver.resolve(
      source: .passByValue(metaData: """
      {
        "credential_issuer": "\(ProofCapturingNetworking.issuer)",
        "credential_configuration_ids": ["cfg"],
        "grants": {
          "authorization_code": {},
          "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "pac" }
        }
      }
      """),
      policy: .ignoreSigned
    ).get()

    let poster = Poster(session: networking)
    let issuer = try Issuer(
      authorizationServerMetadata: offer.authorizationServerMetadata,
      issuerMetadata: offer.credentialIssuerMetadata,
      config: config,
      parPoster: poster,
      tokenPoster: poster,
      requesterPoster: poster,
      deferredRequesterPoster: poster,
      notificationPoster: poster,
      challengePoster: poster,
      noncePoster: poster
    )

    let authorizedRequest: AuthorizedRequest = switch flow {
    case .preAuthorizedCode:
      try await issuer.authorizeWithPreAuthorizationCode(
        credentialOffer: offer,
        authorizationCode: try IssuanceAuthorization(preAuthorizationCode: "pac", txCode: nil),
        client: client,
        transactionCode: nil
      )
    case .authorizationCode:
      try await issuer.authorizeWithAuthorizationCode(
        serverState: TestsConstants.unAuthorizedRequest.state,
        request: TestsConstants.unAuthorizedRequest,
        authorizationCode: try AuthorizationCode(value: "code"),
        grant: try XCTUnwrap(offer.grants)
      )
    }

    let privateKey = try KeyController.generateECDHPrivateKey()
    let publicKeyJWK = try ECPublicKey(
      publicKey: try KeyController.generateECDHPublicKey(from: privateKey),
      additionalParameters: ["alg": JWSAlgorithm(.ES256).name, "use": "sig", "kid": UUID().uuidString]
    )

    let result = try await issuer.requestCredential(
      request: authorizedRequest,
      bindingKeys: [.jwt(algorithm: .init(.ES256), jwk: publicKeyJWK, privateKey: .secKey(privateKey))],
      requestPayload: .configurationBased(credentialConfigurationIdentifier: try .init(value: "cfg"))
    )
    guard case .success = result else {
      XCTFail("Expected successful issuance, got \(result)")
      return nil
    }

    let claims = try XCTUnwrap(networking.proofClaims, "No proof was sent to the Credential Endpoint")
    return claims[JWTClaimNames.issuer] as? String
  }

  private func attestedClient(id: String) throws -> Client {
    let privateKey = try KeyController.generateECDHPrivateKey()
    let jwk = try ECPublicKey(publicKey: KeyController.generateECDHPublicKey(from: privateKey))
    let signingKey = SigningKeyProxy.secKey(privateKey)
    return try .attested(
      id: id, alg: .init(.ES256), jwk: jwk,
      popJwtSpec: .init(signingAlgorithm: .ES256, duration: 300, typ: "oauth-client-attestation-pop+jwt"),
      clientAttestationProvider: { _ in (ClientAttestationJWT(""), signingKey) }
    )
  }
}

/// Serves the issuer's metadata and endpoints, and keeps the claims of the jwt proof sent to the
/// Credential Endpoint.
private final class ProofCapturingNetworking: Networking, @unchecked Sendable {

  static let issuer = "https://issuer.example.invalid"

  private let lock = NSLock()
  private var _proofClaims: [String: Any]?
  var proofClaims: [String: Any]? { lock.withLock { _proofClaims } }

  func data(from url: URL) async throws -> (Data, URLResponse) {
    try await data(for: URLRequest(url: url))
  }

  func data(for request: URLRequest) async throws -> (Data, URLResponse) {
    let url = try XCTUnwrap(request.url)

    let iss = Self.issuer
    let body: Any
    switch url.path {
    case "/.well-known/openid-credential-issuer":
      body = [
        "credential_issuer": iss,
        "credential_endpoint": "\(iss)/credential",
        "nonce_endpoint": "\(iss)/nonce",
        "credential_configurations_supported": [
          "cfg": [
            "format": "dc+sd-jwt",
            "vct": "urn:example:vct",
            "cryptographic_binding_methods_supported": ["jwk"],
            "credential_signing_alg_values_supported": ["ES256"],
            "proof_types_supported": ["jwt": ["proof_signing_alg_values_supported": ["ES256"]]]
          ]
        ]
      ]
    case "/.well-known/oauth-authorization-server":
      body = [
        "issuer": iss,
        "authorization_endpoint": "\(iss)/authorize",
        "token_endpoint": "\(iss)/token",
        "response_types_supported": ["code"],
        "grant_types_supported": [
          "authorization_code",
          "urn:ietf:params:oauth:grant-type:pre-authorized_code"
        ]
      ]
    case "/token":
      body = ["access_token": "at", "token_type": "Bearer", "expires_in": 300]
    case "/nonce":
      body = ["c_nonce": "nonce"]
    case "/credential":
      let claims = try Self.proofClaims(of: request)
      lock.withLock { _proofClaims = claims }
      body = ["credentials": [["credential": "header.payload.signature~"]]]
    default:
      return (Data(), HTTPURLResponse(url: url, statusCode: 404, httpVersion: nil, headerFields: nil)!)
    }

    return (
      try JSONSerialization.data(withJSONObject: body),
      HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
    )
  }

  /// The claims of the first jwt proof in a Credential Request.
  private static func proofClaims(of request: URLRequest) throws -> [String: Any] {
    let body = try XCTUnwrap(request.httpBody)
    let json = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
    let proofs = try XCTUnwrap(json["proofs"] as? [String: Any])
    let jwt = try XCTUnwrap((proofs["jwt"] as? [String])?.first)
    let payload = try XCTUnwrap(jwt.split(separator: ".").dropFirst().first.map(String.init))
    var base64 = payload.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
    return try XCTUnwrap(
      JSONSerialization.jsonObject(with: try XCTUnwrap(Data(base64Encoded: base64))) as? [String: Any]
    )
  }
}
