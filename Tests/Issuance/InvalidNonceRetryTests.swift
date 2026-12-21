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

/// On an `invalid_nonce` Credential Error Response (OpenID4VCI 1.0 section 8.3.1.2) the issuer
/// fetches a fresh `c_nonce`, builds new proofs and resends the request once.
final class InvalidNonceRetryTests: XCTestCase {

  func testInvalidNonceOnce_isRetriedWithFreshNonce() async throws {
    let networking = InvalidNonceNetworking(invalidNonceResponses: 1)

    let result = try await issue(networking)

    guard case .success = result else {
      return XCTFail("Expected successful issuance, got \(result)")
    }
    XCTAssertEqual(
      networking.seen.filter { $0.hasPrefix("POST") },
      ["POST /token", "POST /nonce", "POST /credential", "POST /nonce", "POST /credential"]
    )
    XCTAssertEqual(networking.proofNonces, ["nonce-1", "nonce-2"])
  }

  func testInvalidNonceTwice_throwsInvalidNonce() async throws {
    let networking = InvalidNonceNetworking(invalidNonceResponses: 2)

    do {
      let result = try await issue(networking)
      XCTFail("Expected invalidNonce, got \(result)")
    } catch CredentialIssuanceError.invalidNonce(let errorDescription) {
      XCTAssertEqual(errorDescription, "c_nonce expired")
    }
    XCTAssertEqual(networking.seen.filter { $0 == "POST /credential" }.count, 2)
  }

  func testInvalidNonce_isMappedToInvalidNonce() {
    let error = GenericErrorResponse(error: "invalid_nonce", errorDescription: "c_nonce expired")
      .toIssuanceError(400)
    guard case .invalidNonce(let errorDescription) = error else {
      return XCTFail("Expected invalidNonce, got \(error)")
    }
    XCTAssertEqual(errorDescription, "c_nonce expired")
  }

  // MARK: - Helpers

  private func issue(_ networking: InvalidNonceNetworking) async throws -> SubmittedRequest {
    let config = OpenId4VCIConfig(
      client: .public(id: "wallet"),
      authFlowRedirectionURI: URL(string: "wallet://callback")!,
      requirePAR: .never,
      proofTypesPolicy: .acceptAll(supportedAlgorithms: [.init(.ES256)]),
      requireDpop: false,
      supportedGrants: .preAuthorizedCode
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
        "credential_issuer": "\(InvalidNonceNetworking.issuer)",
        "credential_configuration_ids": ["cfg"],
        "grants": {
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

    let authorizedRequest = try await issuer.authorizeWithPreAuthorizationCode(
      credentialOffer: offer,
      authorizationCode: try IssuanceAuthorization(preAuthorizationCode: "pac", txCode: nil),
      client: .public(id: "wallet"),
      transactionCode: nil
    )

    let privateKey = try KeyController.generateECDHPrivateKey()
    let publicKey = try KeyController.generateECDHPublicKey(from: privateKey)
    let publicKeyJWK = try ECPublicKey(
      publicKey: publicKey,
      additionalParameters: [
        "alg": JWSAlgorithm(.ES256).name,
        "use": "sig",
        "kid": UUID().uuidString
      ]
    )

    return try await issuer.requestCredential(
      request: authorizedRequest,
      bindingKeys: [.jwt(algorithm: .init(.ES256), jwk: publicKeyJWK, privateKey: .secKey(privateKey))],
      requestPayload: .configurationBased(credentialConfigurationIdentifier: try .init(value: "cfg"))
    )
  }
}

/// Serves the issuer's metadata and endpoints. Hands out a new `c_nonce` on every Nonce request and
/// answers the first `invalidNonceResponses` Credential requests with `invalid_nonce`.
private final class InvalidNonceNetworking: Networking, @unchecked Sendable {

  static let issuer = "https://issuer.example.invalid"

  private let lock = NSLock()
  private var invalidNonceResponses: Int
  private var noncesIssued = 0
  private var _seen: [String] = []
  private var _proofNonces: [String] = []
  var seen: [String] { lock.withLock { _seen } }
  var proofNonces: [String] { lock.withLock { _proofNonces } }

  init(invalidNonceResponses: Int) {
    self.invalidNonceResponses = invalidNonceResponses
  }

  func data(from url: URL) async throws -> (Data, URLResponse) {
    try await data(for: URLRequest(url: url))
  }

  func data(for request: URLRequest) async throws -> (Data, URLResponse) {
    let url = try XCTUnwrap(request.url)
    lock.withLock { _seen.append("\(request.httpMethod ?? "GET") \(url.path)") }

    let iss = Self.issuer
    let body: Any
    var statusCode = 200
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
        "token_endpoint": "\(iss)/token",
        "response_types_supported": [String](),
        "grant_types_supported": ["urn:ietf:params:oauth:grant-type:pre-authorized_code"]
      ]
    case "/token":
      body = ["access_token": "at", "token_type": "Bearer", "expires_in": 300]
    case "/nonce":
      body = ["c_nonce": lock.withLock { noncesIssued += 1; return "nonce-\(noncesIssued)" }]
    case "/credential":
      let proofNonce = try Self.proofNonce(of: request)
      let rejected = lock.withLock {
        _proofNonces.append(proofNonce)
        guard invalidNonceResponses > 0 else { return false }
        invalidNonceResponses -= 1
        return true
      }
      if rejected {
        statusCode = 400
        body = ["error": "invalid_nonce", "error_description": "c_nonce expired"]
      } else {
        body = ["credentials": [["credential": "header.payload.signature~"]]]
      }
    default:
      return (Data(), HTTPURLResponse(url: url, statusCode: 404, httpVersion: nil, headerFields: nil)!)
    }

    return (
      try JSONSerialization.data(withJSONObject: body),
      HTTPURLResponse(url: url, statusCode: statusCode, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
    )
  }

  /// The `nonce` claim of the first jwt proof in a Credential Request.
  private static func proofNonce(of request: URLRequest) throws -> String {
    let body = try XCTUnwrap(request.httpBody)
    let json = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
    let proofs = try XCTUnwrap(json["proofs"] as? [String: Any])
    let jwt = try XCTUnwrap((proofs["jwt"] as? [String])?.first)
    let payload = try XCTUnwrap(jwt.split(separator: ".").dropFirst().first.map(String.init))
    var base64 = payload.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
    let claims = try XCTUnwrap(
      JSONSerialization.jsonObject(with: try XCTUnwrap(Data(base64Encoded: base64))) as? [String: Any]
    )
    return try XCTUnwrap(claims["nonce"] as? String)
  }
}
