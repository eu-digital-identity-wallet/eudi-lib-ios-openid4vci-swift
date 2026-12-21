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

/// Every request made by an `Issuer` built with the `session:` initializers must go through the
/// injected `Networking`, so that a wallet's transport policy (pinning, proxy, allowlist, auditing)
/// applies to all of them. The Nonce Endpoint request used to bypass it (GHSA-rwx9-6grp-mj3m).
final class IssuerSessionNetworkingTests: XCTestCase {

  private let expectedPosts = ["POST /token", "POST /nonce", "POST /credential"]

  func testSessionInitializer_sendsEveryRequestThroughInjectedNetworking() async throws {
    let networking = RecordingNetworking()
    let offer = try await resolveOffer(networking)

    let issuer = try Issuer(
      authorizationServerMetadata: offer.authorizationServerMetadata,
      issuerMetadata: offer.credentialIssuerMetadata,
      config: config,
      session: networking
    )

    try await issue(issuer: issuer, offer: offer)
    XCTAssertEqual(networking.seen.filter { $0.hasPrefix("POST") }, expectedPosts)
  }

  func testMake_sendsEveryRequestThroughInjectedNetworking() async throws {
    let networking = RecordingNetworking()
    let offer = try await resolveOffer(networking)

    let issuer = try await Issuer.make(
      credentialOffer: offer,
      config: config,
      session: networking
    ).issuer

    try await issue(issuer: issuer, offer: offer)
    XCTAssertEqual(networking.seen.filter { $0.hasPrefix("POST") }, expectedPosts)
  }

  // MARK: - Helpers

  private let config = OpenId4VCIConfig(
    client: .public(id: "wallet"),
    authFlowRedirectionURI: URL(string: "wallet://callback")!,
    requirePAR: .never,
    proofTypesPolicy: .acceptAll(supportedAlgorithms: [.init(.ES256)]),
    requireDpop: false,
    supportedGrants: .preAuthorizedCode
  )

  private func resolveOffer(_ networking: RecordingNetworking) async throws -> CredentialOffer {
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
    let offer = """
    {
      "credential_issuer": "\(RecordingNetworking.issuer)",
      "credential_configuration_ids": ["cfg"],
      "grants": {
        "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": "pac" }
      }
    }
    """
    return try await resolver.resolve(source: .passByValue(metaData: offer), policy: .ignoreSigned).get()
  }

  private func issue(issuer: Issuer, offer: CredentialOffer) async throws {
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

    let result = try await issuer.requestCredential(
      request: authorizedRequest,
      bindingKeys: [.jwt(algorithm: .init(.ES256), jwk: publicKeyJWK, privateKey: .secKey(privateKey))],
      requestPayload: .configurationBased(credentialConfigurationIdentifier: try .init(value: "cfg"))
    )
    guard case .success = result else {
      return XCTFail("Expected successful issuance, got \(result)")
    }
  }
}

/// Answers every request the library sends through it and records its method and path.
private final class RecordingNetworking: Networking, @unchecked Sendable {

  static let issuer = "https://issuer.example.invalid"

  private let lock = NSLock()
  private var _seen: [String] = []
  var seen: [String] { lock.withLock { _seen } }

  func data(from url: URL) async throws -> (Data, URLResponse) {
    try await data(for: URLRequest(url: url))
  }

  func data(for request: URLRequest) async throws -> (Data, URLResponse) {
    let url = try XCTUnwrap(request.url)
    lock.withLock { _seen.append("\(request.httpMethod ?? "GET") \(url.path)") }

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
        "token_endpoint": "\(iss)/token",
        "response_types_supported": [String](),
        "grant_types_supported": ["urn:ietf:params:oauth:grant-type:pre-authorized_code"]
      ]
    case "/token": body = ["access_token": "at", "token_type": "Bearer", "expires_in": 300]
    case "/nonce": body = ["c_nonce": "nonce"]
    case "/credential": body = ["credentials": [["credential": "header.payload.signature~"]]]
    default:
      return (Data(), HTTPURLResponse(url: url, statusCode: 404, httpVersion: nil, headerFields: nil)!)
    }

    return (
      try JSONSerialization.data(withJSONObject: body),
      HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
    )
  }
}
