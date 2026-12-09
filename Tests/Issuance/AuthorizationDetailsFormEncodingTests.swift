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
import Testing
@testable import OpenID4VCI

/// Regression tests for https://github.com/eu-digital-identity-wallet/eudi-lib-ios-openid4vci-swift/issues/421
/// Token requests must send `authorization_details` URL-encoded exactly once,
/// as OpenID4VCI `openid_credential` objects.
@Suite
struct AuthorizationDetailsFormEncodingTests {

  private let configurationId = "org.iso.18013.5.1.mDL"

  @Test
  func toFormParameterStringReturnsPlainJSON() throws {
    let value = try #require(
      [try CredentialConfigurationIdentifier(value: configurationId)]
        .convertToAuthorizationDetails(withType: .init(type: OPENID_CREDENTIAL))
        .toFormParameterString()
    )
    try expectOpenIdCredentialDetails(value)
    #expect(!value.contains("locations"))
  }

  @Test
  func toFormParameterStringKeepsNonEmptyLocations() throws {
    let value = try #require(
      [
        AuthorizationDetail(
          type: .init(type: OPENID_CREDENTIAL),
          locations: ["https://issuer.example.com"],
          credentialConfigurationId: configurationId
        )
      ].toFormParameterString()
    )
    let json = try JSONSerialization.jsonObject(with: Data(value.utf8))
    let details = try #require(json as? [[String: Any]])
    #expect(details.first?["locations"] as? [String] == ["https://issuer.example.com"])
  }

  @Test
  func authorizationCodeTokenRequestEncodesAuthorizationDetailsOnce() async throws {
    let service = TokenServiceSpy()
    let client = try makeClient(service: service)

    _ = try await client.requestAccessTokenAuthFlow(
      authorizationCode: try AuthorizationCode(value: "code"),
      codeVerifier: "verifier",
      identifiers: [try CredentialConfigurationIdentifier(value: configurationId)],
      dpopNonce: nil,
      challenge: nil
    )

    try expectAuthorizationDetailsSurviveFormPost(try #require(service.capturedParameters))
  }

  @Test
  func preAuthorizedCodeTokenRequestEncodesAuthorizationDetailsOnce() async throws {
    let service = TokenServiceSpy()
    let client = try makeClient(service: service)

    _ = try await client.requestAccessTokenPreAuthFlow(
      preAuthorizedCode: "pre-auth-code",
      txCode: nil,
      client: .public(id: "client"),
      transactionCode: nil,
      identifiers: [try CredentialConfigurationIdentifier(value: configurationId)],
      dpopNonce: nil,
      challenge: nil
    )

    try expectAuthorizationDetailsSurviveFormPost(try #require(service.capturedParameters))
  }

  // MARK: - Helpers

  private func makeClient(service: AuthorisationServiceType) throws -> AuthorizationServerClient {
    let metadata = try JSONDecoder().decode(
      OIDCProviderMetadata.self,
      from: Data(#"{"issuer":"https://example.com","token_endpoint":"https://example.com/token"}"#.utf8)
    )
    return try AuthorizationServerClient(
      service: service,
      challenger: nil,
      config: OpenId4VCIConfig(
        client: .public(id: "client"),
        authFlowRedirectionURI: URL(string: "urn:ietf:wg:oauth:2.0:oob")!,
        requireDpop: false
      ),
      authorizationServerMetadata: .oidc(metadata),
      credentialIssuerIdentifier: try CredentialIssuerId("https://example.com")
    )
  }

  /// Builds the body the same way `AuthorisationService` does for the token
  /// endpoint, then decodes it the way any application/x-www-form-urlencoded
  /// server would.
  private func expectAuthorizationDetailsSurviveFormPost(_ parameters: [String: String]) throws {
    let post = try FormPost(
      url: URL(string: "https://example.com/token")!,
      contentType: .form,
      formData: parameters
    )
    let body = try #require(post.body.flatMap { String(data: $0, encoding: .ascii) })
    let value = try #require(decodeForm(body)[Constants.AUTHORIZATION_DETAILS])
    try expectOpenIdCredentialDetails(value)
  }

  private func expectOpenIdCredentialDetails(_ value: String) throws {
    let json = try JSONSerialization.jsonObject(with: Data(value.utf8))
    let details = try #require(json as? [[String: Any]])
    #expect(details.count == 1)
    #expect(details.first?["type"] as? String == OPENID_CREDENTIAL)
    #expect(details.first?["credential_configuration_id"] as? String == configurationId)
  }

  private func decodeForm(_ body: String) -> [String: String] {
    var result: [String: String] = [:]
    for pair in body.split(separator: "&") {
      let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
      func decode(_ s: Substring) -> String {
        String(s).replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? String(s)
      }
      result[decode(parts[0])] = parts.count > 1 ? decode(parts[1]) : ""
    }
    return result
  }
}

/// Captures the token request parameters and answers with a minimal token response.
private final class TokenServiceSpy: AuthorisationServiceType, @unchecked Sendable {
  var capturedParameters: [String: String]?

  func formPost<T: Codable & Sendable, U: Codable & Sendable>(
    poster: PostingType,
    url: URL,
    request: T
  ) async throws -> ResponseWithHeaders<U> {
    fatalError("Not implemented")
  }

  func formPost<T: Codable & Sendable, U: Codable & Sendable>(
    poster: PostingType,
    url: URL,
    request: T,
    headers: [String: String]
  ) async throws -> ResponseWithHeaders<U> {
    fatalError("Not implemented")
  }

  func formPost<U: Codable & Sendable>(
    poster: PostingType,
    url: URL,
    headers: [String: String],
    parameters: [String: String]
  ) async throws -> ResponseWithHeaders<U> {
    capturedParameters = parameters
    let json = #"{"access_token":"access-token","token_type":"Bearer","expires_in":3600}"#
    let body = try JSONDecoder().decode(U.self, from: Data(json.utf8))
    return ResponseWithHeaders(headers: [:], body: body)
  }

  func formPost<U: Codable & Sendable>(
    poster: PostingType,
    url: URL,
    headers: [String: String],
    body: [String: any Sendable],
    encryptionSpec: EncryptionSpec?
  ) async throws -> ResponseWithHeaders<U> {
    fatalError("Not implemented")
  }
}
