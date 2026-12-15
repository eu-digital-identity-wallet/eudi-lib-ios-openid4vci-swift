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

// Result type for responses with headers
public struct ResponseWithHeaders<Response: Sendable>: Sendable {
  nonisolated(unsafe) public let headers: [AnyHashable: Any]
  public let body: Response
  
  public init(headers: [AnyHashable: Any], body: Response) {
    self.headers = headers
    self.body = body
  }
}

public extension ResponseWithHeaders {
  func headerValue(forKey key: AnyHashable) -> Any? {
    return headers[key]
  }
}

public enum PostError: LocalizedError {
  case invalidUrl
  case networkError(Error)
  case cannotParse(String)
  case serverError
  case useDpopNonce(Nonce, attestationChallenge: Nonce? = nil)
  case useAttestationNonce(Nonce)
  case requestError(Int, Error)
  case invalidStatusCode(URL?, Int, Data?)
  /// The server answered 429. `retryAfter` is the Retry-After header in seconds (delta-seconds form only).
  case tooManyRequests(URL?, retryAfter: TimeInterval?, Data?)

  /**
   Provides a localized description of the post error.

   - Returns: A string describing the post error.
   */
  public var errorDescription: String? {
    switch self {
    case .invalidUrl:
      return "Invalid URL"
    case .networkError(let error):
      return "Network Error: \(error.localizedDescription)"
    case .cannotParse(let string):
      return "Could not parse response body (\(string.count) bytes)"
    case .serverError:
      return "Server error"
    case .invalidStatusCode(let url, let code, _):
      return "Invalid status code \(code) \(url?.absoluteString ?? "-")"
    case .useDpopNonce(let nonce, _):
      return "Use dPop Nonce error: \(nonce)"
    case .useAttestationNonce(let nonce):
      return "Use attestation Nonce error: \(nonce)"
    case .requestError(let statusCode, let error):
      return "Request error: \(statusCode) \(error.localizedDescription)"
    case .tooManyRequests(let url, let retryAfter, _):
      return "Too many requests \(url?.absoluteString ?? "-") retry after \(retryAfter.map { "\($0)s" } ?? "-")"
    }
  }
}

public protocol PostingType: Sendable {
  
  var session: Networking { get set }
  
  /**
   Performs a POST request with the provided URLRequest.
   
   - Parameters:
   - request: The URLRequest to be used for the POST request.
   
   - Returns: A Result type with the response data or an error.
   */
  func post<Response: Codable>(request: URLRequest) async -> Result<ResponseWithHeaders<Response>, Error>
  
  /**
   Performs a POST request with the provided URLRequest.
   
   - Parameters:
   - request: The URLRequest to be used for the POST request.
   
   - Returns: A Result type with a success boolean (based on status code) or an error.
   */
  func check(request: URLRequest) async -> Result<Bool, PostError>
}

public struct Poster: PostingType {
  
  public var session: Networking
  
  /**
   Initializes a Poster instance.
   */
  public init(
    session: Networking = HardenedSession.default
  ) {
    self.session = session
  }
  
  /**
   Performs a POST request with the provided URLRequest.
   
   - Parameters:
   - request: The URLRequest to be used for the POST request.
   
   - Returns: A Result type with the response data or an error.
   */
  public func post<Response: Codable>(request: URLRequest) async -> Result<ResponseWithHeaders<Response>, Error> {
    do {
      let (data, response) = try await self.session.data(for: request)
      let httpResponse = (response as? HTTPURLResponse)
      let statusCode = httpResponse?.statusCode ?? 0
      let headers = httpResponse?.allHeaderFields ?? [:]
      let attestationChallenge = (headers.value(forCaseInsensitiveKey: Constants.OAUTH_CLIENT_ATTESTATION_CHALLENGE) as? String)
        .flatMap { $0.isEmpty ? nil : Nonce(value: $0) }

      if statusCode == HTTPStatusCode.tooManyRequests {
        return .failure(PostError.tooManyRequests(request.url, retryAfter: headers.retryAfterSeconds, data))
      }

      if statusCode >= HTTPStatusCode.badRequest && statusCode < HTTPStatusCode.internalServerError {
        if let httpResponse,
           httpResponse.containsDpopError(),
           let dPopNonce = headers.value(forCaseInsensitiveKey: Constants.DPOP_NONCE_HEADER) as? String {
          return .failure(
            PostError.useDpopNonce(
              .init(
                value: dPopNonce
              ),
              attestationChallenge: attestationChallenge
            )
          )
        } else {
          do {
            let object = try JSONDecoder().decode(GenericErrorResponse.self, from: data)
            if object.error == Constants.USE_DPOP_NONCE,
               let dPopNonce = headers.value(forCaseInsensitiveKey: Constants.DPOP_NONCE_HEADER) as? String {
              return .failure(
                PostError.useDpopNonce(
                  .init(
                    value: dPopNonce
                  ),
                  attestationChallenge: attestationChallenge
                )
              )
            } else if object.error == Constants.USE_ATTESTATION_CHALLENGE,
                      let attestationNonce = attestationChallenge {
              return .failure(
                PostError.useAttestationNonce(attestationNonce)
              )
            }
            
            return .failure(object.toIssuanceError(statusCode))
          } catch {
            return .failure(PostError.requestError(statusCode, error))
          }
        }
        
      } else if statusCode >= HTTPStatusCode.internalServerError {
        return .failure(PostError.invalidStatusCode(request.url, statusCode, data))
      }
      
      do {
        let object = try JSONDecoder().decode(Response.self, from: data)
        return .success(
          .init(
            headers: headers,
            body: object
          )
        )
      } catch {
        if statusCode == HTTPStatusCode.ok || statusCode == HTTPStatusCode.accepted, let string = String(data: data, encoding: .utf8) {
          return .failure(PostError.cannotParse(string))
        } else {
          return .failure(PostError.requestError(statusCode, error))
        }
      }
      
    } catch let error as NSError {
      return .failure(PostError.networkError(error))
    } catch {
      return .failure(PostError.networkError(error))
    }
  }
  
  /**
   Performs a POST request with the provided URLRequest.
   
   - Parameters:
   - request: The URLRequest to be used for the POST request.
   
   - Returns: A Result type with a success boolean (based on status code) or an error.
   */
  public func check(request: URLRequest) async -> Result<Bool, PostError> {
    do {
      let (_, response) = try await self.session.data(for: request)
      let httpResponse = (response as? HTTPURLResponse)
      
      return .success(httpResponse?.statusCode.isWithinRange(
        HTTPStatusCode.ok...HTTPStatusCode.imUsed
      ) ?? false)
    } catch let error as NSError {
      return .failure(.networkError(error))
    } catch {
      return .failure(.networkError(error))
    }
  }
}

private extension Dictionary where Key == AnyHashable, Value == Any {
  /// Retry-After in RFC 9110 delta-seconds form; the HTTP-date form and invalid values yield nil.
  var retryAfterSeconds: TimeInterval? {
    (value(forCaseInsensitiveKey: "Retry-After") as? String)
      .flatMap { TimeInterval($0.trimmingCharacters(in: .whitespaces)) }
      .flatMap { $0.isFinite && $0 >= 0 ? $0 : nil }
  }
}
