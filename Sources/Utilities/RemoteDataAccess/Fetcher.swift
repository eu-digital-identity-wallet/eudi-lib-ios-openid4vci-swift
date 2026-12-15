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

public enum FetchError: LocalizedError {
  case invalidUrl
  case networkError(Error)
  case invalidResponse
  case decodingError(Error)
  case invalidStatusCode(URL, Int, Data?)
  /// The server answered 429. `retryAfter` is the Retry-After header as delta-seconds; an HTTP-date is converted.
  case tooManyRequests(URL, retryAfter: TimeInterval?, Data?)

  /**
   Provides a localized description of the fetch error.

   - Returns: A string describing the fetch error.
   */
  public var errorDescription: String? {
    switch self {
    case .invalidUrl:
      return ".invalidUrl"
    case .networkError(let error):
      return ".networkError \(error.localizedDescription)"
    case .invalidResponse:
      return ".invalidResponse"
    case .decodingError(let error):
      return ".decodingError \(error.localizedDescription)"
    case .invalidStatusCode(let url, let code, _):
      return ".invalidStatusCode \(code) \(url)"
    case .tooManyRequests(let url, let retryAfter, _):
      return ".tooManyRequests \(url) retry after \(retryAfter.map { "\($0)s" } ?? "-")"
    }
  }
}

/**
 A structure that contains both the response data and HTTP headers.
 */
public struct RawFetchResponse: Decodable, Sendable {
  public let data: Data
  public let headers: [String: String]
  
  public init(
    data: Data,
    headers: [String: String]
  ) {
    self.data = data
    self.headers = headers
  }
}

public protocol RawFetching: Sendable {
  /// Fetches raw data with headers from the provided URL
  /// - Parameters:
  ///   - url: The URL from which to fetch the data
  ///   - additionalHeaders: Additional headers to include in the request
  /// - Returns: A Result containing RawFetchResponse or FetchError
  func fetchRawWithHeaders(
    url: URL,
    additionalHeaders: [String: String]
  ) async -> Result<RawFetchResponse, FetchError>
}

public protocol Fetching: Sendable {
  var session: Networking { get set }

  associatedtype Element: Decodable

  /**
    Fetches data from the provided URL.

    - Parameters:
       - session: The URLSession to use for fetching the data.
       - url: The URL from which to fetch the data.

    - Returns: A `Result` type with the fetched data or an error.
   */
  func fetch(url: URL) async -> Result<Element, FetchError>
}

public struct Fetcher<Element: Decodable>: Fetching {

  public var session: Networking

  /**
   Initializes a Fetcher instance.
   */
  public init(
    session: Networking = HardenedSession.default
  ) {
    self.session = session
  }

  /**
   Fetches data from the provided URL.

   - Parameters:
      - url: The URL from which to fetch the data.

   - Returns: A Result type with the fetched data or an error.
   */
  public func fetch(url: URL) async -> Result<Element, FetchError> {
    do {
      let (data, response) = try await self.session.data(from: url)

      let statusCode = (response as? HTTPURLResponse)?.statusCode ?? 0
      if statusCode == HTTPStatusCode.tooManyRequests {
        throw FetchError.tooManyRequests(url, retryAfter: (response as? HTTPURLResponse)?.retryAfterSeconds, data)
      }
      if !statusCode.isWithinRange(HTTPStatusCode.ok...HTTPStatusCode.imUsed) {
        throw FetchError.invalidStatusCode(url, statusCode, data)
      }
      let object = try JSONDecoder().decode(Element.self, from: data)

      return .success(object)
    } catch let error as FetchError {
      return .failure(error)
    } catch let error as NSError {
      if error.domain == NSURLErrorDomain {
        return .failure(.networkError(error))
      } else {
        return .failure(.decodingError(error))
      }
    } catch {
      return .failure(.decodingError(error))
    }
  }

  public func fetchString(url: URL) async throws -> Result<String, FetchError> {
    do {
      let (data, response) = try await self.session.data(from: url)
      
      let statusCode = (response as? HTTPURLResponse)?.statusCode ?? 0
      if statusCode == HTTPStatusCode.tooManyRequests {
        throw FetchError.tooManyRequests(url, retryAfter: (response as? HTTPURLResponse)?.retryAfterSeconds, data)
      }
      if !statusCode.isWithinRange(HTTPStatusCode.ok...HTTPStatusCode.imUsed) {
        throw FetchError.invalidStatusCode(url, statusCode, data)
      }

      if let string = String(data: data, encoding: .utf8) {
        return .success(string)

      } else {

        let error = NSError(
          domain: "com.networking",
          code: 0,
          userInfo: [NSLocalizedDescriptionKey: "Failed to convert data to string"]
        )

        return .failure(.decodingError(error))
      }
    } catch let error as FetchError {
      throw error
    } catch {
      throw FetchError.networkError(error)
    }
  }
}
