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

extension HTTPURLResponse {

  var retryAfterSeconds: TimeInterval? {
    guard let raw = value(forHTTPHeaderField: "Retry-After")?.trimmingCharacters(in: .whitespaces) else {
      return nil
    }
    if !raw.isEmpty, raw.allSatisfy({ $0.isASCII && $0.isNumber }) {
      return TimeInterval(raw).flatMap { $0.isFinite ? $0 : nil }
    }
    guard let retryDate = Self.imfFixdate(raw) else {
      return nil
    }
    let reference = value(forHTTPHeaderField: "Date").flatMap(Self.imfFixdate) ?? Date()
    return max(0, retryDate.timeIntervalSince(reference))
  }

  private static func imfFixdate(_ string: String) -> Date? {
    let formatter = DateFormatter()
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = TimeZone(identifier: "GMT")
    formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss 'GMT'"
    return formatter.date(from: string.trimmingCharacters(in: .whitespaces))
  }
}
