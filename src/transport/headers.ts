/**
 * Copyright (c) 2026, Circle Internet Group, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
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

/**
 * Look a response header up without assuming its casing.
 *
 * HTTP field names are case-insensitive and HTTP/2 mandates lowercase on the
 * wire, so a `fetch`-based transport may surface `x-request-id` where another
 * surfaces `X-Request-Id`. `DaaHttpResponse` deliberately does not normalize —
 * the transport is the consumer's — so the typed client, which is the first thing
 * that reads a response header, owns the lookup.
 *
 * Returns `null` for an absent header. Absence is reported as absence rather than
 * as an empty string, which a provider could also legitimately send.
 */
export function headerValueIgnoringCase(
  headers: Readonly<Record<string, string>>,
  name: string,
): string | null {
  const exact = headers[name]
  if (exact !== undefined) {
    return exact
  }
  const wanted = name.toLowerCase()
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === wanted) {
      return headers[key] ?? null
    }
  }
  return null
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
const IMF_FIXDATE =
  /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), (\d{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) (\d{4}) (\d{2}):(\d{2}):(\d{2}) GMT$/

/**
 * Parse an HTTP `Date` header value (RFC 9110 IMF-fixdate, e.g.
 * `Sun, 06 Nov 1994 08:49:37 GMT`) to epoch milliseconds.
 *
 * Parsed by hand rather than with `Date.parse`, whose handling of this format
 * is implementation-defined and differs across JavaScript engines. Returns
 * `null` for an absent header or any value that is not a valid IMF-fixdate
 * (including the obsolete RFC 850 and asctime forms), so a caller treats an
 * unreadable `Date` exactly like a missing one.
 */
export function httpDateMillis(value: string | null): number | null {
  if (value === null) {
    return null
  }
  const match = IMF_FIXDATE.exec(value.trim())
  if (match === null) {
    return null
  }
  const [, day, month, year, hour, minute, second] = match
  const monthIndex = MONTHS.indexOf(month ?? '')
  const millis = Date.UTC(
    Number(year),
    monthIndex,
    Number(day),
    Number(hour),
    Number(minute),
    Number(second),
  )
  // Reject a calendar-invalid value such as `31 Feb`, which Date.UTC would
  // otherwise silently roll over into the next month.
  const parsed = new Date(millis)
  if (
    parsed.getUTCDate() !== Number(day) ||
    parsed.getUTCMonth() !== monthIndex ||
    Number(hour) > 23 ||
    Number(minute) > 59 ||
    Number(second) > 60
  ) {
    return null
  }
  return millis
}
