/*
 * Copyright contributors to Besu.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 */
package org.hyperledger.besu.nativelib.gnark;

public class LibGnarkUtils {

  public static int findFirstTrailingZeroIndex(byte[] array) {
    for (int i = array.length - 1; i >= 0; i--) {
      if (array[i] != 0) {
        return i + 1; // The first trailing zero is after this non-zero byte
      }
    }
    // If all bytes are zero, return 0
    return 0;
  }

  /**
   * Validates that a buffer passed to native code is non-null and at least {@code length} bytes,
   * so the native side never reads or writes beyond the Java array.
   *
   * @param name buffer name used in the exception message
   * @param buffer the Java array that will be handed to native code
   * @param length the length that will be declared to native code
   * @throws IllegalArgumentException if the buffer is null or the length is negative or exceeds
   *     the buffer size
   */
  static void checkBuffer(final String name, final byte[] buffer, final int length) {
    if (buffer == null) {
      throw new IllegalArgumentException(name + " buffer must not be null");
    }
    if (length < 0 || length > buffer.length) {
      throw new IllegalArgumentException(
          name + " length " + length + " out of bounds for buffer of size " + buffer.length);
    }
  }
}
