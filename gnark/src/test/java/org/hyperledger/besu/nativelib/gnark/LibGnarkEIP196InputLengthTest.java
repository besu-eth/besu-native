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

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Method;
import org.junit.Test;

/**
 * Verifies that EIP-196 rejects input lengths that are negative or longer than the input array,
 * both in the JNA shim and in the native functions themselves, instead of panicking or reading out
 * of bounds.
 */
public class LibGnarkEIP196InputLengthTest {

  private static final byte[] OPS = {
    LibGnarkEIP196.EIP196_ADD_OPERATION_RAW_VALUE,
    LibGnarkEIP196.EIP196_MUL_OPERATION_RAW_VALUE,
    LibGnarkEIP196.EIP196_PAIR_OPERATION_RAW_VALUE
  };

  @Test
  public void shimRejectsNegativeInputLength() {
    for (byte op : OPS) {
      final int ret =
          LibGnarkEIP196.eip196_perform_operation(
              op, new byte[192], -1, new byte[LibGnarkEIP196.EIP196_PREALLOCATE_FOR_RESULT_BYTES]);
      assertThat(ret).as("op %d", op).isEqualTo(LibGnarkEIP196.EIP196_ERR_CODE_INVALID_INPUT_LENGTH);
    }
  }

  @Test
  public void shimRejectsNegativeMultipleOfPairLength() {
    // -192 satisfies the "multiple of 192" pairing check, previously reaching unsafe.Slice
    final int ret =
        LibGnarkEIP196.eip196_perform_operation(
            LibGnarkEIP196.EIP196_PAIR_OPERATION_RAW_VALUE,
            new byte[192],
            -192,
            new byte[LibGnarkEIP196.EIP196_PREALLOCATE_FOR_RESULT_BYTES]);
    assertThat(ret).isEqualTo(LibGnarkEIP196.EIP196_ERR_CODE_INVALID_INPUT_LENGTH);
  }

  @Test
  public void shimRejectsInputLengthBeyondArray() {
    for (byte op : OPS) {
      final int ret =
          LibGnarkEIP196.eip196_perform_operation(
              op, new byte[64], 192, new byte[LibGnarkEIP196.EIP196_PREALLOCATE_FOR_RESULT_BYTES]);
      assertThat(ret).as("op %d", op).isEqualTo(LibGnarkEIP196.EIP196_ERR_CODE_INVALID_INPUT_LENGTH);
    }
  }

  @Test
  public void shimAcceptsEmptyInput() {
    for (byte op : OPS) {
      final byte[] output = new byte[LibGnarkEIP196.EIP196_PREALLOCATE_FOR_RESULT_BYTES];
      final int ret = LibGnarkEIP196.eip196_perform_operation(op, new byte[0], 0, output);
      assertThat(ret).as("op %d", op).isEqualTo(LibGnarkEIP196.EIP196_ERR_CODE_SUCCESS);
    }
  }

  @Test
  public void shimAcceptsInputLengthShorterThanArray() {
    // only the declared prefix is read: an all-zero 64 byte prefix adds/multiplies to infinity
    final byte[] input = new byte[192];
    input[100] = 1; // beyond i_len, must be ignored
    for (byte op :
        new byte[] {
          LibGnarkEIP196.EIP196_ADD_OPERATION_RAW_VALUE, LibGnarkEIP196.EIP196_MUL_OPERATION_RAW_VALUE
        }) {
      final byte[] output = new byte[LibGnarkEIP196.EIP196_PREALLOCATE_FOR_RESULT_BYTES];
      final int ret = LibGnarkEIP196.eip196_perform_operation(op, input, 64, output);
      assertThat(ret).as("op %d", op).isEqualTo(LibGnarkEIP196.EIP196_ERR_CODE_SUCCESS);
      assertThat(output).as("op %d", op).containsOnly((byte) 0);
    }
  }

  private static int callNative(final String name, final byte[] input, final int len)
      throws Exception {
    final Method m =
        LibGnarkEIP196.class.getDeclaredMethod(name, byte[].class, byte[].class, int.class);
    m.setAccessible(true);
    return (int)
        m.invoke(null, input, new byte[LibGnarkEIP196.EIP196_PREALLOCATE_FOR_RESULT_BYTES], len);
  }

  @Test
  public void nativeFunctionsRejectNegativeInputLength() throws Exception {
    // bypass the Java shim: the Go code itself must not panic on negative lengths, since the
    // static library is also called directly (e.g. via GraalVM)
    assertThat(LibGnarkEIP196.ENABLED).isTrue();
    for (String fn :
        new String[] {"eip196altbn128G1Add", "eip196altbn128G1Mul", "eip196altbn128Pairing"}) {
      assertThat(callNative(fn, new byte[192], -1))
          .as(fn)
          .isEqualTo(LibGnarkEIP196.EIP196_ERR_CODE_INVALID_INPUT_LENGTH);
    }
    assertThat(callNative("eip196altbn128Pairing", new byte[192], -192))
        .isEqualTo(LibGnarkEIP196.EIP196_ERR_CODE_INVALID_INPUT_LENGTH);
    assertThat(callNative("eip196altbn128G1Add", new byte[192], Integer.MIN_VALUE))
        .isEqualTo(LibGnarkEIP196.EIP196_ERR_CODE_INVALID_INPUT_LENGTH);
  }
}
