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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.jna.ptr.IntByReference;
import java.util.Arrays;
import org.junit.Test;

/**
 * Verifies that the EIP-2537 native functions honour the declared output and error buffer
 * lengths, and reject negative input lengths, instead of writing out of bounds or panicking.
 */
public class LibGnarkEIP2537BufferBoundsTest {

  private static final int G1_LEN = 128;
  private static final int G2_LEN = 256;
  private static final int ERR_LEN = LibGnarkEIP2537.EIP2537_PREALLOCATE_FOR_ERROR_BYTES;
  private static final int OUT_LEN = LibGnarkEIP2537.EIP2537_PREALLOCATE_FOR_RESULT_BYTES;

  private static String errorString(final byte[] error) {
    return new String(error, 0, LibGnarkUtils.findFirstTrailingZeroIndex(error), UTF_8);
  }

  private static boolean allZero(final byte[] buf, final int from) {
    for (int i = from; i < buf.length; i++) {
      if (buf[i] != 0) {
        return false;
      }
    }
    return true;
  }

  @Test
  public void g1AddRejectsUndersizedOutputBuffer() {
    // two points at infinity: valid input whose result would be 128 bytes
    final byte[] input = new byte[2 * G1_LEN];
    final byte[] output = new byte[OUT_LEN];
    final byte[] error = new byte[ERR_LEN];

    final int ret = LibGnarkEIP2537.eip2537blsG1Add(input, output, error, input.length, 64, ERR_LEN);

    assertThat(ret).isEqualTo(1);
    assertThat(errorString(error)).contains("output buffer");
  }

  @Test
  public void g2AddRejectsG1SizedOutputBuffer() {
    final byte[] input = new byte[2 * G2_LEN];
    final byte[] output = new byte[OUT_LEN];
    final byte[] error = new byte[ERR_LEN];

    final int ret =
        LibGnarkEIP2537.eip2537blsG2Add(input, output, error, input.length, G1_LEN, ERR_LEN);

    assertThat(ret).isEqualTo(1);
    assertThat(errorString(error)).contains("output buffer");
    assertThat(allZero(output, 0)).isTrue();
  }

  @Test
  public void pairingRejectsUndersizedOutputBuffer() {
    final byte[] input = new byte[G1_LEN + G2_LEN];
    final byte[] output = new byte[OUT_LEN];
    final byte[] error = new byte[ERR_LEN];

    final int ret =
        LibGnarkEIP2537.eip2537blsPairing(input, output, error, input.length, 16, ERR_LEN);

    assertThat(ret).isEqualTo(1);
    assertThat(errorString(error)).contains("output buffer");
  }

  @Test
  public void outputBufferLargerThan256IsAccepted() {
    final byte[] input = new byte[2 * G2_LEN];
    final byte[] output = new byte[1024];
    final byte[] error = new byte[1024];

    final int ret =
        LibGnarkEIP2537.eip2537blsG2Add(input, output, error, input.length, 1024, 1024);

    assertThat(ret).isEqualTo(0);
    // infinity + infinity = infinity, encoded as 256 zero bytes; nothing past 256 is touched
    assertThat(allZero(output, 0)).isTrue();
  }

  @Test
  public void smallErrorBufferIsNotOverrun() {
    final byte[] input = new byte[5]; // invalid length for G1 add
    final byte[] output = new byte[OUT_LEN];
    final byte[] error = new byte[64];
    final int declaredErrLen = 8;

    final int ret =
        LibGnarkEIP2537.eip2537blsG1Add(input, output, error, input.length, OUT_LEN, declaredErrLen);

    assertThat(ret).isEqualTo(1);
    // message truncated to the declared length, bytes beyond it untouched
    assertThat(allZero(error, 0)).isFalse();
    assertThat(allZero(error, declaredErrLen)).isTrue();
  }

  @Test
  public void errorLengthLargerThan256DoesNotPanic() {
    final byte[] input = new byte[5];
    final byte[] output = new byte[OUT_LEN];
    final byte[] error = new byte[1024];

    final int ret =
        LibGnarkEIP2537.eip2537blsG1Add(input, output, error, input.length, OUT_LEN, 1024);

    assertThat(ret).isEqualTo(1);
    assertThat(errorString(error)).contains("invalid input length for G1 addition");
  }

  @Test
  public void zeroErrorLengthWritesNothing() {
    final byte[] input = new byte[5];
    final byte[] output = new byte[OUT_LEN];
    final byte[] error = new byte[ERR_LEN];

    final int ret = LibGnarkEIP2537.eip2537blsG1Add(input, output, error, input.length, OUT_LEN, 0);

    assertThat(ret).isEqualTo(1);
    assertThat(allZero(error, 0)).isTrue();
  }

  @Test
  public void g1MultiExpRejectsNegativeInputLength() {
    final byte[] input = new byte[160];
    final byte[] output = new byte[OUT_LEN];
    final byte[] error = new byte[ERR_LEN];

    // -160 satisfies the "multiple of 160" check, previously reaching unsafe.Slice with a
    // negative length
    final int ret =
        LibGnarkEIP2537.eip2537blsG1MultiExp(input, output, error, -160, OUT_LEN, ERR_LEN, 1);

    assertThat(ret).isEqualTo(1);
    assertThat(errorString(error)).contains("invalid number of pairs");
  }

  @Test
  public void g2MultiExpRejectsNegativeInputLength() {
    final byte[] input = new byte[288];
    final byte[] output = new byte[OUT_LEN];
    final byte[] error = new byte[ERR_LEN];

    final int ret =
        LibGnarkEIP2537.eip2537blsG2MultiExp(input, output, error, -288, OUT_LEN, ERR_LEN, 1);

    assertThat(ret).isEqualTo(1);
    assertThat(errorString(error)).contains("invalid number of pairs");
  }

  @Test
  public void pointValidationWithNegativeLengthsDoesNotPanic() {
    final byte[] input = new byte[G1_LEN];
    final byte[] error = new byte[ERR_LEN];

    assertThat(LibGnarkEIP2537.eip2537G1IsOnCurve(input, error, -128, ERR_LEN)).isFalse();
    assertThat(LibGnarkEIP2537.eip2537G1IsOnCurve(input, error, G1_LEN, -1)).isTrue();
  }

  @Test
  public void shimRejectsInputLengthBeyondArray() {
    final byte[] input = new byte[64];
    assertThatThrownBy(
            () ->
                LibGnarkEIP2537.eip2537_perform_operation(
                    LibGnarkEIP2537.BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE,
                    input,
                    128,
                    new byte[OUT_LEN],
                    new IntByReference(),
                    new byte[ERR_LEN],
                    new IntByReference()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("input");
  }

  @Test
  public void shimRejectsNegativeInputLength() {
    assertThatThrownBy(
            () ->
                LibGnarkEIP2537.eip2537_perform_operation(
                    LibGnarkEIP2537.BLS12_G1MULTIEXP_OPERATION_SHIM_VALUE,
                    new byte[160],
                    -160,
                    new byte[OUT_LEN],
                    new IntByReference(),
                    new byte[ERR_LEN],
                    new IntByReference()))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  public void shimAcceptsOutputSizedExactlyForTheOperation() {
    // a 128 byte output array is enough for a G1 result; the shim must not demand 256
    final byte[] input = new byte[64];
    final byte[] output = new byte[G1_LEN];
    final IntByReference oLen = new IntByReference();
    final int ret =
        LibGnarkEIP2537.eip2537_perform_operation(
            LibGnarkEIP2537.BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE,
            input,
            input.length,
            output,
            oLen,
            new byte[ERR_LEN],
            new IntByReference());

    assertThat(ret).isEqualTo(0);
    assertThat(oLen.getValue()).isEqualTo(G1_LEN);
    assertThat(allZero(output, 0)).isFalse();
  }

  @Test
  public void shimReportsUndersizedOutputAsError() {
    final byte[] input = new byte[64];
    final byte[] output = new byte[64];
    final byte[] error = new byte[ERR_LEN];
    final IntByReference oLen = new IntByReference();
    final IntByReference eLen = new IntByReference();

    final int ret =
        LibGnarkEIP2537.eip2537_perform_operation(
            LibGnarkEIP2537.BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE,
            input,
            input.length,
            output,
            oLen,
            error,
            eLen);

    assertThat(ret).isEqualTo(1);
    assertThat(oLen.getValue()).isEqualTo(0);
    assertThat(new String(error, 0, eLen.getValue(), UTF_8)).contains("output buffer");
    assertThat(allZero(output, 0)).isTrue();
  }

  @Test
  public void shimWithZeroLengthOutputAndErrorArraysDoesNotCrash() {
    final byte[] input = new byte[64];
    final IntByReference eLen = new IntByReference();

    final int ret =
        LibGnarkEIP2537.eip2537_perform_operation(
            LibGnarkEIP2537.BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE,
            input,
            input.length,
            new byte[0],
            new IntByReference(),
            new byte[0],
            eLen);

    assertThat(ret).isEqualTo(1);
    assertThat(eLen.getValue()).isEqualTo(0);
  }

  @Test
  public void shimTruncatesErrorToErrorArrayLength() {
    final byte[] error = new byte[8];
    final IntByReference eLen = new IntByReference();

    final int ret =
        LibGnarkEIP2537.eip2537_perform_operation(
            LibGnarkEIP2537.BLS12_G1ADD_OPERATION_SHIM_VALUE,
            new byte[5],
            5,
            new byte[OUT_LEN],
            new IntByReference(),
            error,
            eLen);

    assertThat(ret).isEqualTo(1);
    assertThat(eLen.getValue()).isEqualTo(8);
    assertThat(new String(error, UTF_8)).isEqualTo("invalid ");
  }

  @Test
  public void shimAcceptsEmptyInput() {
    // empty calldata is a normal precompile input and must produce an error code, not an exception
    final byte[] error = new byte[ERR_LEN];
    final IntByReference eLen = new IntByReference();
    for (byte op = 1; op <= 7; op++) {
      Arrays.fill(error, (byte) 0);
      final int ret =
          LibGnarkEIP2537.eip2537_perform_operation(
              op, new byte[0], 0, new byte[OUT_LEN], new IntByReference(), error, eLen);
      assertThat(ret).as("op %d", op).isEqualTo(1);
      assertThat(eLen.getValue()).as("op %d", op).isGreaterThan(0);
    }
  }

  @Test
  public void shimRejectsNullBuffers() {
    final byte[] input = new byte[64];
    assertThatThrownBy(
            () ->
                LibGnarkEIP2537.eip2537_perform_operation(
                    LibGnarkEIP2537.BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE,
                    null,
                    0,
                    new byte[OUT_LEN],
                    new IntByReference(),
                    new byte[ERR_LEN],
                    new IntByReference()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("input");
    assertThatThrownBy(
            () ->
                LibGnarkEIP2537.eip2537_perform_operation(
                    LibGnarkEIP2537.BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE,
                    input,
                    input.length,
                    null,
                    new IntByReference(),
                    new byte[ERR_LEN],
                    new IntByReference()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("output");
    assertThatThrownBy(
            () ->
                LibGnarkEIP2537.eip2537_perform_operation(
                    LibGnarkEIP2537.BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE,
                    input,
                    input.length,
                    new byte[OUT_LEN],
                    new IntByReference(),
                    null,
                    new IntByReference()))
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("error");
  }

  // EIP-2537 encodings of the G1 and G2 generators
  private static final String G1_GEN =
      "0000000000000000000000000000000017f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
          + "0000000000000000000000000000000008b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1";
  private static final String G2_GEN =
      "00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
          + "0000000000000000000000000000000013e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"
          + "000000000000000000000000000000000ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801"
          + "000000000000000000000000000000000606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be";

  @Test
  public void pairingFalseOverwritesDirtyOutputBuffer() {
    // e(G1, G2) != 1, so the result is 32 zero bytes regardless of prior buffer contents
    final byte[] input = org.apache.tuweni.bytes.Bytes.fromHexString(G1_GEN + G2_GEN).toArrayUnsafe();
    final byte[] output = new byte[OUT_LEN];
    Arrays.fill(output, (byte) 0xff);
    final byte[] error = new byte[ERR_LEN];

    final int ret =
        LibGnarkEIP2537.eip2537blsPairing(input, output, error, input.length, OUT_LEN, ERR_LEN);

    assertThat(ret).as(errorString(error)).isEqualTo(0);
    assertThat(Arrays.copyOfRange(output, 0, 32)).containsOnly((byte) 0);
    // bytes beyond the 32 byte result are untouched
    assertThat(Arrays.copyOfRange(output, 32, OUT_LEN)).containsOnly((byte) 0xff);
  }

  @Test
  public void pairingTrueOnDirtyOutputBuffer() {
    // infinity pairs to one
    final byte[] input = new byte[G1_LEN + G2_LEN];
    final byte[] output = new byte[OUT_LEN];
    Arrays.fill(output, (byte) 0xff);
    final byte[] error = new byte[ERR_LEN];

    final int ret =
        LibGnarkEIP2537.eip2537blsPairing(input, output, error, input.length, OUT_LEN, ERR_LEN);

    assertThat(ret).as(errorString(error)).isEqualTo(0);
    assertThat(Arrays.copyOfRange(output, 0, 31)).containsOnly((byte) 0);
    assertThat(output[31]).isEqualTo((byte) 1);
  }

  @Test
  public void g2ResultOverwritesDirtyOutputBuffer() {
    // infinity + infinity must encode as 256 zero bytes even if the buffer was not zeroed
    final byte[] input = new byte[2 * G2_LEN];
    final byte[] output = new byte[OUT_LEN];
    Arrays.fill(output, (byte) 0xff);
    final byte[] error = new byte[ERR_LEN];

    final int ret =
        LibGnarkEIP2537.eip2537blsG2Add(input, output, error, input.length, OUT_LEN, ERR_LEN);

    assertThat(ret).isEqualTo(0);
    assertThat(output).containsOnly((byte) 0);
  }

  @Test
  public void shimStillComputesValidOperation() {
    // map the zero field element to G1 and check the result is encoded with zero padding
    final byte[] input = new byte[64];
    final byte[] output = new byte[OUT_LEN];
    final byte[] error = new byte[ERR_LEN];
    final IntByReference oLen = new IntByReference();
    final IntByReference eLen = new IntByReference();

    final int ret =
        LibGnarkEIP2537.eip2537_perform_operation(
            LibGnarkEIP2537.BLS12_MAP_FP_TO_G1_OPERATION_SHIM_VALUE,
            input,
            input.length,
            output,
            oLen,
            error,
            eLen);

    assertThat(ret).isEqualTo(0);
    assertThat(oLen.getValue()).isEqualTo(G1_LEN);
    assertThat(Arrays.copyOfRange(output, 0, 16)).containsOnly((byte) 0);
    assertThat(Arrays.copyOfRange(output, 64, 80)).containsOnly((byte) 0);
    assertThat(allZero(output, 0)).isFalse();
    assertThat(allZero(output, G1_LEN)).isTrue();
  }
}
