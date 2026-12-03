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

import org.graalvm.nativeimage.PinnedObject;
import org.graalvm.nativeimage.c.CContext;
import org.graalvm.nativeimage.c.function.CFunction;
import org.graalvm.nativeimage.c.type.CCharPointer;

import java.util.Collections;
import java.util.List;

/**
 * GraalVM native-image compatible interface to gnark EIP-196 static library.
 * Provides operations for Alt-BN128 elliptic curve operations including G1 addition,
 * scalar multiplication, and pairing checks.
 *
 * <p>The native functions (see gnark-jni/gnark-eip-196.go and the generated libgnark_eip_196.h) take
 * exactly three arguments: {@code (char* input, char* output, int inputLen)}. The {@link CFunction}
 * bindings below MUST stay in sync with that signature, since native-image does not verify them.
 *
 * <p>The API mirrors {@link LibGnarkEIP196}.
 */
public class LibGnarkEIP196Graal {

    /** Required output buffer size for G1 add and mul results. */
    public static final int EIP196_PREALLOCATE_FOR_RESULT_BYTES =
        LibGnarkEIP196.EIP196_PREALLOCATE_FOR_RESULT_BYTES;

    /** Required output buffer size for pairing results. */
    public static final int EIP196_PAIR_PREALLOCATE_FOR_RESULT_BYTES =
        LibGnarkEIP196.EIP196_PAIR_PREALLOCATE_FOR_RESULT_BYTES;

    /** Operation code for G1 point addition. */
    public static final byte EIP196_ADD_OPERATION_RAW_VALUE = LibGnarkEIP196.EIP196_ADD_OPERATION_RAW_VALUE;

    /** Operation code for G1 scalar multiplication. */
    public static final byte EIP196_MUL_OPERATION_RAW_VALUE = LibGnarkEIP196.EIP196_MUL_OPERATION_RAW_VALUE;

    /** Operation code for pairing check. */
    public static final byte EIP196_PAIR_OPERATION_RAW_VALUE = LibGnarkEIP196.EIP196_PAIR_OPERATION_RAW_VALUE;

    /** Error codes, shared with the Go code and {@link LibGnarkEIP196}. */
    public static final int EIP196_ERR_CODE_SUCCESS = LibGnarkEIP196.EIP196_ERR_CODE_SUCCESS;
    public static final int EIP196_ERR_CODE_INVALID_INPUT_PAIRING_LENGTH =
        LibGnarkEIP196.EIP196_ERR_CODE_INVALID_INPUT_PAIRING_LENGTH;
    public static final int EIP196_ERR_CODE_POINT_NOT_IN_FIELD = LibGnarkEIP196.EIP196_ERR_CODE_POINT_NOT_IN_FIELD;
    public static final int EIP196_ERR_CODE_POINT_IN_SUBGROUP_CHECK_FAILED =
        LibGnarkEIP196.EIP196_ERR_CODE_POINT_IN_SUBGROUP_CHECK_FAILED;
    public static final int EIP196_ERR_CODE_POINT_ON_CURVE_CHECK_FAILED =
        LibGnarkEIP196.EIP196_ERR_CODE_POINT_ON_CURVE_CHECK_FAILED;
    public static final int EIP196_ERR_CODE_PAIRING_CHECK_ERROR = LibGnarkEIP196.EIP196_ERR_CODE_PAIRING_CHECK_ERROR;
    /** Java-side only: output buffer too small. */
    public static final int EIP196_ERR_CODE_INVALID_OUTPUT_LENGTH =
        LibGnarkEIP196.EIP196_ERR_CODE_INVALID_OUTPUT_LENGTH;
    /** Java-side only: input length is negative or exceeds the input buffer. */
    public static final int EIP196_ERR_CODE_INVALID_INPUT_LENGTH = 7;

    /** Private constructor to prevent instantiation of utility class. */
    private LibGnarkEIP196Graal() {}

    @CContext(LibGnarkEIP196Graal.Directives.class)
    public static class Directives implements CContext.Directives {
        @Override
        public List<String> getHeaderFiles() {
            return Collections.singletonList("<libgnark_eip_196.h>");
        }

        @Override
        public List<String> getLibraries() {
            return Collections.singletonList("gnark_eip_196");
        }

        @Override
        public List<String> getLibraryPaths() {
            // Library paths should be configured via native-image build arguments
            return Collections.emptyList();
        }
    }

    /** Assumes buffer bounds are already checked, otherwise can lead to a crash. */
    @CFunction(value = "eip196altbn128G1Add")
    static native int eip196altbn128G1AddNative(CCharPointer input, CCharPointer output, int inputSize);

    /** Assumes buffer bounds are already checked, otherwise can lead to a crash. */
    @CFunction(value = "eip196altbn128G1Mul")
    static native int eip196altbn128G1MulNative(CCharPointer input, CCharPointer output, int inputSize);

    /** Assumes buffer bounds are already checked, otherwise can lead to a crash. */
    @CFunction(value = "eip196altbn128Pairing")
    static native int eip196altbn128PairingNative(CCharPointer input, CCharPointer output, int inputSize);

    /**
     * Performs an EIP-196/197 operation.
     *
     * <p>SAFETY: validates input and output buffer sizes before calling native code, which performs
     * no bounds checking of its own.
     *
     * @param op operation code (ADD=1, MUL=2, PAIR=3)
     * @param input input data
     * @param inputLength length of valid input data, 0 &lt;= inputLength &lt;= input.length
     * @param output output buffer: at least {@link #EIP196_PREALLOCATE_FOR_RESULT_BYTES} bytes for add
     *     and mul, {@link #EIP196_PAIR_PREALLOCATE_FOR_RESULT_BYTES} bytes for pairing
     * @return error code: 0 on success, 6 if output is too small, 7 if inputLength is invalid,
     *     otherwise an error code from the native operation
     */
    public static int eip196_perform_operation(byte op, byte[] input, int inputLength, byte[] output) {
        if (inputLength < 0 || inputLength > input.length) {
            return EIP196_ERR_CODE_INVALID_INPUT_LENGTH;
        }
        switch (op) {
            case EIP196_ADD_OPERATION_RAW_VALUE:
                if (output.length < EIP196_PREALLOCATE_FOR_RESULT_BYTES) {
                    return EIP196_ERR_CODE_INVALID_OUTPUT_LENGTH;
                }
                return eip196altbn128G1Add(input, output, inputLength);
            case EIP196_MUL_OPERATION_RAW_VALUE:
                if (output.length < EIP196_PREALLOCATE_FOR_RESULT_BYTES) {
                    return EIP196_ERR_CODE_INVALID_OUTPUT_LENGTH;
                }
                return eip196altbn128G1Mul(input, output, inputLength);
            case EIP196_PAIR_OPERATION_RAW_VALUE:
                if (output.length < EIP196_PAIR_PREALLOCATE_FOR_RESULT_BYTES) {
                    return EIP196_ERR_CODE_INVALID_OUTPUT_LENGTH;
                }
                return eip196altbn128Pairing(input, output, inputLength);
            default:
                throw new RuntimeException("Not Implemented EIP-196 operation " + op);
        }
    }

    private static int eip196altbn128G1Add(byte[] input, byte[] output, int inputSize) {
        try (PinnedObject pinnedInput = PinnedObject.create(input);
             PinnedObject pinnedOutput = PinnedObject.create(output)) {
            return eip196altbn128G1AddNative(
                pinnedInput.addressOfArrayElement(0), pinnedOutput.addressOfArrayElement(0), inputSize);
        }
    }

    private static int eip196altbn128G1Mul(byte[] input, byte[] output, int inputSize) {
        try (PinnedObject pinnedInput = PinnedObject.create(input);
             PinnedObject pinnedOutput = PinnedObject.create(output)) {
            return eip196altbn128G1MulNative(
                pinnedInput.addressOfArrayElement(0), pinnedOutput.addressOfArrayElement(0), inputSize);
        }
    }

    private static int eip196altbn128Pairing(byte[] input, byte[] output, int inputSize) {
        try (PinnedObject pinnedInput = PinnedObject.create(input);
             PinnedObject pinnedOutput = PinnedObject.create(output)) {
            return eip196altbn128PairingNative(
                pinnedInput.addressOfArrayElement(0), pinnedOutput.addressOfArrayElement(0), inputSize);
        }
    }
}
