#!/usr/bin/env bash

#############################
######### Variables #########
#############################

# Edit this variable to change the build options for secp256k1
SECP256K1_BUILD_OPTS="--enable-module-recovery"

#############################
####### End Variables #######
#############################

# Initialize external vars - need this to get around unbound variable errors
SKIP_GRADLE="$SKIP_GRADLE"

# Exit script if you try to use an uninitialized variable.
set -o nounset

# Exit script if a statement returns a non-true return value.
set -o errexit

# Use the error status of the first failure, rather than that of the last item in a pipeline.
set -o pipefail

# Resolve the directory that contains this script. We have to jump through a few
# hoops for this because the usual one-liners for this don't work if the script
# is a symlink
SOURCE="${BASH_SOURCE[0]}"
while [ -h "$SOURCE" ]; do # resolve $SOURCE until the file is no longer a symlink
  DIR="$( cd -P "$( dirname "$SOURCE" )" >/dev/null 2>&1 && pwd )"
  SOURCE="$(readlink "$SOURCE")"
  [[ $SOURCE != /* ]] && SOURCE="$DIR/$SOURCE" # if $SOURCE was a relative symlink, we need to resolve it relative to the path where the symlink file was located
done
SCRIPTDIR="$( cd -P "$( dirname "$SOURCE" )" >/dev/null 2>&1 && pwd )"

# Determine core count for parallel make
if [[ "$OSTYPE" == "linux-gnu" ]];  then
  CORE_COUNT=$(nproc)
  OSARCH=${OSTYPE%%[0-9.]*}-`arch`
fi

if [[ "$OSTYPE" == "darwin"* ]];  then
  CORE_COUNT=$(sysctl -n hw.ncpu)
  # Set deployment target for Apple Silicon support (macOS 11.0+)
  export MACOSX_DEPLOYMENT_TARGET=11.0
  if [[ "`machine`" == "arm"* ]]; then
    arch_name="aarch64"
    export CFLAGS="-arch arm64 -mmacosx-version-min=${MACOSX_DEPLOYMENT_TARGET}"
  else
    arch_name="x86-64"
    export CFLAGS="-arch x86_64 -mmacosx-version-min=${MACOSX_DEPLOYMENT_TARGET}"
  fi
  OSARCH="darwin-$arch_name"
fi

# add to path cargo
[ -f $HOME/.cargo/env ] && . $HOME/.cargo/env

# add to path brew
[ -f $HOME/.zprofile ] && . $HOME/.zprofile

build_blake2bf() {

  cat <<EOF
  #############################
  ###### build blake2bf ######
  #############################
EOF

  # This version of arm blake is actually slower than java blake on arm, probably also on riscv64
  if [[ "$OSARCH" == "linux-gnu-aarch64" || "$OSARCH" == "linux-gnu-riscv64" ]];  then
    return
    #cd "$SCRIPTDIR/blake2bf/arm64"
  else if [[ "$OSARCH" == "darwin-aarch64" ]];  then
    return
    #cd "$SCRIPTDIR/blake2bf/aarch64"
  else
    cd "$SCRIPTDIR/blake2bf/x86_64"
  fi

  # delete old build dir, if exists
  rm -rf "$SCRIPTDIR/blake2bf/build" || true

  if [[ -e makefile ]]; then
    make clean
  fi

  make
  mkdir -p "$SCRIPTDIR/blake2bf/build/${OSARCH}/lib"
  mv libblake2bf.* "$SCRIPTDIR/blake2bf/build/${OSARCH}/lib"
  fi
}

build_secp256k1() {

  cat <<EOF
  #############################
  ###### build secp256k1 ######
  #############################
EOF

  cd "$SCRIPTDIR/secp256k1/bitcoin-core-secp256k1"

  # delete old build dir, if exists
  rm -rf "$SCRIPTDIR/secp256k1/build" || true

  if [[ -e Makefile ]]; then
    make clean
  fi

  ./autogen.sh && \
    ./configure --prefix="$SCRIPTDIR/secp256k1/build/${OSARCH}" $SECP256K1_BUILD_OPTS && \
    make -j $CORE_COUNT && \
    make -j $CORE_COUNT install

  # Build the JNI ECRECOVER extension
  cat <<EOF
  ####################################
  ###### build secp256k1 JNI ########
  ####################################
EOF

  cd "$SCRIPTDIR/secp256k1/secp256k1_jni"
  
  # Ensure secp256k1 library is built first
  export SECP256K1_LIB_PATH="$SCRIPTDIR/secp256k1/bitcoin-core-secp256k1"
  
  # Clean and build
  make clean || true
  make
  
  # Copy results to build directory
  mkdir -p "$SCRIPTDIR/secp256k1/build/${OSARCH}/lib"
  if [[ "$OSTYPE" == "darwin"* ]]; then
    cp build/*/lib/libsecp256k1_ecrecover.dylib "$SCRIPTDIR/secp256k1/build/${OSARCH}/lib/"
  else
    cp build/*/lib/libsecp256k1_ecrecover.so "$SCRIPTDIR/secp256k1/build/${OSARCH}/lib/"
  fi
}

build_arithmetic() {
  cat <<EOF
  ##############################
  ###### build arithmetic ######
  ##############################
EOF

  cd "$SCRIPTDIR/arithmetic/arithmetic"

  # delete old build dir, if exists
  rm -rf "$SCRIPTDIR/arithmetic/build" || true
  mkdir -p "$SCRIPTDIR/arithmetic/build/lib"

  cargo clean

  if [[ "$OSTYPE" == "darwin"* ]];  then
    lipo_lib "libeth_arithmetic" ""
  else
    cargo build --lib --release
  fi

  mkdir -p "$SCRIPTDIR/arithmetic/build/${OSARCH}/lib"
  cp target/release/libeth_arithmetic.* "$SCRIPTDIR/arithmetic/build/${OSARCH}/lib"
}

build_jars(){
  ########################
  ###### build jars ######
  ########################

  if [[ "$SKIP_GRADLE" != "true" ]]; then
    cd $SCRIPTDIR
    ./gradlew build
  fi
}


lipo_lib() {
  cat <<EOF
  #################################################
  # multi-arch OSX universal binary build wrapper #
  #################################################
EOF
  LIBNAME=$1
  SWITCHES=$2

  # build both architectures
  cargo build --lib $SWITCHES --release --target=x86_64-apple-darwin
  cargo build --lib $SWITCHES --release --target=aarch64-apple-darwin

  lipo -create \
    -output target/release/$1.dylib \
    -arch x86_64 target/x86_64-apple-darwin/release/$1.dylib \
    -arch arm64 target/aarch64-apple-darwin/release/$1.dylib
}

build_secp256r1() {

  cat <<EOF
  #############################
  ###### build secp256r1 ######
  #############################
EOF

  cd "$SCRIPTDIR/secp256r1/besu-native-ec"

  # delete old build dir, if exists
  rm -rf "$SCRIPTDIR/secp256r1/build" || true
  find . -name *.o -exec rm -rf {} \;

  EXTRA_FLAGS=""
  if [[ "$OSTYPE" == "darwin"* ]]; then
    EXTRA_FLAGS="no-asm" # avoid assembly because of pipeline error
  fi

  OPENSSL_PLATFORM=""
  if [[ "$OSARCH" == "linux-gnu-aarch64" ]]; then
    OPENSSL_PLATFORM="linux-aarch64"
  fi


  git submodule init
  git submodule update

  cd openssl

  ./Configure $OPENSSL_PLATFORM no-shared -fPIC -fvisibility=hidden \
              enable-ec_nistp_64_gcc_128 no-stdio no-ocsp no-nextprotoneg no-module \
              no-legacy no-gost no-engine no-dynamic-engine no-deprecated no-comp \
              no-cmp no-capieng no-ui-console no-tls no-ssl no-dtls no-aria no-bf \
              no-blake2 no-camellia no-cast no-chacha no-cmac no-des no-dh no-dsa \
              no-ecdh no-idea no-md4 no-mdc2 no-ocb no-poly1305 no-rc2 no-rc4 no-rmd160 \
              no-scrypt no-seed no-siphash no-siv no-sm2 no-sm3 no-sm4 no-whirlpool $EXTRA_FLAGS
  make build_generated libcrypto.a

  cd ../

  ./build.sh

  if [[ "$OSTYPE" == "darwin"* ]]; then
    lipo -info ./release/libbesu_native_ec.dylib
  fi

  mkdir -p "./release/${OSARCH}"
  echo `pwd`
  cp ./release/libbesu_native_ec* "./release/${OSARCH}/"

}

build_gnark() {
  cat <<EOF
  ############################
  ####### build gnark #######
  ############################
EOF

  cd "$SCRIPTDIR/gnark/gnark-jni"

  # delete old build dir, if exists
  rm -rf "$SCRIPTDIR/gnark/build" || true
  mkdir -p "$SCRIPTDIR/gnark/build/lib"

  if [[ "$OSTYPE" == "msys" ]]; then
    	LIBRARY_EXTENSION=dll
      STATIC_EXTENSION=lib
  elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
    LIBRARY_EXTENSION=so
    STATIC_EXTENSION=a
  elif [[ "$OSTYPE" == "darwin"* ]]; then
    LIBRARY_EXTENSION=dylib
    STATIC_EXTENSION=a
    export GOROOT=$(brew --prefix go@1.25)/libexec
    export PATH=$GOROOT/bin:$PATH
  fi

  # Build shared libraries
  go build -buildmode=c-shared -o libgnark_jni.$LIBRARY_EXTENSION gnark-jni.go
  go build -buildmode=c-shared -o libgnark_eip_2537.$LIBRARY_EXTENSION gnark-eip-2537.go
  go build -buildmode=c-shared -o libgnark_eip_196.$LIBRARY_EXTENSION gnark-eip-196.go

  # Build static libraries (c-archive creates .a files)
  go build -buildmode=c-archive -o libgnark_jni.$STATIC_EXTENSION gnark-jni.go
  go build -buildmode=c-archive -o libgnark_eip_2537.$STATIC_EXTENSION gnark-eip-2537.go
  go build -buildmode=c-archive -o libgnark_eip_196.$STATIC_EXTENSION gnark-eip-196.go

  mkdir -p "$SCRIPTDIR/gnark/build/${OSARCH}/lib"
  cp libgnark_jni.* "$SCRIPTDIR/gnark/build/${OSARCH}/lib"
  cp libgnark_eip_2537.* "$SCRIPTDIR/gnark/build/${OSARCH}/lib"
  cp libgnark_eip_196.* "$SCRIPTDIR/gnark/build/${OSARCH}/lib"
}

build_boringssl() {

  cat <<EOF
  #############################
  ###### build boringssl ######
  #############################
EOF

  # build boring ssl static lib from submodule:
  cd "$SCRIPTDIR/boringssl/google-boringssl/"
  rm -rf build && mkdir build
  #-fPIC is redundant on macos, but required for building on linux
  # Set deployment target explicitly to match JNI build
  if [[ "$OSTYPE" == "darwin"* ]]; then
    cmake -B build -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_BUILD_TYPE=Release -DCMAKE_OSX_DEPLOYMENT_TARGET=${MACOSX_DEPLOYMENT_TARGET}
  else
    cmake -B build -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
  fi
  make -C build

  # build boringssl_jni shared lib linked against boringssl static lib
  cd "$SCRIPTDIR/boringssl/boringssl_jni/"
  make clean && make

  # copy the result into OSARCH specific directories, for CI
  mkdir -p "$SCRIPTDIR/boringssl/build/${OSARCH}/lib"
  cp build/libboringssl_precompiles.* "$SCRIPTDIR/boringssl/build/${OSARCH}/lib"
}


build_blake2bf
build_secp256k1
build_arithmetic
build_secp256r1
build_gnark
build_boringssl

build_jars
exit
