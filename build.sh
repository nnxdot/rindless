#!/bin/sh
# Build the rindless PoCs against an ASan/UBSan build of melonDS libcore.
#
# Requires: cmake, ninja, a C++17 compiler, and a melonDS checkout.
# The build uses melonDS's own sanitizer support (cmake/Sanitizers);
# melonDS is built unmodified.

set -e
MELONDS=${MELONDS:-../melonDS}
BUILD=${BUILD:-build-asan}
OUT=${OUT:-.}
FLAGS="-std=c++17 -pthread -fsanitize=address,undefined -DJIT_ENABLED -DOGLRENDERER_ENABLED -DGDBSTUB_ENABLED -I $MELONDS/src"

cmake -B "$BUILD" -G Ninja -S "$MELONDS" \
    -DCMAKE_BUILD_TYPE=Debug -DBUILD_QT_SDL=OFF \
    -DSANITIZE="address,undefined" -DENABLE_OGLRENDERER=OFF -DUSE_VCPKG=OFF
cmake --build "$BUILD" -j8

CORE="$BUILD/src/libcore.a $BUILD/src/teakra/src/libteakra.a"
SHIM="poc/platform_shim.cpp"

clang++ $FLAGS poc/poc_lan_aid.cpp  $SHIM "$MELONDS/src/net/LocalMP.cpp"        "$BUILD/src/libcore.a" -o "$OUT/poc_lan_aid"
clang++ $FLAGS poc/poc_replylen.cpp $SHIM $CORE -o "$OUT/poc_replylen"
clang++ $FLAGS poc/poc_txlan.cpp    $SHIM $CORE -o "$OUT/poc_txlan"
clang++ $FLAGS poc/poc_pcap.cpp     $SHIM "$MELONDS/src/net/PacketDispatcher.cpp" $CORE -o "$OUT/poc_pcap"
clang++ $FLAGS poc/poc_firmware.cpp $SHIM $CORE -o "$OUT/poc_firmware"

clang++ $FLAGS poc/poc_remote.cpp poc/platform_shim.cpp \
    "$MELONDS/src/net/LAN.cpp" "$MELONDS/src/net/MPInterface.cpp" "$MELONDS/src/net/LocalMP.cpp" \
    "$BUILD/src/libcore.a" "$BUILD/src/teakra/src/libteakra.a" \
    -I/opt/homebrew/include -L/opt/homebrew/lib -lenet -o "$OUT/poc_remote"

echo "built: poc_lan_aid poc_replylen poc_txlan poc_pcap poc_firmware poc_remote"
