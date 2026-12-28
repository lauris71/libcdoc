# libcdoc

A encryption/decryption library for CDoc container format.

## Features

- CDoc1 encryption by certificate (RSA/ECC)
- CDoc1 decryption (PKSC11/NCrypt private key)
- CDoc2 encryption by public key (RSA/ECC)
- CDoc2 decryption by private key (PKSC11/NCrypt)
- CDoc2 key-server support
- CDoc2 symmetric encryption (AES)
- CDoc2 symmetric encryption (password-based)

For more information refer [doc/intro.md](doc/intro.md) document.

## Building
[![Build Status](https://github.com/open-eid/libcdoc/workflows/CI/badge.svg?branch=master)](https://github.com/open-eid/libcdoc/actions)

### Ubuntu, Fedora

1. Install dependencies

        # Ubuntu
        sudo apt install cmake ninja-build libxml2-dev zlib1g-dev libssl-dev libflatbuffers-dev
        # Fedora
        sudo dnf install cmake ninja-build gcc-c++ libxml2-devel openssl-devel zlib-devel flatbuffers-devel flatbuffers-compiler

	* doxygen - Optional, for API documentation
	* libboost-test-dev - Optional, for unit tests
	* swig - Optional, for C# and Java bindings
	* openjdk-17-jdk-headless - Optional, for Java bindings

2. Fetch the source

        git clone https://github.com/open-eid/libcdoc.git
        cd libcdoc

3. List the available CMake presets and configure the default build

        cmake --list-presets
        cmake --preset default

4. Build

        cmake --build --preset default

5. Run the unit tests (requires Boost.Test)

        ctest --preset default

6. Install

        sudo cmake --build --preset default --target install

### macOS

1. Install dependencies from
	* [XCode](https://developer.apple.com/xcode/) - For macOS/iOS development
	* [CMake](https://cmake.org)
	* [Homebrew](https://brew.sh)
	* [vcpkg](https://vcpkg.io/)

2. Fetch the source

        git clone https://github.com/open-eid/libcdoc.git
        cd libcdoc

3. Install tools

        brew install ninja

	* doxygen - Optional, for API documentation
	* swig - Optional, for C# and Java bindings
	* openjdk@21 - Optional, for Java bindings; the Java example's Gradle 8.9 does not run on
	  the newer `openjdk`
	* opensc - Optional, for smart-card operations

    vcpkg builds OpenSSL, FlatBuffers and Boost.Test; libxml2 and zlib come from the
    macOS SDK.

4. Configure the universal (arm64 and x86_64) build

        export VCPKG_ROOT=/path/to/vcpkg
        export JAVA_HOME=$(/usr/libexec/java_home -v 21)   # for the Java bindings
        cmake --preset macos

    The `iphoneos` and `iphonesimulator` presets build for iOS the same way.

5. Build

        cmake --build --preset macos

6. Run the unit tests

        ctest --preset macos

7. Install into `out/install/macos`, or pass `-DCMAKE_INSTALL_PREFIX` in step 4

        cmake --build --preset macos --target install

For a quicker build for the current architecture only, use the Homebrew libraries
and the `default` preset:

    brew install ninja flatbuffers openssl boost
    cmake --preset default -DOPENSSL_ROOT_DIR=$(brew --prefix openssl@3)
    cmake --build --preset default
    ctest --preset default

### Windows

1. Install dependencies and necessary tools from
	* [Visual Studio Community 2022](https://www.visualstudio.com/downloads/)
	* [CMake](https://www.cmake.org)
	* [vcpkg](https://vcpkg.io/)
	* [Swig](https://swig.org/download.html) - Optional, for C# and Java bindings
	* [Doxygen](https://www.doxygen.nl/download.html) - Optional, for generating documentation
	* [Java](https://www.oracle.com/java/technologies/downloads/) - Optional, for Java bindings

2. Open desired Visual Studio tools command prompt:
	* x64 Native Tool Command Prompt
	* ARM64 Native Tool Command Prompt
	* Or some cross compile combination with target host type

3. Fetch the source

        git clone https://github.com/open-eid/libcdoc.git
        cd libcdoc

4. Configure, build and install

        .\build.ps1

    `build.ps1` drives the `windows` CMake preset with vcpkg. If neither the `-vcpkg`
    parameter nor the `VCPKG_ROOT` environment variable points to a vcpkg checkout, one is
    cloned automatically. By default it builds the x64 Debug and RelWithDebInfo
    configurations. Common options:

        .\build.ps1 -platform arm64          # target ARM64
        .\build.ps1 -RunTests                # build and run the unit tests
        .\build.ps1 -installdir C:\libcdoc   # install after building
        .\build.ps1 -generator "Visual Studio 17 2022"   # use another CMake generator

### Sanitizer builds

Debug builds with AddressSanitizer (ASan) and UndefinedBehaviorSanitizer
(UBSan) are available as CMake presets. They use the system or Homebrew
dependencies, not vcpkg, and need the unit test dependencies (Boost.Test). Run
them from the build tree only; do not install them over a regular build.

* `sanitize` - Linux. ASan also detects memory leaks on Linux.
* `sanitize-macos` - macOS, arm64 only. Apple clang does not support leak
  detection, so this preset uses Homebrew LLVM (`brew install llvm`, expected
  under `/opt/homebrew/opt/llvm`) and OpenSSL from `/opt/homebrew/opt/openssl@3`,
  and enables leak detection in its test preset.

Configure, build and test:

    cmake --preset sanitize        # or sanitize-macos
    cmake --build --preset sanitize --target unittests
    ctest --preset sanitize

The test presets stop on the first UBSan error and fail when ASan reports
memory errors or leaks.

If LLVM or OpenSSL is installed elsewhere, create a `CMakeUserPresets.json`
preset that inherits `sanitize-macos` and sets `"environment": {"LLVM": "<llvm prefix>"}`
or the `OPENSSL_ROOT_DIR` cache variable.
