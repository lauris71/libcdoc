# SPDX-FileCopyrightText: Estonian Information System Authority
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Based on vcpkg's arm64-osx triplet (MIT), https://github.com/microsoft/vcpkg
# Extended to a universal binary with the deployment target of the macos preset.

set(VCPKG_TARGET_ARCHITECTURE arm64 x86_64)
set(VCPKG_CRT_LINKAGE dynamic)
set(VCPKG_LIBRARY_LINKAGE static)

set(VCPKG_CMAKE_SYSTEM_NAME Darwin)
set(VCPKG_OSX_ARCHITECTURES arm64 x86_64)
set(VCPKG_ENV_PASSTHROUGH MACOS_DEPLOYMENT_TARGET)
set(VCPKG_OSX_DEPLOYMENT_TARGET $ENV{MACOS_DEPLOYMENT_TARGET})
