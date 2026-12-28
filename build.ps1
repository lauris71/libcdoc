# SPDX-FileCopyrightText: Estonian Information System Authority
# SPDX-License-Identifier: LGPL-2.1-or-later

#powershell -ExecutionPolicy ByPass -File build.ps1
param(
  [string]$libcdoc = $PSScriptRoot,
  [string]$platform = $(if ($null -eq $env:PLATFORM) {"x64"} else {$env:PLATFORM}),
  [string]$build_number = $(if ($null -eq $env:BUILD_NUMBER) {"0"} else {$env:BUILD_NUMBER}),
  [string]$git = "git.exe",
  [string]$vcpkg = $env:VCPKG_ROOT,
  [string]$cmake = "cmake.exe",
  [string]$ctest = "ctest.exe",
  [string]$generator = "Ninja Multi-Config",
  [string]$swig = $null,
  [string]$doxygen = $null,
  [string]$installdir = $null,
  [string[]]$buildType = @("Debug", "RelWithDebInfo"),
  [switch]$RunTests = $false
)

# Native commands report failure only through their exit code
function Invoke-Checked([scriptblock]$command) {
  & $command
  if($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
  }
}

if(!$vcpkg -or !(Test-Path -Path $vcpkg)) {
  $vcpkg = "$libcdoc\vcpkg"
  Invoke-Checked { & $git clone https://github.com/microsoft/vcpkg $vcpkg }
  Invoke-Checked { & $vcpkg\bootstrap-vcpkg.bat }
}

if($env:VSCMD_ARG_HOST_ARCH -ne $env:VSCMD_ARG_TGT_ARCH) {
  $RunTests = $false
}

$cmakeext = @()
if($swig) {
  $cmakeext += "-DSWIG_EXECUTABLE=$swig"
}
if($doxygen) {
  $cmakeext += "-DDOXYGEN_EXECUTABLE=$doxygen"
}
if($RunTests) {
  $cmakeext += "-DVCPKG_MANIFEST_FEATURES=tests"
}
if($installdir) {
  $cmakeext += "-DCMAKE_INSTALL_PREFIX=$installdir"
}

$env:PLATFORM = $platform
$env:VCPKG_ROOT = $vcpkg

Invoke-Checked { & $cmake --preset windows --fresh "-G$generator" $cmakeext }

foreach($type in $buildType) {
    Invoke-Checked { & $cmake --build --preset windows --config $type }
    if($RunTests) {
        Invoke-Checked { & $ctest --preset windows -C $type }
    }
    if($installdir) {
        Invoke-Checked { & $cmake --build --preset windows --config $type --target install }
    }
}
