[CmdletBinding()]
param(
  [ValidateSet('hosted', 'self-hosted')]
  [string]$RunnerKind = 'self-hosted',
  [string]$Snapshot = '',
  [string]$ObjectParts = '',
  [switch]$GraphOnly,
  [switch]$SyncOnly,
  [switch]$Prepared,
  [switch]$PackageOnly,
  [ValidateRange(-1, 25)]
  [int]$Shard = -1,

  [string]$BaseDir = '',

  [string]$ExpectedRef = 'v1.104.28',

  [string]$ExpectedSha = 'ae3cd857c10bb0a07832a335217738b8df912dbd',

  [string]$PatchPath = '',

  [string]$StartScriptPath = ''
)

# Compatible with Windows PowerShell 5.1 and PowerShell 7+.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSNativeCommandUseErrorActionPreference = $false

function Write-Log {
  param([string]$Message)
  Write-Host ("[build.ps1] " + $Message)
}

# Streams stdout live when unassigned; callers may also capture its return value.
# Always checks the native exit code and throws on non-zero.
function Invoke-Native {
  param(
    [Parameter(Mandatory = $true)][string]$FilePath,
    [string[]]$Arguments = @()
  )
  Write-Log "Running: $FilePath $($Arguments -join ' ')"
  & $FilePath @Arguments
  $code = $LASTEXITCODE
  if ($null -eq $code -or $code -ne 0) {
    throw "Native command failed with exit code $code : $FilePath $($Arguments -join ' ')"
  }
}

# Non-throwing `git apply` probe (e.g. --reverse --check); returns $true only on exit code 0.
function Test-GitApply {
  param(
    [Parameter(Mandatory = $true)][string]$RepoDir,
    [Parameter(Mandatory = $true)][string[]]$Arguments
  )
  $prevEap = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    & git -C $RepoDir apply @Arguments 2>$null | Out-Null
    return ($LASTEXITCODE -eq 0)
  }
  finally {
    $ErrorActionPreference = $prevEap
  }
}

# The two repositories are pinned and synced together. Only reverse the exact
# patch recorded by this build; never reset local changes in either checkout.
function Sync-SourcePatch {
  param([string]$RepoDir, [string]$Patch, [string]$RecordedPatch)
  if (Test-GitApply $RepoDir @('--reverse', '--check', '--', $Patch)) {
    Write-Log "Already applied: $Patch"
    return
  }
  if (Test-Path -LiteralPath $RecordedPatch -PathType Leaf) {
    if (-not (Test-GitApply $RepoDir @('-R', '--check', '--', $RecordedPatch))) {
      throw "Recorded patch does not reverse cleanly in $RepoDir; refusing to discard local changes."
    }
    Invoke-Native git @('-C', $RepoDir, 'apply', '-R', '--', $RecordedPatch)
    Remove-Item -LiteralPath $RecordedPatch -Force
  }
  Invoke-Native git @('-C', $RepoDir, 'apply', '--check', '--', $Patch)
  Invoke-Native git @('-C', $RepoDir, 'apply', '--', $Patch)
  Copy-Item -LiteralPath $Patch -Destination $RecordedPatch -Force
}

function Add-GitEnvConfig {
  param([string]$Key, [string]$Value)
  $count = 0
  if ($env:GIT_CONFIG_COUNT) {
    $parsed = 0
    if ([int]::TryParse($env:GIT_CONFIG_COUNT, [ref]$parsed)) { $count = $parsed }
  }
  Set-Item -Path ("Env:GIT_CONFIG_KEY_" + $count) -Value $Key
  Set-Item -Path ("Env:GIT_CONFIG_VALUE_" + $count) -Value $Value
  $env:GIT_CONFIG_COUNT = [string]($count + 1)
}

function Publish-PortableZip {
  param([string]$BuiltZip, [string]$StartFull)
  $builtItem = Get-Item -LiteralPath $builtZip -ErrorAction Stop
  if ($builtItem.Length -le 0) { throw "Built archive is empty: $builtZip" }
  Write-Log "Built archive: $builtZip ($([math]::Round($builtItem.Length / 1MB, 1)) MB)"

  Add-Type -AssemblyName System.IO.Compression
  Add-Type -AssemblyName System.IO.Compression.FileSystem

  $repoDist = Join-Path $PSScriptRoot 'dist'
  New-Item -ItemType Directory -Force -Path $repoDist | Out-Null
  $outZip = Join-Path $repoDist 'BraveContainers.zip'
  $tmpZip = Join-Path $repoDist ('.BraveContainers-' + [guid]::NewGuid().ToString('N').Substring(0, 10) + '.tmp')
  try {
    # Copy built zip and add only Start Brave.cmd (no recompression or unrelated paths).
    Copy-Item -LiteralPath $builtZip -Destination $tmpZip -Force

    $archive = [System.IO.Compression.ZipFile]::Open($tmpZip, [System.IO.Compression.ZipArchiveMode]::Update)
    try {
      $existingCmd = $archive.GetEntry('Start Brave.cmd')
      if ($existingCmd) { $existingCmd.Delete() }
      [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
        $archive, $startFull, 'Start Brave.cmd', [System.IO.Compression.CompressionLevel]::Optimal)
    }
    finally {
      $archive.Dispose()
    }

    # Verify archive entries are present and non-empty before replacing output.
    $checkZip = [System.IO.Compression.ZipFile]::OpenRead($tmpZip)
    try {
      $exe = $checkZip.GetEntry('brave.exe')
      $cmd = $checkZip.GetEntry('Start Brave.cmd')
      $dlls = @($checkZip.Entries | Where-Object { $_.FullName -like '*/chrome.dll' -and $_.Length -gt 0 })
      if ($null -eq $exe -or $exe.Length -le 0 -or
          $null -eq $cmd -or $cmd.Length -le 0 -or
          $dlls.Count -eq 0) {
        throw 'BraveContainers.zip verification failed (need non-empty brave.exe, Start Brave.cmd, and version/chrome.dll).'
      }
    }
    finally {
      $checkZip.Dispose()
    }

    # Same-volume move; replaces output only after packaging and verification succeeded.
    Move-Item -LiteralPath $tmpZip -Destination $outZip -Force

    $hash = (Get-FileHash -LiteralPath $outZip -Algorithm SHA256).Hash
    $sizeMb = [math]::Round((Get-Item -LiteralPath $outZip).Length / 1MB, 1)
    Write-Log "Created $outZip ($sizeMb MB, SHA256 $hash)"
  }
  finally {
    if (Test-Path -LiteralPath $tmpZip) {
      Remove-Item -LiteralPath $tmpZip -Force -ErrorAction SilentlyContinue
    }
  }
}

try {
  if ($PackageOnly) {
    # Same input and archive root as brave:create_dist_zips on Windows.
    $work = Join-Path ([IO.Path]::GetTempPath()) ('bc-pack-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    try {
      $checkpoint = Join-Path $Snapshot 'Static.7z'
      Invoke-Native 7z @('x', '-y', "-o$work", $checkpoint, 'Static/chrome.7z')
      Invoke-Native 7z @('x', '-y', "-o$work", (Join-Path $work 'Static/chrome.7z'))
      $builtZip = Join-Path $work 'brave.zip'
      Push-Location -LiteralPath (Join-Path $work 'Chrome-bin')
      try { Invoke-Native 7z @('a', '-tzip', '-mx=5', $builtZip, '.') }
      finally { Pop-Location }
      if (!$StartScriptPath) { $StartScriptPath = Join-Path $PSScriptRoot 'Start Brave.cmd' }
      Publish-PortableZip $builtZip (Resolve-Path -LiteralPath $StartScriptPath).ProviderPath
    }
    finally { Remove-Item -LiteralPath $work -Recurse -Force }
    return
  }
  if ($env:OS -ne 'Windows_NT') {
    throw "build.ps1 must run on Windows (got OS=$env:OS)."
  }
  if ($ExpectedSha -notmatch '^[0-9a-fA-F]{40}$') {
    throw "ExpectedSha must be a full 40-character hex commit SHA: $ExpectedSha"
  }

  if (-not $PatchPath) { $PatchPath = Join-Path $PSScriptRoot 'brave.patch' }
  if (-not $StartScriptPath) { $StartScriptPath = Join-Path $PSScriptRoot 'Start Brave.cmd' }
  if (-not (Test-Path -LiteralPath $PatchPath -PathType Leaf)) {
    throw "Patch file not found: $PatchPath"
  }
  if (-not (Test-Path -LiteralPath $StartScriptPath -PathType Leaf)) {
    throw "Start script not found: $StartScriptPath"
  }
  $patchFull = (Resolve-Path -LiteralPath $PatchPath).ProviderPath
  $chromiumPatch = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'chromium.patch')).ProviderPath
  $startFull = (Resolve-Path -LiteralPath $StartScriptPath).ProviderPath

  # Default BaseDir: D:\ when present, otherwise the system drive root. Never require D:.
  if (-not $BaseDir) {
    if (Test-Path -LiteralPath 'D:\') {
      $BaseDir = 'D:\'
    } else {
      $BaseDir = $env:SystemDrive + '\'
    }
  }

  Write-Log "RunnerKind=$RunnerKind BaseDir=$BaseDir PatchPath=$patchFull"

  # Brave's ciDetect treats BUILD_ID / TEAMCITY_VERSION as CI, which rejects
  # --no-bootstrap and turns on destructive delete_unused_deps during sync.
  Remove-Item Env:\BUILD_ID -ErrorAction SilentlyContinue
  Remove-Item Env:\TEAMCITY_VERSION -ErrorAction SilentlyContinue

  # Prevent inherited env from selecting toolchain downloads / external auth.
  $env:DEPOT_TOOLS_WIN_TOOLCHAIN = '0'
  $env:GYP_MSVS_VERSION = '2026'
  $env:PYTHONUTF8 = '1'
  $env:PYTHONUNBUFFERED = '1'
  $env:GSUTIL_ENABLE_LUCI_AUTH = '0'

  Add-GitEnvConfig 'core.longpaths' 'true'
  Add-GitEnvConfig 'core.autocrlf' 'false'

  # Developer Mode is enabled and verified by the workflow on hosted runners and
  # checked by brave-core's checkEnvironment.js; never edit OS registry here.

  # Detect Visual Studio 2026 with C++ x64/x86 tools.
  $pf86 = [Environment]::GetFolderPath('ProgramFilesX86')
  $vswhere = Join-Path $pf86 'Microsoft Visual Studio\Installer\vswhere.exe'
  if (-not (Test-Path -LiteralPath $vswhere)) {
    throw "vswhere.exe not found at $vswhere"
  }
  $vsPath = (Invoke-Native $vswhere @(
      '-latest', '-products', '*', '-version', '[18.0,19.0)',
      '-requires', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
      '-property', 'installationPath'
    ) | Out-String).Trim()
  if (-not $vsPath) {
    throw 'Visual Studio 2026 with VC.Tools.x86.x64 not found.'
  }
  $vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvarsall.bat'
  if (-not (Test-Path -LiteralPath $vcvars)) {
    throw "vcvarsall.bat missing at $vcvars"
  }
  $env:vs2026_install = $vsPath
  $env:GYP_MSVS_OVERRIDE_PATH = $vsPath
  Write-Log "Using Visual Studio 2026 at $vsPath"

  # Resolve a real executable shim (never pnpm.ps1, which execution policy may block).
  $pnpm = (Get-Command pnpm.exe, pnpm.cmd -CommandType Application -ErrorAction SilentlyContinue |
      Select-Object -First 1).Source
  if (-not $pnpm) {
    $pnpm = (Get-Command pnpm -CommandType Application -ErrorAction Stop |
        Select-Object -First 1).Source
  }

  # Siso records absolute paths. All fresh Windows VMs use the same short root.
  $buildRoot = Join-Path $BaseDir ('bc-' + $ExpectedSha.Substring(0, 12).ToLowerInvariant())
  if ($RunnerKind -eq 'hosted' -and !$Prepared -and !$ObjectParts -and (Test-Path -LiteralPath $buildRoot)) {
    throw "Expected a fresh hosted build root: $buildRoot"
  }

  # Ownership marker claims only a new or empty directory; pre-existing non-empty
  # directories without our marker are never touched.
  $ownerToken = 'brave-containers:' + $ExpectedSha.ToLowerInvariant()
  $ownerMarker = Join-Path $buildRoot '.bc-owner'
  if (Test-Path -LiteralPath $buildRoot) {
    if (-not (Test-Path -LiteralPath $buildRoot -PathType Container)) {
      throw "Build root exists and is not a directory: $buildRoot"
    }
    if (Test-Path -LiteralPath $ownerMarker -PathType Leaf) {
      if ((Get-Content -LiteralPath $ownerMarker -Raw).Trim() -ne $ownerToken) {
        throw "Ownership marker mismatch in $buildRoot; refusing to use unowned directory."
      }
    }
    elseif (Get-ChildItem -LiteralPath $buildRoot -Force | Select-Object -First 1) {
      throw "Refusing pre-existing unowned directory $buildRoot (no ownership marker)."
    }
  }
  New-Item -ItemType Directory -Force -Path $buildRoot | Out-Null
  if (-not (Test-Path -LiteralPath $ownerMarker)) {
    Set-Content -LiteralPath $ownerMarker -Value $ownerToken -Encoding ASCII
  }
  Write-Log "Build root: $buildRoot"

  # Keep temp files and pnpm store/cache persistent inside our build root to reuse caches.
  $tempDir = Join-Path $buildRoot 'tmp'
  $storeDir = Join-Path $buildRoot 'pnpm-store'
  $cacheDir = Join-Path $buildRoot 'pnpm-cache'
  New-Item -ItemType Directory -Force -Path $tempDir, $storeDir, $cacheDir | Out-Null
  $env:TEMP = $tempDir
  $env:TMP = $tempDir
  $env:npm_config_store_dir = $storeDir
  ${env:npm_config_store-dir} = $storeDir
  $env:npm_config_cache_dir = $cacheDir
  ${env:npm_config_cache-dir} = $cacheDir

  $srcDir = Join-Path $buildRoot 'src'
  $braveDir = Join-Path $srcDir 'brave'
  $repoUrl = 'https://github.com/brave/brave-core.git'
  New-Item -ItemType Directory -Force -Path $srcDir | Out-Null

  if (Test-Path -LiteralPath $braveDir) {
    if (-not (Test-Path -LiteralPath (Join-Path $braveDir '.git'))) {
      throw "Existing $braveDir is not a git checkout; refusing to touch it."
    }
    $origin = (Invoke-Native git @('-C', $braveDir, 'remote', 'get-url', 'origin') | Out-String).Trim()
    if ($origin -notmatch 'brave/brave-core(\.git)?$') {
      throw "Refusing pre-existing checkout with unexpected origin '$origin': $braveDir"
    }
  }
  else {
    Invoke-Native git @('clone', '--depth', '1', '--branch', $ExpectedRef, $repoUrl, $braveDir)
  }

  Invoke-Native git @('-C', $braveDir, 'config', 'core.longpaths', 'true')
  Invoke-Native git @('-C', $braveDir, 'config', 'core.autocrlf', 'false')

  $headSha = (Invoke-Native git @('-C', $braveDir, 'rev-parse', 'HEAD') | Out-String).Trim()
  if ($headSha -ine $ExpectedSha) {
    # Fetch only updates FETCH_HEAD/objects; plain checkout without --force refuses
    # to overwrite local modifications or untracked files.
    Invoke-Native git @('-C', $braveDir, 'fetch', '--depth', '1', '--no-tags', $repoUrl, "refs/tags/$ExpectedRef")
    $fetchSha = (Invoke-Native git @('-C', $braveDir, 'rev-parse', 'FETCH_HEAD^{commit}') | Out-String).Trim()
    if ($fetchSha -ine $ExpectedSha) {
      throw "Tag $ExpectedRef resolved to $fetchSha, expected pinned $ExpectedSha"
    }
    Invoke-Native git @('-C', $braveDir, 'checkout', '--detach', $ExpectedSha)
    $headSha = (Invoke-Native git @('-C', $braveDir, 'rev-parse', 'HEAD') | Out-String).Trim()
  }
  if ($headSha.ToLowerInvariant() -ne $ExpectedSha.ToLowerInvariant()) {
    throw "brave-core HEAD mismatch: expected $ExpectedSha, got $headSha"
  }
  Write-Log "brave-core verified at pinned commit $headSha"

  # Toolchain diagnostics (exit codes checked).
  Invoke-Native node @('--version')
  Invoke-Native $pnpm @('--version')

  $packageJson = Get-Content -LiteralPath (Join-Path $braveDir 'package.json') -Raw | ConvertFrom-Json

  # Skip expensive init only when our marker proves a completed sync of the same
  # pinned version and the sync artifacts are still present.
  $markerPath = Join-Path $buildRoot '.bc-synced.json'
  $syncStamp = Join-Path $buildRoot '.brave_latest_successful_sync.json'
  $canSkipInit = $false
  if (Test-Path -LiteralPath $markerPath -PathType Leaf) {
    try {
      $syncMarker = Get-Content -LiteralPath $markerPath -Raw | ConvertFrom-Json
    }
    catch {
      throw "Unreadable sync marker $markerPath; refusing to guess sync state."
    }
    if ($syncMarker.sha -eq $ExpectedSha -and
        $syncMarker.ref -eq $ExpectedRef -and
        $syncMarker.version -eq $packageJson.version -and
        (Test-Path -LiteralPath $syncStamp) -and
        (Test-Path -LiteralPath (Join-Path $srcDir 'chrome\VERSION')) -and
        (Test-Path -LiteralPath (Join-Path $braveDir 'node_modules'))) {
      $canSkipInit = $true
    }
  }

  if ($Prepared -and !$canSkipInit) { throw 'Prepared Chromium workspace missing or changed' }
  if ($canSkipInit) {
    Write-Log "Already synced pinned $ExpectedRef ($($packageJson.version), $ExpectedSha); skipping init and reusing caches."
  }
  else {
    Invoke-Native $pnpm @('-C', $braveDir, 'run', 'init', '--no-history', '--no-bootstrap')
    if (-not (Test-Path -LiteralPath $syncStamp)) {
      throw "Init succeeded but Chromium sync stamp is missing: $syncStamp"
    }
    # Sync marker is written only after first init succeeds.
    [pscustomobject]@{
      sha     = $ExpectedSha.ToLowerInvariant()
      ref     = $ExpectedRef
      version = $packageJson.version
    } | ConvertTo-Json | Set-Content -LiteralPath $markerPath -Encoding UTF8
  }

  Sync-SourcePatch $braveDir $patchFull (Join-Path $buildRoot 'applied-brave.patch')
  Sync-SourcePatch $srcDir $chromiumPatch (Join-Path $buildRoot 'applied-chromium.patch')
  if ($SyncOnly) { return }

  if ($Snapshot -and $Shard -le 0 -and !$GraphOnly) {
    $archivePath = Join-Path $Snapshot 'Static.7z'
    $manifestPath = Join-Path $Snapshot 'inputs.jsonl'
    New-Item -ItemType Directory -Force -Path $Snapshot | Out-Null
    if (!$ObjectParts -and (Test-Path $archivePath)) {
      if (!(Test-Path $manifestPath)) { throw 'Missing source manifest' }
      Invoke-Native 7z @('x', '-y', '-x!Static\gen\brave\tools\crates\wasm_crates\release\build\scratch', "-o$srcDir\out", $archivePath)
      Remove-Item -LiteralPath $archivePath
    }
    Invoke-Native python @((Join-Path $PSScriptRoot 'input_times.py'), $srcDir, $manifestPath)
    if ($ObjectParts) {
      Invoke-Native python @((Join-Path $PSScriptRoot 'merge.py'), $ObjectParts, "$srcDir\out")
    }
    Get-PSDrive C,D | Format-Table Name,Free,Used
  }

  # Non-official Static build with minimal debug info (symbol_level 0 still emits a
  # minimal linker PDB on Windows via compiler:no_symbols, so :copy_pdb succeeds).
  $outDir = Join-Path $srcDir 'out\Static'
  $target = 'brave:create_dist_zips'
  if ($Shard -ge 0 -or $GraphOnly) {
    # Generate the real release graph and let Brave configure the toolchain.
    $target = 'build:branding_buildflags'
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
    Invoke-Native python @((Join-Path $PSScriptRoot 'shard.py'), 'init', $outDir)
  }
  $buildArgs = @(
    '-C', $braveDir,
    'run', 'build', 'Static',
    "--target=$target",
    '--channel', 'nightly',
    '--skip_signing',
    '--gn', 'symbol_level:0',
    '--gn', 'dcheck_always_on:false',
    '--gn', 'enable_profiling:false',
    '--gn', 'is_debug:false',
    '--gn', 'is_component_build:false'
  )
  Invoke-Native $pnpm $buildArgs
  if ($GraphOnly) {
    Invoke-Native python @((Join-Path $PSScriptRoot 'shard.py'), 'graph', $outDir, $Snapshot)
    return
  }
  if ($Shard -ge 0) {
    Invoke-Native python @((Join-Path $PSScriptRoot 'shard.py'), 'plan', $outDir, "$Shard")
    $buildArgs = $buildArgs -replace '^--target=.*$', '--target=bc_shard'
    Invoke-Native $pnpm ($buildArgs + @('--ninja', 'f:bc-shard.ninja'))
    return
  }

  # Exact dist zip name from GN's generated version (non-official builds may zero patch).
  $versionGniPath = Join-Path $braveDir 'build\version.gni'
  $versionGni = Get-Content -LiteralPath $versionGniPath -Raw
  if ($versionGni -match '(?m)^\s*brave_version\s*=\s*"([^"]+)"') {
    $braveVersion = $Matches[1]
  }
  else {
    throw "Could not read brave_version from $versionGniPath"
  }
  $distDir = Join-Path $outDir 'dist'
  $builtZip = Join-Path $distDir ("brave-v" + $braveVersion + "-win32-x64.zip")
  Publish-PortableZip $builtZip $startFull
}
catch {
  Write-Host ("[build.ps1] FAILED: " + $_.Exception.Message)
  Write-Host $_.ScriptStackTrace
  exit 1
}
