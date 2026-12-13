# Windows twin of build-probe.sh: the same fixed keys, the same record format.
#
#   build-probe.ps1 -Artifact PATH -Triple TRIPLE -Out RECORD -CargoJson FILE -Bin NAME [-TargetDir DIR]
#
# FILE is the standard output of the exact `cargo build --message-format=json-render-diagnostics`
# invocation that produced the artifact; it is copied beside the record and the binder reads it.
#
# Run it after the build, in the same job and toolchain selection that produced
# the artifact. Every line written is one of the fixed keys the binder accepts.
# The environment is looked up by NAME from a fixed list (plus two name patterns)
# and is never listed.
#
# NOT YET RUN ON WINDOWS: it was written beside the Linux/macOS script and checked
# by reading. Its first execution should be a run whose result is compared with
# a record from the other script before it is relied on.
param(
  [Parameter(Mandatory = $true)][string]$Artifact,
  [Parameter(Mandatory = $true)][string]$Triple,
  [Parameter(Mandatory = $true)][string]$Out,
  [Parameter(Mandatory = $true)][string]$CargoJson,
  [Parameter(Mandatory = $true)][string]$Bin,
  [string]$TargetDir = ""
)
$ErrorActionPreference = 'Continue'
if (-not (Test-Path -LiteralPath $Artifact -PathType Leaf)) { Write-Error "build-probe: artifact $Artifact not found"; exit 2 }
if (-not (Test-Path -LiteralPath $CargoJson -PathType Leaf)) { Write-Error "build-probe: cargo JSON $CargoJson not found"; exit 2 }

$lines = New-Object System.Collections.Generic.List[string]
function Emit([string]$key, [string]$value) { $lines.Add("$key=$value") }
function OneLine([string]$s) { if ($null -eq $s) { return "" }; return (($s -replace "[\r\n]+", " ") -replace "\s+", " ").Trim() }
# One home-directory rule for every path, as in the bash script: skip a home of 1 character or none.
function Tilde([string]$p) { if ($HOME -and $HOME.Length -gt 1) { return $p.Replace($HOME, '~') } else { return $p } }
function Sha256Of([string]$p) { return (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower() }

Emit 'probe_version' '1'
Emit 'artifact' (Split-Path -Leaf $Artifact)
Emit 'artifact_sha256' (Sha256Of $Artifact)
Emit 'artifact_size' ([string](Get-Item -LiteralPath $Artifact).Length)
Emit 'target' $Triple
Emit 'probed_at_utc' ((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))

$vv = @(& rustc -vV 2>$null)
function VvField([string]$prefix) { $m = $vv | Where-Object { $_ -like "$prefix*" } | Select-Object -First 1; if ($m) { return (OneLine ($m.Substring($prefix.Length))) } else { return "" } }
Emit 'rustc_first_line' (OneLine ($vv | Select-Object -First 1))
Emit 'rustc_release' (VvField 'release: ')
Emit 'rustc_commit_hash' (VvField 'commit-hash: ')
Emit 'rustc_commit_date' (VvField 'commit-date: ')
Emit 'rustc_host' (VvField 'host: ')
Emit 'rustc_llvm' (VvField 'LLVM version: ')
Emit 'cargo_version' (OneLine ((& cargo -V 2>$null) -join ' '))
if (Get-Command rustup -ErrorAction SilentlyContinue) {
  Emit 'active_toolchain' (OneLine ((& rustup show active-toolchain 2>$null | Select-Object -First 1) -join ' '))
} else { Emit 'active_toolchain' 'no rustup in this environment' }

foreach ($name in 'RUSTUP_TOOLCHAIN','RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','CARGO_BUILD_RUSTFLAGS','CARGO_BUILD_TARGET','CARGO_TARGET_DIR','CARGO_INCREMENTAL','RUSTC','RUSTC_WRAPPER','RUSTC_WORKSPACE_WRAPPER','RUSTDOCFLAGS','CARGO_NET_OFFLINE','RUSTC_BOOTSTRAP','CARGO_BUILD_RUSTC','CARGO_BUILD_RUSTC_WRAPPER','CARGO_BUILD_TARGET_DIR','CARGO_HOST_RUSTFLAGS','CC','CXX','CFLAGS','CXXFLAGS','LDFLAGS','MACOSX_DEPLOYMENT_TARGET','IPHONEOS_DEPLOYMENT_TARGET') {
  $v = [Environment]::GetEnvironmentVariable($name)
  if ($null -ne $v) { Emit "env.$name" (OneLine $v) } else { Emit "env.$name" '<unset>' }
}
foreach ($item in (Get-ChildItem Env: | Where-Object { $_.Name -match '^(CARGO_TARGET_[A-Z0-9_]+_(RUSTFLAGS|LINKER)|CARGO_PROFILE_[A-Z0-9_]+)$' })) {
  Emit ("env." + $item.Name) (OneLine $item.Value)
}

$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
$cands = New-Object System.Collections.Generic.List[string]
$d = (Get-Location).ProviderPath
while ($d) { $cands.Add((Join-Path $d '.cargo\config.toml')); $cands.Add((Join-Path $d '.cargo\config')); $p = Split-Path -Parent $d; if (-not $p -or $p -eq $d) { break }; $d = $p }
$cands.Add((Join-Path $cargoHome 'config.toml')); $cands.Add((Join-Path $cargoHome 'config'))
$i = 0
foreach ($f in $cands) {
  if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
  $i++
  $keys = (Get-Content -LiteralPath $f | ForEach-Object { if ($_ -match '^\s*(rustflags|rustdocflags|target|target-dir|linker|rustc|rustc-wrapper|rustc-workspace-wrapper|build-std|incremental|lto|opt-level|codegen-units|strip|panic|overflow-checks|debug-assertions)\s*=') { $Matches[1] } } | Sort-Object -Unique) -join ','
  if (-not $keys) { $keys = 'none' }
  Emit "cargo_config.$i" ("$(Tilde $f)|$(Sha256Of $f)|keys:$keys")
}
if ($i -eq 0) { Emit 'cargo_config.none' 'no cargo config file found in the checked locations' }

$commit = (& git rev-parse HEAD 2>$null)
if ($LASTEXITCODE -ne 0 -or -not $commit) { Write-Error "build-probe: git rev-parse HEAD failed"; exit 2 }
Emit 'git_commit' (OneLine $commit)
foreach ($name in 'GITHUB_RUN_ID','GITHUB_RUN_ATTEMPT','GITHUB_WORKFLOW','GITHUB_JOB','GITHUB_REF_NAME','RUNNER_NAME','RUNNER_OS','RUNNER_ARCH') {
  $v = [Environment]::GetEnvironmentVariable($name)
  if ($null -ne $v) { Emit "github.$name" (OneLine $v) }
}
Emit 'uname' ("Windows " + $env:PROCESSOR_ARCHITECTURE)

# --- the exact invocation: kept, and its executable bound to the artifact ------
$outDir = Split-Path -Parent $Out
if ($outDir) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
$jsonCopy = Join-Path $outDir ((Split-Path -Leaf $Artifact) + '.cargo.jsonl')
# A reduced copy, as in build-probe.sh: only the fields the binder uses, home as ~.
$reduced = New-Object System.Collections.Generic.List[string]
foreach ($line in (Get-Content -LiteralPath $CargoJson)) {
  if (-not $line.TrimStart([char]0xFEFF).StartsWith('{')) { continue }
  try { $m = $line.TrimStart([char]0xFEFF) | ConvertFrom-Json } catch { continue }
  $k = [ordered]@{ reason = $m.reason }
  foreach ($f in 'package_id','manifest_path','profile','features','fresh','executable','cfgs','success') {
    if ($m.PSObject.Properties.Name -contains $f) { $k[$f] = $m.$f }
  }
  if ($m.target -and $m.target.PSObject) { $k['target'] = [ordered]@{ name = $m.target.name; kind = @($m.target.kind) } }
  $j = ($k | ConvertTo-Json -Compress -Depth 6)
  # ConvertTo-Json writes C:\Users\x as C:\\Users\\x, so replace the JSON-escaped form.
  if ($HOME -and $HOME.Length -gt 1) { $j = $j.Replace($HOME.Replace('\', '\\'), '~').Replace($HOME, '~') }
  $reduced.Add($j)
}
[System.IO.File]::WriteAllText($jsonCopy, (($reduced -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Emit 'build.cargo_json' (Split-Path -Leaf $jsonCopy)
Emit 'build.cargo_json_sha256' (Sha256Of $jsonCopy)
Emit 'build.cargo_json_original_sha256' (Sha256Of $CargoJson)
Emit 'build.bin' $Bin
$hits = @()
foreach ($line in (Get-Content -LiteralPath $CargoJson)) {
  if (-not $line.StartsWith('{')) { continue }
  try { $m = $line | ConvertFrom-Json } catch { continue }
  if ($m.reason -ne 'compiler-artifact' -or -not $m.target) { continue }
  if ($m.target.name -eq $Bin -and ($m.target.kind -contains 'bin') -and $m.executable) { $hits += $m }
}
if ($hits.Count -ne 1) { Write-Error "build-probe: expected one executable for bin $Bin in the cargo JSON, found $($hits.Count)"; exit 2 }
$exe = $hits[0].executable; $manifest = $hits[0].manifest_path
if (-not (Test-Path -LiteralPath $exe)) { Write-Error "build-probe: the executable cargo reported ($exe) is not there"; exit 2 }
Emit 'build.executable_cargo' (Tilde $exe)
Emit 'build.executable' (Tilde $exe)
Emit 'build.executable_sha256' (Sha256Of $exe)
$top = (& git rev-parse --show-toplevel 2>$null)
if ($LASTEXITCODE -ne 0 -or -not $top) { Write-Error "build-probe: not in a git checkout"; exit 2 }
$topFull = if ($top) { [System.IO.Path]::GetFullPath($top).TrimEnd('\','/') } else { '' }
$manDir = [System.IO.Path]::GetFullPath((Split-Path -Parent $manifest))
Emit 'build.manifest_in_checkout' $(if ($topFull -and $manDir.StartsWith($topFull + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { 'true' } else { 'false' })
$exeDir = [System.IO.Path]::GetFullPath((Split-Path -Parent $exe))
if ($TargetDir) {
  if (-not (Test-Path -LiteralPath $TargetDir)) { Write-Error "build-probe: target directory $TargetDir not found"; exit 2 }
  $td = [System.IO.Path]::GetFullPath($TargetDir).TrimEnd('\','/')
  Emit 'build.executable_in_target_dir' $(if ($exeDir.StartsWith($td + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { 'true' } else { 'false' })
}
if ($Triple -eq (VvField 'host: ')) { Emit 'build.executable_in_triple_dir' 'host-build' }
else { Emit 'build.executable_in_triple_dir' $(if ($exeDir -match [regex]::Escape("\$Triple\")) { 'true' } else { 'false' }) }
$st = @(& git status --porcelain --untracked-files=no 2>$null)
if ($LASTEXITCODE -ne 0) { Write-Error "build-probe: git status failed"; exit 2 }
Emit 'git_tracked_changes' ([string]($st | Where-Object { $_ }).Count)

[System.IO.File]::WriteAllText($Out, (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "build-probe: wrote $Out"
