<#
.SYNOPSIS
  Builds the threat-data package from the lists in threat-data/, signs it with CrioSoft's
  private key and publishes it as the file of the GitHub release "threat-data", which is where
  every CrioIce service looks for it. Run on CrioSoft's own PC: the private key never leaves it.

  Needs the GitHub CLI (gh), signed in with rights to this repository, and a Release build of
  the solution.

.EXAMPLE
  ./build/publish-threat-data.ps1 -Key K:\Projects\Criosoft\keys\crioice-threat-data.private.pem
#>
param(
    [Parameter(Mandatory)]
    [string] $Key,

    [string] $Repository = 'blackaivengo/CrioIce',

    # Build and verify only: nothing is uploaded.
    [switch] $DryRun
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$tool = Join-Path $root 'tools/CrioIce.DataTool/bin/Release/net10.0-windows/crioice-data.exe'
if (-not (Test-Path $tool)) { throw "Build the solution first: dotnet build CrioIce.slnx -c Release" }
if (-not (Test-Path $Key)) { throw "The private key was not found at $Key." }

$package = Join-Path ([IO.Path]::GetTempPath()) 'threat-data.bin'
& $tool build --in (Join-Path $root 'threat-data') --key $Key --out $package
if ($LASTEXITCODE -ne 0) { throw 'The package could not be built.' }

# Verified with the public key compiled into the tool: the same check every PC makes.
& $tool info --in $package
if ($LASTEXITCODE -ne 0) { throw 'The package does not verify against the public key in this build. Was it signed with the right key?' }

if ($DryRun) {
    Write-Host "Dry run: the package is at $package and was not published."
    return
}

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    throw "The GitHub CLI (gh) is needed to publish: https://cli.github.com. The package is at $package."
}

# gh says "release not found" on its error stream; Windows PowerShell 5 would stop the script on that.
$ErrorActionPreference = 'Continue'
gh release view threat-data --repo $Repository 2>&1 | Out-Null
$exists = $LASTEXITCODE -eq 0
$ErrorActionPreference = 'Stop'

if (-not $exists) {
    gh release create threat-data $package --repo $Repository --title 'Threat data' --latest=false `
        --notes 'The current CrioIce threat-data package. CrioIce downloads this file by itself and uses it only after checking CrioSoft''s signature. The file is replaced with each new version.'
}
else {
    gh release upload threat-data $package --repo $Repository --clobber
}

if ($LASTEXITCODE -ne 0) { throw 'The package could not be published.' }
Write-Host 'Published. Every CrioIce service picks it up within six hours.'
