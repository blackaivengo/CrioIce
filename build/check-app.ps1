<#
.SYNOPSIS
  Opens every page of the desktop app once, in both themes, and fails when one cannot be opened.
  With -Screenshots it also saves pictures of the pages to that folder, for a person to look at.
  The app runs with made-up processes, so no service and no particular PC is needed. Shows
  windows for a few seconds.

.EXAMPLE
  ./build/check-app.ps1 -App src/CrioIce.App/bin/Release/net10.0-windows/crioice-ui.exe -Screenshots out/screenshots
#>
param(
    [Parameter(Mandatory)]
    [string] $App,

    [string] $Screenshots
)

$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path $App).Path

function Invoke-App([string[]] $Arguments, [int] $Seconds) {
    $process = Start-Process $exe -ArgumentList $Arguments -PassThru
    $null = $process.Handle   # keeps the exit code readable
    if (-not $process.WaitForExit($Seconds * 1000)) {
        $process.Kill()
        return "The app did not finish within $Seconds seconds."
    }

    if ($process.ExitCode -ne 0) { return "exit code $($process.ExitCode)" }
    return $null
}

function Stop-Check([string] $Title, [string] $Problem) {
    if ($env:GITHUB_ACTIONS -eq 'true') {
        Write-Host "::error title=$Title::$($Problem.Replace('%', '%25').Replace("`r", '').Replace("`n", '%0A'))"
    }

    throw "FAILED: $Title`: $Problem"
}

$report = Join-Path ([IO.Path]::GetTempPath()) "crioice-pages-$([guid]::NewGuid()).txt"
try {
    $problem = Invoke-App @('--check-pages', "`"$report`"") 120
    $text = if (Test-Path $report) { Get-Content $report -Raw } else { 'no report was written' }
    if ($problem -or "$text".Trim() -ne 'ok') {
        Stop-Check 'A page of the app cannot be opened' "$problem`n$text"
    }
}
finally {
    Remove-Item $report -ErrorAction SilentlyContinue
}

Write-Host 'Every page of the app opens.'

if ($Screenshots) {
    $folder = (New-Item -ItemType Directory -Force $Screenshots).FullName
    foreach ($shot in @(
            @{ Page = 'dashboard'; Theme = 'dark' },
            @{ Page = 'dashboard'; Theme = 'light' },
            @{ Page = 'processes'; Theme = 'dark' },
            @{ Page = 'tree'; Theme = 'light' },
            @{ Page = 'drivers'; Theme = 'dark' },
            @{ Page = 'alerts'; Theme = 'dark' },
            @{ Page = 'details'; Theme = 'dark' },
            @{ Page = 'details'; Theme = 'light' })) {
        $file = Join-Path $folder "$($shot.Page)-$($shot.Theme).png"
        $problem = Invoke-App @('--sample', '--page', $shot.Page, '--theme', $shot.Theme, '--screenshot', "`"$file`"") 60
        if (Test-Path "$file.error.txt") { $problem = "$problem`n$(Get-Content "$file.error.txt" -Raw)" }
        if ($problem -or -not (Test-Path $file)) {
            Stop-Check "No picture of the $($shot.Page) page ($($shot.Theme))" "$problem"
        }
    }

    Write-Host "Pictures of the pages are in $folder."
}
