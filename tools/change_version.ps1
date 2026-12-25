# Exchanges ZeroLeak for another version that is on this computer. The app does this by itself on its
# Settings page; this script is for the case that the app does not start.
# Started by CHANGE_VERSION.bat with administrator rights. Install.bat calls it with -ReplacedBy.

param(
    [string]$Program,     # the installed program
    [string]$ReplacedBy,  # only keep a copy of the installed program, because this one takes its place
    [string]$Choice,      # the version, without a question
    [switch]$NoStart,
    [string]$Versions = "$env:ProgramFiles\ZeroLeakVPN\versions",
    [string]$Mutex = 'Global\ZeroLeakVPN_SingleInstance'
)

$ErrorActionPreference = 'Stop'

function Get-ProgramVersion([string]$file) {
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($file)
    [version]"$($info.FileMajorPart).$($info.FileMinorPart).$($info.FileBuildPart)"
}

# The app starts another version with --self-check first. Only programs with this mark know that question.
function Test-CanBeKept([string]$file) { [Diagnostics.FileVersionInfo]::GetVersionInfo($file).Comments -eq 'self-check' }

function Get-KeptProgram([version]$version) {
    $folder = Join-Path $Versions $version
    if (-not (Test-Path -LiteralPath $folder)) { return }
    if (Test-Path -LiteralPath (Join-Path $folder 'untested')) { return }  # the app was closed during its first test
    $found = @(Get-ChildItem -LiteralPath $folder -Filter *.exe)
    if ($found.Count -eq 1 -and (Get-ProgramVersion $found[0].FullName) -eq $version) { $found[0].FullName }
}

function Get-KeptVersions {
    if (-not (Test-Path -LiteralPath $Versions)) { return }
    Get-ChildItem -LiteralPath $Versions -Directory | Where-Object { $_.Name -match '^\d+\.\d+\.\d+$' } |
        ForEach-Object { [version]$_.Name } | Where-Object { Get-KeptProgram $_ } | Sort-Object -Descending
}

# The folder of a version gets its name when everything in it is complete.
function Save-InstalledProgram {
    $version = Get-ProgramVersion $Program
    if (Get-KeptProgram $version) { return }
    $folder = Join-Path $Versions $version
    foreach ($old in "$folder.partial", $folder) { if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force } }
    $null = New-Item -ItemType Directory -Force -Path "$folder.partial"
    Copy-Item -LiteralPath $Program -Destination "$folder.partial"
    Rename-Item -LiteralPath "$folder.partial" -NewName "$version"
}

# The app reads this at its next start, so it does not bring the version back by itself.
function Write-LeftVersion([version]$from, [version]$to) {
    if ($to -lt $from) { [IO.File]::WriteAllText((Join-Path $Versions 'left.txt'), "$from") }
}

function Test-AppOpen {
    $handle = $null
    try { $open = [Threading.Mutex]::TryOpenExisting($Mutex, [ref]$handle) }
    catch [UnauthorizedAccessException] { return $true }
    if ($handle) { $handle.Dispose() }
    $open
}

try {
    if ($ReplacedBy) {
        if (-not (Test-CanBeKept $Program)) { exit 0 }
        Save-InstalledProgram
        Write-LeftVersion (Get-ProgramVersion $Program) (Get-ProgramVersion $ReplacedBy)
        exit 0
    }

    if (-not $Program) {
        $next = Get-ChildItem -LiteralPath $PSScriptRoot -Filter *.exe | Where-Object { $_.VersionInfo.ProductName -eq 'ZeroLeak VPN' } | Select-Object -First 1
        if (-not $next) { throw 'There is no ZeroLeak in this folder. Run this file in the folder where it is installed.' }
        $installed = "$env:ProgramFiles\$($next.BaseName)\$($next.Name)"
        $Program = if (Test-Path -LiteralPath $installed) { $installed } else { $next.FullName }
    }
    $present = Get-ProgramVersion $Program
    $others = @(Get-KeptVersions | Where-Object { $_ -ne $present })
    Write-Host "Installed now: version $present"
    Write-Host "  $Program"
    Write-Host ''
    if (-not $others.Count) { throw 'No other version is on this computer.' }

    if ($Choice) { $target = [version]$Choice }
    else {
        for ($i = 0; $i -lt $others.Count; $i++) { Write-Host "  $($i + 1)   version $($others[$i])" }
        Write-Host ''
        do {
            $answer = Read-Host "Number of the version you want (Enter = 1, 0 = stop)"
            if (-not $answer) { $answer = '1' }
        } until ($answer -match '^\d{1,3}$' -and [int]$answer -le $others.Count)
        if ($answer -eq '0') { Write-Host 'Nothing was changed.'; exit 0 }
        $target = $others[[int]$answer - 1]
    }
    $source = Get-KeptProgram $target
    if (-not $source) { throw "Version $target is not on this computer." }

    while (Test-AppOpen) {
        if ($Choice) { throw 'ZeroLeak is still open.' }
        $answer = Read-Host 'ZeroLeak is still open. Close it and press Enter. If it has no window, type END and press Enter'
        if ($answer -eq 'END') {
            Get-Process | Where-Object { $_.Path -eq $Program } | Stop-Process -Force
            Start-Sleep -Seconds 2
        }
    }

    Save-InstalledProgram
    Copy-Item -LiteralPath $source -Destination "$Program.new" -Force
    for ($try = 1; ; $try++) {
        try { Move-Item -LiteralPath "$Program.new" -Destination $Program -Force; break }
        catch {
            if ($try -ge 20) { Remove-Item -LiteralPath "$Program.new"; throw 'The program is still in use. Restart the computer and run this file again.' }
            Start-Sleep -Milliseconds 500
        }
    }
    Write-LeftVersion $present $target
    Write-Host ''
    Write-Host "Version $target is installed." -ForegroundColor Green
    if (-not $NoStart) { Start-Process -FilePath $Program }
}
catch {
    Write-Host ''
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
}
