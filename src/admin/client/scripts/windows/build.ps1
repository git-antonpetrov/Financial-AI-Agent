# Собирает автономный клиент Windows x64 и установщик NSIS.
[CmdletBinding()]
param(
    [string]$Python = 'python',
    [string]$MakeNSIS = 'makensis.exe',
    [string]$ProcessorRuntime,
    [string]$PoiBundle
)

$ErrorActionPreference = 'Stop'
$MakeNSIS = (Get-Command $MakeNSIS -CommandType Application | Select-Object -First 1).Source
& "$PSScriptRoot/../backend/build.ps1" -Python $Python -WithProcessor -ProcessorRuntime $ProcessorRuntime -PoiBundle $PoiBundle
& "$PSScriptRoot/../frontend/build.ps1"

& $MakeNSIS /INPUTCHARSET UTF8 "$PSScriptRoot/installer/installer.nsi"
if ($LASTEXITCODE -ne 0) { throw 'NSIS failed' }
Get-FileHash -Algorithm SHA256 "$PSScriptRoot/../../backend/dist/FinancialAdmin-Setup-x64.exe"
