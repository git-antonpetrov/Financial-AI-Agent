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
& "$PSScriptRoot/backend/build.ps1" -Python $Python -WithProcessor -ProcessorRuntime $ProcessorRuntime -PoiBundle $PoiBundle

Push-Location $PSScriptRoot
try {
    dotnet publish native/FinancialAdmin.csproj -c Release -r win-x64 --self-contained true `
        -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
        -p:DebugType=None -o backend/dist/client
    if ($LASTEXITCODE -ne 0) { throw 'WPF publish failed' }

    & $MakeNSIS /INPUTCHARSET UTF8 installer.nsi
    if ($LASTEXITCODE -ne 0) { throw 'NSIS failed' }
    Get-FileHash -Algorithm SHA256 backend/dist/FinancialAdmin-Setup-x64.exe
}
finally {
    Pop-Location
}
