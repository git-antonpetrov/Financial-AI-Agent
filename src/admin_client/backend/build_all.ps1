# Собирает автономный клиент Windows x64 и установщик NSIS.
[CmdletBinding()]
param(
    [string]$Python = 'python',
    [string]$MakeNSIS = 'makensis.exe'
)

$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    & $Python -m PyInstaller --noconfirm --clean admin-backend.spec
    if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed' }

    dotnet publish ../native/FinancialAdmin.csproj -c Release -r win-x64 --self-contained true `
        -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
        -p:DebugType=None -o dist/client
    if ($LASTEXITCODE -ne 0) { throw 'WPF publish failed' }

    & $MakeNSIS /INPUTCHARSET UTF8 ../installer.nsi
    if ($LASTEXITCODE -ne 0) { throw 'NSIS failed' }
    Get-FileHash -Algorithm SHA256 dist/FinancialAdmin-Setup-x64.exe
}
finally {
    Pop-Location
}
