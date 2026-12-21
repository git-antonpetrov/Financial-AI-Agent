# Публикует автономную оболочку WPF для Windows x64.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Push-Location "$PSScriptRoot/../.."
try {
    dotnet publish frontend/wpf/FinancialAdmin.csproj -c Release -r win-x64 --self-contained true `
        -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
        -p:DebugType=None -o backend/dist/client
    if ($LASTEXITCODE -ne 0) { throw 'WPF publish failed' }
    Get-FileHash -Algorithm SHA256 backend/dist/client/FinancialAdmin.exe
}
finally {
    Pop-Location
}
