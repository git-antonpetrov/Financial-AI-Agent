# Собирает Python-сервис для Windows x64 с необязательным локальным обработчиком.
[CmdletBinding()]
param(
    [string]$Python = 'python',
    [switch]$WithProcessor,
    [string]$ProcessorRuntime,
    [string]$PoiBundle
)

$ErrorActionPreference = 'Stop'
$Python = (Get-Command $Python -CommandType Application | Select-Object -First 1).Source
$processorArgs = @()
if ($ProcessorRuntime) { $processorArgs += @('--runtime', (Resolve-Path -LiteralPath $ProcessorRuntime).Path) }
if ($PoiBundle) { $processorArgs += @('--poi', (Resolve-Path -LiteralPath $PoiBundle).Path) }

Push-Location "$PSScriptRoot/../../backend"
try {
    # Разделяет сборки, чтобы отдельный сервис не перезаписал файл с индексом обработчика.
    $output = 'dist/standalone'
    $specArgs = @()
    if ($WithProcessor -or $processorArgs.Count) {
        & $Python -X utf8 ../../../../scripts/workstation/build_processor.py @processorArgs
        if ($LASTEXITCODE -ne 0) { throw 'Processor build failed' }
        $output = 'dist'
        $specArgs = @('--', '--with-processor')
    }
    & $Python -m PyInstaller --noconfirm --clean --distpath $output "$PSScriptRoot/admin-backend.spec" @specArgs
    if ($LASTEXITCODE -ne 0) { throw 'PyInstaller failed' }
    Get-FileHash -Algorithm SHA256 "$output/admin-backend.exe"
}
finally {
    Pop-Location
}
