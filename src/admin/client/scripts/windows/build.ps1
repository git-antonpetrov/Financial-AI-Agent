# Собирает автономный клиент Windows x64 и установщик NSIS.
[CmdletBinding()]
param(
    [string]$Python = 'python',
    [string]$MakeNSIS = 'makensis.exe',
    [string]$ProcessorRuntime,
    [string]$PoiBundle,
    [ValidateSet('Release', 'Debug')]
    [string]$Configuration = 'Release'
)

$ErrorActionPreference = 'Stop'
$MakeNSIS = (Get-Command $MakeNSIS -CommandType Application | Select-Object -First 1).Source

$PythonExe = (Get-Command $Python -CommandType Application | Select-Object -First 1).Source
$repoRoot = (Resolve-Path "$PSScriptRoot/../../../../..").Path
$scriptsRoot = (Resolve-Path "$PSScriptRoot/..").Path
$packagingScript = Join-Path $scriptsRoot 'shared/packaging.py'
$backendScript = Join-Path $scriptsRoot 'backend/build.py'
$frontendScript = Join-Path $scriptsRoot 'frontend/build.py'

$stageBase = Join-Path $repoRoot "artifacts/client/win-x64/$Configuration"
$backendDir = Join-Path $stageBase 'backend'
$frontendDir = Join-Path $stageBase 'frontend'
$bundleDir = Join-Path $stageBase 'bundle'
$installerDir = Join-Path $stageBase 'installer'

$backendArgs = @(
    $backendScript,
    '--rid', 'win-x64',
    '--configuration', $Configuration,
    '--python', $PythonExe,
    '--with-processor',
    '--output', $backendDir
)
if ($ProcessorRuntime) { $backendArgs += @('--processor-runtime', (Resolve-Path -LiteralPath $ProcessorRuntime).Path) }
if ($PoiBundle) { $backendArgs += @('--poi-bundle', (Resolve-Path -LiteralPath $PoiBundle).Path) }

& $PythonExe -X utf8 @backendArgs
if ($LASTEXITCODE -ne 0) { throw 'Backend build failed' }

& $PythonExe -X utf8 $frontendScript --rid win-x64 --configuration $Configuration --single-file --output $frontendDir
if ($LASTEXITCODE -ne 0) { throw 'Frontend publish failed' }

if (Test-Path -LiteralPath $bundleDir) { Remove-Item -LiteralPath $bundleDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path (Join-Path $bundleDir 'backend') | Out-Null

$frontendExe = Join-Path $frontendDir 'FinancialAdmin.exe'
$backendExe = Join-Path $backendDir 'admin-backend.exe'
$processorDir = Join-Path $backendDir 'processor'
Copy-Item -LiteralPath $frontendExe -Destination (Join-Path $bundleDir 'FinancialAdmin.exe')
Copy-Item -LiteralPath $backendExe -Destination (Join-Path $bundleDir 'backend/FinancialAdmin.exe')
Copy-Item -LiteralPath $processorDir -Destination (Join-Path $bundleDir 'backend/processor') -Recurse

& $PythonExe -X utf8 $packagingScript verify-and-manifest --root $bundleDir --manifest (Join-Path $bundleDir 'manifest.json') --rid win-x64 --configuration $Configuration --stage bundle
if ($LASTEXITCODE -ne 0) { throw 'Bundle verification failed' }

if (Test-Path -LiteralPath $installerDir) { Remove-Item -LiteralPath $installerDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $installerDir | Out-Null

$setupExe = Join-Path $installerDir 'FinancialAdmin-Setup-x64.exe'
$iconPath = (Resolve-Path "$PSScriptRoot/../../frontend/desktop/Resources/Icons/icon.ico").Path

& $MakeNSIS /INPUTCHARSET UTF8 `
    "/DFRONTEND_EXE=$bundleDir\FinancialAdmin.exe" `
    "/DBACKEND_EXE=$bundleDir\backend\FinancialAdmin.exe" `
    "/DPROCESSOR_DIR=$bundleDir\backend\processor" `
    "/DOUT_FILE=$setupExe" `
    "/DICON_PATH=$iconPath" `
    "$PSScriptRoot/installer/installer.nsi"
if ($LASTEXITCODE -ne 0) { throw 'NSIS failed' }

& $PythonExe -X utf8 $packagingScript verify-and-manifest --root $installerDir --manifest (Join-Path $installerDir 'manifest.json') --rid win-x64 --configuration $Configuration --stage installer
if ($LASTEXITCODE -ne 0) { throw 'Installer manifest failed' }

Get-FileHash -Algorithm SHA256 $setupExe
