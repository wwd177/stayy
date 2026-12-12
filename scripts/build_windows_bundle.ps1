#Requires -Version 5.1
<#
.SYNOPSIS
    Stayy Windows 便携包/单文件打包脚本（PyInstaller + 前端 V2 构建）。
#>
[CmdletBinding()]
param(
    [switch]$OneFile,
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [string[]]$ArgList = @(),
        [Parameter(Mandatory = $true)][string]$StepName
    )
    & $Exe @ArgList
    if ($LASTEXITCODE -ne 0) {
        throw "$StepName failed with exit code $LASTEXITCODE"
    }
}

$VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    throw "未找到 .venv，请先运行 scripts/install_windows.ps1"
}

$FrontendDir = Join-Path $RepoRoot "frontend"
$NpmCmd = Get-Command npm.cmd -ErrorAction SilentlyContinue
if ($null -ne $NpmCmd -and (Test-Path (Join-Path $FrontendDir "package.json"))) {
    Write-Host "[Stayy] 正在构建最新版本 V2 前端产物..."
    Push-Location $FrontendDir
    try {
        Invoke-Checked -Exe $NpmCmd.Source -ArgList @("run", "build") -StepName "npm run build"
    } finally {
        Pop-Location
    }
}

$SpecCheck = & $VenvPy -c "import importlib.util; print(1 if importlib.util.find_spec('PyInstaller') else 0)"
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller 检查失败 (exit $LASTEXITCODE)"
}
if ($SpecCheck.Trim() -ne "1") {
    Write-Host "[Stayy] 正在安装 PyInstaller..."
    Invoke-Checked -Exe $VenvPy -ArgList @("-m", "pip", "install", "pyinstaller") -StepName "pip install pyinstaller"
}

$DistOut = Join-Path $RepoRoot "dist\stayy_bundle"
$WorkOut = Join-Path $RepoRoot "build\pyinstaller"
if ($Clean) {
    if (Test-Path $DistOut) { Remove-Item $DistOut -Recurse -Force }
    if (Test-Path $WorkOut) { Remove-Item $WorkOut -Recurse -Force }
}

$PyInstallerArgs = @(
    "-m", "PyInstaller",
    "--noconfirm",
    "--name", "Stayy",
    "--paths", "src",
    "--distpath", $DistOut,
    "--workpath", $WorkOut,
    "--add-data", "prompts;prompts",
    "--hidden-import", "stayy.main",
    "--hidden-import", "stayy.win_tray",
    "--hidden-import", "stayy.desktop_stream",
    "--hidden-import", "stayy.workspace_fs",
    "--hidden-import", "stayy.ide_uia",
    "--hidden-import", "stayy.launcher_platform",
    "--hidden-import", "stayy.launcher_tunnels",
    "--hidden-import", "stayy.platform_adapter",
    "--hidden-import", "stayy.terminal",
    "--collect-submodules", "stayy.server",
    "--collect-submodules", "stayy.agents",
    "--collect-submodules", "stayy.beacon"
)

if (Test-Path (Join-Path $RepoRoot "assets")) {
    $PyInstallerArgs += @("--add-data", "assets;assets")
}
if (Test-Path (Join-Path $RepoRoot "assets\app.ico")) {
    $PyInstallerArgs += @("--icon", "assets\app.ico")
}
if (Test-Path (Join-Path $RepoRoot ".env.example")) {
    $PyInstallerArgs += @("--add-data", ".env.example;.")
}
if (Test-Path (Join-Path $RepoRoot "src\stayy\static_v2\index.html")) {
    $PyInstallerArgs += @("--add-data", "src\stayy\static_v2;stayy\static_v2")
} else {
    throw "Missing frontend build output at src\stayy\static_v2\index.html. Run 'npm run build' in frontend/ first."
}
if ($OneFile) {
    $PyInstallerArgs += "--onefile"
} else {
    $PyInstallerArgs += "--onedir"
}
$PyInstallerArgs += "scripts\stayy_bundle_entry.py"

Write-Host "[Stayy] 正在打包 Windows 分发产物..."
Invoke-Checked -Exe $VenvPy -ArgList $PyInstallerArgs -StepName "PyInstaller bundle"
Write-Host "[Stayy] 打包完成: $DistOut"
