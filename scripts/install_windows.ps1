#Requires -Version 5.1
<#
.SYNOPSIS
    Stayy Windows 一键初始化脚本（创建 venv、安装依赖、构建 V2 前端并运行自检）。
#>
[CmdletBinding()]
param(
    [string]$Workspace = "",
    [int]$Port = 8766,
    [switch]$EnableV2Ui,
    [switch]$SkipFrontendBuild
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
    Write-Host "[Stayy] 正在创建 Python 虚拟环境 (.venv)..."
    Invoke-Checked -Exe "python" -ArgList @("-m", "venv", (Join-Path $RepoRoot ".venv")) -StepName "python -m venv"
}

Write-Host "[Stayy] 正在安装/更新 Python 依赖..."
Invoke-Checked -Exe $VenvPy -ArgList @("-m", "pip", "install", "--upgrade", "pip") -StepName "pip upgrade"
Invoke-Checked -Exe $VenvPy -ArgList @("-m", "pip", "install", "-e", $RepoRoot) -StepName "pip install -e"

if (-not $SkipFrontendBuild) {
    $FrontendDir = Join-Path $RepoRoot "frontend"
    if (Test-Path (Join-Path $FrontendDir "package.json")) {
        $NpmCmd = Get-Command npm.cmd -ErrorAction SilentlyContinue
        if ($null -ne $NpmCmd) {
            Write-Host "[Stayy] 正在构建 Stayy V2 前端 (src/stayy/static_v2)..."
            Push-Location $FrontendDir
            try {
                Invoke-Checked -Exe $NpmCmd.Source -ArgList @("ci") -StepName "npm ci"
                Invoke-Checked -Exe $NpmCmd.Source -ArgList @("run", "build") -StepName "npm run build"
            } finally {
                Pop-Location
            }
        } else {
            Write-Warning "[Stayy] 未检测到 npm.cmd，已跳过 V2 前端构建（将继续使用内置稳定版静态前端）。"
        }
    }
}

$WizArgs = @("-m", "stayy.setup_wizard", "--non-interactive", "--port", "$Port")
if (-not [string]::IsNullOrWhiteSpace($Workspace)) {
    $WizArgs += @("--workspace", $Workspace)
}
Invoke-Checked -Exe $VenvPy -ArgList $WizArgs -StepName "stayy.setup_wizard configure"

$EnvPath = Join-Path $RepoRoot ".env"
if ($EnableV2Ui -and (Test-Path $EnvPath)) {
    [string[]]$Lines = @(Get-Content -LiteralPath $EnvPath -Encoding UTF8)
    if ($Lines -match '^STAYY_FRONTEND_V2=') {
        [string[]]$Lines = @($Lines -replace '^STAYY_FRONTEND_V2=.*$', 'STAYY_FRONTEND_V2=true')
    } else {
        [string[]]$Lines = @($Lines + 'STAYY_FRONTEND_V2=true')
    }
    [System.IO.File]::WriteAllLines($EnvPath, $Lines, [System.Text.UTF8Encoding]::new($false))
}

Invoke-Checked -Exe $VenvPy -ArgList @("-m", "stayy.setup_wizard", "--doctor") -StepName "stayy.setup_wizard --doctor"
Write-Host "[Stayy] Windows 初始化完成。可运行 .\.venv\Scripts\pythonw.exe -X utf8 -m stayy.launcher 启动控制台。"
