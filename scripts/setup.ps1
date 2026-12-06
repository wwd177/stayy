param(
    [switch]$NoTunnel,
    [switch]$NoShortcut,
    [switch]$LaunchNow
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$env:PYTHONUTF8 = "1"

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [string[]]$ArgList = @(),
        [Parameter(Mandatory = $true)][string]$StepName
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $Exe @ArgList
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($exitCode -ne 0) {
        throw "$StepName failed with exit code $exitCode"
    }
}

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

Write-Host "==> [1/3] 正在准备 Stayy 隔离 Python 环境与依赖..." -ForegroundColor Cyan
$uvCmd = Get-Command uv -ErrorAction SilentlyContinue
if ($null -ne $uvCmd) {
    Invoke-Checked -Exe $uvCmd.Source -ArgList @("sync", "--python", "3.12") -StepName "uv sync"
} else {
    if (-not (Test-Path ".venv\Scripts\python.exe")) {
        Invoke-Checked -Exe "python" -ArgList @("-m", "venv", ".venv") -StepName "python -m venv"
    }
    $bootstrapPy = Join-Path $repoRoot ".venv\Scripts\python.exe"
    Invoke-Checked -Exe $bootstrapPy -ArgList @("-m", "pip", "install", "--upgrade", "pip") -StepName "pip upgrade"
    Invoke-Checked -Exe $bootstrapPy -ArgList @("-m", "pip", "install", "-e", ".") -StepName "pip install -e ."
}

$venvPy = Join-Path $repoRoot ".venv\Scripts\python.exe"
$venvPyw = Join-Path $repoRoot ".venv\Scripts\pythonw.exe"

Write-Host "==> [2/3] 正在初始化配置、加密隧道与 Stayy 桌面快捷方式..." -ForegroundColor Cyan
$wizArgs = @("-X", "utf8", "-m", "stayy.setup_wizard", "--non-interactive", "--doctor")
if (-not $NoTunnel) { $wizArgs += "--with-tunnel" }
if (-not $NoShortcut) { $wizArgs += "--create-shortcut" }

$prevWizEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    & $venvPy @wizArgs
    $wizExitCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevWizEap
}
if ($wizExitCode -ne 0) {
    Write-Host "请根据上方自检提示确认本机至少安装了 Antigravity IDE、Codex Desktop 或 agy CLI 之一。" -ForegroundColor Yellow
    exit $wizExitCode
}

Write-Host "==> [3/3] Stayy 部署完成！" -ForegroundColor Green
if ($LaunchNow) {
    Write-Host "正在启动 Stayy 桌面控制台..." -ForegroundColor Cyan
    Start-Process -FilePath $venvPyw -ArgumentList "-X","utf8","-m","stayy.launcher" -WorkingDirectory $repoRoot
} else {
    Write-Host "双击桌面上的『Stayy』图标（或加 -LaunchNow 参数）即可一键启动！" -ForegroundColor Green
}
