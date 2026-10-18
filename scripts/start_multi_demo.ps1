param([int]$Port = 8502)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$pythonExe = Join-Path $projectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $pythonExe)) { throw 'Create the project .venv first.' }
$demoPath = Join-Path $projectRoot 'var\multi_demo'
New-Item -ItemType Directory -Force -Path $demoPath | Out-Null
$overrides = @{
    DATA_SOURCE = 'sample'; ANALYSIS_MODE = 'demo_rules'; MULTI_AGENT_ENABLED = 'true'
    DB_PATH = (Join-Path $demoPath 'soc.db')
    REPORT_DIR = (Join-Path $demoPath 'reports')
    SAMPLE_PATH = (Join-Path $projectRoot 'data\sample_alerts.jsonl')
    ABUSEIPDB_API_KEY = ''; PYTHONIOENCODING = 'utf-8'
}
$previousValues = @{}
$workerProcess = $null
try {
    foreach ($name in $overrides.Keys) {
        $previousValues[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        [Environment]::SetEnvironmentVariable($name, $overrides[$name], 'Process')
    }
    $runTag = [Guid]::NewGuid().ToString('N')
    $workerProcess = Start-Process -FilePath $pythonExe -ArgumentList @('-m', 'ai_soc', 'worker', '--mode', 'demo_rules') -WorkingDirectory $projectRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $demoPath "worker-$runTag.log") -RedirectStandardError (Join-Path $demoPath "worker-$runTag.err.log")
    Write-Host "Offline multi-agent dashboard: http://127.0.0.1:$Port"
    Write-Host 'Select AI agent control. Ctrl+C stops this demo worker. Existing data is preserved.'
    & $pythonExe -m streamlit run (Join-Path $projectRoot 'app.py') --server.address 127.0.0.1 --server.port $Port --server.headless true
} finally {
    if ($workerProcess -and -not $workerProcess.HasExited) { Stop-Process -Id $workerProcess.Id -ErrorAction SilentlyContinue }
    foreach ($name in $previousValues.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previousValues[$name], 'Process')
    }
}
