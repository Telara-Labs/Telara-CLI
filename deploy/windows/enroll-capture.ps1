param([Parameter(Mandatory = $true)][string]$Token)
$ErrorActionPreference = 'Stop'
$telara = Join-Path $PSScriptRoot 'telara.exe'
$folder = Join-Path $env:ProgramData 'Telara'
New-Item -ItemType Directory -Force -Path $folder | Out-Null
Set-Content -Path (Join-Path $folder 'enrollment.key') -Value $Token -NoNewline -Encoding ascii
foreach ($step in @('device enroll', 'capture install')) {
    & $telara ($step -split ' ')
    if ($LASTEXITCODE -ne 0) {
        Write-Output "telara $step failed"
        exit 1
    }
}
