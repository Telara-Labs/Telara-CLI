$ErrorActionPreference = 'Stop'
$telara = Join-Path $PSScriptRoot 'telara.exe'
if (Get-Service -Name TelaraCapture -ErrorAction SilentlyContinue) {
    & $telara capture uninstall
    if ($LASTEXITCODE -ne 0) {
        Write-Output 'Could not remove Telara capture. Telara was not removed.'
        exit 1
    }
}
$failed = @()
foreach ($userProfile in (Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special })) {
    $folder = $userProfile.LocalPath
    if (-not (Test-Path (Join-Path $folder '.telara'))) { continue }
    $env:USERPROFILE = $folder
    $env:APPDATA = Join-Path $folder 'AppData\Roaming'
    $env:LOCALAPPDATA = Join-Path $folder 'AppData\Local'
    & $telara device uninstall
    if ($LASTEXITCODE -ne 0) { $failed += $folder }
}
if ($failed.Count -gt 0) {
    Write-Output "Could not restore the files under: $($failed -join ', '). Telara was not removed."
    exit 1
}
foreach ($name in 'TelaraScan', 'TelaraReceiver') {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $name
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
    }
}
Get-Process telara -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $telara } | Stop-Process -Force
