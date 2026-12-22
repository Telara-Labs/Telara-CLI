$ErrorActionPreference = 'Stop'
$exe = [System.Security.SecurityElement]::Escape((Join-Path $PSScriptRoot 'telara.exe'))
$tasks = @{ TelaraScan = 'scan-task.xml'; TelaraReceiver = 'receiver-task.xml' }
foreach ($name in $tasks.Keys) {
    $xml = (Get-Content -Raw (Join-Path $PSScriptRoot $tasks[$name])).Replace('@TELARA@', $exe)
    Register-ScheduledTask -TaskName $name -Xml $xml -Force | Out-Null
}
if (Get-Service -Name TelaraCapture -ErrorAction SilentlyContinue) {
    Start-Service -Name TelaraCapture
}
