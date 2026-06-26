param(
    [Parameter(Mandatory=$true)][string]$Name,
    [Parameter(Mandatory=$true)][string]$Command,
    [string]$LogPath = "reports/commands.log"
)

$ErrorActionPreference = "Continue"
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $LogPath) | Out-Null
$start = Get-Date
Add-Content -LiteralPath $LogPath -Encoding UTF8 -Value ""
Add-Content -LiteralPath $LogPath -Encoding UTF8 -Value "===== COMMAND: $Name ====="
Add-Content -LiteralPath $LogPath -Encoding UTF8 -Value "START: $($start.ToString('o'))"
Add-Content -LiteralPath $LogPath -Encoding UTF8 -Value "SHELL: powershell"
Add-Content -LiteralPath $LogPath -Encoding UTF8 -Value "COMMAND_LINE: $Command"

$outFile = New-TemporaryFile
$errFile = New-TemporaryFile
try {
    $p = Start-Process -FilePath "powershell" -ArgumentList @("-NoProfile","-ExecutionPolicy","Bypass","-Command",$Command) -NoNewWindow -Wait -PassThru -RedirectStandardOutput $outFile -RedirectStandardError $errFile
    $exitCode = $p.ExitCode
} catch {
    $exitCode = 9999
    $_ | Out-File -LiteralPath $errFile -Encoding UTF8
}
$stdout = Get-Content -Raw -LiteralPath $outFile -ErrorAction SilentlyContinue
$stderr = Get-Content -Raw -LiteralPath $errFile -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $outFile,$errFile -Force -ErrorAction SilentlyContinue
$end = Get-Date
Add-Content -LiteralPath $LogPath -Encoding UTF8 -Value "END: $($end.ToString('o'))"
Add-Content -LiteralPath $LogPath -Encoding UTF8 -Value "EXIT_CODE: $exitCode"
Add-Content -LiteralPath $LogPath -Encoding UTF8 -Value "--- STDOUT ---"
Add-Content -LiteralPath $LogPath -Encoding UTF8 -Value $stdout
Add-Content -LiteralPath $LogPath -Encoding UTF8 -Value "--- STDERR ---"
Add-Content -LiteralPath $LogPath -Encoding UTF8 -Value $stderr
Write-Output $stdout
if ($stderr) { Write-Error $stderr }
exit $exitCode
