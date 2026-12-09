# Escaneo diario de Valkorguard. Solo reporta amenazas; no elimina ni pone archivos en cuarentena.
$ErrorActionPreference = 'Continue'

$engineDir = 'C:\Program Files\ClamAV'
$dataRoot  = 'C:\ProgramData\Valkorguard'
$logDir    = Join-Path $dataRoot 'logs'
$dbDir     = Join-Path $dataRoot 'database'
$conf      = Join-Path $dataRoot 'config\freshclam.conf'
$freshclam = Join-Path $engineDir 'freshclam.exe'
$clamscan  = Join-Path $engineDir 'clamscan.exe'

try {
    [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'BelowNormal'
} catch {}

if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
if (-not (Test-Path $dbDir))  { New-Item -ItemType Directory -Path $dbDir  -Force | Out-Null }

$date  = Get-Date -Format 'yyyy-MM-dd'
$log   = Join-Path $logDir ("scan-{0}.log" -f $date)
$stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'

Add-Content -LiteralPath $log -Encoding UTF8 -Value ""
Add-Content -LiteralPath $log -Encoding UTF8 -Value ("===== Inicio del escaneo {0} =====" -f $stamp)

# Si la protección está desactivada en Valkorguard, se omite el escaneo programado.
$settingsFile = Join-Path $dataRoot 'config\valkorguard.json'
if (Test-Path $settingsFile) {
    try {
        $cfg = Get-Content -LiteralPath $settingsFile -Raw | ConvertFrom-Json
        $off = [int64]$cfg.protection_off_until
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        if ($off -lt 0 -or $off -gt $now) {
            Add-Content -LiteralPath $log -Encoding UTF8 -Value "Protección desactivada: escaneo omitido."
            exit 0
        }
    } catch {}
}

if (-not (Test-Path $clamscan)) {
    $msg = "No se encontro el motor de analisis en $engineDir"
    Add-Content -LiteralPath $log -Encoding UTF8 -Value $msg
    Write-Error $msg
    exit 1
}

if (Test-Path $freshclam) {
    Add-Content -LiteralPath $log -Encoding UTF8 -Value '--- Actualizando firmas ---'
    try {
        $fcArgs = @()
        if (Test-Path $conf) { $fcArgs += ("--config-file={0}" -f $conf) }
        $fcArgs += ("--datadir={0}" -f $dbDir)
        & $freshclam @fcArgs 2>&1 | Tee-Object -FilePath $log -Append
        Add-Content -LiteralPath $log -Encoding UTF8 -Value ("Actualizacion termino con codigo {0}" -f $LASTEXITCODE)
    } catch {
        Add-Content -LiteralPath $log -Encoding UTF8 -Value ("La actualizacion fallo: {0}" -f $_.Exception.Message)
    }
}

$targets = New-Object System.Collections.Generic.List[string]
if (Test-Path 'C:\Users') { [void]$targets.Add('C:\Users') }
if (Test-Path 'D:\') { [void]$targets.Add('D:\') }
if ($targets.Count -eq 0) {
    Add-Content -LiteralPath $log -Encoding UTF8 -Value 'No hay carpetas para escanear.'
    exit 1
}

$scanArgs = New-Object System.Collections.Generic.List[string]
[void]$scanArgs.Add('-r')
[void]$scanArgs.Add('--infected')
[void]$scanArgs.Add(('--database={0}' -f $dbDir))
[void]$scanArgs.Add(('--log={0}' -f $log))
foreach ($t in $targets) { [void]$scanArgs.Add($t) }

Add-Content -LiteralPath $log -Encoding UTF8 -Value ('--- Escaneando: {0} ---' -f ($targets -join ', '))
$p = Start-Process -FilePath $clamscan -ArgumentList $scanArgs.ToArray() -PassThru -NoNewWindow
try { $p.PriorityClass = 'BelowNormal' } catch {}
$p.WaitForExit()
$code = $p.ExitCode

$end = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
switch ($code) {
    0 { $summary = 'Escaneo terminado: no se encontraron amenazas.' }
    1 { $summary = 'Escaneo terminado: se encontraron archivos infectados. Revise el registro. No se elimino nada.' }
    default { $summary = ("Escaneo termino con codigo {0} (posible error). Revise el registro." -f $code) }
}
Add-Content -LiteralPath $log -Encoding UTF8 -Value ("===== Fin {0} — {1} =====" -f $end, $summary)
Write-Host $summary
exit $code
