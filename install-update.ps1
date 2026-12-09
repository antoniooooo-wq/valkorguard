# Valkorguard: actualización elevada (copia el exe a Program Files).
$ErrorActionPreference = 'Stop'
$log = 'C:\ProgramData\Valkorguard\logs\install.log'
function Log($m) { try { Add-Content -LiteralPath $log -Value ('{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $m) -Encoding UTF8 } catch {} }
try {
    $src = $args[0]
    $dir = 'C:\Program Files\Valkorguard'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Get-Process valkorguard -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep 1
    Copy-Item -LiteralPath $src -Destination (Join-Path $dir 'Valkorguard.exe') -Force
    Log ('Actualizado ' + (Get-Item (Join-Path $dir 'Valkorguard.exe')).VersionInfo.FileVersion)
    # Tarea antigua del escaneo diario (si existe); su ausencia no es un error.
    $t = Get-ScheduledTask -TaskName 'Valkorguard escaneo diario' -ErrorAction SilentlyContinue
    if ($t) {
        Unregister-ScheduledTask -TaskName 'Valkorguard escaneo diario' -Confirm:$false -ErrorAction SilentlyContinue
        Log 'Tarea antigua eliminada'
    }
    $exe = Join-Path $dir 'Valkorguard.exe'
    # Accesos directos: siempre se aseguran (escritorio del usuario, escritorio público y menú Inicio). Nunca se borran.
    try {
        $exe = Join-Path $dir 'Valkorguard.exe'
        $ws = New-Object -ComObject WScript.Shell
        $targets = @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('CommonDesktopDirectory'), [Environment]::GetFolderPath('CommonPrograms'))
        foreach ($d in $targets) {
            if ($d -and (Test-Path -LiteralPath $d)) {
                try {
                    $l = $ws.CreateShortcut((Join-Path $d 'Valkorguard.lnk'))
                    $l.TargetPath = $exe
                    $l.WorkingDirectory = $dir
                    $l.IconLocation = "$exe,0"
                    $l.Description = 'Valkorguard antivirus'
                    $l.Save()
                } catch { Log ('Acceso directo en ' + $d + ': ' + $_.Exception.Message) }
            }
        }
        Log 'Accesos directos verificados'
    } catch { Log ('Accesos directos: ' + $_.Exception.Message) }
    # Vuelve a abrir la app en la sesión del usuario (no borra accesos directos).
    try {
        $task = 'ValkorguardLaunchTmp'
        $tr = ('"{0}"' -f $exe)
        schtasks /Create /TN $task /TR $tr /SC ONCE /ST 23:59 /IT /F /RL LIMITED | Out-Null
        schtasks /Run /TN $task | Out-Null
        Start-Sleep 2
        schtasks /Delete /TN $task /F | Out-Null
        Log 'App relanzada'
    } catch {
        try { Start-Process -FilePath $exe; Log 'App relanzada (Start-Process)' } catch { Log ('Relanzar: ' + $_.Exception.Message) }
    }
    Log 'UPDATE_OK' 
} catch { Log ('ERROR: ' + $_.Exception.Message) }
