#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw 'Use an elevated 64-bit PowerShell session.'
}

$name = 'RouteProxy'
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) $name
$exe = Join-Path $root 'routeproxy-service.exe'
$config = Join-Path $root 'profile.toml'
$data = Join-Path $root 'data'
$imagePath = '"{0}" --config "{1}" --data-dir "{2}"' -f $exe, $config, $data
$entry = Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'"
if (-not $entry) { Write-Output 'RouteProxy service is not registered.'; return }
if ($entry.PathName -ne $imagePath) {
    throw 'A RouteProxy service exists with an unexpected command line; refusing to remove it.'
}
if (-not $PSCmdlet.ShouldProcess($name, 'Stop and unregister service; retain installation files')) { return }

$service = Get-Service -Name $name
try {
    if ($service.Status -notin @('Stopped', 'StopPending')) {
        $service.Stop()
    }
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
} finally {
    # Our own open handle must not delay SCM deletion.
    $service.Dispose()
}
$result = Invoke-CimMethod -InputObject $entry -MethodName Delete
if ($result.ReturnValue -ne 0) { throw "RouteProxy removal failed (CIM $($result.ReturnValue))." }
for ($attempt = 0; $attempt -lt 10; $attempt++) {
    if (-not (Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'")) {
        Write-Output "Unregistered RouteProxy. Installation files, profile and peer identity retained at $root."
        return
    }
    Start-Sleep -Seconds 1
}
throw 'SCM still lists RouteProxy after deletion. Close open service handles and verify removal again.'
