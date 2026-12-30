#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Binary,
    [Parameter(Mandatory)][string]$Profile,
    [switch]$Start
)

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
$sourceExe = Get-Item -LiteralPath $Binary
$sourceProfile = Get-Item -LiteralPath $Profile
if ($sourceExe -isnot [IO.FileInfo] -or $sourceExe.Name -ne 'routeproxy-service.exe' -or
    $sourceProfile -isnot [IO.FileInfo]) {
    throw 'Provide the trusted routeproxy-service.exe and a RouteProxy TOML file.'
}
if ((Test-Path -LiteralPath $root) -or (Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'")) {
    throw 'An existing RouteProxy service or installation directory must be handled manually; nothing was overwritten.'
}

function Set-RouteProxyAcl([string]$Path, [string]$ServiceSid, [string]$ServiceRights) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544', $ServiceSid)) {
        if (-not $sid) { continue }
        $rights = if ($sid -eq $ServiceSid) { $ServiceRights } else { 'FullControl' }
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid),
            $rights, 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

if (-not $PSCmdlet.ShouldProcess($root, 'Install the RouteProxy Windows service')) { return }

# Protect the directory before copying the profile. Create the SCM entry disabled;
# only enable it after the dedicated data directory and service SID are in place.
New-Item -Path $root -ItemType Directory | Out-Null
Set-RouteProxyAcl $root '' ''
Copy-Item -LiteralPath $sourceExe.FullName -Destination $exe
Copy-Item -LiteralPath $sourceProfile.FullName -Destination $config
New-Item -Path $data -ItemType Directory | Out-Null
$result = Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments @{
    Name = $name
    DisplayName = 'RouteProxy'
    PathName = $imagePath
    ServiceType = [byte]16 # SERVICE_WIN32_OWN_PROCESS
    ErrorControl = [byte]1
    StartMode = 'Disabled'
    DesktopInteract = $false
    StartName = 'NT AUTHORITY\LocalService'
    StartPassword = ''
}
if ($result.ReturnValue -ne 0) { throw "RouteProxy registration failed (CIM $($result.ReturnValue))." }
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
& $sc sidtype $name unrestricted | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not set the RouteProxy service SID type ($LASTEXITCODE)." }
$sid = [Security.Principal.NTAccount]::new('NT SERVICE', $name).Translate(
    [Security.Principal.SecurityIdentifier]).Value
Set-RouteProxyAcl $root $sid 'ReadAndExecute'
Set-RouteProxyAcl $data $sid 'Modify'
Set-Service -Name $name -StartupType Automatic
if ($Start) {
    Start-Service -Name $name
    $service = Get-Service -Name $name
    $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(70))
}

$installed = Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'"
if (-not $installed -or $installed.PathName -ne $imagePath -or $installed.StartMode -ne 'Auto' -or
    ($Start -and $installed.State -ne 'Running')) {
    throw 'RouteProxy service configuration or state did not match the installation request.'
}
Write-Output "Installed $name ($($installed.State)). Profile and state: $root"
