# NDR lab post-install for ndr-win (Server 2022 Core, runs at specialize).
# @@SMB_PASSWORD@@ is substituted by bootstrap.sh from the generated secret.
$ErrorActionPreference = 'Continue'
$log = 'C:\ndr-setup.log'

function Log([string]$message) {
    "$(Get-Date -Format o) $message" | Out-File -Append -FilePath $log
}

if (Test-Path C:\ndr-setup.done) {
    Log 'setup already completed'
    exit 0
}

function Find-Cd([string]$probe) {
    $volume = Get-Volume -ErrorAction SilentlyContinue |
        Where-Object { $_.DriveType -eq 'CD-ROM' -and $_.DriveLetter } |
        Where-Object { Test-Path "$($_.DriveLetter):\$probe" } |
        Select-Object -First 1
    if ($volume) { return $volume.DriveLetter }
    return $null
}

Log 'starting NDR lab setup'
$virtio = Find-Cd 'vioscsi'
$answer = Find-Cd 'windows_exporter.msi'
Log "virtio CD: $virtio; answer CD: $answer"
if (-not $virtio) { Log 'ERROR: virtio CD not found' }

# Only the storage driver is injected in Windows PE (boot-critical). Install
# the remaining virtio drivers (NetKVM, vioserial, balloon, ...) here, before
# configuring the adapter.
if ($virtio -and (Test-Path "$($virtio):\virtio-win-gt-x64.msi")) {
    Start-Process msiexec.exe -ArgumentList "/i `"$($virtio):\virtio-win-gt-x64.msi`" /qn /norestart" -Wait
    Log 'virtio-win guest tools installed'
    for ($i = 0; $i -lt 60; $i++) {
        if (Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }) { break }
        Start-Sleep -Seconds 2
    }
}

# Static /32 address on vmbr1 with the host as on-link gateway.
$adapter = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -First 1
if ($adapter) {
    $idx = $adapter.ifIndex
    Log "adapter: $($adapter.Name) ifIndex $idx"
    Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.PrefixOrigin -eq 'Dhcp' } |
        Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceIndex $idx -IPAddress 10.77.0.40 -PrefixLength 32 -ErrorAction SilentlyContinue
    New-NetRoute -InterfaceIndex $idx -DestinationPrefix '10.77.0.1/32' -NextHop '0.0.0.0' -ErrorAction SilentlyContinue
    New-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -NextHop '10.77.0.1' -ErrorAction SilentlyContinue
    Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses 10.77.0.30
} else {
    Log 'ERROR: no up network adapter'
}

# virtio serial + qemu-guest-agent (qm guest exec runs the benign Windows plan).
if ($virtio) {
    $ga = "$($virtio):\guest-agent\qemu-ga-x86_64.msi"
    if (Test-Path $ga) {
        Start-Process msiexec.exe -ArgumentList "/i `"$ga`" /qn /norestart" -Wait
        Set-Service QEMU-GA -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service QEMU-GA -ErrorAction SilentlyContinue
        Log 'qemu-guest-agent installed'
    }
}

# SMB account and share (labuser / share, read-write for the client actions).
$password = ConvertTo-SecureString '@@SMB_PASSWORD@@' -AsPlainText -Force
if (-not (Get-LocalUser -Name labuser -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name labuser -Password $password -PasswordNeverExpires -AccountNeverExpires
    Add-LocalGroupMember -Group Users -Member labuser
} else {
    Set-LocalUser -Name labuser -Password $password
}
New-Item -ItemType Directory -Force -Path C:\share | Out-Null
if (-not (Get-SmbShare -Name share -ErrorAction SilentlyContinue)) {
    New-SmbShare -Name share -Path C:\share -FullAccess labuser
}
icacls C:\share /grant 'labuser:(OI)(CI)M' | Out-Null
Log 'SMB share ready'

# D6 lateral movement runs impacket psexec/wmiexec/atexec/smbexec as labuser;
# the account needs an elevated admin token (local admin plus the token filter
# policy) or the remote service creation is denied.
if (-not (Get-LocalGroupMember -Group Administrators -Member labuser -ErrorAction SilentlyContinue)) {
    Add-LocalGroupMember -Group Administrators -Member labuser
}
$policyKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
if (-not (Test-Path $policyKey)) { New-Item -Path $policyKey -Force | Out-Null }
New-ItemProperty -Path $policyKey -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWord -Force | Out-Null
Log 'labuser admin token policy ready'

# Defender flags the impacket service binaries and remote command lines
# (psexec/wmiexec/atexec/smbexec); exclude the lab paths and stop behavior
# monitoring so D6 attacks actually execute on the target.
Add-MpPreference -ExclusionPath 'C:\Windows'
Add-MpPreference -ExclusionPath 'C:\Windows\Temp'
Add-MpPreference -ExclusionProcess 'cmd.exe'
Add-MpPreference -ExclusionProcess 'C:\Windows\System32\wbem\WmiPrvSE.exe'
Set-MpPreference -DisableBehaviorMonitoring $true
Log 'Defender lab exclusions ready'

# Firewall: everything the lab needs from 10.77.0.0/24, nothing else inbound.
netsh advfirewall set allprofiles state on | Out-Null
netsh advfirewall firewall add rule name="NDR lab LAN in" dir=in action=allow remoteip=10.77.0.0/24 | Out-Null
Enable-NetFirewallRule -DisplayGroup 'File and Printer Sharing' -ErrorAction SilentlyContinue
Log 'firewall ready'

# windows_exporter on 9182 (benign monitor target from the service CT).
if ($answer) {
    $msi = "$($answer):\windows_exporter.msi"
    if (Test-Path $msi) {
        Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart" -Wait
        Set-Service windows_exporter -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service windows_exporter -ErrorAction SilentlyContinue
        Log 'windows_exporter installed'
    }
}

'ok' | Out-File -FilePath C:\ndr-setup.done
Log 'done'
exit 0
