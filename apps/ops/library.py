"""
XPAM Automation library: ready-made automations shipped with XPAM (read-only, part of the release; "Copy to my
scripts" makes an editable copy). They need no approval: XPAM wrote them. Two kinds:

  script   -- a script (Bash or PowerShell) run like a user's script: copied to the server, run, removed; its
              parameters are environment variables
  device   -- commands for network devices, per vendor, run through XPAM's device drivers (netmiko: the same
              sign-in, enable and paging handling as the account automations)

`verified` tells where an item was tested: Linux items on Debian (the test target), device items on the device
emulator (tests/network-devices); Windows items are not verified (no Windows test server).
"""

__all__ = ['LIBRARY', 'get_item', 'library_items']

CATEGORIES = {
    'linux': 'Linux',
    'windows': 'Windows',
    'network': 'Network devices',
}

LIBRARY = [
    # ------------------------------------------------------------------------------------------------ Linux
    {
        'id': 'linux-inventory',
        'name': 'System inventory',
        'category': 'linux', 'kind': 'script', 'interpreter': 'bash', 'changes_server': False, 'timeout': 120,
        'description': 'Operating system, kernel, uptime, CPU, memory, disks, addresses and listening ports.',
        'verified': 'Debian 12',
        'parameters': [],
        'content': r'''#!/bin/bash
section() { printf '\n== %s\n' "$1"; }
section "Host"
echo "name: $(hostname -f 2>/dev/null || hostname)"
if [ -r /etc/os-release ]; then . /etc/os-release; echo "system: ${PRETTY_NAME:-$NAME}"; fi
echo "kernel: $(uname -r) ($(uname -m))"
echo "uptime: $(uptime -p 2>/dev/null || uptime)"
section "CPU and memory"
echo "cpus: $(nproc 2>/dev/null)"
grep -m1 'model name' /proc/cpuinfo 2>/dev/null | sed 's/.*: /model: /'
free -h 2>/dev/null || cat /proc/meminfo | head -3
section "Disks"
df -hT -x tmpfs -x devtmpfs -x overlay 2>/dev/null || df -h
section "Addresses"
(ip -brief address 2>/dev/null || hostname -I) | grep -v '^lo '
section "Listening ports"
(ss -lntup 2>/dev/null || netstat -lntup 2>/dev/null) | head -40
exit 0
''',
    },
    {
        'id': 'linux-disk-report',
        'name': 'Disk usage report',
        'category': 'linux', 'kind': 'script', 'interpreter': 'bash', 'changes_server': False, 'timeout': 300,
        'description': 'Free space of every file system and the largest folders under a folder. Fails when a file '
                       'system is fuller than the limit.',
        'verified': 'Debian 12',
        'parameters': [
            {'name': 'FOLDER', 'type': 'text', 'label': 'Folder to look into', 'default': '/var', 'required': True},
            {'name': 'LIMIT', 'type': 'number', 'label': 'Fail above this use (%)', 'default': '90', 'required': True},
        ],
        'content': r'''#!/bin/bash
echo "== File systems"
df -hP -x tmpfs -x devtmpfs -x overlay 2>/dev/null || df -hP
echo
echo "== Largest folders in $FOLDER"
if [ -d "$FOLDER" ]; then
  du -xh --max-depth=2 -- "$FOLDER" 2>/dev/null | sort -rh | head -15
else
  echo "no such folder: $FOLDER"
fi
full=$(df -P -x tmpfs -x devtmpfs -x overlay 2>/dev/null | awk -v l="${LIMIT%.*}" 'NR>1 { u=$5; sub("%","",u); if (u+0 > l+0) print $6" "$5 }')
if [ -n "$full" ]; then
  echo; echo "== Above ${LIMIT}%"; echo "$full"
  exit 1
fi
exit 0
''',
    },
    {
        'id': 'linux-service',
        'name': 'Check or restart a service',
        'category': 'linux', 'kind': 'script', 'interpreter': 'bash', 'changes_server': True, 'timeout': 180,
        'description': 'Shows the state of a systemd service, or starts, stops or restarts it and shows the result.',
        'verified': 'Debian 12 (without systemd: reported as failed)',
        'parameters': [
            {'name': 'SERVICE', 'type': 'text', 'label': 'Service', 'required': True},
            {'name': 'ACTION', 'type': 'choice', 'label': 'Action', 'choices': ['status', 'restart', 'start', 'stop'],
             'default': 'status', 'required': True},
        ],
        'content': r'''#!/bin/bash
case "$SERVICE" in
  ''|*[!A-Za-z0-9@._:-]*) echo "not a service name: $SERVICE"; exit 2 ;;
esac
if ! command -v systemctl >/dev/null 2>&1; then echo "systemd is not available on this server"; exit 2; fi
if [ "$ACTION" != status ]; then
  systemctl "$ACTION" -- "$SERVICE" || exit $?
  sleep 2
fi
systemctl status --no-pager --lines=15 -- "$SERVICE"
state=$(systemctl is-active -- "$SERVICE")
echo "state: $state"
if [ "$ACTION" = stop ]; then [ "$state" != active ]; else [ "$state" = active ]; fi
''',
    },
    {
        'id': 'linux-updates',
        'name': 'Install updates',
        'category': 'linux', 'kind': 'script', 'interpreter': 'bash', 'changes_server': True, 'timeout': 3600,
        'description': 'Installs the available package updates (apt, dnf or yum). Optionally only security updates, '
                       'and a reboot one minute later when one is needed.',
        'verified': 'Debian 12',
        'parameters': [
            {'name': 'ONLY_SECURITY', 'type': 'boolean', 'label': 'Only security updates', 'default': 'no'},
            {'name': 'REBOOT', 'type': 'boolean', 'label': 'Reboot when needed', 'default': 'no'},
        ],
        'content': r'''#!/bin/bash
set -o pipefail
export DEBIAN_FRONTEND=noninteractive
if command -v apt-get >/dev/null 2>&1; then
  apt-get update -q || exit 1
  if [ "$ONLY_SECURITY" = true ]; then
    list=$(apt-get -s upgrade | awk '/^Inst / && /security/ {print $2}')
    if [ -n "$list" ]; then apt-get install -y -q --only-upgrade $list || exit 1; else echo "no security updates"; fi
  else
    apt-get -y -q -o Dpkg::Options::=--force-confold upgrade || exit 1
  fi
  needs_reboot() { [ -f /var/run/reboot-required ]; }
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  pm=$(command -v dnf || command -v yum)
  if [ "$ONLY_SECURITY" = true ]; then "$pm" -y -q upgrade --security || exit 1; else "$pm" -y -q upgrade || exit 1; fi
  needs_reboot() { command -v needs-restarting >/dev/null 2>&1 && ! needs-restarting -r >/dev/null 2>&1; }
else
  echo "no supported package manager (apt, dnf, yum)"; exit 2
fi
if needs_reboot; then
  echo "a reboot is needed"
  if [ "$REBOOT" = true ]; then shutdown -r +1 "XPAM: reboot after updates" && echo "reboot in one minute"; fi
else
  echo "no reboot needed"
fi
exit 0
''',
    },
    {
        'id': 'linux-users-audit',
        'name': 'Users and sudo audit',
        'category': 'linux', 'kind': 'script', 'interpreter': 'bash', 'changes_server': False, 'timeout': 120,
        'description': 'Accounts that can sign in, accounts with UID 0, sudo rights and SSH authorized keys. Fails '
                       'when an account other than root has UID 0.',
        'verified': 'Debian 12',
        'parameters': [],
        'content': r'''#!/bin/bash
echo "== Accounts with a login shell"
awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/ {printf "%-20s uid=%-6s %s\n", $1, $3, $7}' /etc/passwd
echo
echo "== UID 0"
uid0=$(awk -F: '$3 == 0 {print $1}' /etc/passwd)
echo "$uid0"
echo
echo "== sudo rights"
grep -hEv '^\s*(#|$|Defaults)' /etc/sudoers /etc/sudoers.d/* 2>/dev/null
getent group sudo wheel admin 2>/dev/null
echo
echo "== SSH authorized keys"
while IFS=: read -r user _ _ _ _ home _; do
  f="$home/.ssh/authorized_keys"
  [ -f "$f" ] && printf '%-20s %s key(s)\n' "$user" "$(grep -cvE '^\s*(#|$)' "$f")"
done < /etc/passwd
[ "$uid0" = root ]
''',
    },
    {
        'id': 'linux-ssh-check',
        'name': 'SSH hardening check',
        'category': 'linux', 'kind': 'script', 'interpreter': 'bash', 'changes_server': False, 'timeout': 60,
        'description': 'Checks the effective SSH server settings (root login, password login, empty passwords, X11, '
                       'old protocols). Fails when a finding is reported.',
        'verified': 'Debian 12',
        'parameters': [],
        'content': r'''#!/bin/bash
if ! command -v sshd >/dev/null 2>&1; then echo "no SSH server on this server"; exit 0; fi
conf=$(sshd -T 2>/dev/null) || { echo "cannot read the SSH server settings (sshd -T)"; exit 2; }
findings=0
check() {  # setting, good values (regex), advice
  value=$(echo "$conf" | awk -v k="$1" '$1 == k {print $2; exit}')
  if echo "$value" | grep -qE "^($2)$"; then echo "OK    $1 $value"; else echo "WARN  $1 $value -- $3"; findings=$((findings+1)); fi
}
check permitrootlogin 'no|prohibit-password|without-password|forced-commands-only' 'no root login with a password'
check passwordauthentication 'no' 'use keys (or XPAM) instead of passwords'
check permitemptypasswords 'no' 'empty passwords must not be accepted'
check x11forwarding 'no' 'X11 forwarding is rarely needed'
check maxauthtries '[1-4]' 'at most 4 attempts per connection'
echo
echo "$findings finding(s)"
[ "$findings" = 0 ]
''',
    },
    {
        'id': 'linux-cert-expiry',
        'name': 'Certificate expiry',
        'category': 'linux', 'kind': 'script', 'interpreter': 'bash', 'changes_server': False, 'timeout': 120,
        'description': 'The expiry date of the certificates (PEM files) in the given folders. Fails when one expires '
                       'within the given number of days.',
        'verified': 'Debian 12',
        'parameters': [
            {'name': 'FOLDERS', 'type': 'text', 'label': 'Folders (space separated)',
             'default': '/etc/ssl/private /etc/pki/tls/certs /etc/nginx /etc/letsencrypt/live', 'required': True},
            {'name': 'DAYS', 'type': 'number', 'label': 'Warn within (days)', 'default': '30', 'required': True},
        ],
        'content': r'''#!/bin/bash
command -v openssl >/dev/null 2>&1 || { echo "openssl is not installed"; exit 2; }
soon=0; seen=0
for dir in $FOLDERS; do
  [ -d "$dir" ] || continue
  while IFS= read -r -d '' f; do
    end=$(openssl x509 -noout -enddate -in "$f" 2>/dev/null | cut -d= -f2) || continue
    [ -n "$end" ] || continue
    seen=$((seen+1))
    if openssl x509 -noout -checkend $(( ${DAYS%.*} * 86400 )) -in "$f" >/dev/null 2>&1; then
      echo "OK    $end  $f"
    else
      echo "SOON  $end  $f"; soon=$((soon+1))
    fi
  done < <(find -L "$dir" -maxdepth 3 -type f \( -name '*.pem' -o -name '*.crt' -o -name '*.cer' \) -print0 2>/dev/null)
done
echo
echo "$seen certificate(s), $soon expiring within $DAYS days"
[ "$soon" = 0 ]
''',
    },
    {
        'id': 'linux-time-sync',
        'name': 'Time synchronisation',
        'category': 'linux', 'kind': 'script', 'interpreter': 'bash', 'changes_server': False, 'timeout': 60,
        'description': 'Whether the clock is synchronised (systemd-timesyncd, chrony or ntpd). Fails when not.',
        'verified': 'Debian 12 (without systemd: reported as failed)',
        'parameters': [],
        'content': r'''#!/bin/bash
date -u '+now (UTC): %Y-%m-%d %H:%M:%S'
if command -v timedatectl >/dev/null 2>&1 && timedatectl show >/dev/null 2>&1; then
  timedatectl
  [ "$(timedatectl show -p NTPSynchronized --value)" = yes ] && exit 0
fi
if command -v chronyc >/dev/null 2>&1; then chronyc tracking && exit 0; fi
if command -v ntpq >/dev/null 2>&1; then ntpq -p && exit 0; fi
echo "the clock is not synchronised (or no time service was found)"
exit 1
''',
    },
    {
        'id': 'linux-cleanup',
        'name': 'Free disk space',
        'category': 'linux', 'kind': 'script', 'interpreter': 'bash', 'changes_server': True, 'timeout': 900,
        'description': 'Removes package caches, keeps the system journal to the given size and deletes files older '
                       'than the given number of days in /tmp. Shows the space before and after.',
        'verified': 'Debian 12',
        'parameters': [
            {'name': 'JOURNAL_SIZE', 'type': 'text', 'label': 'Keep journal size', 'default': '500M', 'required': True},
            {'name': 'TMP_DAYS', 'type': 'number', 'label': 'Delete /tmp files older than (days)', 'default': '10',
             'required': True},
        ],
        'content': r'''#!/bin/bash
case "$JOURNAL_SIZE" in ''|*[!0-9KMG]*) echo "journal size like 500M or 1G"; exit 2 ;; esac
before=$(df -P / | awk 'NR==2 {print $4}')
command -v apt-get >/dev/null 2>&1 && apt-get clean
command -v dnf >/dev/null 2>&1 && dnf -q clean all
command -v yum >/dev/null 2>&1 && ! command -v dnf >/dev/null 2>&1 && yum -q clean all
command -v journalctl >/dev/null 2>&1 && journalctl --vacuum-size="$JOURNAL_SIZE" 2>&1 | tail -1
find /tmp -xdev -type f -mtime +"${TMP_DAYS%.*}" -delete 2>/dev/null
after=$(df -P / | awk 'NR==2 {print $4}')
echo "free on /: $((before / 1024)) MB before, $((after / 1024)) MB after"
exit 0
''',
    },
    {
        'id': 'linux-reboot',
        'name': 'Reboot',
        'category': 'linux', 'kind': 'script', 'interpreter': 'bash', 'changes_server': True, 'timeout': 60,
        'description': 'Reboots the server after the given number of minutes (users see a notice).',
        'verified': 'Debian 12 (the command is checked, the test target is not rebooted)',
        'parameters': [
            {'name': 'MINUTES', 'type': 'number', 'label': 'In (minutes)', 'default': '1', 'required': True},
        ],
        'content': r'''#!/bin/bash
m=${MINUTES%.*}
case "$m" in ''|*[!0-9]*) echo "minutes: a whole number"; exit 2 ;; esac
shutdown -r +"$m" "XPAM: reboot requested by an administrator" && echo "reboot in $m minute(s)"
''',
    },
    # ------------------------------------------------------------------------------------------------ Windows
    {
        'id': 'windows-inventory',
        'name': 'System inventory (Windows)',
        'category': 'windows', 'kind': 'script', 'interpreter': 'powershell', 'changes_server': False,
        'timeout': 180,
        'description': 'Windows version, uptime, CPU, memory, disks, addresses and installed updates.',
        'verified': '',
        'parameters': [],
        'content': r'''$os = Get-CimInstance Win32_OperatingSystem
"== Host"
"name: $env:COMPUTERNAME"
"system: $($os.Caption) $($os.Version)"
"uptime: $((Get-Date) - $os.LastBootUpTime)"
"== CPU and memory"
Get-CimInstance Win32_Processor | Select-Object -First 1 Name, NumberOfLogicalProcessors | Format-List | Out-String
"memory: $([math]::Round($os.TotalVisibleMemorySize/1MB,1)) GB, free $([math]::Round($os.FreePhysicalMemory/1MB,1)) GB"
"== Disks"
Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID, @{n='SizeGB';e={[math]::Round($_.Size/1GB,1)}}, @{n='FreeGB';e={[math]::Round($_.FreeSpace/1GB,1)}} | Format-Table | Out-String
"== Addresses"
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' } | Select-Object InterfaceAlias, IPAddress | Format-Table | Out-String
"== Last updates"
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10 HotFixID, InstalledOn | Format-Table | Out-String
''',
    },
    {
        'id': 'windows-local-admins',
        'name': 'Local administrators (Windows)',
        'category': 'windows', 'kind': 'script', 'interpreter': 'powershell', 'changes_server': False,
        'timeout': 120,
        'description': 'The members of the local Administrators group.',
        'verified': '',
        'parameters': [],
        'content': r'''$group = Get-LocalGroup -SID 'S-1-5-32-544'
"== Members of $($group.Name)"
Get-LocalGroupMember -Group $group | Select-Object Name, ObjectClass, PrincipalSource | Format-Table -AutoSize | Out-String -Width 200
''',
    },
    {
        'id': 'windows-service',
        'name': 'Check or restart a service (Windows)',
        'category': 'windows', 'kind': 'script', 'interpreter': 'powershell', 'changes_server': True,
        'timeout': 180,
        'description': 'Shows a Windows service, or starts, stops or restarts it.',
        'verified': '',
        'parameters': [
            {'name': 'SERVICE', 'type': 'text', 'label': 'Service name', 'required': True},
            {'name': 'ACTION', 'type': 'choice', 'label': 'Action', 'choices': ['status', 'restart', 'start', 'stop'],
             'default': 'status', 'required': True},
        ],
        'content': r'''$name = $env:SERVICE
if ($name -notmatch '^[A-Za-z0-9_.$ -]+$') { "not a service name: $name"; exit 2 }
switch ($env:ACTION) {
  'restart' { Restart-Service -Name $name -Force -ErrorAction Stop }
  'start'   { Start-Service -Name $name -ErrorAction Stop }
  'stop'    { Stop-Service -Name $name -Force -ErrorAction Stop }
}
$s = Get-Service -Name $name -ErrorAction Stop
$s | Select-Object Name, DisplayName, Status, StartType | Format-List | Out-String
if ($env:ACTION -eq 'stop') { if ($s.Status -ne 'Stopped') { exit 1 } } elseif ($s.Status -ne 'Running') { exit 1 }
''',
    },
    # ------------------------------------------------------------------------------------------------ network
    {
        'id': 'network-version',
        'name': 'Version and model report',
        'category': 'network', 'kind': 'device', 'changes_server': False, 'timeout': 120,
        'description': 'Model, operating system version and uptime of firewalls, routers and switches.',
        'verified': 'device emulator (FortiGate, PAN-OS, Cisco IOS/ASA/NX-OS, Junos, Huawei, H3C)',
        'parameters': [],
        'commands': {
            'fortinet': ['get system status'],
            'paloalto': ['show system info'],
            'cisco_ios': ['show version'],
            'cisco_asa': ['show version'],
            'cisco_nxos': ['show version'],
            'juniper': ['show version'],
            'huawei': ['display version'],
            'h3c': ['display version'],
        },
    },
    {
        'id': 'network-config-backup',
        'name': 'Configuration backup',
        'category': 'network', 'kind': 'device', 'changes_server': False, 'timeout': 300,
        'description': 'The running configuration of each device, kept in the run\'s result (export it as CSV, or '
                       'open the output of each device).',
        'verified': 'device emulator (Cisco IOS); other vendors: the vendor\'s documented command',
        'parameters': [],
        'commands': {
            'fortinet': ['show full-configuration'],
            'paloalto': ['set cli config-output-format set', 'show config running'],
            'cisco_ios': ['show running-config'],
            'cisco_asa': ['show running-config'],
            'cisco_nxos': ['show running-config'],
            'juniper': ['show configuration | display set'],
            'huawei': ['display current-configuration'],
            'h3c': ['display current-configuration'],
        },
    },
    {
        'id': 'network-accounts',
        'name': 'Local accounts report',
        'category': 'network', 'kind': 'device', 'changes_server': False, 'timeout': 120,
        'description': 'The local administrator accounts of each device and their roles.',
        'verified': 'device emulator (all vendors)',
        'parameters': [],
        'commands': {'*': ['@accounts']},
    },
]

_BY_ID = {item['id']: item for item in LIBRARY}


def get_item(item_id):
    return _BY_ID.get(item_id)


def library_items():
    return LIBRARY
