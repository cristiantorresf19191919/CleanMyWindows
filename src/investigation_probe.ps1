$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
function Mining-Cues([string]$text) {
    $c=@()
    if($text -match '(?i)stratum\+(tcp|ssl|tls)://'){$c+='stratum'}
    if($text -match '(?i)(^|\s)--(donate-level|randomx|cuda-bfactor|cpu-priority)(=|\s)' -and $text -match '(?i)(--url|--pool|--coin|--algo)(=|\s)'){$c+='mining_arguments'}
    return $c
}
function Exe-Path([string]$text) {
    $text=[Environment]::ExpandEnvironmentVariables($text.Trim())
    $value=''
    if($text -match '^"([^"]+\.exe)"'){$value=$matches[1]}
    elseif($text -match '(?i)^(.+?\.exe)(?:\s|$)'){$value=$matches[1]}
    if($value -and [IO.Path]::IsPathRooted($value)){return $value}
    return ''
}
$r=@{processes=@();persistence=@();connections=@();errors=@();processes_ok=$false;network_ok=$false;persistence_ok=$true;defender_ok=$false;realtime=$null;signature_age=$null;detections=@();gpus=@()}
try {
    $all=@(Get-CimInstance Win32_Process)
    if($all.Count -gt 4096){$r.errors+='Process metadata inventory exceeded its 4096-entry limit.'}
    $r.processes=@($all|Select-Object -First 4096|ForEach-Object{
        $start=0;if($_.CreationDate){$start=([DateTimeOffset]$_.CreationDate.ToUniversalTime()).ToUnixTimeSeconds()}
        @{pid=[uint32]$_.ProcessId;start=[uint64]$start;parent=[uint32]$_.ParentProcessId;name=[string]$_.Name;path=[string]$_.ExecutablePath;cues=@(Mining-Cues ([string]$_.CommandLine));command_readable=![string]::IsNullOrEmpty([string]$_.CommandLine)}
    });$r.processes_ok=$true
}catch{$r.errors+='Windows process metadata was unavailable.'}
try {
    $all=@(Get-NetTCPConnection -ErrorAction Stop|Where-Object {$_.State -eq 'Established'})
    $r.connections=@($all|Select-Object -First 4096|ForEach-Object{@{pid=[uint32]$_.OwningProcess;address=[string]$_.RemoteAddress;port=[uint16]$_.RemotePort}})
    $r.network_ok=$true
    if($all.Count -gt 4096){$r.errors+='TCP endpoint snapshot exceeded its 4096-entry limit.'}
}catch{$r.errors+='Established TCP endpoint snapshot was unavailable. This is not packet or DNS inspection.'}
try {
    foreach($hive in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')){
        if(Test-Path -LiteralPath $hive){
            $key=Get-Item -LiteralPath $hive
            foreach($name in $key.GetValueNames()){
                $cmd=[string]$key.GetValue($name)
                $r.persistence+=@{kind='run_key';name=[string]$name;path=(Exe-Path $cmd);cues=@(Mining-Cues $cmd)}
            }
        }
    }
}catch{$r.persistence_ok=$false;$r.errors+='Some startup Run entries were unavailable.'}
try {
    $all=@(Get-CimInstance Win32_Service -Filter "StartMode='Auto'")
    foreach($service in $all|Select-Object -First 512){$r.persistence+=@{kind='service';name=[string]$service.DisplayName;path=(Exe-Path ([string]$service.PathName));cues=@(Mining-Cues ([string]$service.PathName))}}
    if($all.Count -gt 512){$r.persistence_ok=$false;$r.errors+='Automatic service inventory was truncated.'}
}catch{$r.persistence_ok=$false;$r.errors+='Automatic service inventory was unavailable.'}
try {
    $all=@(Get-ScheduledTask|Where-Object {$_.State -ne 'Disabled'})
    foreach($task in $all|Select-Object -First 1024){foreach($action in $task.Actions){
        $cmd=([string]$action.Execute)+' '+([string]$action.Arguments)
        $r.persistence+=@{kind='task';name=([string]$task.TaskPath+[string]$task.TaskName);path=(Exe-Path ([string]$action.Execute));cues=@(Mining-Cues $cmd)}
    }}
    if($all.Count -gt 1024){$r.persistence_ok=$false;$r.errors+='Scheduled task inventory was truncated.'}
}catch{$r.persistence_ok=$false;$r.errors+='Scheduled task inventory was unavailable.'}
try {
    $status=Get-MpComputerStatus
    $r.realtime=[bool]$status.RealTimeProtectionEnabled;$r.signature_age=[uint64]$status.AntivirusSignatureAge
    $r.defender_ok=$true
}catch{$r.errors+='Defender status was unavailable; no healthy status is inferred.'}
try {
    $threats=@(Get-MpThreat)
    if($threats.Count -gt 50){$r.errors+='Defender history exceeded its 50-entry limit; active entries were prioritized.'}
    $r.detections=@($threats|Sort-Object IsActive -Descending|Select-Object -First 50|ForEach-Object {
        $active=$null;if($_.PSObject.Properties.Name -contains 'IsActive'){$active=[bool]$_.IsActive}
        @{name=[string]$_.ThreatName;active=$active}
    })
}catch{$r.errors+='Defender threat history was unavailable.'}
try{$r.gpus=@(Get-CimInstance Win32_VideoController|Select-Object -First 8|ForEach-Object{[string]$_.Name})}catch{}
# Raw command lines, arguments, wallets and credentials are deliberately omitted.
$r|ConvertTo-Json -Depth 6 -Compress
