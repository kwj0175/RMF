
$dir = $PSScriptRoot                                   
$log_dir = Join-Path $dir "KISA_LOG"                   
$result_dir = Join-Path $dir "KISA_RESULT"             
New-Item -ItemType Directory -Force -Path $log_dir,$result_dir | Out-Null   

$log_file = Join-Path $log_dir "W-32.log"              
$json_file = Join-Path $result_dir "W-32.json"  

$recentLimit = 30
$latest_hotfix = "no"
$auto_update_setting = "no"

$detect_status = "FAIL"
$remediate_status = "FAIL"

$ts = Get-Date -Format "yyyyMMdd_HHmmss"

function Get-LatestHotfixInfo {
    try {
        $hf = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if (-not $hf) { return $null }

        [PSCustomObject]@{
            HotFixID    = $hf.HotFixID
            InstalledOn = $hf.InstalledOn
            Description = $hf.Description
        }
    } catch {
        return $null
    }
}

function Test-WindowsUpdateAutoConfig {
    $result = [PSCustomObject]@{
        IsAutoUpdateEnabled = $false
        AUOptions           = $null
        WuauservStatus      = $null
    }

    try {
        $regPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update'
        $au = Get-ItemProperty -Path $regPath -ErrorAction Stop

        $result.AUOptions = $au.AUOptions

        if ($au.AUOptions -eq 3 -or $au.AUOptions -eq 4 -or $au.AUOptions -eq 5) {
            $result.IsAutoUpdateEnabled = $true
        }
    } catch {
        
    }

    try {
        $svc = Get-Service -Name 'wuauserv' -ErrorAction Stop
        $result.WuauservStatus = $svc.Status
        if ($svc.Status -ne 'Running') {
            $result.IsAutoUpdateEnabled = $false
        }
    } catch {
        $result.WuauservStatus = 'NotFound'
    }

    return $result
}

try {
    Start-Transcript -Path $log_file -Append           
    Write-Host "========= [W-32] Windows Server Security Assessment =========" -ForegroundColor Cyan
    Write-Host "[$ts]"

    $latest = Get-LatestHotfixInfo
    if ($latest) {
        $days = ((Get-Date) - $latest.InstalledOn).Days
        $reason += "Latest Hotfix: $($latest.HotFixID) installed on $($latest.InstalledOn) (D+$days)"

        if ($days -le $recentLimit) {
            $latest_hotfix = "yes"
        }
    }

    $wu = Test-WindowsUpdateAutoConfig
    if ($wu.IsAutoUpdateEnabled) {
        $auto_update_setting = "yes"
    }

    if ($latest_hotfix -eq "yes" -or $auto_update_setting -eq "yes") {
        $detect_status = "PASS"
    }

    $bf_auto_update_setting = $auto_update_setting
    Write-Host "--------- Detect Result ---------"
    Write-Host "[RESULT] The latest hotfix was released within the last $recentLimit days: $latest_hotfix" -ForegroundColor Cyan
    Write-Host "[RESULT] Automatic patch settings: $auto_update_setting" -ForegroundColor Cyan
    Write-Host "[RESULT] Policy Compliance Status: $detect_status" -ForegroundColor Cyan
    Write-Host "----------------------------"

    if ($detect_status -eq "FAIL") {
        $remediate_answer = Read-Host "Do you want to remediate? [Y/n]"

        $doRemediate = [string]::IsNullOrWhiteSpace($remediate_answer) -or
                        $remediate_answer.Trim() -match '^(?i)y(es)?$'
        if ($doRemediate) {
            $bk = "C:\W32_BACKUP_$ts"
            New-Item -ItemType Directory -Force -Path $bk | Out-Null
            $dst = Join-Path $bk "WindowsUpdate_AutoUpdate.hiv"
            & reg.exe save "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update" "$dst" /y
            Write-Host "[BACKUP] backup file: $dst"
            
            try {
                $regPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update'
                if (-not (Test-Path $regPath)) {
                    New-Item -Path $regPath -Force | Out-Null
                }
        
                New-ItemProperty -Path $regPath -Name 'AUOptions' -PropertyType DWord -Value 3 -Force | Out-Null
                Set-Service -Name 'wuauserv' -StartupType Automatic -ErrorAction Stop
                Start-Service -Name 'wuauserv' -ErrorAction Stop
                $auto_update_setting = "yes"
                $remediate_status = "PASS"
            } catch {
                $remediate_status = "FAIL"
            }
        }                
    } else {
        Write-Host "[RESULT] The latest hotfix has been correctly implemented and reflected in the system." -ForegroundColor Green
        $remediate_status = "PASS"
    }
    
    $discussion = @"
Good: Latest hotfixes are periodically monitored and applied, or a PMS (Patch Management System) agent is installed and automatic patch deployment is enabled.
Vulnerable: There is no procedure for periodically monitoring the availability of the latest hotfixes, or the latest hotfixes have not been applied. It is also considered vulnerable if the PMS (Patch Management System) agent is not installed, or is installed but automatic patch deployment is not enabled.
"@

    $check_content = @"
Step 1) Installation using the Windows automatic update feature
    Control Panel > Windows Update
"@

    $result = [PSCustomObject]@{
        date = $ts
        control_family = "SI-2"
        check_target = "Check whether the latest hotfix has been applied."
        discussion = $discussion
        check_content = $check_content
        fix_text = "Install latest Hotfix"
        payload = [PSCustomObject]@{
            severity = "high"
            port = "TCP 80, TCP 443, TCP 8530, TCP 8531"
            service = "wuauserv, WSUS"
            protocol = "HTTP, HTTPS"
            threat = @("Exploitation for Client Execution")
            TTP = @("T1203")
            file_checked = ""
        }
        results = @(
            [PSCustomObject]@{
                phase = "detect"
                status = $detect_status
                latest_hotfix = $latest_hotfix
                auto_update_setting = $bf_auto_update_setting
            },
            [PSCustomObject]@{
                phase = "remediate"
                status = $remediate_status
                latest_hotfix = $latest_hotfix
                auto_update_setting = $auto_update_setting
            }
        )
    }

    ## 결과 파일은 UTF-8로 인코딩하여 json 형식으로 저장
    $result | ConvertTo-Json -Depth 6 | Set-Content -Path $json_file  -Encoding UTF8
}
finally {
    Stop-Transcript | Out-Null
}