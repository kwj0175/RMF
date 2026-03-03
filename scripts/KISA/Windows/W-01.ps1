
$dir = $PSScriptRoot                                   
$log_dir = Join-Path $dir "KISA_LOG"                   
$result_dir = Join-Path $dir "KISA_RESULT"             
New-Item -ItemType Directory -Force -Path $log_dir,$result_dir | Out-Null

$log_file = Join-Path $log_dir "W-01.log"              
$json_file = Join-Path $result_dir "W-01.json"         

$detect_status = "FAIL"
$remediate_status = "FAIL"

$ts = Get-Date -Format "yyyyMMdd_HHmmss"     

function New-AdminName {
    param ([datetime]$base = (Get-Date))
    return "adm-" + $base.ToString("yyyyMMddHHmmss")
}

try {
    Start-Transcript -Path $log_file -Append            
    Write-Host "========= [W-01] Windows Server Security Assessment =========" -ForegroundColor Cyan
    Write-Host "[$ts]"

    $admin = Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=true AND SID LIKE "%-500"'

    if ($admin.Name -eq "Administrator") {
        Write-Host "[INFO] The local Administrator account has not been renamed." -ForegroundColor Cyan
    } else {
        $detect_status = "PASS"
    }

    Write-Host "--------- Detect Result ---------"
    Write-Host "[RESULT] Current local Administrator Account Name: $($admin.Name)"  -ForegroundColor Cyan
    Write-Host "[RESULT] Policy Compliance Status: $detect_status" -ForegroundColor Cyan
    Write-Host "----------------------------"

    if ($detect_status -eq "FAIL") {
        $remediate_answer = Read-Host "Do you want to remediate? [Y/n]"

        $doRemediate = [string]::IsNullOrWhiteSpace($remediate_answer) -or
                        $remediate_answer.Trim() -match '^(?i)y(es)?$'
        if ($doRemediate) {
            $backup_obj = [PSCustomObject]@{
                date        = $ts
                control     = "W-01"
                old_name    = $admin.Name
                old_sid     = $admin.SID
                action      = "rename_local_admin"
            }
        
            $bk = "C:\W01_BACKUP"
            New-Item -ItemType Directory -Force -Path $bk | Out-Null
            $backup_file = Join-Path $bk "W-01_admin_backup_$ts.json"
            $backup_obj | ConvertTo-Json -Depth 2 | Set-Content -Path $backup_file -Encoding UTF8
            Write-Host "[BACKUP] backup file: $backup_file"

            Write-Host "Input new Administrator account name.[ENTER to auto generate]"
            $new_name = Read-Host -Prompt "> "

            if ([string]::IsNullOrWhiteSpace($new_name)) {
                Write-Host
                Write-Host "No new name provieded."
                Write-Host "[INFO] Auto generating account name." -ForegroundColor Cyan
                $new_name = New-AdminName
            }
            Rename-LocalUser -Name "Administrator" -NewName $new_name       
            Write-Host "[RESULT] The local Adiministrator account name has been changed to '$new_name'" -ForegroundColor Green
            $remediate_status = "PASS"
        }
    } else {
        Write-Host "[RESULT] No change required." -ForegroundColor Cyan
        $new_name = $admin.Name
        $remediate_status = "PASS"
    }

    $discussion = @"
Good: The default Administrator account name has been changed, or a strong password has been applied
Vulnerable: The default Administrator account name has not been changed, or a weak password has been applied.
"@

    $check_content = @"
Step 1) Start > Control Panel > Administrative Tools > Local Security Policy > Local Policies > Security Options
Step 2) Change “Accounts: Rename administrator account” to a name that is hard to guess.
"@

    $result = [PSCustomObject]@{
        date = $ts
        control_family = "AC-2-7"
        check_target = "Renaming Administrator account name or Security Hardening"
        discussion = $discussion
        check_content = $check_content
        fix_text = "Change the default Administrator account name and set a strong password."
        payload = [PSCustomObject]@{
            severity = "high"
            port = ""
            service = ""
            protocol = ""
            threat = @("Brute Force Attack", "password Spraying", "Default Accounts Abuse")
            TTP = @("T1110.001", "T1110.003", "T1078.004")
            file_checked = ""
        }
        results = @(
            [PSCustomObject]@{
                phase = "detect"
                status = $detect_status
                name = $admin.Name
            },
            [PSCustomObject]@{
                phase = "remediate"
                status = $remediate_status
                name = $new_name
            }
        )
    }

    $result | ConvertTo-Json -Depth 3 | Set-Content -Path $json_file  -Encoding UTF8
}
finally {
    Stop-Transcript | Out-Null
}