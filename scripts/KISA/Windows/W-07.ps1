
$dir = $PSScriptRoot                                   
$log_dir = Join-Path $dir "KISA_LOG"                   
$result_dir = Join-Path $dir "KISA_RESULT"             
New-Item -ItemType Directory -Force -Path $log_dir,$result_dir | Out-Null   

$log_file = Join-Path $log_dir "W-07.log"              
$json_file = Join-Path $result_dir "W-07.json"  

$detect_status = "FAIL"
$remediate_status = "FAIL"

$ts = Get-Date -Format "yyyyMMdd_HHmmss"

try {
    Start-Transcript -Path $log_file -Append           
    Write-Host "========= [W-07] Windows Server Security Assessment =========" -ForegroundColor Cyan
    Write-Host "[$ts]"

    $shared = @()
    $everyoneSid = ([System.Security.Principal.SecurityIdentifier]::new(
                    [System.Security.Principal.WellKnownSidType]::WorldSid, $null))

    Get-SmbShare | Where-Object { -not $_.Special -and $_.Path } | ForEach-Object {
        $shareACL = Get-SmbShareAccess -Name $_.Name | Where-Object {
            try {
                ([System.Security.Principal.NTAccount]$_.AccountName).
                Translate([System.Security.Principal.SecurityIdentifier]).Value -eq $everyoneSid.Value
            } catch { $false }
        }
        if ($shareACL) {
            $shared += [PSCustomObject]@{
                Name = $_.Name
                Path = $_.Path
                Share = ($shareACL | ForEach-Object AccessRight | Sort-Object -Unique) -join ','
            }
        }    
    }
    
    if ($shared.Count -eq 0) {
        $detect_status = "PASS"
    }

    Write-Host "--------- Detect Result ---------"
    if ($detect_status -eq "FAIL") {
        Write-Host "[RESULT] Detected Everyone rights share Folders"
        $shared | ForEach-Object {
            Write-Host "[RESULT] name: $($_.Name)" -ForegroundColor Cyan
            Write-Host "[RESULT] path: $($_.Path)" -ForegroundColor Cyan
            Write-Host "[RESULT] shareRights: $($_.Share)" -ForegroundColor Cyan
            Write-Host ""
        }
    } else {
        Write-Host "[RESULT] No shares grant Everyone at share-level" -ForegroundColor Cyan 
    }
    Write-Host "[RESULT] Policy Compliance Status: $detect_status" -ForegroundColor Cyan
    Write-Host "----------------------------"

    $shared_folders_BF = @($shared | Select-Object -ExpandProperty Name)

    if ($detect_status -eq "FAIL") {
        $remediate_answer = Read-Host "Do you want to remediate? [Y/n]"

        $doRemediate = [string]::IsNullOrWhiteSpace($remediate_answer) -or
                        $remediate_answer.Trim() -match '^(?i)y(es)?$'
        if ($doRemediate) {
            $bk = "C:\W07_BACKUP_$ts"
            New-Item -ItemType Directory -Force -Path $bk | Out-Null
            $dst = Join-Path $bk "Shares.hiv"
            & reg.exe save "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares" "$dst" /y
            Write-Host "[BACKUP] backup file: $dst"
            
            foreach ($item in $shared) {
                $aces = Get-SmbShareAccess -Name $item.Name | Where-Object {
                    try {
                        ([System.Security.Principal.NTAccount]$_.AccountName).
                        Translate([System.Security.Principal.SecurityIdentifier]).Value -eq $everyoneSid.Value
                    } catch { $false }
                }

                foreach ($ace in $aces) {
                    Revoke-SmbShareAccess -Name $item.Name`
                                          -AccountName $ace.AccountName `
                                          -ScopeName   $ace.ScopeName `
                                          -Force -ErrorAction Stop
                }

                Write-Host ("[RESULT] Revoke Everyone on share: {0}" -f $item.Name) -ForegroundColor Green
                $remediate_status = "PASS"
            }
        }

        $shared_folders = @($shared | Select-Object -ExpandProperty Name)
    } else {
        $remediate_status = "PASS"
        $shared_folders = $shared_folders_BF
        Write-Host "[RESULT] No change required" -ForegroundColor Cyan
    }

    $discussion = @"
Good: No regular shared directories exist, or the 'Everyone' permission is not present in their share permissions.
Vulnerable: The 'Everyone' permission is present in the share permissions of any regular shared directory.
"@

    $check_content = @"
Step 1) Start > Run > fsmgmt.msc > Shares
Step 2) In the share’s permissions, remove “Everyone” and add appropriate rights for the accounts that require access.
"@

    $result = [PSCustomObject]@{
        date = $ts
        control_family = "AC-3, AC-6"
        check_target = "Configuring share permissions and user groups"
        discussion = $discussion
        check_content = $check_content
        fix_text = "Remove the 'Everyone' permission from the shared directory's access permissions, then add the required accounts."
        payload = [PSCustomObject]@{
            severity = "high"
            port = "445"
            service = ""
            protocol = "SMB 2/3"
            threat = @("Valid Accounts", "Network Share Discovery", "Data from Network Shared Drive", "Lateral Movement via SMB/Windows Admin Shares", "User Excution", "Unsecured Credentials")
            TTP = @("T1078.001", "T1135", "T1039", "T1021.002", "T1204.002", "T1552.001")
            file_checked = ""
        }
        results = @(
            [PSCustomObject]@{
                phase = "detect"
                status = $detect_status
                shared_folders = $shared_folders_BF
            },
            [PSCustomObject]@{
                phase = "remediate"
                status = $remediate_status
                shared_folders = $shared_folders
            }
        )
    }

    ## 결과 파일은 UTF-8로 인코딩하여 json 형식으로 저장
    $result | ConvertTo-Json -Depth 6 | Set-Content -Path $json_file  -Encoding UTF8
}
finally {
    Stop-Transcript | Out-Null
}