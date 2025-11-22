
$dir = $PSScriptRoot                                   
$log_dir = Join-Path $dir "KISA_LOG"                   
$result_dir = Join-Path $dir "KISA_RESULT"             
New-Item -ItemType Directory -Force -Path $log_dir,$result_dir | Out-Null   

$log_file = Join-Path $log_dir "W-37.log"              
$json_file = Join-Path $result_dir "W-37.json"  

$SamPath = Join-Path $env:SystemRoot 'System32\config\SAM'
$unnecessary_permission = "yes"
$allowed_group = @(
    'BUILTIN\Administrators',
    'NT AUTHORITY\SYSTEM'
)

$detect_status = "FAIL"
$remediate_status = "FAIL"

$ts = Get-Date -Format "yyyyMMdd_HHmmss"

try {
    Start-Transcript -Path $log_file -Append           
    Write-Host "========= [W-37] Windows Server Security Assessment =========" -ForegroundColor Cyan
    Write-Host "[$ts]"

    if (-not (Test-Path $SamPath)) {
        Write-Error "cannot find file: $SamPath"
        exit 1
    }

    $acl = Get-Acl $SamPath
    $else_group = $acl.Access | Where-Object {
        $allowed_group -notcontains $_.IdentityReference.Value
    }

    if (-not $else_group -or $else_group.Count -eq 0) {
        $detect_status = "PASS"
        $unnecessary_permission = "no"
    }

    $bf_unnecessary_permission = $unnecessary_permission
    Write-Host "--------- Detect Result ---------"
    Write-Host "[RESULT] Unnecessary permissions are configured on the SAM file: $unnecessary_permission" -ForegroundColor Cyan
    if ($else_group -and $else_group.Count -gt 0) {
        $else_group_names = $else_group |
            Select-Object -ExpandProperty IdentityReference -Unique
            Write-Host "[RESULT] Non-compliant groups/accounts: $($else_group_names -join ', ')" -ForegroundColor Yellow
    }
    Write-Host "[RESULT] Policy Compliance Status: $detect_status" -ForegroundColor Cyan
    Write-Host "----------------------------"

    if ($detect_status -eq "FAIL") {
        $remediate_answer = Read-Host "Do you want to remediate? [Y/n]"

        $doRemediate = [string]::IsNullOrWhiteSpace($remediate_answer) -or
                        $remediate_answer.Trim() -match '^(?i)y(es)?$'
        
        if ($doRemediate) {
            $bk = "C:\W37_BACKUP_$ts"
            New-Item -ItemType Directory -Force -Path $bk | Out-Null
            $dst = Join-Path $bk "SAM.hiv"
            & reg.exe save "HKLM\SAM" "$dst" /y
            Write-Host "[BACKUP] backup file: $dst"
            
            foreach ($rule in $else_group) {
                $removed = $acl.RemoveAccessRuleSpecific($rule)
            }

            try {
                Set-Acl -Path $SamPath -AclObject $acl
                Write-Host "[RESULT] Successfully deleted unnecessary permission group" -ForegroundColor Green
                $unnecessary_permission = "no"
                $remediate_status = "PASS"
            } catch {
                Write-Host "[FAILED] Set-Acl failed"
                $remediate_status = "FAIL"
            }
        }
        
    } else {
        Write-Host "[RESULT] The permissions on the SAM file are properly configured." -ForegroundColor Green
        $remediate_status = "PASS"
    }
    
    $discussion = @"
Good: When the access permissions on the SAM file grant full control only to the Administrators and SYSTEM groups.
Vulnerable: When the access permissions on the SAM file grant any permissions to any group other than the Administrators and SYSTEM groups.
"@

    $check_content = @"
Step 1) Right-click %systemroot%\system32\config\SAM → select “Properties” → open the “Security” tab.
Step 2) Remove permissions for all users and groups other than the “Administrators” and “SYSTEM” groups.
"@

    $result = [PSCustomObject]@{
        date = $ts
        control_family = "AC-6, SC-28"
        check_target = "Check whether access control is configured for the SAM file"
        discussion = $discussion
        check_content = $check_content
        fix_text = "Remove any permissions assigned to groups other than Administrators and SYSTEM after checking the SAM file permissions."
        payload = [PSCustomObject]@{
            severity = "high"
            port = ""
            service = "SamSs"
            protocol = ""
            threat = @("Local credential dumping", "Password hash extraction", "Pass-the-hash attack")
            TTP = @("T1003.002", "T1550.002", "T1078")
            file_checked = "$SamPath"
        }
        results = @(
            [PSCustomObject]@{
                phase = "detect"
                status = $detect_status
                unnecessary_permission = $bf_unnecessary_permission
            },
            [PSCustomObject]@{
                phase = "remediate"
                status = $remediate_status
                unnecessary_permission = $unnecessary_permission
            }
        )
    }

    ## 결과 파일은 UTF-8로 인코딩하여 json 형식으로 저장
    $result | ConvertTo-Json -Depth 6 | Set-Content -Path $json_file  -Encoding UTF8
}
finally {
    Stop-Transcript | Out-Null
}