
$ErrorActionPreference = 'Stop'

$BOLD = "`e[1;36m"
$RED = "`e[1;31m"
$GREEN = "`e[1;32m"
$RESET = "`e[0m"

$dir = Split-Path -Path "$MyInvocation.MyCommand.Path" -Parent
$log_dir = Join-Path $dir "KISA_LOG"
$result_dir = Join-Path $dir "KISA_RESULT"
New-Item -ItemType Directory -Force -Path $log_dir,$result_dir | Out-Null

$log_file = Join-Path $log_dir "W-01.log"
$json_file = Join-Path $result_dir "W-01.json"

$detect_status = "FAIL"
$remediate_status = "FAIL"
$ts = Get-Date -Format "yyyy-MM-dd HH:mm:ssK"

$admin = Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=true AND SID LIKE "%-500"'

function New-AdminName {
    param ([datetime]$base = (Get-Date))
    return "adm-" + $base.ToString("yyyyMMddHHmmss")
}

try {
    Start-Transcript -Path $log_file -Append
    Write-Host "$BOLD========= [W-01] Windows 점검 시작 =========$RESET"
    Write-Host "[$ts]"

    if ($admin.Name -eq "Administrator") {
        Write-Host "$BOLD[INFO]$RESET 현재 관리자 계정명이 기본값입니다."
    } else {
        $detect_status = "PASS"
    }

    Write-Host "--------- 탐지 결과 ---------"
    Write-Host "$BOLD[RESULT]$RESET 현재 관리자 계정명: $($admin.Name)"
    Write-Host "$BOLD[RESULT]$RESET 정책 만족 여부: $detect_status"
    Write-Host "----------------------------"

    if ($detect_status -eq "FAIL") {
        $new_name = Read-Host "새로운 관리자 계정명을 입력하세요.$BOLD[자동생성은 Enter]$RESET"
        if ([string]::IsNullOrWhiteSpace($new_name)) {
            Write-Host "새 이름이 입력되지 않았습니다."
            Write-Host "$BOLD[INFO]$RESET 이름을 자동 생성합니다."
            $new_name = New-AdminName
        }

        try {
            if (Get-Command Rename-LocalUser -ErrorAction SilentlyContinue) {
                Rename-LocalUser -Name "Administrator" -NewName $new_name
            } else {
                $u = [ADSI]"WinNT://$env:COMPUTERNAME/Administrator,user"
                $u.Rename($new_name)
            }

            Write-Host "$GREEN[INFO] 관리자 계정명이 '$new_name'으로 변경되었습니다.$RESET"
            $remediate_status = "PASS"
        } catch {
            Write-Host "$RED[ERROR] 관리자 계정명 변경 실패: $($_.Exception.Message)$RESET"
        }
    } else {
        Write-Host "$GREEN[RESULT] 관리자 계정명이 변경되어있습니다.$RESET"
        $new_name = $admin.Name
        $remediate_status = "PASS"
    }

    $result = [PSCustomObject]@{
        date = $ts
        control_family = ""
        check_target = "관리자 계정명 확인"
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

    $result | ConvertTo-Json -Depth 6 | Set-Content -Path $json_file  -Encoding UTF8
}
finally {
    Stop-Transcript | Out-Null
}

