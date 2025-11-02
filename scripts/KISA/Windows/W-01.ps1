
$dir = $PSScriptRoot                                   # 점검 스크립트가 위치한 경로(자동 변수)
$log_dir = Join-Path $dir "KISA_LOG"                   # 로그 파일 저장 경로
$result_dir = Join-Path $dir "KISA_RESULT"             # 결과 파일 저장 경로
New-Item -ItemType Directory -Force -Path $log_dir,$result_dir | Out-Null   # 로그, 결과를 저장할 디렉터리가 없으면 생성

## 절대 경로
$log_file = Join-Path $log_dir "W-01.log"              # 로그 파일명
$json_file = Join-Path $result_dir "W-01.json"         # 결과 파일명

## 보안 점검 시 탐색 후, 수정 후 PASS/FAIL 기록
$detect_status = "FAIL"
$remediate_status = "FAIL"

$ts = Get-Date -Format "yyyy-MM-dd HH:mm:ssK"           # 점검 실행 날짜(KST) EX: 2025-09-03 17:43:42+09:00

## 자동으로 이름을 생성할 함수 EX: adm-20250903174342
function New-AdminName {
    param ([datetime]$base = (Get-Date))
    return "adm-" + $base.ToString("yyyyMMddHHmmss")
}

try {
    Start-Transcript -Path $log_file -Append            # 로그 작성 시작
    Write-Host "========= [W-01] Windows Server Security Assessment =========" -ForegroundColor Cyan
    Write-Host "[$ts]"

    ## Win32_UserAccount 클래스로 사용자 계정 정보 가져옴
    ## 로컬 계정중에 SID가 -500으로 끝나는 계정을 관리자 계정이라고 식별하여 admin 변수에 저장
    $admin = Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=true AND SID LIKE "%-500"'

    ## admin의 이름이 Administarator이면 패치 대상으로 판단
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
        Write-Host "Input new Administrator account name.[ENTER to auto generate]"
        $new_name = Read-Host -Prompt "> "

        ## 새로운 관리자 계정명을 입력 받지만 빈 문자열이나 null일 경우에는
        ## New-AdminName 함수로 임의의 관리자 계정명을 생성
        if ([string]::IsNullOrWhiteSpace($new_name)) {
            Write-Host # 줄바꿈을 위해 추가
            Write-Host "No new name provieded."
            Write-Host "[INFO] Auto generating account name." -ForegroundColor Cyan
            $new_name = New-AdminName
        }
        Rename-LocalUser -Name "Administrator" -NewName $new_name       # 생성한 관리자 계정명으로 이름 변경
        Write-Host "[RESULT] The local Adiministrator account name has been changed to '$new_name'" -ForegroundColor Green
        $remediate_status = "PASS"
    } else {
        ## 이미 변경 되어있을 때는 탐지, 수정 결과 업데이트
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

    ## 결과 파일은 UTF-8로 인코딩하여 json 형식으로 저장
    $result | ConvertTo-Json -Depth 3 | Set-Content -Path $json_file  -Encoding UTF8
}
finally {
    Stop-Transcript | Out-Null
}