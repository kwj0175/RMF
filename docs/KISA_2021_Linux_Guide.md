# KISA 2021 Unix 기술적 취약점 분석·평가 가이드 — Linux 전용 요약

> 출처: 주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드 (2021.03)
> 범위: Linux 한정 (Solaris / AIX / HP-UX 제외), U-01 ~ U-72
> 중요도: 상(High) / 중(Medium) / 하(Low)

---

## 1. 계정관리

### U-01 (상) — root 계정 원격 접속 제한

**양호**: 원격 터미널 서비스를 사용하지 않거나, 사용 시 root 직접 접속을 차단한 경우

**취약**: 원격 터미널 서비스 사용 시 root 직접 접속을 허용한 경우

**Linux 점검 및 조치**:
```
[Telnet 서비스 사용시]
Step 1) “/etc/securetty” 파일에서 pts/0 ~ pts/x 설정 제거 또는, 주석 처리
Step 2) “/etc/pam.d/login” 파일 수정 또는, 신규 삽입


     (수정 전) #auth required /lib/security/pam_securetty.so
     (수정 후)  auth required /lib/security/pam_securetty.so
※ /etc/securetty : Telnet 접속 시 root 접근 제한 설정 파일
“/etc/securetty” 파일 내 *pts/x 관련 설정이 존재하는 경우 PAM 모듈 설정과 관계없이 root  
 계정 접속을 허용하므로 반드시 "securetty" 파일에서 pts/x 관련 설정 제거 필요
*pts/0 ~ pts/x 설정 :
 
tty(terminal-teletype) : 서버와 연결된 모니터, 키보드 등을 통해 사용자가 콘솔로 직접 로그인함
pts(pseudo-terminal, 가상터미널) : Telnet, SSH, 터미널 등을 이용하여 접속함
[SSH 서비스 사용시]
Step 1) vi 편집기를 이용하여 “/etc/ssh/sshd_config” 파일 열기
Step 2) 아래와 같이 주석 제거 또는, 신규 삽입
     (수정 전) #PermitRootLogin Yes
     (수정 후) PermitRootLogin No
```

---

### U-02 (상) — 패스워드 복잡성 설정

**양호**: 패스워드 최소길이 8자리 이상, 영문·숫자·특수문자 최소 입력 기능이 설정된 경우

**취약**: 패스워드 최소길이 8자리 이상, 영문·숫자·특수문자 최소 입력 기능이 설정된 경우

**Linux 점검 및 조치**:
```
- RHEL5
Step 1) 패스워드 복잡성 설정 파일 확인
     #/etc/pam.d/system-auth, /etc/login.defs 내용을 내부 정책에 맞도록 편집
Step 2) /etc/pam.d/system-auth 파일 설정
※ 다음 라인에 패스워드 정책을 설정함


- 패스워드 정책 설정 예시
# vi /etc/pam.d/system-auth
  password  requisite  /lib/security/$ISA/pam_cracklib.so retry=3 minlen=8 lcredit=-1 
ucredit=-1 dcredit=-1 ocredit=-1
- RHEL7
Step 1) 패스워드 복잡성 설정 파일 확인
     #/etc/security/pwquality.conf 파일 수정
※ 다음 라인에 패스워드 정책을 설정함
- 패스워드 정책 설정 예시
# vi /etc/security/pwquality.conf
  password  requisite pam_cracklib.so try_first_pass retry=3 minlen=8 lcredit=-1 
ucredit=-1 dcredit=-1 ocredit=-1
※ 각 변수에 대한 설명 / 각 항목에서 -1 값은 반드시 해당하는 문자를 포함시켜야 함
권장 값
기능
설명
lcredit=-1
최소 소문자 요구
소문자 최소 1자 이상 요구
ucredit=-1
최소 대문자 요구 
최소 대문자 1자 이상 요구
dcredit=-1
최소 숫자 요구
최소 숫자 1자 이상 요구
ocredit=-1
최소 특수문자 요구
최소 특수문자 1자 이상 요구
minlen=8
최소 패스워드 길이 설정
최소 8자리 이상 설정
difok=N
기존 패스워드와 비교
기본값 10(50%))
```

---

### U-03 (상) — 계정 잠금 임계값 설정

**양호**: 계정 잠금 임계값이 10회 이하의 값으로 설정되어 있는 경우

**취약**: 계정 잠금 임계값이 설정되어 있지 않거나, 10회 이하의 값으로 설정되 지 않은 경우

**Linux 점검 및 조치**:
```
Step 1) vi 편집기를 이용하여 “/etc/pam.d/system-auth” 파일 열기
Step 2) 아래와 같이 수정 또는, 신규 삽입
     auth required /lib/security/pam_tally.so deny=5 unlock_time=120      
     no_magic_root
     account required /lib/security/pam_tally.so no_magic_root reset


1. 계정관리 > 1.3 계정 잠금 임계값 설정
```

---

### U-04 (상) — 패스워드 파일 보호

**양호**: 쉐도우 패스워드를 사용하거나, 패스워드를 암호화하여 저장하는 경우

**취약**: 쉐도우 패스워드를 사용하지 않고, 패스워드를 암호화하여 저장하지 않 는 경우

---

### U-44 (중) — root 이외의 UID가 '0' 금지

**양호**: root 계정과 동일한 UID를 갖는 계정이 존재하지 않는 경우

**취약**: root 계정과 동일한 UID를 갖는 계정이 존재하는 경우

---

### U-45 (하) — root 계정 su 제한

**양호**: su 명령어를 특정 그룹에 속한 사용자만 사용하도록 제한되어 있는 경우 ※ 일반사용자 계정 없이 root 계정만 사용하는 경우 su 명령어 사용제한 불필요

**취약**: su 명령어를 모든 사용자가 사용하도록 설정되어 있는 경우

**Linux 점검 및 조치**:
```
PAM 모듈을 이용한 설정 방법
Step 1) “/etc/pam.d/su” 파일을 아래와 같이 설정(주석제거)
     auth sufficient /lib/security/pam_rootok.so
     auth required /lib/security/pam_wheel.so debug group=wheel 또는,
     auth sufficient /lib/security/$ISA/pam_rootok.so
     auth required /lib/security/$ISA/pam_wheel.so use_uid
Step 2) wheel 그룹에 su 명령어를 사용할 사용자 추가
     #usermod –G wheel <user_name>
     또는, 직접 “/etc/group” 파일을 수정하여 필요한 계정 추가
     wheel:x:10: -> wheel:x:10:root,admin
```

---

### U-46 (중) — 패스워드 최소 길이 설정

**양호**: 패스워드 최소 길이가 8자 이상으로 설정되어 있는 경우

**취약**: 패스워드 최소 길이가 8자 미만으로 설정되어 있는 경우

**Linux 점검 및 조치**:
```
Step 1) vi 편집기를 이용하여 “/etc/login.defs” 파일 열기
Step 2) 아래와 같이 수정 또는, 신규 삽입
     (수정 전) PASS_MIN_LEN 6
     (수정 후) PASS_MIN_LEN 8( 8 이상권장)
```

---

### U-47 (중) — 패스워드 최대 사용기간 설정

**양호**: 패스워드 최대 사용기간이 90일(12주) 이하로 설정되어 있는 경우

**취약**: 패스워드 최대 사용기간이 90일(12주) 이하로 설정되어 있지 않는 경우

**Linux 점검 및 조치**:
```
Step 1) vi 편집기를 이용하여 “/etc/login.defs” 파일 열기
Step 2) 아래와 같이 수정 또는, 신규 삽입
     (수정 전) PASS_MAX_DAYS 99999
     (수정 후) PASS_MAX_DAYS 90 (단위: 일)
```

---

### U-48 (중) — 패스워드 최소 사용기간 설정

**양호**: 패스워드 최소 사용기간이 1일 이상 설정되어 있는 경우

**취약**: 패스워드 최소 사용기간이 설정되어 있지 않는 경우

**Linux 점검 및 조치**:
```
Step 1) vi 편집기를 이용하여 “/etc/login.defs” 파일 열기
Step 2) 아래와 같이 수정 또는, 신규 삽입
     (수정 전) PASS_MIN_DAYS
     (수정 후) PASS_MIN_DAYS 1 (단위: 일)
```

---

### U-49 (하) — 불필요한 계정 제거

**양호**: 불필요한 계정이 존재하지 않는 경우

**취약**: 불필요한 계정이 존재하는 경우

---

### U-50 (하) — 관리자 그룹에 최소한의 계정 포함

**양호**: 관리자 그룹에 불필요한 계정이 등록되어 있지 않은 경우

**취약**: 관리자 그룹에 불필요한 계정이 등록되어 있는 경우

---

### U-51 (하) — 계정이 존재하지 않는 GID 금지

**양호**: 시스템 관리나 운용에 불필요한 그룹이 삭제 되어있는 경우

**취약**: 시스템 관리나 운용에 불필요한 그룹이 존재할 경우

---

### U-52 (중) — 동일한 UID 금지

**양호**: 동일한 UID로 설정된 사용자 계정이 존재하지 않는 경우

**취약**: 동일한 UID로 설정된 사용자 계정이 존재하는 경우

---

### U-53 (하) — 사용자 shell 점검

**양호**: 로그인이 필요하지 않은 계정에 /bin/false(/sbin/nologin) 쉘이 부여되어 있는 경우

**취약**: 로그인이 필요하지 않은 계정에 /bin/false(/sbin/nologin) 쉘이 부여되지 않은 경우

---

### U-54 (하) — Session Timeout 설정

**양호**: Session Timeout이 600초(10분) 이하로 설정되어 있는 경우

**취약**: Session Timeout이 600초(10분) 이하로 설정되지 않은 경우

---

## 2. 파일 및 디렉터리 관리

### U-05 (상) — root 홈, 패스 디렉터리 권한 및 패스 설정

**양호**: PATH 환경변수에 “.” 이 맨 앞이나 중간에 포함되지 않은 경우

**취약**: PATH 환경변수에 “.” 이 맨 앞이나 중간에 포함되어 있는 경우

---

### U-06 (상) — 파일 및 디렉터리 소유자 설정

---

### U-07 (상) — /etc/passwd 파일 소유자 및 권한 설정

---

### U-08 (상) — /etc/shadow 파일 소유자 및 권한 설정

**양호**: 쉐도우 패스워드를 사용하거나, 패스워드를 암호화하여 저장하는 경우

**취약**: 쉐도우 패스워드를 사용하지 않고, 패스워드를 암호화하여 저장하지 않 는 경우

---

### U-09 (상) — /etc/hosts 파일 소유자 및 권한 설정

**양호**: /etc/hosts 파일의 소유자가 root이고, 권한이 600인 이하경우

**취약**: /etc/hosts 파일의 소유자가 root가 아니거나, 권한이 600 이상인 경우

---

### U-10 (상) — /etc/(x)inetd.conf 파일 소유자 및 권한 설정

**양호**: /etc/inetd.conf 파일의 소유자가 root이고, 권한이 600인 경우

**취약**: /etc/inetd.conf 파일의 소유자가 root가 아니거나, 권한이 600이 아닌 경우

**Linux 점검 및 조치**:
```
- xinetd
“/etc/inetd.conf” 파일의 소유자 및 권한 변경 (소유자 root, 권한 600)
     #chown root /etc/xinetd.conf
     #chmod 600 /etc/xinetd.conf
※ "/etc/xinetd.d/" 하위 디렉터리에 취약한 파일도 위와 동일한 방법으로 조치
```

---

### U-11 (상) — /etc/syslog.conf 파일 소유자 및 권한 설정

**양호**: /etc/syslog.conf 파일의 소유자가 root(또는 bin, sys)이고, 권한이 640 이 하인 경우

**취약**: /etc/syslog.conf 파일의 소유자가 root(또는 bin, sys)가 아니거나, 권한이 640 이하가 아닌 경우

**Linux 점검 및 조치**:
```
(CentOS 6 이상일 경우)
     #chown root /etc/rsyslog.conf
     #chmod 640 /etc/rsyslog.conf
※ HP-UX 11이상 버전에서는 syslog.conf 소유가 bin 으로 나타남
```

---

### U-12 (상) — /etc/services 파일 소유자 및 권한 설정

**양호**: etc/services 파일의 소유자가 root(또는 bin, sys)이고, 권한이 644 이하 인 경우

**취약**: etc/services 파일의 소유자가 root(또는 bin, sys)가 아니거나, 권한이 644 이하가 아닌 경우

---

### U-13 (상) — SUID, SGID, Sticky bit 설정 파일 점검

**양호**: 주요 실행파일의 권한에 SUID와 SGID에 대한 설정이 부여되어 있지 않은 경우

**취약**: 주요 실행파일의 권한에 SUID와 SGID에 대한 설정이 부여되어 있는 경우

---

### U-14 (상) — 사용자·시스템 시작파일 및 환경파일 소유자 및 권한 설정

**양호**: 홈 디렉터리 환경변수 파일 소유자가 root 또는, 해당 계정으로 지정되 어 있고, 홈 디렉터리 환경변수 파일에 root와 소유자만 쓰기 권한이 부여 된 경우

**취약**: 홈 디렉터리 환경변수 파일 소유자가 root 또는, 해당 계정으로 지정되 지 않고, 홈 디렉터리 환경변수 파일에 root와 소유자 외에 쓰기 권한이 부여된 경우

---

### U-15 (상) — world writable 파일 점검

**양호**: 시스템 중요 파일에 world writable 파일이 존재하지 않거나, 존재 시 설 정 이유를 확인하고 있는 경우

**취약**: 시스템 중요 파일에 world writable 파일이 존재하나 해당 설정 이유를 확인하고 있지 않는 경우

---

### U-16 (상) — /dev에 존재하지 않는 device 파일 점검

**양호**: dev에 대한 파일 점검 후 존재하지 않은 device 파일을 제거한 경우

**취약**: dev에 대한 파일 미점검 또는, 존재하지 않은 device 파일을 방치한 경우

---

### U-17 (상) — $HOME/.rhosts, hosts.equiv 사용 금지

**양호**: login, shell, exec 서비스를 사용하지 않거나, 사용 시 아래와 같은 설정 이 적용된 경우 1. /etc/hosts.equiv 및 $HOME/.rhosts 파일 소유자가 root 또는, 해당 계 정인 경우 2. /etc/hosts.equiv 및 $HOME/.rhosts 파일 권한이 600 이하인 경우 3. /etc/hosts.equiv 및 $HOME/.rhosts 파일 설정에 ‘+’ 설정이 없는 경우

**취약**: login, shell, exec 서비스를 사용하고, 위와 같은 설정이 적용되지 않은 경 우

---

### U-18 (상) — 접속 IP 및 포트 제한

**양호**: 접속을 허용할 특정 호스트에 대한 IP 주소 및 포트 제한을 설정한 경우

**취약**: 접속을 허용할 특정 호스트에 대한 IP 주소 및 포트 제한을 설정하지 않 은 경우

---

### U-55 (하) — hosts.lpd 파일 소유자 및 권한 설정

**양호**: hosts.lpd 파일이 삭제되어 있거나 불가피하게 hosts.lpd 파일을 사용할 시 파일의 소유자가 root이고 권한이 600인 경우

**취약**: hosts.lpd 파일이 삭제되어 있지 않거나 파일의 소유자가 root가 아니고 권한이 600이 아닌 경우

---

### U-56 (중) — UMASK 설정 관리

**양호**: UMASK 값이 022 이상으로 설정된 경우

**취약**: UMASK 값이 022 이상으로 설정되지 않은 경우

**Linux 점검 및 조치**:
```
Step 1) vi 편집기를 이용하여 “/etc/profile” 파일 열기
Step 2) 아래와 같이 수정 또는, 신규 삽입
     umask 022
     export umask
```

---

### U-57 (중) — 홈디렉토리 소유자 및 권한 설정

**양호**: 홈 디렉터리 소유자가 해당 계정이고, 타 사용자 쓰기 권한이 제거된 경우

**취약**: 홈 디렉터리 소유자가 해당 계정이 아니고, 타 사용자 쓰기 권한이 부여된 경우

---

### U-58 (중) — 홈디렉토리로 지정한 디렉토리의 존재 관리

**양호**: 홈 디렉터리가 존재하지 않는 계정이 발견되지 않는 경우

**취약**: 홈 디렉터리가 존재하지 않는 계정이 발견된 경우

---

### U-59 (하) — 숨겨진 파일 및 디렉토리 검색 및 제거

**양호**: 불필요하거나 의심스러운 숨겨진 파일 및 디렉터리를 삭제한 경우

**취약**: 불필요하거나 의심스러운 숨겨진 파일 및 디렉터리를 방치한 경우

---

## 3. 서비스 관리

### U-19 (상) — finger 서비스 비활성화

**양호**: Finger 서비스가 비활성화 되어 있는 경우

**취약**: Finger 서비스가 활성화 되어 있는 경우

**Linux 점검 및 조치**:
```
, AIX, HP-UX, SOLARIS 5.9 이하 버전
Step 1) “/etc/inetd.conf” 파일에서 finger 서비cd /스 라인 #처리(주석처리)
     (수정 전) finger stream tcp nowait bin /usr/lbin/fingered fingerd
     (수정 후) #finger stream tcp nowait bin /usr/lbin/fingered fingerd
Step 2) inetd 서비스 재시작


socket_type
= stream
wait
= no
user
= nobody
server
= /usr/sbin/in.fingerd
disable
= yes
service finger
{
}
     #ps -ef | grep inetd
      root 141 1 0 15:03:22 ? 0:01 /usr/sbin/inetd -s
     #kill -HUP [PID]
```

---

### U-20 (상) — Anonymous FTP 비활성화

**양호**: Anonymous FTP (익명 ftp) 접속을 차단한 경우

**취약**: Anonymous FTP (익명 ftp) 접속을 차단하지 않은 경우

---

### U-21 (상) — r 계열 서비스 비활성화

**양호**: 불필요한 r 계열 서비스가 비활성화 되어 있는 경우

**취약**: 불필요한 r 계열 서비스가 활성화 되어 있는 경우

**Linux 점검 및 조치**:
```
(xinetd일 경우)
Step 1) vi 편집기를 이용하여 “/etc/xinetd.d/” 디렉터리 내 rlogin, rsh, rexec 파일 열기
Step 2) 아래와 같이 설정 (Disable = yes 설정)
Step 3) xinetd 서비스 재시작
     #service xinetd restart
■r-command 사용시 보안설정(U-17 점검항목 참고)
Step 1) r command 사용을 허용하는 호스트 및 계정 설정
   - .rhosts, hosts.equiv 파일에 접근을 허용하는 hostname(IP) 명시
     ※ IP 등록시 공인 IP 설정은 금지
   - .rhosts, hosts.equiv 파일의 퍼미션을 600 이하로 설정
   - 필요시 TCP_Wrapper를 이용하여 접근을 허용하는 IP를 등록하여 추가 보안 설정
```

---

### U-22 (상) — cron 파일 소유자 및 권한 설정

**양호**: crontab 명령어 일반사용자 금지 및 cron 관련 파일 640 이하인 경우

**취약**: crontab 명령어 일반사용자 사용가능하거나, crond 관련 파일 640 이상인 경우

**Linux 점검 및 조치**:
```
취약점 개요
점검내용
 Cron 관련 파일의 권한 적절성 점검
점검목적
 관리자외 cron 서비스를 사용할 수 없도록 설정하고 있는지 점검하는 것을 
목적으로 함
보안위협
 root 외 일반사용자에게도 crontab 명령어를 사용할 수 있도록 할 경우, 고의 
또는 실수로 불법적인 예약 파일 실행으로 시스템 피해를 일으킬 수 있음
참고
※ Cron 시스템: 특정 작업을 정해진 시간에 주기적이고 반복적으로 실행하기 위한 데몬 및 설정
※ cron.allow: 사용자 ID를 등록하면 등록된 사용자는 crontab 명령어 사용이 가능함
※ cron.deny: 사용자 ID를 등록하면 등록된 사용자는 crontab 명령어 사용이 불가능함
점검대상 및 판단기준
대상
 SOLARIS, Linux, AIX, HP-UX 등
판단기준
양호 : crontab 명령어 일반사용자 금지 및 cron 관련 파일 640 이하인 경우 
취약 : crontab 명령어 일반사용자 사용가능하거나, crond 관련 파일 640 
이상인 경우 
조치방법
crontab 명령어 750 이하, cron 관련 파일 소유자 및 권한 변경(소유자 root, 권한 
640 이하)
점검 및 조치 사례
OS별 점검 방법
SOLARIS, 
LINUX, AIX, 
HP-UX
Cron 관련 파일 권한 확인
#ls -al /usr/bin/crontab
rw-r----- root <cron 접근제어 파일>
OS별 점검 파일 위치
SOLARIS
/etc/cron.d/
crontab
cron.hourly
cron.daily
cron.weekly
cron.monthly
cron.allow
cron.deny
<- 예약작업을 등록하는 파일
<- 시간단위 실행 스크립트 등록
<- 일단위 실행 스크립트 등록
<- 주단위 실행 스크립트 등록
<- 월 단위 실행 스크립트 등록
<- crontab 명령어 허용 사용자
<- crontab 명령어 차단 사용자
LINUX
/etc/
AIX, HP-UX
/var/adm/cron/
공통
/var/spool/cron/ 또는 
/var/spool/cron/crontabs/ 
 사용자별 설정된 cron 작업 목록
"cron" 접근제어 설정이 적절하지 않은 경우 아래의 보안설정방법에 따라 설정을 
변경함
■공통설정


Step 1)　crontab 명령어 일반사용자 권한 삭제 (crontab 명령어 위치는 OS별 다를수 있음)
      ※ crontab 명령어는 SUID가 설정되어 있으므로 SUID 설정 제거
     # ls -l /usr/bin/crontab
     # chmod 750 /usr/bin/crontab
Step 2) cron 관련 설정파일 소유자 및 권한 설정
     # chown root <cron 관련 파일>
     # chmod 640 <cron 관련 파일>
     
  관련 설정파일
설명
<cron 디렉터리>/crontab        
<- 예약작업을 등록하는 파일
/etc/cron.hourly, /etc/cron.daily, 
etc/cron.weekly, /etc/cron.monthly
<- 시간,일, 주, 월 단위 실행스크립트 등록
/var/spool/cron/ 또는 
/var/spool/cron/crontabs/ 
<- 사용자별 설정된 cron 작업 목록
cron.allow, cron.deny
<- crontab 명령어 허용(차단) 사용자 등록
    
     
운영체제
관련 설정파일 위치
SOLARIS
/etc/cron.d/
LINUX
/etc/
AIX, HP-UX
/var/adm/cron/
 
■crontab 명령어를 일반사용자에게 허용하는 경우
Step 1) “/etc/cron.d/cron.allow” 및 “/etc/cron.d/cron.deny” 파일의 소유자 및 권한 변경
     #chown root /etc/cron.d/cron.allow
     #chmod 640 /etc/cron.d/cron.allow
     #chown root /etc/cron.d/cron.deny
     #chmod 640 /etc/cron.d/cron.deny
Step 2) “/etc/cron.d/cron.allow” 및 “/etc/cron.d/cron.deny” 파일에 사용자 등록
     # cat /etc/cron.allow  (crontab 명령어 사용을 허용하는 사용자 등록)
     # cat /etc/cron.deny  (crontabl 명령어 사용을 차단하는 사용자 등록)
조치 시 
영향
일반적인 경우 영향 없음

```

---

### U-23 (상) — DoS 공격에 취약한 서비스 비활성화

**양호**: 사용하지 않는 DoS 공격에 취약한 서비스가 비활성화 된 경우

**취약**: 사용하지 않는 DoS 공격에 취약한 서비스가 활성화 된 경우

**Linux 점검 및 조치**:
```
(xinetd일 경우)
Step 1) vi 편집기를 이용하여 “/etc/xinetd.d/” 디렉터리 내 echo, discard, daytime, chargen 파
일 열기
Step 2) 아래와 같이 설정 (Disable = yes 설정)
Step 3) xinetd 서비스 재시작
     #service xinetd restart
```

---

### U-24 (상) — NFS 서비스 비활성화

---

### U-25 (상) — NFS 접근 통제

**양호**: 불필요한 NFS 서비스 관련 데몬이 비활성화 되어 있는 경우

**취약**: 불필요한 NFS 서비스 관련 데몬이 활성화 되어 있는 경우

**Linux 점검 및 조치**:
```
, AIX, SOLARIS 5.9 이하 버전
Step 1) NFS 서비스 데몬 중지


     #kill -9 [PID]
Step 2) 시동 스크립트 삭제 또는, 스크립트 이름 변경
     1.. 위치 확인
     #ls -al /etc/rc.d/rc*.d/* | grep nfs
     2. 이름 변경
     #mv /etc/rc.d/rc2.d/S60nfs /etc/rc.d/rc2.d/_S60nfs
```

---

### U-26 (상) — automountd 제거

**양호**: automountd 서비스가 비활성화 되어 있는 경우

**취약**: automountd 서비스가 활성화 되어 있는 경우

**Linux 점검 및 조치**:
```
, AIX, SOLARIS 5.9 이하 버전
Step 1) automountd 서비스 데몬 중지
     #kill -9 [PID]
Step 2) 시동 스크립트 삭제 또는, 스크립트 이름 변경
     1.. 위치 확인
     #ls -al /etc/rc.d/rc*.d/* | grep automount(or autofs)
     2. 이름 변경


svc:/system/filesystem/autofs:default
     #mv /etc/rc.d/rc2.d/S28automountd /etc/rc.d/rc2.d/_S28automountd
```

---

### U-27 (상) — RPC 서비스 확인

**양호**: 불필요한 RPC 서비스가 비활성화 되어 있는 경우

**취약**: 불필요한 RPC 서비스가 활성화 되어 있는 경우

**Linux 점검 및 조치**:
```
, AIX, HP-UX, SOLARIS 5.9 이하 버전
Step 1) “/etc/inetd.conf” 파일에서 해당 라인 #처리(주석처리)
     (수정 전) rpc.cmsd/2-4 dgram rpc/udp wait root /usr/dt/bin/rpc.cmsd rpc.cmsd


service finger
{
          disable               = yes
          socket_type          = stream
          wait                  = no
- 이하 생략 -
}
• svc:/network/rpc/cde-ttdbserver:tcp
• svc:/network/rpc/rex:default
• svc:/network/rpc/rstat:default
• svc:/network/rpc/rusers:default
• svc:/network/rpc/spray:default
• svc:/network/rpc/wall:default
• svc:/network/fs/rquota:default
- 이하 생략 -
     (수정 후) #rpc.cmsd/2-4 dgram rpc/udp wait root /usr/dt/bin/rpc.cmsd rpc.cmsd
Step 2) inetd 서비스 재시작
     #ps -ef | grep inetd
      root 141 1 0 15:03:22 ? 0:01 /usr/sbin/inetd -s
     #kill -HUP 141
(xinetd일 경우)
Step 1) vi 편집기를 이용하여 “/etc/xinetd.d/” 디렉터리 내의 불필요한 RPC 서비스 파일 열기
Step 2) 아래와 같이 설정 (Disable = yes 설정)
Step 3) xinetd 서비스 재시작
     #service xinetd restart
```

---

### U-28 (상) — NIS, NIS+ 점검

**양호**: NIS 서비스가 비활성화 되어 있거나, 필요 시 NIS+를 사용하는 경우

**취약**: NIS 서비스가 활성화 되어 있는 경우

**Linux 점검 및 조치**:
```
, AIX, SOLARIS 5.9 이하 버전
Step 1) NFS 서비스 데몬 중지
     #kill -9 [PID]
Step 2) 시동 스크립트 삭제 또는, 스크립트 이름 변경
     1.. 위치 확인
     #ls -al /etc/rc.d/rc*.d/* | egrep "ypserv|ypbind|ypxfrd|rpc.yppasswdd
      | rpc.ypupdated”
     2. 이름 변경 
     #mv /etc/rc.d/rc2.d/S73ypbind /etc/rc.d/rc2.d/_S73ypbind
```

---

### U-29 (상) — tftp, talk 서비스 비활성화

**양호**: tftp, talk, ntalk 서비스가 비활성화 되어 있는 경우

**취약**: tftp, talk, ntalk 서비스가 활성화 되어 있는 경우

**Linux 점검 및 조치**:
```
, AIX, HP-UX, SOLARIS 5.9 이하 버전
Step 1) vi 편집기를 이용하여 "/etc/inetd.conf" 파일 열기
     #vi /etc/inetd.conf 
Step 2) tftp, talk, ntalk 서비스 주석 처리
     
Step 3) inetd 데몬 재시작
   AIX) #refresh -s inetd
   HP-UX) #inetd -c
   LINUIX, SOLARIS) #kill -HUP [inetd pid]
(xinetd일 경우)
Step 1) vi 편집기를 이용하여 “/etc/xinetd.d/” 디렉터리 내 tftp, talk, ntalk 파일 열기
Step 2) 아래와 같이 설정 (Disable = yes 설정)
Step 3) xinetd 서비스 재시작
     #service xinetd restart


svc:/network/tftp:default
svc:/network/talk:default
svc:/network/ntalk:default
```

---

### U-30 (상) — Sendmail 버전 점검

**양호**: Sendmail 버전이 최신버전인 경우

**취약**: Sendmail 버전이 최신버전이 아닌 경우

---

### U-31 (상) — 스팸 메일 릴레이 제한

**양호**: SMTP 서비스를 사용하지 않거나 릴레이 제한이 설정되어 있는 경우

**취약**: SMTP 서비스를 사용하며 릴레이 제한이 설정되어 있지 않은 경우

---

### U-32 (상) — 일반사용자의 Sendmail 실행 방지

**양호**: SMTP 서비스 미사용 또는, 일반 사용자의 Sendmail 실행 방지가 설정된 경우

**취약**: SMTP 서비스 사용 및 일반 사용자의 Sendmail 실행 방지가 설정되어 있지 않은 경우

---

### U-33 (상) — DNS 보안 버전 패치

**양호**: DNS 서비스를 사용하지 않거나 주기적으로 패치를 관리하고 있는 경우

**취약**: DNS 서비스를 사용하며 주기적으로 패치를 관리하고 있지 않는 경우

---

### U-34 (상) — DNS Zone Transfer 설정

**양호**: DNS 서비스 미사용 또는, Zone Transfer를 허가된 사용자에게만 허용한 경우

**취약**: DNS 서비스를 사용하며 Zone Transfer를 모든 사용자에게 허용한 경우

**Linux 점검 및 조치**:
```
, AIX, HP-UX, SOLARIS 5.9 이하 버전
     DNS 서비스 데몬 중지
     #kill -9 [PID]
```

---

### U-35 (상) — 웹서비스 디렉토리 리스팅 제거

**양호**: 디렉터리 검색 기능을 사용하지 않는 경우

**취약**: 디렉터리 검색 기능을 사용하는 경우

---

### U-36 (상) — 웹서비스 웹 프로세스 권한 제한

**양호**: Apache 데몬이 root 권한으로 구동되지 않는 경우

**취약**: Apache 데몬이 root 권한으로 구동되는 경우

---

### U-37 (상) — 웹서비스 상위 디렉토리 접근 금지

**양호**: 상위 디렉터리에 이동제한을 설정한 경우

**취약**: 상위 디렉터리에 이동제한을 설정하지 않은 경우

---

### U-38 (상) — 웹서비스 불필요한 파일 제거

**양호**: 기본으로 생성되는 불필요한 파일 및 디렉터리가 제거되어 있는 경우

**취약**: 기본으로 생성되는 불필요한 파일 및 디렉터리가 제거되지 않은 경우

---

### U-39 (상) — 웹서비스 링크 사용 금지

**양호**: 심볼릭 링크, aliases 사용을 제한한 경우

**취약**: 심볼릭 링크, aliases 사용을 제한하지 않은 경우

---

### U-40 (상) — 웹서비스 파일 업로드 및 다운로드 제한

**양호**: 파일 업로드 및 다운로드를 제한한 경우

**취약**: 파일 업로드 및 다운로드를 제한하지 않은 경우

---

### U-41 (상) — 웹서비스 영역의 분리

**양호**: DocumentRoot를 별도의 디렉터리로 지정한 경우

**취약**: DocumentRoot를 기본 디렉터리로 지정한 경우

---

### U-60 (중) — ssh 원격접속 허용

**양호**: 원격 접속 시 SSH 프로토콜을 사용하는 경우 ※ ssh, telnet이 동시에 설치되어 있는 경우 취약한 것으로 평가됨

**취약**: 원격 접속 시 Telnet, FTP 등 안전하지 않은 프로토콜을 사용하는 경우

---

### U-61 (하) — ftp 서비스 확인

**양호**: FTP 서비스가 비활성화 되어 있는 경우

**취약**: FTP 서비스가 활성화 되어 있는 경우

---

### U-62 (중) — ftp 계정 shell 제한

**양호**: ftp 계정에 /bin/false 쉘이 부여되어 있는 경우

**취약**: ftp 계정에 /bin/false 쉘이 부여되어 있지 않은 경우

---

### U-63 (하) — Ftpusers 파일 소유자 및 권한 설정

---

### U-64 (하) — Ftpusers 파일 설정

---

### U-65 (중) — at 파일 소유자 및 권한 설정

**양호**: ftp 계정에 /bin/false 쉘이 부여되어 있는 경우

**취약**: ftp 계정에 /bin/false 쉘이 부여되어 있지 않은 경우

---

### U-66 (중) — SNMP 서비스 구동 점검

**양호**: SNMP 서비스를 사용하지 않는 경우

**취약**: SNMP 서비스를 사용하는 경우

**Linux 점검 및 조치**:
```
, AIX, HP-UX 설정
Step 1) ps –ef | grep snmp로 검색
      root  2028     1  0  Nov 24  ?         0:00 /usr/sbin/snmpdm
Step 2) snmp 사용하지 않을 시 서비스 중지 
<LINUX>
     #service snmpd stop
<AIX>
Step 1) #kill -9 [PID]
Step 2) vi /etc/rc.tcpip 실행하여 다음 라인 #처리(주석처리)
      (수정 전) start /usr/sbin/snmpd "$src_running" 
      (수정 후) #start /usr/sbin/snmpd "$src_running"
<HP-UX>
Step 1) #kill -9 [PID] 또는 /sbin/SnmpAgtStart.d/S560SnmpMaster stop
Step 2) mv /sbin/SnmpAgtStart.d/S560SnmpMaster/sbin/SnmpAgtStart.d/_S560Sn
mpMaster
```

---

### U-67 (중) — SNMP 커뮤니티스트링 복잡성 설정

---

### U-68 (중) — 로그온 시 경고 메시지 제공

**양호**: SNMP 서비스를 사용하지 않는 경우

**취약**: SNMP 서비스를 사용하는 경우

**Linux 점검 및 조치**:
```
, AIX, HP-UX 설정
Step 1) ps –ef | grep snmp로 검색
      root  2028     1  0  Nov 24  ?         0:00 /usr/sbin/snmpdm
Step 2) snmp 사용하지 않을 시 서비스 중지 
<LINUX>
     #service snmpd stop
<AIX>
Step 1) #kill -9 [PID]
Step 2) vi /etc/rc.tcpip 실행하여 다음 라인 #처리(주석처리)
      (수정 전) start /usr/sbin/snmpd "$src_running" 
      (수정 후) #start /usr/sbin/snmpd "$src_running"
<HP-UX>
Step 1) #kill -9 [PID] 또는 /sbin/SnmpAgtStart.d/S560SnmpMaster stop
Step 2) mv /sbin/SnmpAgtStart.d/S560SnmpMaster/sbin/SnmpAgtStart.d/_S560Sn
mpMaster
```

---

### U-69 (중) — NFS 설정파일 접근 제한

**양호**: NFS 접근제어 설정파일의 소유자가 root 이고, 권한이 644 이하인 경우

**취약**: NFS 접근제어 설정파일의 소유자가 root 가 아니거나, 권한이 644 이하 가 아닌 경우

**Linux 점검 및 조치**:
```
, AIX, HP-UX
“/etc/exports” 파일의 소유자 및 권한 변경 (소유자 root, 권한 644)
     #chown root /etc/exports
     #chmod 644 /etc/exports
```

---

### U-70 (중) — expn, vrfy 명령어 제한

**양호**: SMTP 서비스 미사용 또는, noexpn, novrfy 옵션이 설정되어 있는 경우

**취약**: SMTP 서비스를 사용하고, noexpn, novrfy 옵션이 설정되어 있지 않는 경우

---

### U-71 (중) — Apache 웹 서비스 정보 숨김

**양호**: ServerTokens Prod, ServerSignature Off로 설정되어있는 경우

**취약**: ServerTokens Prod, ServerSignature Off로 설정되어있지 않은 경우

---

## 4. 패치 관리

### U-42 (상) — 최신 보안패치 및 벤더 권고사항 적용

**양호**: 패치 적용 정책을 수립하여 주기적으로 패치관리를 하고 있으며, 패치 관련 내용을 확인하고 적용했을 경우

**취약**: 패치 적용 정책을 수립하지 않고 주기적으로 패치관리를 하지 않거나 패 치 관련 내용을 확인하지 않고 적용하지 않았을 경우

**Linux 점검 및 조치**:
```
LINUX는 서버에 설치된 패치 리스트의 관리가 불가능하므로 rpm 패키지 별 버그가 Fix된 최
신 버전 설치가 필요함
LINUX는 오픈되고, 커스터마이징 된 OS이므로 LINUX를 구입한 벤더에 따라 rpm 패키지가 다
를 수 있으며, 아래의 사이트는 RedHat LINUX에 대한 버그 Fix 관련 사이트임
<Red Hat 일 경우>
Step 1) 다음의 사이트에서 해당 버전을 찾음
        http://www.redhat.com/security/updates/
        http://www.redhat.com/security/updates/eol/ (Red Hat LINUX 9 이하 버전)
Step 2) 발표된 Update 중 현재 사용 중인 보안 관련 Update 찾아 해당 Update Download
Step 3) Update 설치
     #rpm –Uvh <pakage-name>
```

---

## 5. 로그 관리

### U-43 (상) — 로그의 정기적 검토 및 보고

**양호**: 접속기록 등의 보안 로그, 응용 프로그램 및 시스템 로그 기록에 대해 정기 적으로 검토, 분석, 리포트 작성 및 보고 등의 조치가 이루어지는 경우

**취약**: 위 로그 기록에 대해 정기적으로 검토, 분석, 리포트 작성 및 보고 등의 조 치가 이루어 지지 않는 경우

---

### U-72 (하) — 정책에 따른 시스템 로깅 설정

---
