# openport-monitor 운영 설계

외부 노출 포트를 정기적으로 스캔하고, "알려진 상태"와 비교해 달라진 포트만 알린다.
openport-audit(스캔)과 openport-diff(비교) 위에 얹는 운영 층이다. 파일 형식과 판정의 정확한 규칙은 [SPEC 12절](SPEC.md#12-정기-감시-openport-monitor)이 기준이다.

### 결정 사항

| 항목 | 결정 |
|---|---|
| allowlist 관리 | 보안 담당이 `allowlist.csv`를 직접 편집 (요청·승인 흐름은 두지 않음) |
| 알림 채널 | 메일(SMTP)만. 웹훅은 뒤로 미룸 |
| 점검 범위 | wellknown(1-1023 ∪ 알려진 포트)과 full(1-65535) 두 모드 |
| STALE 기준일 | 기본 7일, `stale_days`로 변경 |
| 보존 기간 | runs/ 90일, reports/ 1년 (설정 가능) |

## 1. 목표와 범위

| 구분 | 내용 |
|---|---|
| 목표 | 새로 노출된 포트를 다음 날 아침 안에 알고, 닫힌·확인 불가 포트는 주간으로 정리한다 |
| 하는 것 | 정기 스캔 실행, 상태 갱신, 변화 판정, 리포트 생성, 알림 전달 |
| 하지 않는 것 | 서비스·취약점 판별, 차단 회피, 방화벽 정책 변경 |
| 전제 | 스캐너 IP가 대상 앞단 보안 장비의 예외로 등록돼 있다 (없으면 대부분이 UNVERIFIED가 됨) |

## 2. 전체 흐름

```
작업 스케줄러 / cron
  ├─ 매일 새벽   : openport-monitor --mode wellknown
  └─ 매주 일요일 : openport-monitor --mode full

openport-monitor (한 번 실행)
  1. 설정·allowlist·상태 파일 검사 (틀리면 스캔하지 않고 종료 코드 2)
  2. 잠금 확인 (이전 실행이 아직 돌면 이번 실행은 건너뜀, 종료 코드 4)
  3. 스캔        → runs/<날짜>_<mode>/          (openport-audit 호출)
  4. 실행 검증   → 스캔이 끝까지 돌지 못했으면 상태를 갱신하지 않고 점검 실패 알림 (종료 코드 3)
  5. 상태 비교   → state/known_ports.csv 와 이번 결과로 이벤트 생성
  6. 상태 갱신   → state/known_ports.csv, known_hosts.csv 덮어쓰기 (임시 파일 → 이름 바꾸기)
  7. 리포트      → reports/<날짜>_<mode>.md, .csv (full이면 주간 요약도)
  8. 알림        → 알림 정책(6절)에 맞게 메일 전송, 보존 기간 지난 파일 정리
```

"스캔이 끝까지 돌지 못함"은 openport-audit이 0이 아닌 종료 코드로 끝났거나, 결과 파일이 없거나, 모든 호스트가 `SCAN_FAILED`인 경우다. 일부 호스트만 `SCAN_FAILED`면 그 호스트의 포트는 UNVERIFIED로 처리하고 실행은 정상으로 본다.

## 3. 스캔 모드

| 모드 | 주기 | 포트 범위 | 목적 |
|---|---|---|---|
| wellknown | 매일 | 1-1023 ∪ 알려진 포트 | 새 노출·닫힘을 빨리 잡는다. 몇십 분 안에 끝나야 한다 |
| full | 주 1회 | 1-65535 | 비표준 포트의 새 노출까지 잡는다. 기준 상태를 바로잡는다 |

- 스캔한 포트만 판정에 쓴다. wellknown에서 안 본 포트는 상태를 건드리지 않는다.
- 알려진 포트(OPEN과 UNVERIFIED 모두)를 꼭 합친다. 1-1023만 보면 8443처럼 이미 열려 있던 비표준 포트가 닫혀도 주간 full 전까지 모른다.
- openport-audit `-Ports`는 모든 호스트에 같은 범위를 쓰므로 "1-1023 ∪ 전체 호스트의 알려진 포트 합집합"을 모든 호스트에 쓴다. 합집합이 커져 시간이 문제가 되면 호스트별 포트 목록 입력을 추가한다.

## 4. 디렉터리 구조

```
<monitor_root>/
  monitor.conf          설정. 비밀값은 넣지 않음
  targets.txt           점검 대상 IP
  allowlist.csv         승인된 노출 (IP,Port,Owner,Reason,Expires)
  monitor.lock          실행 중 잠금 (PID)
  monitor.log
  state/
    known_ports.csv     알려진 상태 (5절)
    known_hosts.csv     호스트별 마지막 상태
    last_summary.txt    마지막 주간 요약 날짜
  runs/
    20270104_wellknown/  openport-audit 결과 폴더 그대로
    20270110_full/
  reports/
    20270104_wellknown.md, .csv
    20270110_full.md, .csv
    20270110_weekly.md, .csv
  outbox/               아직 보내지 못한 메일
```

설정 예 (`monitor.conf`):

```
targets = targets.txt
rate = 300
concurrency = 5
scanner_exception = yes
mail = smtp
mail_from = openport@example.com
mail_to = security@example.com
smtp_host = smtp.example.com
smtp_port = 587
smtp_tls = starttls
smtp_user = openport@example.com
smtp_password_env = OPENPORT_SMTP_PASSWORD
```

비밀번호는 `smtp_password_env`가 가리키는 환경 변수로만 받는다. 설정 파일·로그·명령줄에 남기지 않는다.

`allowlist.csv` 예:

```
IP,Port,Owner,Reason,Expires
192.0.2.10,443,web-team,public web site,
192.0.2.10,22,infra-team,bastion ssh,2027-06-30
```

`Expires`가 비어 있으면 무기한, 날짜가 있으면 그날까지 유효하다. Owner와 Reason에는 쉼표를 쓰지 않는다.

## 5. 알려진 상태 모델

`state/known_ports.csv`

| 열 | 뜻 |
|---|---|
| IP, Port | 키 |
| FirstSeen | 처음 open으로 확인된 날 |
| LastSeen | 마지막으로 open으로 확인된 날 |
| LastChecked | 마지막으로 확인을 시도한 날 |
| State | OPEN / UNVERIFIED |
| UnverifiedSince | UNVERIFIED가 된 날 (OPEN이면 빈 값) |
| Approved | allowlist에 있으면 Y |

### 상태 전이 (이번 실행에서 그 포트를 스캔 범위에 포함한 경우만)

| 이번 결과 | 이전 상태 없음 | 이전 OPEN | 이전 UNVERIFIED |
|---|---|---|---|
| open 확인 | 추가 → OPEN, 이벤트 NEW_OPEN | LastSeen 갱신 | → OPEN, 이벤트 REVERIFIED |
| 호스트 정상(OK·SYNPROXY)인데 포트 없음 | 변화 없음 | 삭제, 이벤트 CLOSED | 삭제, 이벤트 CLOSED |
| 호스트 BLOCK_SUSPECTED·SCAN_FAILED·HOST_DOWN·NO_OPEN, 또는 재확인 불일치 포트 | 변화 없음 | → UNVERIFIED, 이벤트 UNVERIFIED | 유지 |
| UNVERIFIED가 N일(기본 7) 지속 | - | - | 이벤트 STALE (full 실행 때, 즉 주 1회) |

- 스캔 범위에 넣지 않은 포트는 상태를 건드리지 않는다.
- NO_OPEN을 UNVERIFIED로 두는 이유: 차단으로 전체가 누락됐을 수 있다. openport-diff의 판정 근거([SPEC 11.2](SPEC.md#112-판정))와 같다.
- 재확인 불일치 포트(1차 open, 2차 연결 실패, `unconfirmed=`)도 openport-diff와 같이 닫힘으로 보지 않는다.
- 실행 전체가 실패하면 상태 파일을 쓰지 않는다. 불완전한 결과로 상태를 지우는 것을 막기 위해서다.

호스트 단위 이벤트: NEW_HOST, MISSING_HOST(대상 목록에서 빠짐, 그 호스트의 포트는 상태에서 지움), HOST_STATUS_CHANGED(예: OK → BLOCK_SUSPECTED).

## 6. 알림 정책

| 이벤트 | 승인 여부 | 언제 | 비고 |
|---|---|---|---|
| NEW_OPEN | 미승인 | 즉시 (`[openport] 새 노출 N건`, 리포트 상단) | 가장 중요한 알림 |
| NEW_OPEN | 승인 | 주간 요약 | |
| CLOSED, REVERIFIED | - | 주간 요약 | |
| UNVERIFIED, STALE | - | 주간 요약 | 차단·스캔 실패 의심 목록 |
| HOST_STATUS_CHANGED, NEW_HOST, MISSING_HOST | - | 주간 요약 | |
| 점검 실패 | - | 즉시 (`[openport] 점검 실패`) | 스캔 자체가 돌지 않은 날 |
| 미승인 NEW_OPEN 없음 | - | 매일 한 줄 (`[openport] 이상 없음`, "확인 N대, 확인 불가 M대") | 알림이 끊긴 것과 이상 없음을 구분 |

- 주간 요약(`[openport] 주간 요약 N건`)은 full 실행 때 지난 요약 이후의 모든 변화를 모아 보낸다.
- allowlist의 `Expires`가 지난 항목은 승인에서 빠지고, 그 포트가 아직 열려 있으면 다음 실행에서 미승인 NEW_OPEN(`approval_expired`)으로 다시 알린다. 목록에서 지운 경우도 같다(`approval_removed`).
- 리포트 맨 앞에는 항상 한계 문구와 스캐너 IP 예외 등록 여부(`scanner_exception`)를 넣는다.

## 7. 알림 채널

- 리포트 파일(md, csv)은 항상 만든다. 메일은 md를 본문으로, csv를 첨부로 보낸다.
- 메일 설정: 서버, 포트, TLS(`starttls`·`implicit`·`none`), 발신자, 수신자 목록, 계정, 비밀번호 환경 변수 이름.
- 윈도우판은 .NET `System.Net.Mail.SmtpClient`를 쓴다. 이 클라이언트는 STARTTLS만 지원해서 465 포트(암묵적 TLS)는 쓸 수 없다. 리눅스판은 `curl`(SMTP) 또는 시스템 `sendmail`을 쓴다. 외부 모듈 설치는 필요 없다.
- 메일은 먼저 `outbox/`에 파일로 만들고 보낸다. 전송 실패는 monitor.log에 남기고, 다음 실행에서 남은 메일부터 다시 보낸다.
- `mail = file`이면 실제로 보내지 않고 `mail_file_dir`로 옮긴다. 처음 설치할 때 이 모드로 내용을 확인한 뒤 smtp로 바꾸기를 권한다.

## 8. 종료 코드

| 코드 | 의미 |
|---|---|
| 0 | 정상 실행, 미승인 NEW_OPEN 없음 |
| 1 | 정상 실행, 미승인 NEW_OPEN 있음 |
| 2 | 설정·입력 오류 |
| 3 | 스캔 실패 (점검 실패 알림, 상태 미갱신) |
| 4 | 이전 실행이 아직 실행 중이라 건너뜀 |

## 9. 운영 전제와 주의

- 스캐너 IP 예외 등록 (1절 전제). 예외가 없으면 `scanner_exception = no`로 두고, 리포트를 방화벽 정책과 대조한다.
- 스캔 시간대는 업무 외 시간. 대상 서버 담당자에게 정기 점검 일정을 미리 알린다.
- 대상 목록(targets.txt)은 자산 목록에서 주기적으로 갱신한다. 빠진 IP는 MISSING_HOST로 한 번 알린다.
- 첫 실행에서는 열린 포트가 모두 NEW_OPEN이 된다. allowlist를 먼저 채우거나, 첫 full 결과를 검토해 allowlist에 옮긴다.
- full 스캔이 다음 wellknown 시작 시각까지 끝나지 않으면 wellknown은 건너뛴다 (잠금, 종료 코드 4). 프로세스가 비정상 종료해 잠금 파일이 남아도, 파일의 PID가 살아 있지 않으면 다음 실행이 지우고 진행한다.

## 10. 등록 예시

경로, 계정, 메일 주소는 예시다. SYN 스캔은 관리자(root) 권한이 필요하다.

윈도우 작업 스케줄러 (관리자 PowerShell):

```powershell
$ps = '-NoProfile -ExecutionPolicy Bypass -File C:\tools\openport-audit\windows\openport-monitor.ps1 -Root D:\openport-monitor'
$daily  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "$ps -Mode wellknown"
$weekly = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "$ps -Mode full"
Register-ScheduledTask -TaskName 'openport-monitor wellknown' -Action $daily `
  -Trigger (New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday,Tuesday,Wednesday,Thursday,Friday,Saturday -At 2am) -RunLevel Highest
Register-ScheduledTask -TaskName 'openport-monitor full' -Action $weekly `
  -Trigger (New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 1am) -RunLevel Highest
```

SMTP 비밀번호는 작업을 실행하는 계정의 사용자 환경 변수로만 설정한다 (`[Environment]::SetEnvironmentVariable('OPENPORT_SMTP_PASSWORD', '<비밀번호>', 'User')`를 그 계정으로 한 번 실행).

리눅스 cron (`/etc/cron.d/openport-monitor`):

```
# 월~토 02:00 wellknown, 일 01:00 full. env 파일: export OPENPORT_SMTP_PASSWORD=... (root 소유, 권한 600)
0 2 * * 1-6 root . /etc/openport-monitor/env && /opt/openport-audit/linux/openport-monitor.sh -r /var/lib/openport-monitor -m wellknown >/dev/null 2>&1
0 1 * * 0   root . /etc/openport-monitor/env && /opt/openport-audit/linux/openport-monitor.sh -r /var/lib/openport-monitor -m full >/dev/null 2>&1
```

종료 코드 1·3을 별도 감시 도구의 알림 조건으로 쓸 수도 있다. 메일이 이미 같은 내용을 보내므로 필수는 아니다.

## 11. 구현 단계

| 단계 | 내용 | 상태 |
|---|---|---|
| P1 | openport-diff: 두 결과 폴더 비교 | 완료 (spec v4) |
| P2 | openport-monitor: 실행·잠금·상태 갱신·파일 리포트 (full 모드) | 완료 (spec v5) |
| P3 | wellknown 모드 (1-1023 ∪ 알려진 포트) | 완료 |
| P4 | allowlist와 Expires 처리 | 완료 |
| P5 | 메일(SMTP) 알림 | 완료 |
| P6 | 작업 스케줄러·cron 등록 예시와 운영 문서 | 완료 (이 문서 10절) |

남은 일: 웹훅(Slack·Teams) 채널, 호스트별 포트 목록 입력, 구간별 예외 등록 여부 표시(지금은 설정 하나).
