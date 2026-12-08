# openport-audit

외부에 노출된 서버에서 **열려 있으면 안 되는 TCP 포트**를 찾는 점검 도구입니다.
[naabu](https://github.com/projectdiscovery/naabu)로 전체 포트를 SYN 스캔한 뒤, 열린 포트만 Connect 스캔으로 다시 확인해 CSV로 정리합니다.

- 윈도우판: `windows/openport-audit.ps1` (Windows PowerShell 5.1 이상)
- 리눅스판: `linux/openport-audit.sh` (bash 4.3 이상, coreutils `timeout`)
- 두 점검 결과를 비교하는 도구: `windows/openport-diff.ps1`, `linux/openport-diff.sh` (아래 "노출 변화 감시")
- 정기 감시: `windows/openport-monitor.ps1`, `linux/openport-monitor.sh` (아래 "정기 감시")
- 두 판은 [docs/SPEC.md](docs/SPEC.md) 규격(v5)을 따르며, 같은 스캔 결과에서 바이트 단위로 같은 출력을 만듭니다.

> **허가된 대상만 스캔하십시오.** 포트 스캔은 소유자나 관리 권한자의 사전 허가를 받은 시스템에만 실행해야 합니다. 허가 없는 스캔은 국가에 따라 법 위반이 될 수 있고(예: 정보통신망법, 미국 CFAA), 클라우드·호스팅 사업자의 이용 약관을 어길 수 있습니다. 클라우드에서 스캔을 보낼 때는 사업자의 침투 테스트·스캔 정책도 확인하십시오. 이 도구 사용으로 생기는 책임은 사용자에게 있습니다.

## 동작

1. 입력 파일에서 IPv4를 읽습니다. `#` 주석, 빈 줄, 중복, 형식이 틀린 줄은 건너뜁니다.
2. **호스트 탐지**: 자주 쓰는 TCP 포트 20개에 연결을 시도합니다. 응답(연결 또는 거부)이 있으면 전체 포트를 봅니다. 하나도 없으면 바로 끝내지 않고 naabu 내장 상위 1000포트(nmap 기준)를 한 번 더 스캔해, 여기서 open이 나오면 전체 포트 점검으로 넘어가고 없을 때만 `HOST_DOWN`으로 확정합니다.
3. **1차**: 호스트마다 TCP 1~65535를 SYN 스캔합니다. DNS 조회 없음, 호스트당 초당 300패킷, 재시도 3회.
4. **2차**: 1차에서 열린 포트만 Connect 스캔으로 다시 확인합니다. 연결이 성립한 포트만 결과에 넣습니다. 포트 목록은 범위로 묶어 파일로 넘기므로 포트가 수만 개여도 명령줄 길이 제한에 걸리지 않습니다.
   2차에서 하나도 연결되지 않으면(차단 의심) 바로 확정하지 않고, 5분 뒤 속도를 초당 50패킷 이하로 낮춰 같은 포트를 한 번 더 확인합니다. 기다리는 동안 다른 호스트 점검은 계속합니다.
5. 진행 중에는 60초마다 호스트별 진행 상황을 출력하고, naabu의 패킷 카운터가 10분 동안 그대로면 멈춘 것으로 보고 그 호스트만 끝냅니다.
6. 호스트마다 판정해 `open_ports.csv`, `host_status.csv`, `recheck_targets.txt`를 만듭니다.

| Status | 의미 | `open_ports.csv` |
|---|---|---|
| `OK` | 재확인된 열린 포트가 있음 | 포트마다 한 행 |
| `NO_OPEN` | 열린 포트 없음 | `IP,N/A` |
| `HOST_DOWN` | 탐지 포트와 상위 1000포트 모두 응답 없음 (전체 스캔 생략) | `IP,HOST_DOWN` |
| `BLOCK_SUSPECTED` | 1차 open이 2차와 자동 재확인에서 전부 연결 실패. 스캐너 IP 차단 의심 | `IP,BLOCK_SUSPECTED` |
| `SYNPROXY_SUSPECTED` | 1차 open이 기준(기본 100개) 이상. SYN 프록시·방화벽 응답 의심 | 포트마다 한 행 |
| `SCAN_FAILED` | naabu 실행 실패·오류, 호스트 타임아웃, 멈춤 | `IP,SCAN_FAILED` |

`host_status.csv`의 Detail 열에는 다음이 들어갑니다.

- 재확인 불일치 포트(`unconfirmed=`)와 차단 의심 시 1차 open 목록(`phase1_open=`)
- 실패 원인(`phase1_timeout`, `phase1_stalled=600s`, `phase2_exit=1` 등)
- 탐지 무응답이었지만 상위 1000포트에서 open이 나와 진행한 경우 `discovery_fallback=top_ports`
- `HOST_DOWN`이면 `no_response_ports=20; top_ports_open=0`
- 차단 의심 자동 재확인 결과(`retry_confirmed`, `retry_failed`, `retry_timeout` 등)

 정확한 형식은 [SPEC 5.3](docs/SPEC.md#53-host_statuscsv)을 보십시오.

`recheck_targets.txt`에는 `BLOCK_SUSPECTED`와, 타임아웃·멈춤으로 `SCAN_FAILED`가 된 호스트 IP가 한 줄에 하나씩 들어갑니다. 이 파일을 그대로 입력으로 넣어 다시 점검할 수 있습니다 (아래 "재점검").

## 결과 해석 시 유의사항

- **open은 실제 연결까지 확인된 포트입니다.** 1차에서 open이고 2차 TCP 연결이 성립한 포트만 `open_ports.csv`에 들어갑니다.
- **`NO_OPEN`(`N/A`)이 "노출 없음"을 보장하지는 않습니다.** 대상 앞단 장비가 포트 스캔을 탐지해 스캐너 IP를 몇 분간 막으면, 막힌 동안 스캔한 포트는 결과에서 빠집니다. 실제 운영에서 TCP는 모두 무응답이고 ICMP는 통과하는 차단을 겪었습니다. naabu는 무응답과 닫힘을 구분하지 않아서 이 누락은 결과만으로 알 수 없습니다.
- `BLOCK_SUSPECTED`는 1차에서 열렸던 포트가 2차와 자동 재확인에서 모두 연결되지 않은 상태입니다. 차단 때문일 수도, 1차 결과가 장비의 응답이었을 수도 있습니다. 실제 노출 여부는 판정하지 못했습니다.
- `SCAN_FAILED`는 naabu 실행 실패, 시간 초과, 멈춤으로 점검을 끝내지 못한 상태입니다. 그 호스트에 대해서는 아무 결론도 없습니다.
- `HOST_DOWN`은 탐지 포트와 상위 1000포트 모두 응답이 없었다는 뜻입니다. 꺼진 서버일 수도, 그 시간 동안 스캐너가 막혀 있었을 수도 있습니다. 나머지 포트는 스캔하지 않았습니다.
- **근본 대책은 점검 기간 동안 스캐너 IP를 대상 앞단 보안 장비(IPS, 방화벽의 스캔 탐지 기능, DDoS 방어 장비 등)의 예외로 등록하는 것입니다.** 자동 재확인과 상위 1000포트 재확인은 누락을 줄일 뿐 없애지 못합니다.
- 결과는 **방화벽 정책(허용 규칙)과 대조**해 보기를 권합니다. 정책상 열려 있는데 결과에 없는 포트는 차단으로 인한 누락일 수 있고, 결과에는 있는데 정책에 없는 포트는 정책 밖 노출일 수 있습니다.

### 스캔 시간을 늘리면 정확해지나

절반만 그렇습니다. `-Rate`를 낮추고 재점검을 반복하면 스캔 탐지에 걸릴 확률은 줄어듭니다. 하지만 탐지 기준(초당 몇 패킷, 몇 분에 몇 포트)은 장비마다 다르고 스캐너 쪽에서는 알 수 없습니다. 아주 느리게 보내도 막히는 대상이 있고, 빠르게 보내도 막히지 않는 대상이 있습니다.

또 차단된 동안 지나간 포트는 그냥 응답 없음으로 남기 때문에, 결과 안에는 누락이 있었는지 판단할 근거가 없습니다. 그래서 "이 정도 시간을 들였으면 충분하다"는 기준을 스캔 결과로는 정할 수 없습니다. 정확도는 스캔 시간이 아니라 스캔 밖에서 확보합니다.

| 방법 | 효과 |
|---|---|
| 스캐너 IP 예외 등록 | 점검 기간 동안 차단 정책에서 스캐너를 빼서 누락 원인 자체를 없앱니다. |
| 방화벽 정책 대조 | 스캔 결과를 허용 규칙과 맞춰 보고, 스캔이 놓친 부분을 정책 쪽에서 채웁니다. |

결과를 보고서로 낼 때는 이 한계를 맨 앞에 적고, 대상 구간마다 신뢰도를 나눠 표시하기를 권합니다. 예: 스캐너 예외 등록을 받은 구간은 "신뢰도 높음", 받지 못한 구간은 "정책 대조 필요".

## 설치

### 공통: naabu

naabu v2(MIT)를 설치하고 PATH에 두거나, 실행 시 경로를 지정합니다. 설치 방법은 [naabu 공식 문서](https://docs.projectdiscovery.io/tools/naabu/install)를 따르십시오. 이 저장소는 naabu 바이너리를 포함하지 않습니다.

### 리눅스

```bash
sudo apt install -y libpcap-dev        # naabu SYN 스캔에 필요
git clone <this-repo> && cd openport-audit
chmod +x linux/openport-audit.sh
```

SYN 스캔은 root로 실행해야 합니다. root가 아니면 1차도 Connect 스캔으로 바뀌고 경고가 나옵니다.

### 윈도우

1. [Npcap](https://npcap.com/)을 설치합니다 (naabu SYN 스캔에 필요).
2. naabu 실행 파일을 받아 PATH에 두거나 `-NaabuPath`로 지정합니다.
3. **관리자 권한** PowerShell에서 실행합니다. 관리자가 아니면 1차도 Connect 스캔으로 바뀌고 경고가 나옵니다.

## 사용법

입력 파일 예:

```
# 점검 대상
192.0.2.10
192.0.2.11   # 줄 끝 주석 가능
```

리눅스:

```bash
sudo ./linux/openport-audit.sh -o ./result -c 5 targets.txt
```

윈도우:

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\openport-audit.ps1 -InputFile targets.txt -OutDir .\result -Concurrency 5
```

| 옵션 (PowerShell / bash) | 기본값 | 설명 |
|---|---|---|
| `-OutDir` / `-o` | `./scan_result` | 출력 폴더 |
| `-Rate` / `--rate` | 300 | 호스트당 초당 패킷 수 |
| `-Retries` / `--retries` | 3 | 재시도 횟수 |
| `-ProbeTimeoutMs` / `--probe-timeout` | 1000 | 프로브 타임아웃(ms) |
| `-HostTimeoutSec` / `--host-timeout` | 1800 | 호스트 하나의 최대 점검 시간(초) |
| `-Concurrency` / `-c` | 5 | 동시에 점검할 호스트 수 |
| `-SynProxyThreshold` / `--synproxy-threshold` | 100 | SYN 프록시 의심 기준 |
| `-Ports` / `-p` | `1-65535` | 1차 포트 범위 |
| `-ScanType` / `--scan-type` | `auto` | `auto`, `syn`, `connect` |
| `-RetryFailed` / `--retry-failed` | 꺼짐 | 이어하기 때 `SCAN_FAILED` 호스트를 다시 점검 |
| `-NaabuPath` / `--naabu` | `naabu` | naabu 실행 파일 |
| `-NoDiscovery` / `--no-discovery` | 꺼짐 | 호스트 탐지 없이 모든 호스트를 전체 스캔 |
| `-DiscoveryPorts` / `--discovery-ports` | 20개 | 탐지에 쓸 TCP 포트 (쉼표 목록) |
| `-DiscoveryTimeoutMs` / `--discovery-timeout` | 3000 | 탐지 응답 대기(ms) |
| `-ProgressIntervalSec` / `--progress-interval` | 60 | 진행률 출력 간격(초), 0이면 끔 |
| `-StallTimeoutSec` / `--stall-timeout` | 600 | 이 시간 동안 진행이 없으면 멈춤으로 판정(초), 0이면 끔 |
| `-MetricsBasePort` / `--metrics-port` | 63636 | naabu 통계 포트 시작값, 0이면 진행률·멈춤 감지 끔 |
| `-BlockRetryMinutes` / `--block-retry-minutes` | 5 | 차단 의심 호스트 자동 재확인까지 대기(분, 소수 가능), 0이면 끔 |

전체 송신량은 대략 `Rate × Concurrency` 패킷/초입니다. 호스트별 속도를 지키려고 호스트마다 naabu 프로세스를 따로 띄우기 때문입니다.

### 진행률과 멈춤 감지

naabu는 진행률을 터미널에 내지 않고 로컬 HTTP 통계 엔드포인트(`-mp`)로만 냅니다. 이 도구는 동시 실행 칸마다 `MetricsBasePort`, `+1`, `+2` … 포트를 naabu에 주고, 2초마다 보낸 패킷 수를 읽습니다. 이 포트들(기본 63636부터 `Concurrency`개)이 다른 프로그램과 겹치면 `-MetricsBasePort`로 바꾸십시오.

진행률 출력 예:

```
progress: 120/450 hosts done, confirmed open ports so far: 342, scanning: 5, waiting for block retry: 1
  203.0.113.7 phase1 elapsed=412s packets=88123/262140 (33.6%)
  198.51.100.9 retry_wait remaining=187s
```

진행 중인 1차의 open 개수는 naabu가 스캔이 끝나야 결과를 내기 때문에 보여 주지 않습니다. 통계를 한 번도 읽지 못한 호스트에는 멈춤 감지가 적용되지 않고 `HostTimeoutSec`만 적용됩니다.

### 차단 의심 자동 재확인

2차에서 하나도 연결되지 않은 호스트는 `block retry: <IP> in 300s`를 출력하고 대기 목록으로 갑니다. 진행률 출력에 `retry_wait remaining=<초>s`로 남은 시간이 나옵니다. 시간이 되면 같은 포트를 `min(Rate, 50)` 속도로 다시 확인합니다. 연결되면 그 결과로 판정하고 Detail에 `retry_confirmed`를, 여전히 실패하면 `BLOCK_SUSPECTED`와 `retry_failed`를 남깁니다.

같은 장비 뒤의 다른 호스트를 계속 스캔하는 동안 차단이 연장되면 재확인도 실패할 수 있습니다.

### 이어하기

같은 출력 폴더로 다시 실행하면 끝난 호스트(`hosts/<IP>.status`가 있는 호스트)는 건너뜁니다. 재확인을 기다리던 호스트(`hosts/<IP>.wait`)는 1·2차를 건너뛰고 남은 시간만 기다립니다. 재확인까지 끝난 호스트는 다시 기다리지 않습니다. 그 밖에 중간에 끊긴 호스트는 처음부터 다시 점검합니다. 최종 출력은 매번 입력 파일 기준으로 다시 만듭니다.

### 재점검

`recheck_targets.txt`를 입력으로 넣고 **다른 출력 폴더**를 지정합니다. 같은 폴더면 이어하기 때문에 건너뜁니다. 차단이 의심되면 다른 스캐너 IP에서 돌리거나 Connect 스캔으로 다시 확인합니다.

```bash
sudo ./linux/openport-audit.sh -o ./recheck1 --scan-type connect ./result/recheck_targets.txt
```

## 노출 변화 감시

정기 점검에서는 전체 표보다 지난번과 달라진 점이 중요합니다. `openport-diff`는 두 점검의 결과 폴더(`host_status.csv`, `open_ports.csv`)를 비교해 바뀐 것만 `changes.csv`로 냅니다. 기본 출력 위치는 이번 결과 폴더 안입니다.

```powershell
.\windows\openport-diff.ps1 .\result\2026-11 .\result\2026-12
```

```bash
./linux/openport-diff.sh ./result/2026-11 ./result/2026-12          # -o 파일 로 출력 위치 지정
```

```
IP,Port,Change,Detail
192.0.2.1,80,CLOSED,
192.0.2.1,443,NEW_OPEN,
192.0.2.2,,STATUS_CHANGED,previous_status=OK; current_status=BLOCK_SUSPECTED
192.0.2.2,3389,UNVERIFIED,current_status=BLOCK_SUSPECTED
```

| Change | 뜻 |
|---|---|
| `NEW_OPEN` | 이번에 열렸는데 지난번에는 없던 포트. 지난번 상태가 `OK`가 아니었으면 Detail에 그 상태를 적습니다 (지난번에 못 본 것일 수 있음) |
| `CLOSED` | 지난번 열려 있던 포트가 이번에 없고, 이번 점검이 정상적으로 끝남(`OK`, `SYNPROXY_SUSPECTED`) |
| `UNVERIFIED` | 지난번 열려 있던 포트가 이번에 없지만, 이번 상태가 `BLOCK_SUSPECTED`, `SCAN_FAILED`, `HOST_DOWN`, `NO_OPEN`이거나 그 포트가 재확인 불일치라 닫혔는지 알 수 없음 |
| `STATUS_CHANGED` | 호스트 상태가 바뀜. Detail에 이전·이번 상태 |
| `NEW_HOST` | 이번 점검에만 있는 호스트. 그 호스트의 열린 포트는 `NEW_OPEN`으로도 나옵니다 |
| `MISSING_HOST` | 지난번 점검에만 있는 호스트. 이번 점검 대상이 아니었다는 뜻이지 닫혔다는 뜻이 아닙니다 |

**포트가 결과에서 사라졌다고 닫힌 것은 아닙니다.** 스캔이 막히면 열린 포트가 결과에서 그냥 빠집니다. 그래서 이번 점검이 정상적으로 끝난 호스트에서만 `CLOSED`로 판정하고, 나머지는 `UNVERIFIED`로 둡니다. `NO_OPEN`도 `UNVERIFIED`입니다. 차단으로 TCP가 모두 무응답이면 결과가 똑같이 `NO_OPEN`이 되고, 열린 포트를 닫혔다고 잘못 적는 쪽의 피해가 훨씬 크기 때문입니다 (근거는 [SPEC 11.2](docs/SPEC.md#112-판정)). `UNVERIFIED`는 다른 스캐너 IP에서 다시 점검하거나 방화벽 정책과 대조해 확정하십시오.

종료 코드는 `NEW_OPEN`이 있으면 1, 없으면 0, 입력 오류면 2입니다. 작업 스케줄러나 cron에서 알림 조건으로 쓸 수 있습니다. 개인적으로는 2(비교 실패)도 함께 알리기를 권합니다. 비교가 조용히 실패하면 새 노출을 놓칩니다.

```bash
# cron 등에서 점검 후 실행. <알림 명령>은 쓰는 메신저·메일 도구로 바꾸십시오.
./linux/openport-diff.sh "$prev" "$cur" || <알림 명령> "$cur/changes.csv"
```

```powershell
.\windows\openport-diff.ps1 $prev $cur
if ($LASTEXITCODE -ne 0) { <알림 명령> }   # 1 = NEW_OPEN, 2 = 비교 실패
```

## 정기 감시 (openport-monitor)

`openport-monitor`는 점검을 정기적으로 돌리고, 알려진 상태(`state/known_ports.csv`)와 비교해 달라진 것만 리포트와 메일로 알립니다. 운영 설계와 등록 예시는 [docs/MONITOR.md](docs/MONITOR.md), 정확한 규칙은 [SPEC 12절](docs/SPEC.md#12-정기-감시-openport-monitor)에 있습니다.

- **wellknown 모드(매일)**: 1-1023과 이미 알려진 포트만 봅니다. 몇십 분 안에 끝나 새 노출을 다음 날 아침 안에 잡습니다.
- **full 모드(주 1회)**: 1-65535 전체를 보고, 지난 요약 이후의 변화를 모아 주간 요약을 보냅니다.
- 스캔하지 않은 포트는 상태를 바꾸지 않습니다. 호스트가 `BLOCK_SUSPECTED`, `SCAN_FAILED`, `HOST_DOWN`, `NO_OPEN`이면 사라진 포트를 닫힘이 아니라 `UNVERIFIED`로 두고, 7일(`stale_days`) 넘게 이어지면 `STALE`로 알립니다.
- `allowlist.csv`(`IP,Port,Owner,Reason,Expires`)에 있는 포트는 승인된 노출입니다. 기한이 지나면 다시 미승인 새 노출로 알립니다.
- 미승인 새 노출이 있으면 `[openport] 새 노출 N건`, 없으면 매일 `[openport] 이상 없음` 한 줄을 보냅니다. 스캔이 끝까지 돌지 못하면 상태를 건드리지 않고 `[openport] 점검 실패`를 보냅니다.

```powershell
.\windows\openport-monitor.ps1 -Root D:\openport-monitor -Mode wellknown
```

```bash
sudo ./linux/openport-monitor.sh -r /var/lib/openport-monitor -m full
```

`<Root>` 폴더에 `monitor.conf`와 `targets.txt`를 두고 시작합니다. 처음에는 `mail = file`로 두면 메일을 보내지 않고 `mail_sent/`에 남기므로 내용을 확인할 수 있습니다. SMTP 비밀번호는 설정 파일에 쓰지 않고 환경 변수(기본 `OPENPORT_SMTP_PASSWORD`)로만 받습니다.

종료 코드: 0 정상, 1 미승인 새 노출, 2 설정·입력 오류, 3 스캔 실패(상태 미갱신), 4 다른 실행이 진행 중이라 건너뜀.

cron 등록 예 (작업 스케줄러 예시는 [MONITOR.md 10절](docs/MONITOR.md#10-등록-예시)):

```
0 2 * * 1-6 root . /etc/openport-monitor/env && /opt/openport-audit/linux/openport-monitor.sh -r /var/lib/openport-monitor -m wellknown >/dev/null 2>&1
0 1 * * 0   root . /etc/openport-monitor/env && /opt/openport-audit/linux/openport-monitor.sh -r /var/lib/openport-monitor -m full >/dev/null 2>&1
```

첫 실행에서는 열린 포트가 모두 새 노출로 나옵니다. allowlist를 먼저 채우거나, 첫 full 결과를 검토해 승인할 포트를 allowlist에 옮기십시오.

## 알려진 한계

- naabu는 closed와 filtered를 구분해 출력하지 않습니다. 그래서 "전체 포트 filtered" 여부는 판정하지 않고 `NO_OPEN`으로 기록합니다.
- 호스트 탐지는 TCP 포트 20개와 상위 1000포트만 봅니다 (ICMP 제외). 그 밖의 포트만 열린 서버나 탐지 시점에 스캐너가 막혀 있던 서버는 `HOST_DOWN`으로 잘못 분류될 수 있으니, 의심되면 `-NoDiscovery`로 다시 점검하십시오.
- 스캐너 쪽 출구에 투명 프록시가 있으면 모든 연결이 성공해 모든 호스트가 응답한 것으로 보입니다. 이때 탐지는 효과가 없지만 전체 스캔 쪽으로 틀리므로 누락은 없습니다.
- naabu 자체 호스트 탐지(`-wn`, `-sn`)는 쓰지 않습니다. 대상 중 하나도 응답하지 않으면 전체를 스캔하는 동작이라 호스트마다 프로세스를 띄우는 이 도구와 맞지 않고, 윈도우에서는 지원되지 않습니다. 자세한 이유는 [SPEC 4.2](docs/SPEC.md#42-호스트-탐지-0차)에 있습니다.
- IPv4만 지원합니다. 호스트 이름, IPv6, CIDR은 받지 않습니다.
- 윈도우에서 naabu SYN 스캔은 Npcap이 필요합니다. naabu 공식 문서에는 윈도우 SYN 지원 범위가 명시돼 있지 않으니, 처음 쓸 때 소수 호스트로 먼저 확인하십시오.

## 테스트

실제 스캔 없이, 가짜 naabu(`test/fake_naabu.py`)가 `test/fixtures/naabu/`의 샘플 결과를 돌려주게 해서 두 판이 `test/expected/`와 같은 출력을 내는지 확인합니다. Python 3가 필요합니다. 타임아웃·멈춤·대량 open(6만 개)·호스트 탐지와 상위 1000포트 재확인·차단 의심 자동 재확인(대기 6초로 줄임)·이어하기를 포함합니다. `openport-diff`는 `test/fixtures/diff/`의 결과 폴더 쌍으로 판정별 `changes.csv`와 종료 코드를 확인합니다. `openport-monitor`는 `test/fixtures/monitor/`로 네 번의 정기 실행(상태 전이 전부, wellknown 범위, allowlist 만료, STALE, 보존 정리)과 스캔 실패·잠금·설정 오류·메일 재전송을 확인합니다. 메일은 파일로만 내보내고 실제로 보내지 않습니다.

```powershell
powershell -ExecutionPolicy Bypass -File test\run-tests.ps1
```

```bash
bash test/run-tests.sh
```

테스트는 로컬 포트 64100~64102(가짜 naabu 통계)와 64200(탐지용 리스너)을 씁니다. 응답 없는 호스트로는 예약 대역 `240.0.0.1`을 쓰고, 나머지 IP는 문서용 대역(RFC 5737)입니다.

## 라이선스

MIT. [LICENSE](LICENSE)를 보십시오.
naabu는 ProjectDiscovery의 MIT 라이선스 소프트웨어이며 이 저장소에 포함돼 있지 않습니다.
