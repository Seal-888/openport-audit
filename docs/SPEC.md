# openport-audit 공통 규격 (v5)

윈도우판(`windows/openport-audit.ps1`)과 리눅스판(`linux/openport-audit.sh`)은 이 문서를 따른다.
같은 입력과 같은 스캐너 결과가 주어지면 두 판은 **바이트 단위로 같은** CSV와 `recheck_targets.txt`를 만들어야 한다.
두 점검 결과를 비교하는 `windows/openport-diff.ps1`과 `linux/openport-diff.sh`도 같은 입력에서 바이트 단위로 같은 `changes.csv`를 만든다 (11절).
정기 감시 도구 `windows/openport-monitor.ps1`과 `linux/openport-monitor.sh`는 12절을 따른다.
나중에 Go 단일 바이너리로 합칠 때도 이 문서가 기준이다. 규격을 바꾸면 버전을 올리고 두 판과 테스트를 함께 고친다.

### 변경 이력

- v5: 정기 감시 `openport-monitor` 추가 (12절, 운영 설명은 [MONITOR.md](MONITOR.md)). 테스트용 가짜 naabu가 `-p` 범위를 지키고 `FAKE_NAABU_FIXTURES`로 결과 폴더를 바꿀 수 있게 함 (9절). 점검·비교 도구의 동작과 출력은 v4와 같다.
- v4: 두 점검 결과 폴더를 비교해 바뀐 것만 뽑는 `openport-diff` 추가 (11절). 점검 도구 자체의 동작과 출력은 v3과 같다.
- v3: 탐지 무응답 호스트를 상위 1000포트로 재확인한 뒤에만 `HOST_DOWN` 확정(`discovery_fallback=top_ports`, `top_ports_open=0`), `BLOCK_SUSPECTED` 후보를 일정 시간 뒤 낮은 속도로 자동 재확인(`BlockRetryMinutes`, `retry_confirmed`/`retry_failed`, `hosts/<IP>.wait`), 10절 결과 해석 시 유의사항.
- v2: 2차 포트 목록을 범위로 묶어 파일(`-pf`)로 전달(명령줄 길이 초과 버그 수정), 호스트 탐지와 `HOST_DOWN`, 진행률 출력, 멈춤 감지(`phaseN_stalled`), `recheck_targets.txt`, 실행 실패를 호스트 단위 `SCAN_FAILED`로 격리.
- v1: 최초 규격.

## 1. 스캔 엔진

- 스캐너는 [naabu](https://github.com/projectdiscovery/naabu)(MIT) v2를 외부 프로그램으로 실행한다. 저장소에 naabu 바이너리를 넣지 않는다.
- naabu의 `-rate`는 프로세스 전체 예산이다. 호스트별 속도 제한을 지키려고 **호스트 하나당 naabu 프로세스 하나**를 띄운다. 전체 송신량의 상한은 `rate × concurrency`이다.
- naabu는 closed와 filtered를 구분해 출력하지 않는다. 그래서 "65535개 전부 filtered"는 판정할 수 없다 (7절).

## 2. 옵션

| 의미 | PowerShell | bash | 기본값 | 0 허용 |
|---|---|---|---|---|
| 입력 파일 | `-InputFile` (위치 인자 0) | 첫 번째 위치 인자 | 필수 | |
| 출력 폴더 | `-OutDir` | `-o, --out` | `./scan_result` | |
| 호스트당 초당 패킷 | `-Rate` | `--rate` | 300 | |
| 재시도 | `-Retries` | `--retries` | 3 | |
| 프로브 타임아웃(ms) | `-ProbeTimeoutMs` | `--probe-timeout` | 1000 | |
| 호스트 타임아웃(초) | `-HostTimeoutSec` | `--host-timeout` | 1800 | |
| 동시 점검 호스트 수 | `-Concurrency` | `-c, --concurrency` | 5 | |
| SYN 프록시 의심 기준 | `-SynProxyThreshold` | `--synproxy-threshold` | 100 | |
| 1차 포트 범위 | `-Ports` | `-p, --ports` | `1-65535` | |
| 1차 스캔 방식 | `-ScanType auto\|syn\|connect` | `--scan-type` | `auto` | |
| 실패 호스트 재점검 | `-RetryFailed` (스위치) | `--retry-failed` | 꺼짐 | |
| naabu 경로 | `-NaabuPath` | `--naabu` | `naabu` | |
| 호스트 탐지 끄기 | `-NoDiscovery` (스위치) | `--no-discovery` | 꺼짐(탐지함) | |
| 탐지 포트 | `-DiscoveryPorts` | `--discovery-ports` | 4.2절 목록 | |
| 탐지 대기(ms) | `-DiscoveryTimeoutMs` | `--discovery-timeout` | 3000 | |
| 진행률 출력 간격(초) | `-ProgressIntervalSec` | `--progress-interval` | 60 | 0 = 끔 |
| 멈춤 판정 시간(초) | `-StallTimeoutSec` | `--stall-timeout` | 600 | 0 = 끔 |
| naabu 통계 포트 시작값 | `-MetricsBasePort` | `--metrics-port` | 63636 | 0 = 끔 |
| 차단 의심 재확인 대기(분) | `-BlockRetryMinutes` | `--block-retry-minutes` | 5 | 0 = 끔 |

숫자 옵션은 정수여야 하고, "0 허용"이 아닌 옵션은 1 이상이어야 한다. `MetricsBasePort`는 0 또는 1024~65000. 아니면 종료 코드 2로 끝낸다.
`DiscoveryPorts`는 쉼표로 구분한 1~65535 정수 목록이다.
`BlockRetryMinutes`만 소수를 받는다(`^[0-9]+(\.[0-9]+)?$`, 0~1440). 대기 초 = `floor(분 × 60 + 0.5)`. 소수를 받는 이유는 테스트에서 대기를 몇 초로 줄이기 위해서다(예: `0.05` = 3초). 같은 뜻의 초 단위 옵션을 따로 두지 않는다.

## 3. 입력 파일

한 줄씩 다음 순서로 처리한다.

1. 줄 끝의 CR(`\r`)을 지운다.
2. 첫 `#`부터 줄 끝까지 지운다 (줄 전체 주석과 줄 끝 주석 모두).
3. 앞뒤 공백·탭을 지운다. 빈 줄이면 건너뛴다.
4. IPv4 점 표기만 받는다: 숫자 네 칸, 각 칸 0~255, 칸마다 숫자 1~3자리, **0이 아닌 수 앞의 0은 거부**(`010` 거부, `0` 허용).
5. 형식이 틀리면 `WARN: line N: invalid IPv4 '값'`을 표준 오류로 내고 건너뛴다.
6. 이미 나온 IP면 건너뛰고 개수만 센다. 마지막에 `duplicates skipped: N`을 알린다.

유효한 IP가 하나도 없으면 종료 코드 2로 끝낸다. 호스트 이름은 받지 않으며 DNS 조회도 하지 않는다.
`recheck_targets.txt`(5.4절)는 이 형식을 그대로 따르므로 입력 파일로 다시 쓸 수 있다.

## 4. 점검 절차 (호스트마다)

### 4.1 스캔 방식 결정 (실행 시작 시 한 번)

- `auto`: 관리자(윈도우) 또는 root(리눅스, `id -u` = 0)면 `syn`, 아니면 `connect`로 정하고 경고를 낸다.
  `WARN: not running as administrator/root; phase 1 falls back to CONNECT scan`
- `syn` / `connect`: 지정한 대로 쓴다. 권한이 없는데 `syn`을 고르면 경고만 내고 그대로 실행한다.
- 윈도우판은 `syn`일 때 Npcap 설치 폴더(`%ProgramFiles%\Npcap`)가 없으면 경고한다.

### 4.2 호스트 탐지 (0차)

`NoDiscovery`가 아니면 1차 전에 한다.

- 탐지 포트마다 TCP 연결을 동시에 시도한다. `DiscoveryTimeoutMs` 안에 **연결 성공 또는 연결 거부(RST)** 가 하나라도 오면 응답한 것으로 본다. 그 외(시간 초과, 네트워크·호스트 도달 불가 등)는 응답 없음이다.
- 응답이 있으면 1차 전체 포트 스캔을 그대로 한다.
- 응답이 하나도 없으면 바로 `HOST_DOWN`으로 확정하지 않고 **상위 1000포트 재확인**을 한다 (아래).
- 기본 탐지 포트 (20개): `21,22,23,25,53,80,110,135,139,143,443,445,993,995,1433,3306,3389,5432,8080,8443`
- 윈도우판은 .NET `TcpClient`, 리눅스판은 bash `/dev/tcp`로 직접 시도한다. 연결 거부는 오류 메시지(`Connection refused`) 또는 소켓 오류 `ConnectionRefused`로 구분한다.

#### 상위 1000포트 재확인

```
naabu -host <IP> -tp 1000 -s <1차와 같은 방식> -rate <Rate> -retries <Retries> -timeout <ProbeTimeoutMs> -silent -nc -duc [-mp <통계 포트>]
```

- 포트 목록은 naabu 내장 `-top-ports 1000`을 쓴다. naabu 문서는 이를 "nmap top 1000 port"라고 설명한다. nmap `nmap-services`의 출현 빈도 순 상위 1000개로, 공개된 기준이고 도구 안에 목록을 따로 두지 않아도 된다. naabu는 `-p`를 주지 않으면 `-tp` 목록을 스캔한다.
- 표준 출력은 `raw/<IP>.p0t.txt`, 표준 오류는 `raw/<IP>.p0t.err`. 결과 줄 해석은 4.5절과 같다.
- open이 하나라도 있으면 1차 전체 포트 스캔부터 그대로 진행하고, 최종 Detail 맨 앞에 `discovery_fallback=top_ports`를 넣는다.
- open이 없으면 `HOST_DOWN`으로 확정하고 Detail은 `no_response_ports=<탐지 포트 수>; top_ports_open=0`.
- 이 단계의 실패·타임아웃·멈춤은 단계 이름 `phase0`으로 기록한다 (`phase0_exit=1` 등, `SCAN_FAILED`).
- 넣은 이유: 실제 운영에서 탐지 포트 20개에 무응답이라 `HOST_DOWN`이 된 서버를 직접 스캔하니 443이 열려 있었다. 포트 스캔을 탐지해 스캐너 IP를 몇 분간 막는 장비가 앞에 있으면 탐지 순간에 막혀 있을 수 있다.

naabu 자체 탐지(`-wn`, `-sn`)를 쓰지 않는 이유 (naabu 소스 `pkg/runner/runner.go`, `options.go` 확인):
- `-wn`은 대상 중 **하나도 응답하지 않으면 "no live hosts, scanning all targets"로 전체를 스캔**한다. 호스트마다 프로세스를 따로 띄우는 이 도구에서는 응답 없는 호스트도 결국 전체 스캔된다.
- `-wn`, `-sn` 모두 root 권한과 SYN 스캔이 필요하고, `-sn`은 윈도우에서 지원하지 않는다("host discovery not (yet) supported on windows").
- 두 판이 같은 방식으로 동작하고 권한 없이도 쓰려면 직접 시도하는 쪽이 낫다.

한계:
- ICMP는 보지 않는다. 탐지 포트 20개와 상위 1000포트가 모두 응답하지 않고 그 밖의 포트만 열린 호스트, 또는 재확인 시점까지 스캐너가 차단돼 있던 호스트는 `HOST_DOWN`으로 잘못 분류될 수 있다. 의심되면 `NoDiscovery`로 다시 점검한다.
- 스캐너 쪽 출구에 투명 프록시나 SYN 프록시가 있으면 모든 연결이 성공해 모든 호스트가 응답한 것으로 보인다 (개발 중 실제로 겪음). 이 경우 탐지는 효과가 없지만 전체 포트를 스캔하는 쪽으로 틀리므로 누락은 없다. `run.log`에서 `HOST_DOWN`이 하나도 없다면 이 경우를 의심한다.

### 4.3 1차 스캔

```
naabu -host <IP> -p <Ports> -s <s|c> -rate <Rate> -retries <Retries> -timeout <ProbeTimeoutMs> -silent -nc -duc [-mp <통계 포트>]
```

- naabu v2는 `-wn`을 주지 않으면 호스트 탐지를 하지 않는다 (ping 생략).
- 표준 출력은 `raw/<IP>.p1.txt`, 표준 오류는 `raw/<IP>.p1.err`.
- `-mp`는 `MetricsBasePort`가 0이 아닐 때만 붙인다 (4.7절).

### 4.4 2차 재확인

1차에서 open이 1개 이상일 때만 한다.

```
naabu -host <IP> -pf <포트 파일> -s c -rate <Rate> -retries <Retries> -timeout <ProbeTimeoutMs> -silent -nc -duc [-mp <통계 포트>]
```

- 포트 파일 `raw/<IP>.p2.ports`: 1차 open 포트를 오름차순으로 정렬하고 **연속 구간을 `a-b`로 묶어** 쉼표로 이은 한 줄 (예: `22,80,443,1000-1119`). 길이가 1인 구간은 숫자 하나로 쓴다. 파일 끝에 LF.
- 포트 목록을 명령줄로 넘기지 않는다. v1은 쉼표 목록을 `-p`로 넘겨, 포트 6만여 개가 open일 때 명령줄이 약 39만 자가 되어 윈도우 명령줄 한도(32,767자)와 리눅스 인자 하나 한도(128KB)를 넘었다.
- 표준 출력은 `raw/<IP>.p2.txt`, 표준 오류는 `raw/<IP>.p2.err`.
- 최종 open = (2차 결과) ∩ (1차 open 목록).

### 4.4.1 차단 의심 자동 재확인

`BlockRetryMinutes`가 0이 아니고 2차 결과 C = ∅ (P1 ≠ ∅)이면 바로 `BLOCK_SUSPECTED`로 확정하지 않는다.

1. `hosts/<IP>.wait`를 쓰고(임시 이름 후 이름 변경) 동시 실행 칸을 내놓는다. 다른 호스트 점검은 계속한다. 로그와 콘솔에 `block retry: <IP> in <초>s`를 낸다. 파일 형식 (ASCII, 줄바꿈 LF):
   ```
   due=<재확인 시각, 유닉스 초>
   p1=<P1 범위 표기, 4.4절 포트 파일과 같은 형식>
   fallback=<0|1>
   ```
   `fallback`은 `discovery_fallback` 여부다.
2. 대기 중인 호스트는 진행률 출력에 남은 시간(`retry_wait remaining=<초>s`)으로 나온다. 남은 일이 대기뿐이어도 진행률 간격마다 출력한다.
3. `due`가 지나면 빈 칸이 생기는 대로 (새 호스트보다 먼저) 같은 P1으로 2차를 한 번 더 한다. 속도는 `min(Rate, 50)`, 나머지 인자는 4.4절과 같다. 포트 파일은 `raw/<IP>.p2.ports`를 다시 쓰고, 출력은 `raw/<IP>.p2r.txt`/`.p2r.err`. 호스트 타임아웃은 재확인 시작부터 다시 센다.
4. 판정은 재확인 결과를 C로 써서 4.8절대로 한다. Detail 끝에 다음 중 하나를 붙인다.
   - C ≠ ∅: `retry_confirmed`
   - C = ∅: `retry_failed` (Status `BLOCK_SUSPECTED`)
   - 재확인 단계의 실행 실패·타임아웃·멈춤: 단계 이름 `retry`로 `retry_exit=<코드>`, `retry_timeout`, `retry_stalled=<초>s`, `retry_start_failed`. Status는 `BLOCK_SUSPECTED`다. 1차 결과는 유효하므로 `SCAN_FAILED`로 바꾸지 않는다.
5. 호스트를 확정하면 `.wait`를 지운다.

이어하기(6절): `.status`가 없고 `.wait`가 있는 호스트는 1·2차를 건너뛰고 대기 목록으로 들어간다. `due`가 이미 지났으면 바로 재확인한다. 재확인까지 끝난 호스트는 `.status`가 있으므로 다시 기다리지 않는다. `BlockRetryMinutes`가 0이면 `.wait`를 무시하고 처음부터 점검한다.

이 재확인은 차단이 몇 분 안에 풀리는 장비를 겨냥한다. 같은 장비 뒤의 다른 호스트를 계속 스캔하는 동안 차단이 연장되면 재확인도 실패할 수 있다.

### 4.5 결과 줄 해석

naabu `-silent` 출력에서 `^<스캔 대상 IP>:<포트>$` 형태의 줄만 쓴다 (줄 앞뒤 공백·CR 제거 후). 포트는 1~65535 정수. 다른 줄은 무시한다. 같은 포트가 여러 번 나오면 한 번으로 친다.

### 4.6 시간 제한

- **호스트 타임아웃**: 탐지 시작부터 2차 종료까지 전체 시간이 `HostTimeoutSec`를 넘으면 naabu를 강제 종료하고 `SCAN_FAILED`, Detail `phaseN_timeout` (탐지·상위 1000포트 재확인 중이면 `phase0_timeout`). 차단 의심 재확인(4.4.1)은 시작부터 따로 센다.
- **멈춤 감지**: 4.7절의 진행 신호(`packets`)가 `StallTimeoutSec` 동안 늘지 않으면 naabu를 강제 종료하고 `SCAN_FAILED`, Detail `phaseN_stalled=<StallTimeoutSec>s`.
  - 진행 신호를 한 번도 얻지 못한 프로세스에는 멈춤 감지를 적용하지 않는다 (호스트 타임아웃만 적용). 대체 신호로 쓸 만한 것이 없기 때문이다: naabu는 비스트림 모드에서 결과를 스캔이 끝난 뒤 한꺼번에 출력하므로 출력 파일 크기는 진행 신호가 아니고, 프로세스 CPU 시간은 운영체제마다 얻는 방법이 달라 두 판의 동작을 맞출 수 없다.
- 강제 종료한 단계의 부분 결과는 쓰지 않는다.
- naabu 실행 자체가 실패하면(실행 파일 오류, 인자 한도 초과 등) 스크립트를 멈추지 않고 그 호스트만 `SCAN_FAILED`, Detail `phaseN_start_failed`로 기록한다. 리눅스판에서 셸이 실행 실패를 종료 코드(126, 127)로 돌려주는 경우는 `phaseN_exit=<코드>`가 된다.

### 4.7 진행률과 통계

- naabu는 터미널에 진행률을 내지 않는다. `-stats`/`-si`는 v2에서 deprecated이고, 통계는 `-mp <포트>`로 여는 로컬 HTTP 엔드포인트 `http://127.0.0.1:<포트>/metrics`(JSON)로만 나온다.
- 동시 실행 칸(slot) `k`(0부터 `Concurrency-1`)에서 도는 naabu는 `-mp <MetricsBasePort + k>`를 쓴다.
- 2초마다 엔드포인트를 읽어 `"packets"`와 `"total"` 값(숫자 또는 숫자 문자열)을 정규식으로 꺼낸다. 읽기 실패는 무시한다.
- `ProgressIntervalSec`마다 콘솔(표준 출력)에 다음을 낸다. 형식은 사람용이며 두 판이 같을 필요는 없다.
  - 전체: 끝난 호스트 수 / 전체, 지금까지 확정된 open 포트 합계
  - 점검 중인 호스트마다: IP, 단계, 경과 시간, `packets/total`(얻은 경우), 1차가 끝난 호스트는 1차 open 개수
  - 차단 의심 재확인을 기다리는 호스트마다: IP, 남은 시간 (4.4.1)
- 진행 중인 1차의 "지금까지 찾은 open 개수"는 naabu가 스캔이 끝나야 결과를 내므로 알 수 없다.

### 4.8 판정

우선순위대로 처음 맞는 상태 하나를 고른다. `P1` = 1차 open 집합, `C` = 최종 open 집합, `U` = P1 − C.

| 순위 | 조건 | Status |
|---|---|---|
| 1 | naabu 실행 실패·비정상 종료, 호스트 타임아웃, 멈춤 | `SCAN_FAILED` |
| 2 | 탐지 응답 없음, 상위 1000포트 재확인도 open 없음 | `HOST_DOWN` |
| 3 | P1 = ∅ | `NO_OPEN` |
| 4 | P1 ≠ ∅ 이고 C = ∅ (자동 재확인을 했으면 그 결과 기준) | `BLOCK_SUSPECTED` |
| 5 | \|P1\| ≥ SynProxyThreshold | `SYNPROXY_SUSPECTED` |
| 6 | 그 외 | `OK` |

## 5. 출력

`open_ports.csv`, `host_status.csv`, `recheck_targets.txt`: UTF-8 **BOM 없음**, 줄바꿈 **LF**, 마지막 줄도 LF로 끝남, 따옴표 없음, 필드에 쉼표 없음.

### 5.1 정렬

IP는 네 칸을 숫자로 비교해 오름차순 (`192.0.2.2` < `192.0.2.10`). 같은 IP 안의 포트는 숫자 오름차순.

### 5.2 `open_ports.csv`

머리글 `IP,Port`. 호스트마다:

| Status | 행 |
|---|---|
| `OK`, `SYNPROXY_SUSPECTED` | C의 포트마다 `IP,포트` 한 행 |
| `NO_OPEN` | `IP,N/A` |
| `HOST_DOWN` | `IP,HOST_DOWN` |
| `SCAN_FAILED` | `IP,SCAN_FAILED` |
| `BLOCK_SUSPECTED` | `IP,BLOCK_SUSPECTED` |

### 5.3 `host_status.csv`

머리글 `IP,Status,OpenCount,Detail`. 호스트마다 한 행.

- `OpenCount` = \|C\| (`OK`, `SYNPROXY_SUSPECTED` 외에는 0).
- `Detail`은 아래 항목 중 해당하는 것을 **이 순서로** `; `(세미콜론+공백)로 이어 붙인다. 없으면 빈 문자열 (행은 `,`로 끝남). 포트 목록은 공백 하나로 구분, 오름차순.

| 순서 | 항목 | 언제 |
|---|---|---|
| 1 | `phaseN_timeout` / `phaseN_stalled=<초>s` / `phaseN_exit=<코드>` / `phaseN_start_failed` (N = 0, 1, 2) | `SCAN_FAILED`. 이 항목만 쓰고 끝낸다 |
| 2 | `no_response_ports=<탐지 포트 수>; top_ports_open=0` | `HOST_DOWN`. 이 항목만 쓰고 끝낸다 |
| 3 | `discovery_fallback=top_ports` | 탐지 무응답이었으나 상위 1000포트에서 open이 나와 진행 (4.2) |
| 4 | `phase1_open_count=<\|P1\|> threshold=<기준>` | \|P1\| ≥ 기준 |
| 5 | `phase1_open=<P1 목록>` | `BLOCK_SUSPECTED` |
| 6 | `unconfirmed=<U 목록>` | C ≠ ∅ 이고 U ≠ ∅ (재확인 불일치) |
| 7 | `retry_confirmed` / `retry_failed` / `retry_exit=<코드>` / `retry_timeout` / `retry_stalled=<초>s` / `retry_start_failed` | 차단 의심 자동 재확인을 한 경우 (4.4.1) |

예:
```
IP,Status,OpenCount,Detail
192.0.2.20,OK,1,unconfirmed=8080
198.51.100.5,BLOCK_SUSPECTED,0,phase1_open=445 3389; retry_failed
198.51.100.6,OK,1,unconfirmed=8443; retry_confirmed
198.51.100.30,HOST_DOWN,0,no_response_ports=20; top_ports_open=0
198.51.100.31,OK,1,discovery_fallback=top_ports
203.0.113.11,SCAN_FAILED,0,phase1_stalled=600s
203.0.113.50,SYNPROXY_SUSPECTED,120,phase1_open_count=120 threshold=100
```

### 5.4 `recheck_targets.txt`

실행이 끝날 때마다 입력 파일의 호스트 중 다음에 해당하는 IP를 5.1절 순서로 한 줄에 하나씩 쓴다. 해당 호스트가 없으면 빈 파일.

- Status `BLOCK_SUSPECTED`
- Status `SCAN_FAILED` 이고 Detail이 `_timeout` 또는 `_stalled=`를 포함

다시 점검할 때는 **다른 출력 폴더**를 지정한다 (같은 폴더면 6절 이어하기 때문에 건너뛴다). 예: 다른 스캐너 IP에서, 또는 `ScanType connect`로.

### 5.5 출력 폴더 구성

```
<OutDir>/
  open_ports.csv        최종 결과 (입력 파일에 있는 호스트만)
  host_status.csv
  recheck_targets.txt
  run.log               실행 시각, 옵션, 스캔 방식, 호스트별 시작·완료 기록
  hosts/<IP>.status     호스트별 host_status 한 행 (머리글 없음)
  hosts/<IP>.ports      호스트별 open_ports 행들 (머리글 없음)
  hosts/<IP>.wait       차단 의심 재확인 대기 중 (4.4.1, 확정되면 지움)
  raw/<IP>.p1.txt …     naabu 원본 출력 (p0t 상위 1000포트, p1, p2, p2r 재확인), raw/<IP>.p2.ports 2차 포트 파일
```

`hosts/` 파일은 임시 이름으로 쓴 뒤 이름을 바꿔 완성한다. `.ports`를 먼저, `.status`를 나중에 쓴다. `.status`가 있으면 그 호스트는 끝난 것이다.

## 6. 이어하기

- 같은 `OutDir`로 다시 실행하면 `hosts/<IP>.status`가 있는 호스트는 건너뛴다.
- `RetryFailed`를 켜면 Status가 `SCAN_FAILED`인 호스트는 다시 점검한다.
- 최종 출력 세 개는 매번 입력 파일의 호스트 목록과 `hosts/` 파일로 처음부터 다시 만든다. 입력에 없는 호스트의 `hosts/` 파일은 무시한다(지우지 않음).
- 중간에 끊긴 호스트(`.status` 없음)는 처음부터 다시 점검한다. 단 `.wait`가 있으면 차단 의심 재확인부터 한다 (4.4.1).

## 7. 예약 / 향후 (Go 통합판)

naabu를 외부 프로그램으로 쓰는 v3에서는 다음을 구현하지 않는다.

- `ALL_FILTERED` (65535개 전부 filtered): naabu가 closed/filtered를 출력하지 않아 판정 근거가 없다. RST를 직접 보는 엔진에서 1차 응답이 하나도 없을 때 쓴다. `open_ports.csv` 행은 `IP,N/A`.
- 진행 중인 1차의 실시간 open 개수: naabu 비스트림 모드는 스캔이 끝난 뒤 결과를 출력한다. naabu를 라이브러리로 쓰면 결과 콜백으로 얻을 수 있다.
- 진행 신호가 없는 경우의 멈춤 감지 (4.6절).
- ICMP를 포함한 호스트 탐지: raw 소켓 권한이 필요해 권한 없는 실행과 맞지 않는다.
- IPv6, CIDR 입력.
- 상위 1000포트 재확인의 포트 수 조절: naabu `-tp`가 `100`, `1000`, `full`만 받으므로 1000으로 고정한다.

## 8. 종료 코드

| 코드 | 의미 |
|---|---|
| 0 | 모든 호스트 처리 완료 (호스트 단위 `SCAN_FAILED`가 있어도 0) |
| 2 | 옵션·입력 오류 |
| 3 | naabu를 찾을 수 없음 |

`openport-diff`와 `openport-monitor`의 종료 코드는 뜻이 달라 11.6절, 12.11절에 따로 둔다.

## 9. 테스트용 가짜 naabu (`test/fake_naabu.py`)

테스트는 실제 스캔 없이 `test/fixtures/naabu/<IP>.<단계>.*` 파일로 naabu 동작을 흉내 낸다. `-tp 1000`이면 `p0t`(상위 1000포트), `-p <범위>`면 `p1`, `-pf`면 `p2`로 본다. `-p`가 `1-65535`가 아니면 `p1` 결과 중 범위 밖 포트는 출력하지 않는다. 환경 변수 `FAKE_NAABU_FIXTURES`가 있으면 그 폴더에서 결과 파일을 찾는다. `-pf`이면서 `-rate`가 50 이하면 `p2r`(차단 의심 재확인)로 보고, `p2r` 파일이 없으면 `p2` 파일을 쓴다. 해당 파일이 하나도 없으면 아무것도 출력하지 않고 종료 코드 0으로 끝난다.

| 파일 | 동작 |
|---|---|
| `<IP>.pN.txt` | 그 내용을 표준 출력으로 내고 종료 코드 0 |
| `<IP>.pN.exit` | 파일에 적힌 종료 코드로 종료 |
| `<IP>.pN.hang` | 통계 `packets`를 계속 늘리며 오래 실행 (타임아웃 시험) |
| `<IP>.pN.stall` | 통계 `packets`를 고정한 채 오래 실행 (멈춤 시험) |
| `<IP>.p1.gen` | 파일에 적힌 범위(예: `1-1000,1002-60001`)의 모든 포트를 open으로 출력 (대량 open 시험) |
| `<IP>.p2.echo` | `-pf` 파일로 받은 포트를 모두 open으로 출력 |

`-mp`를 받으면 그 포트에 `/metrics` JSON을 연다. 2차에서는 `-pf` 파일을 읽어 범위 형식이 맞는지 검사하고, 틀리면 종료 코드 7로 끝낸다.

## 10. 결과 해석 시 유의사항

- **open은 실제 연결까지 확인된 포트다.** 1차에서 open이고 2차 TCP 연결이 성립한 포트만 `open_ports.csv`에 들어간다. 연결은 됐지만 서비스가 응답하지 않는 포트도 포함된다.
- **`NO_OPEN`(`N/A`)은 "노출 없음"을 보장하지 않는다.** 대상 앞단 장비가 포트 스캔을 탐지해 스캐너 IP를 일정 시간 막으면, 막혀 있는 동안 스캔한 포트는 결과에서 빠진다. 실제 운영에서 TCP는 모두 무응답이고 ICMP는 통과하는 차단을 확인했다. naabu는 응답 없음과 닫힘을 구분하지 않으므로 이 누락을 결과만으로는 알 수 없다.
- 상태별 의미:
  - `BLOCK_SUSPECTED`: 1차 open이 2차와 자동 재확인에서 모두 연결되지 않았다. 스캐너 차단이거나 1차 결과가 장비의 응답이었을 수 있다. 실제 노출 여부는 판정하지 못한 상태다.
  - `SCAN_FAILED`: naabu 실행 실패, 시간 초과, 멈춤으로 점검을 끝내지 못했다. 그 호스트에 대해서는 아무것도 말할 수 없다.
  - `HOST_DOWN`: 탐지 포트와 상위 1000포트 모두 응답이 없었다. 꺼진 서버일 수도, 그 시간 동안 스캐너가 막혀 있었을 수도 있다. 나머지 포트는 스캔하지 않았다.
- **근본 대책은 점검 기간 동안 스캐너 IP를 대상 앞단 보안 장비(IPS, 방화벽의 스캔 탐지 기능, DDoS 방어 장비 등)의 예외로 등록하는 것이다.** 자동 재확인과 상위 1000포트 재확인은 누락을 줄일 뿐 없애지 못한다.
- 스캔 결과는 **방화벽 정책(허용 규칙)과 대조**하는 것을 권장한다. 정책상 열려 있는데 결과에 없는 포트는 차단·누락을, 결과에는 있는데 정책에 없는 포트는 정책 밖 노출을 뜻할 수 있다.

## 11. 노출 변화 비교 (`openport-diff`)

정기 점검에서는 전체 표보다 지난번 대비 변화가 중요하다. `openport-diff`는 두 번의 점검 결과 폴더를 비교해 바뀐 것만 `changes.csv`로 낸다.

```
windows\openport-diff.ps1 [-Previous] <이전 OutDir> [-Current] <이번 OutDir> [-OutFile <파일>]
linux/openport-diff.sh [-o <파일>] <이전 OutDir> <이번 OutDir>
```

출력 파일 기본값은 `<이번 OutDir>/changes.csv`.

### 11.1 입력

각 폴더의 `host_status.csv`와 `open_ports.csv`만 읽는다 (`hosts/`, `raw/`는 보지 않음).

- 머리글은 각각 `IP,Status,OpenCount,Detail`, `IP,Port`와 정확히 같아야 한다. 맨 앞 UTF-8 BOM과 줄 끝 CR은 무시한다 (표 프로그램에서 다시 저장한 파일 대비).
- 빈 줄은 무시한다.
- `host_status.csv` 행: 필드 4개, IP는 IPv4 점 10진 표기, Status는 5.3절의 여섯 값 중 하나, 같은 IP가 두 번 나오면 오류.
- `open_ports.csv` 행: 필드 2개, IP는 IPv4, Port는 1~65535 정수(앞자리 0 없음) 또는 `N/A`, `HOST_DOWN`, `SCAN_FAILED`, `BLOCK_SUSPECTED`.
- 호스트 목록은 `host_status.csv`가 기준이다. 어떤 호스트의 open 포트 집합은 `open_ports.csv`에서 그 IP의 숫자 Port 행이다. `host_status.csv`에 없는 IP의 `open_ports.csv` 행은 무시한다.
- 호스트의 재확인 불일치 포트(U)는 그 호스트 Detail의 `unconfirmed=` 항목에서 읽는다 (5.3절 6번).

### 11.2 판정

이전 점검을 A, 이번 점검을 B라 하고, 호스트마다 Status를 Sa·Sb, open 포트 집합을 Pa·Pb, B의 재확인 불일치 포트를 Ub라 한다.
"전체 확인" 상태는 `OK`와 `SYNPROXY_SUSPECTED`다. 이 두 상태만 1차 전체 포트 스캔과 2차 연결 확인을 정상적으로 마쳤다.

| Change | 조건 | Port | Detail |
|---|---|---|---|
| `NEW_HOST` | B에만 있는 호스트 | 빈칸 | `current_status=<Sb>` |
| `MISSING_HOST` | A에만 있는 호스트. 이번 점검 대상이 아니었다는 뜻이지 닫힘이 아니다 | 빈칸 | `previous_status=<Sa>; previous_open_count=<\|Pa\|>` |
| `STATUS_CHANGED` | 양쪽에 있고 Sa ≠ Sb | 빈칸 | `previous_status=<Sa>; current_status=<Sb>` |
| `NEW_OPEN` | Pb에 있고 Pa에 없는 포트. A의 상태와 무관 | 포트 | 아래 참조 |
| `CLOSED` | Pa에 있고 Pb에 없는 포트, Sb가 전체 확인 상태이고 포트가 Ub에도 없음 | 포트 | 빈칸 |
| `UNVERIFIED` | Pa에 있고 Pb에 없는 포트 중 `CLOSED`가 아닌 것 | 포트 | 아래 참조 |

- `NEW_OPEN`의 Detail: 호스트가 B에만 있으면 `new_host`. A의 Sa가 전체 확인 상태가 아니면 `previous_status=<Sa>` (지난번에도 열려 있었지만 보지 못했을 수 있음). 그 밖에는 빈칸.
- `UNVERIFIED`의 Detail: Sb가 전체 확인 상태가 아니면 `current_status=<Sb>`. Sb가 전체 확인 상태이지만 포트가 Ub에 있으면(1차 open, 2차 연결 실패) `current_unconfirmed`.
- MISSING_HOST의 포트는 개별 행으로 내지 않는다. 호스트 하나에 `MISSING_HOST` 한 행뿐이다.
- 양쪽 상태가 같고 포트도 같으면 아무 행도 내지 않는다. 변화가 없으면 `changes.csv`는 머리글만 있다.

**NO_OPEN을 UNVERIFIED로 보는 근거.** 이번 Status가 `NO_OPEN`이면 지난번 open 포트는 `CLOSED`가 아니라 `UNVERIFIED`로 판정한다.

- `NO_OPEN`은 1차 SYN 스캔에서 open이 하나도 없었다는 뜻이다. 대상 앞단 장비가 스캐너 IP를 막아 TCP가 모두 무응답이 되면 결과도 똑같이 `NO_OPEN`이 된다. naabu는 무응답과 닫힘을 구분하지 않으므로 두 경우를 결과로 가려낼 수 없다 (10절).
- 지난번 열려 있던 포트가 한 번에 모두 사라진 경우는 실제로 다 닫힌 경우보다 차단된 경우가 더 흔하다. 실제 운영에서도 스캔 탐지 차단으로 열린 포트가 결과에서 사라지는 것을 확인했다.
- 두 오판의 비용이 다르다. 닫히지 않은 포트를 `CLOSED`로 내면 노출이 보고서에서 사라지고, 닫힌 포트를 `UNVERIFIED`로 내면 재점검 한 번이 늘어날 뿐이다.

같은 이유로 `BLOCK_SUSPECTED`, `SCAN_FAILED`, `HOST_DOWN`도 `UNVERIFIED`다. `UNVERIFIED`는 다른 스캐너 IP에서 다시 점검하거나 방화벽 정책과 대조해 확정한다.

### 11.3 출력

`changes.csv`: 머리글 `IP,Port,Change,Detail`. 형식은 5절과 같다 (UTF-8 BOM 없음, LF, 마지막 줄도 LF, 따옴표 없음).
정렬은 IP를 5.1절 순서로, 같은 IP 안에서는 Port가 빈 행(호스트 단위 행, 호스트마다 많아야 하나)이 먼저, 그다음 포트 오름차순. 포트 하나에는 행이 많아야 하나다.

예:
```
IP,Port,Change,Detail
192.0.2.1,80,CLOSED,
192.0.2.1,443,NEW_OPEN,
192.0.2.2,,STATUS_CHANGED,previous_status=OK; current_status=BLOCK_SUSPECTED
192.0.2.2,3389,UNVERIFIED,current_status=BLOCK_SUSPECTED
192.0.2.9,,NEW_HOST,current_status=OK
192.0.2.9,8443,NEW_OPEN,new_host
```

### 11.4 콘솔 출력

마지막에 Change별 개수를 이 순서로 한 줄에 출력하고, 출력 파일 경로를 출력한다.

```
changes: NEW_OPEN=1 CLOSED=1 UNVERIFIED=1 STATUS_CHANGED=1 NEW_HOST=1 MISSING_HOST=0
written: <출력 파일>
```

### 11.5 입력 검증

- 폴더가 없거나 두 CSV 중 하나라도 없으면, 머리글이 다르면, 행 형식이 11.1절과 다르면 표준 오류에 `<파일>:<줄 번호>: <사유>`를 쓰고 종료 코드 2.
- 두 폴더가 같은 폴더(실제 경로 기준)면 표준 오류에 경고를 쓰고 계속한다. 결과는 머리글만 있는 파일이다.
- 출력 파일을 쓸 수 없으면 종료 코드 2.

### 11.6 종료 코드 (`openport-diff`)

스케줄러·CI에서 알림 조건으로 쓰도록 정했다.

| 코드 | 의미 |
|---|---|
| 0 | 비교 완료, `NEW_OPEN` 없음 (변화가 없거나 다른 변화만 있음) |
| 1 | 비교 완료, `NEW_OPEN`이 하나 이상 |
| 2 | 옵션·입력 오류 |

### 11.7 테스트

`test/fixtures/diff/`의 결과 폴더 쌍을 비교해 `test/expected/diff_*.csv`와 종료 코드를 확인한다.

- `prev` → `cur`: 11.2절의 모든 Change와 Detail 경우. `BLOCK_SUSPECTED`로 바뀌어 사라진 포트가 `CLOSED`가 아니라 `UNVERIFIED`인 경우 포함. 종료 코드 1.
- `prev` → `quiet`: `NEW_OPEN` 없이 다른 변화만. 종료 코드 0.
- 같은 내용, 같은 폴더, BOM·CRLF로 다시 저장한 파일, 파일 누락·머리글 불일치·행 오류.

## 12. 정기 감시 (`openport-monitor`)

`openport-monitor`는 openport-audit을 정기적으로 실행하고, 알려진 상태와 비교해 달라진 것만 보고·알린다. 운영 관점의 설명은 [MONITOR.md](MONITOR.md)에 있다. 두 판은 같은 입력에서 바이트 단위로 같은 상태 파일과 리포트를 만든다.

```
windows\openport-monitor.ps1 -Root <폴더> -Mode wellknown|full [-Today yyyy-MM-dd]
linux/openport-monitor.sh -r <폴더> -m wellknown|full [--today YYYY-MM-DD]
```

`Today`는 날짜를 고정하는 옵션이다 (테스트, 재처리). 없으면 실행 시각의 날짜.

### 12.1 폴더

```
<Root>/
  monitor.conf        설정 (12.2). 비밀번호는 넣지 않는다
  targets.txt         점검 대상 (3절 형식, openport-audit에 그대로 넘김)
  allowlist.csv       승인된 노출 (12.4). 없으면 승인 없음
  monitor.lock        실행 중 잠금 (12.5)
  monitor.log         실행 기록
  state/known_ports.csv, state/known_hosts.csv, state/last_summary.txt
  runs/<yyyyMMdd>_<mode>[_N]/    openport-audit 출력 폴더. audit_console.txt에 콘솔 출력
  reports/<yyyyMMdd>_<mode>.md, .csv      실행마다
  reports/<yyyyMMdd>_weekly.md, .csv      full 실행마다 (주간 요약)
  outbox/<runid>_<n>.msg    보낼 메일 (12.9)
```

같은 날 같은 모드를 다시 실행하면 실행 폴더는 `_2`, `_3`…을 붙여 새로 만들고, 리포트는 덮어쓴다.

### 12.2 설정 `monitor.conf`

한 줄에 `키 = 값`. `#`로 시작하는 줄과 빈 줄은 무시한다. 맨 앞 BOM과 줄 끝 CR은 무시한다. 모르는 키, 형식이 틀린 값은 종료 코드 2. 경로 값은 상대 경로면 `Root` 기준이다.

| 키 | 기본값 | 뜻 |
|---|---|---|
| `targets` | `targets.txt` | 점검 대상 파일 |
| `naabu`, `rate`, `concurrency`, `scan_type`, `block_retry_minutes`, `host_timeout`, `metrics_port`, `progress_interval` | 2절 기본값 | openport-audit에 넘기는 값 (`NaabuPath`, `Rate`, `Concurrency`, `ScanType`, `BlockRetryMinutes`, `HostTimeoutSec`, `MetricsBasePort`, `ProgressIntervalSec`) |
| `discovery` | `on` | `off`면 `NoDiscovery` |
| `wellknown_ports` | `1-1023` | wellknown 모드의 기본 범위 (범위 목록) |
| `stale_days` | 7 | STALE 기준일 (1 이상) |
| `runs_keep_days` / `reports_keep_days` | 90 / 365 | 보존 기간 (12.10) |
| `scanner_exception` | `unknown` | 스캐너 IP 예외 등록 여부 `yes`, `no`, `unknown`. 리포트 첫머리에 표시 |
| `mail` | `none` | `none`, `file`, `smtp`, `sendmail`(리눅스판만) |
| `mail_from`, `mail_to` | | 발신자, 수신자(쉼표 구분). `smtp`, `sendmail`에 필수 |
| `smtp_host`, `smtp_port`, `smtp_tls` | , 587, `starttls` | `smtp_tls`: `starttls`, `implicit`(465, 리눅스판만), `none` |
| `smtp_user`, `smtp_password_env` | , `OPENPORT_SMTP_PASSWORD` | 계정과 **비밀번호를 담은 환경 변수 이름**. `smtp_user`가 있는데 그 변수가 비어 있으면 종료 코드 2 |
| `sendmail_path` | `sendmail` | 리눅스판 `sendmail` 경로 |
| `mail_file_dir` | `mail_sent` | `mail = file`일 때 메일을 옮겨 둘 폴더 (시험·dry-run) |

### 12.3 스캔 범위

- `full`: `1-65535`.
- `wellknown`: `wellknown_ports` ∪ `known_ports.csv`의 모든 포트(OPEN, UNVERIFIED 모두). 정렬 후 연속 구간을 `a-b`로 묶은 범위 목록을 모든 호스트에 같은 `Ports`로 쓴다 (예: `1-1023,3389,8080,8443`).

이번 실행의 스캔 범위를 S라 한다. **S 밖의 포트는 상태를 바꾸지 않는다** (`LastChecked`도 그대로).

### 12.4 `allowlist.csv`

머리글 `IP,Port,Owner,Reason,Expires`. 필드 5개, 쉼표·따옴표 없음. IP는 3절 형식, Port는 1~65535, `Expires`는 빈칸(무기한) 또는 `YYYY-MM-DD`(그날까지 유효). 같은 IP·포트가 두 번 나오면 오류. 오늘 > `Expires`이면 승인이 아니다. 보안 담당이 직접 편집한다.

### 12.5 실행 순서

1. 설정 검사, `allowlist.csv`와 상태 파일 검사 (틀리면 종료 코드 2, 스캔하지 않음).
2. 잠금: `monitor.lock`을 배타적으로 만들고 PID를 쓴다. 이미 있으면 그 PID의 프로세스가 살아 있을 때 `skipped`를 기록하고 종료 코드 4. 죽은 PID면 오래된 잠금으로 보고 지운 뒤 다시 잡는다. 끝날 때 지운다.
3. 실행 폴더를 만들고 openport-audit을 실행한다.
4. 실행 검증. 다음 중 하나면 **MONITOR_FAILED**: openport-audit 종료 코드가 0이 아님, 결과 CSV 없음, 호스트 0개, 모든 호스트가 `SCAN_FAILED`. 이때 상태 파일과 리포트를 쓰지 않고 실패 메일을 큐에 넣은 뒤 전송·정리하고 종료 코드 3.
5. 상태 비교 (12.6), 상태 파일 갱신: 임시 파일(`.tmp`)에 쓰고 이름을 바꾼다.
6. 리포트 (12.7), 주간 요약(full만, 12.8).
7. 메일 큐와 전송 (12.9), 보존 정리 (12.10).

### 12.6 상태와 전이

`state/known_ports.csv`: 머리글 `IP,Port,FirstSeen,LastSeen,LastChecked,State,UnverifiedSince,Approved`. 날짜는 `YYYY-MM-DD`. `State`는 `OPEN` 또는 `UNVERIFIED`, `UnverifiedSince`는 `UNVERIFIED`일 때만 값이 있다. `Approved`는 `Y`/`N`(마지막으로 판정한 날의 승인 여부).
`state/known_hosts.csv`: 머리글 `IP,Status,LastChecked`. 이번 결과의 호스트마다 한 행.
두 파일 모두 5.1절 순서로 정렬하고 5절 형식(BOM 없음, LF)으로 쓴다.

이번 결과(호스트 상태 Sb, 2차 확인 open 집합 Pb, Detail의 `unconfirmed=` 집합 Ub)로 호스트마다, 알려진 포트 ∪ Pb 중 S 안의 포트 p를 판정한다. "정상"은 Sb가 `OK` 또는 `SYNPROXY_SUSPECTED`. A는 오늘 기준 승인 여부.

| 이번 결과 | 이전 없음 | 이전 OPEN | 이전 UNVERIFIED |
|---|---|---|---|
| p ∈ Pb | 추가(OPEN, FirstSeen=LastSeen=오늘), `NEW_OPEN` | LastSeen 갱신. 이전 Approved=Y이고 A=N이면 `NEW_OPEN`(Approved N, Detail `approval_expired` 또는 `approval_removed`) | → OPEN, `REVERIFIED` |
| 정상이고 p ∉ Pb, p ∉ Ub | 해당 없음 | 삭제, `CLOSED` | 삭제, `CLOSED` |
| 그 밖 (Sb가 `BLOCK_SUSPECTED`·`SCAN_FAILED`·`HOST_DOWN`·`NO_OPEN`, 또는 p ∈ Ub) | 해당 없음 | → UNVERIFIED(UnverifiedSince=오늘), `UNVERIFIED` | 유지. full 실행이고 오늘 − UnverifiedSince ≥ `stale_days`이면 `STALE` |

- S 안의 포트를 판정하면 `LastChecked`=오늘, `Approved`=A로 쓴다.
- `NO_OPEN`을 UNVERIFIED로 두는 근거는 11.2절과 같다. p ∈ Ub(1차 open, 2차 연결 실패)도 11.2절처럼 닫힘으로 보지 않는다.
- 호스트 이벤트: 이전 `known_hosts.csv`에 없던 호스트는 `NEW_HOST`, 상태가 바뀌면 `HOST_STATUS_CHANGED`. 이전 상태에 있었지만 이번 결과에 없는 호스트(대상에서 빠짐)는 `MISSING_HOST`이고, 그 호스트의 포트는 상태에서 지운다.

이벤트 Detail:

| 이벤트 | Detail |
|---|---|
| `NEW_OPEN` | 빈칸, `approval_expired`(목록에 있으나 기한 지남), `approval_removed`(목록에서 빠짐) |
| `REVERIFIED` | `unverified_since=<날짜>` |
| `CLOSED` | `previous_state=OPEN` 또는 `previous_state=UNVERIFIED` |
| `UNVERIFIED` | `host_status=<Sb>` 또는 `unconfirmed` |
| `STALE` | `unverified_since=<날짜>; days=<일수>` |
| `NEW_HOST` | `status=<Sb>` |
| `HOST_STATUS_CHANGED` | `previous_status=<이전>; current_status=<Sb>` |
| `MISSING_HOST` | `previous_status=<이전>; removed_ports=<지운 포트 수>` |

### 12.7 실행 리포트

`reports/<yyyyMMdd>_<mode>.csv`: 머리글 `Date,IP,Port,Event,Approved,Detail`. 호스트 이벤트는 Port와 Approved가 빈칸. 정렬은 11.3절과 같다 (IP, 호스트 행 먼저, 포트). 변화가 없으면 머리글만.

`reports/<yyyyMMdd>_<mode>.md` (LF, 줄 끝 공백 없음, 빈 줄은 아래 그대로):

```
# openport 점검 결과 <날짜> (<mode>)

> 이 결과는 스캐너 IP에서 본 모습입니다. 스캔 탐지·차단으로 열린 포트가 결과에서 빠질 수 있어, 결과에 없는 포트가 닫힌 것은 아닙니다.
> 스캐너 IP 예외 등록: <예|아니오|모름>. 예외가 없는 구간은 방화벽 정책과 대조해야 합니다.

- 점검 범위: <S>
- 호스트: 확인 <정상 호스트 수>대, 확인 불가 <나머지>대
- 미승인 새 노출: <U>건, 그 밖의 변화: <전체 이벤트 − U>건

## 미승인 새 노출

| IP | Port | Detail |
|---|---|---|
| <IP> | <Port> | <Detail> |

## 그 밖의 변화

| IP | Port | Event | Approved | Detail |
|---|---|---|---|---|
| ... |
```

U = Approved가 N인 `NEW_OPEN` 수. 표의 행은 CSV 순서이고, 칸은 `| ` + 값들을 ` | `로 이은 것 + ` |`. 행이 없으면 표 대신 `없음` 한 줄.

### 12.8 주간 요약 (full 실행마다)

기간은 `state/last_summary.txt`의 날짜 다음 날부터 오늘까지(파일이 없거나 틀리면 오늘 − 6일부터). `reports/`의 `*_wellknown.csv`, `*_full.csv`를 파일 이름 순으로 읽어 기간 안의 행을 모아 `reports/<yyyyMMdd>_weekly.csv`(같은 머리글)로 쓴다. `.md`는 12.7과 같은 첫머리 뒤에 `- 기간: <시작> ~ <오늘>`, `- 변화: NEW_OPEN n건 (미승인 n건), REVERIFIED n건, CLOSED n건, UNVERIFIED n건, STALE n건, NEW_HOST n건, MISSING_HOST n건, HOST_STATUS_CHANGED n건`, `## 변화 목록`과 `| Date | IP | Port | Event | Approved | Detail |` 표. 그다음 `last_summary.txt`에 오늘 날짜를 쓴다.

### 12.9 메일

실행마다 메일을 `outbox/<runid>_<n>.msg`로 만든 뒤(`mail = none`이면 만들지 않음) outbox 전체를 이름 순으로 보낸다. 보내면 지우고(`file`은 `mail_file_dir`로 옮김), 실패하면 `monitor.log`에 남기고 멈춘다. 남은 파일은 다음 실행에서 먼저 보낸다.

`.msg` 형식 (UTF-8, LF): `Subject: <제목>`, 첨부가 있으면 `Attach: <Root 기준 경로>`, 빈 줄, 본문.

| 언제 | 제목 | 본문 | 첨부 |
|---|---|---|---|
| U > 0 | `[openport] 새 노출 <U>건` | 실행 리포트 md | 실행 리포트 csv |
| U = 0 | `[openport] 이상 없음` | `이상 없음: <날짜> <mode>, 확인 n대, 확인 불가 n대, 그 밖의 변화 n건 (주간 요약에 포함)` | |
| full 실행 | `[openport] 주간 요약 <행 수>건` | 주간 요약 md | 주간 요약 csv |
| MONITOR_FAILED | `[openport] 점검 실패` | 날짜·모드·사유, 상태 미갱신 안내 | |

전송: 윈도우판은 .NET `System.Net.Mail.SmtpClient`(STARTTLS만 지원). 리눅스판은 `curl`(SMTP, 비밀번호는 표준 입력의 curl 설정으로 넘김) 또는 `sendmail -t -oi`. 제목은 RFC 2047(UTF-8 base64)로, 본문·첨부는 base64로 보낸다. 비밀번호는 `smtp_password_env`가 가리키는 환경 변수에서만 읽고, 파일·로그·명령줄에 쓰지 않는다.

### 12.10 보존

실행이 끝날 때(실패 포함, 잠금으로 건너뛴 경우 제외) `runs/`의 `yyyyMMdd_`로 시작하는 폴더 중 날짜가 오늘 − `runs_keep_days`보다 앞선 것, `reports/`의 같은 이름 형식 파일 중 오늘 − `reports_keep_days`보다 앞선 것을 지운다.

### 12.11 종료 코드 (`openport-monitor`)

| 코드 | 의미 |
|---|---|
| 0 | 정상 실행, 미승인 `NEW_OPEN` 없음 |
| 1 | 정상 실행, 미승인 `NEW_OPEN` 있음 |
| 2 | 설정·입력 오류 (상태 미갱신) |
| 3 | 스캔 실패, MONITOR_FAILED (상태 미갱신) |
| 4 | 다른 실행이 잠금을 쥐고 있어 건너뜀 |

메일 전송 실패는 종료 코드를 바꾸지 않는다.

### 12.12 테스트

`test/fixtures/monitor/day1~3`의 naabu 결과(가짜 naabu의 `FAKE_NAABU_FIXTURES`로 지정)로 네 번 실행한다: 2027-01-04 full(첫 실행), 01-05 wellknown(차단·NO_OPEN·재확인 불일치·범위 밖 포트), 01-07 full(재확인·닫힘·승인 만료·대상 제외), 01-12 full(STALE·승인 추가·보존 정리). 매번 상태 파일을, 끝에 모든 리포트를 `test/expected/monitor/`와 바이트 단위로 비교한다. 이어서 스캔 실패(상태 미갱신), 오래된 잠금과 살아 있는 잠금, 입력·설정 오류, 메일(파일 전송, 127.0.0.1의 닫힌 포트로 SMTP 실패 후 다음 실행에서 재전송)을 확인한다. 가짜 naabu는 `-p`가 `1-65535`가 아니면 범위 밖 포트를 출력하지 않는다.
