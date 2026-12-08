# openport 점검 결과 2027-01-05 (wellknown)

> 이 결과는 스캐너 IP에서 본 모습입니다. 스캔 탐지·차단으로 열린 포트가 결과에서 빠질 수 있어, 결과에 없는 포트가 닫힌 것은 아닙니다.
> 스캐너 IP 예외 등록: 아니오. 예외가 없는 구간은 방화벽 정책과 대조해야 합니다.

- 점검 범위: 1-1023,3389,8080,8443
- 호스트: 확인 3대, 확인 불가 3대
- 미승인 새 노출: 1건, 그 밖의 변화: 8건

## 미승인 새 노출

| IP | Port | Detail |
|---|---|---|
| 192.0.2.4 | 123 |  |

## 그 밖의 변화

| IP | Port | Event | Approved | Detail |
|---|---|---|---|---|
| 192.0.2.1 | 80 | CLOSED | Y | previous_state=OPEN |
| 192.0.2.2 |  | HOST_STATUS_CHANGED |  | previous_status=OK; current_status=BLOCK_SUSPECTED |
| 192.0.2.2 | 443 | UNVERIFIED | N | host_status=BLOCK_SUSPECTED |
| 192.0.2.2 | 3389 | UNVERIFIED | N | host_status=BLOCK_SUSPECTED |
| 192.0.2.3 |  | HOST_STATUS_CHANGED |  | previous_status=OK; current_status=NO_OPEN |
| 192.0.2.3 | 25 | UNVERIFIED | N | host_status=NO_OPEN |
| 192.0.2.4 | 53 | UNVERIFIED | N | unconfirmed |
| 192.0.2.6 |  | NEW_HOST |  | status=NO_OPEN |
