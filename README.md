# tetragon-policy (`Han` branch)

Kubernetes 파드 내부의 침해 행위를 커널 수준에서 관측하기 위해 MITRE ATT&CK 기준으로 작성한 Tetragon `TracingPolicy` 10종입니다.

## 정책 목록

| 전술 (Tactic) | 기법 ID | 커널 훅 포인트 | 주요 탐지 대상 | 파일 |
|---|---|---|---|---|
| Discovery | T1046 | `sys_execve`, `sys_socket`, `tcp_connect` | 네트워크 스캔 도구 실행, 스텔스 스캔, 내부망 서비스 포트 스캔 | `Discover/Discover-T1046.yaml` |
| Discovery | T1069 | `sys_execve`, `security_file_open` | 권한 정찰 도구 실행, ServiceAccount 토큰·권한 민감 파일 열람 | `Discover/Discover-T1069.yaml` |
| Discovery | T1613 | `sys_execve`, `sys_socket`, `security_file_open`, `tcp_connect` | 컨테이너·클러스터 정찰, 토큰 파일 접근 및 내부 API 탐색 | `Discover/Discover-T1613.yaml` |
| Impact | T1485 | `sys_execve`, `sys_openat`, `sys_open`, `sys_unlinkat`, `sys_unlink` | 파괴 도구 실행, 블록 디바이스(`/dev/sd`, `/dev/nvme`, `/mnt/`) 직접 쓰기 및 삭제 시도 | `Impact/Impact-T1485.yaml` |
| Impact | T1490 | `sys_unlinkat`, `sys_unlink`, `sys_rmdir` | 백업 파일 및 백업 디렉터리 삭제 시도 | `Impact/Impact-T1490.yaml` |
| Impact | T1496 | `sys_execve`, `sys_openat`, `sys_socket`, `tcp_connect` | 채굴(XMRig)·터널링(Chisel)·DoS 도구 실행, 하드웨어 스캔, Raw Socket·외부 연결 | `Impact/Impact-T1496.yaml` |
| Impact | T1498 | `tcp_connect`, `sys_execve`, `sys_socket`, `security_file_open` | Kubernetes API 서버 대상 비정상 연결, 도구 실행 및 토큰 접근 | `Impact/Impact-T1498.yaml` |
| Impact | T1499-1 | `sched:sched_process_fork` (tracepoint) | 프로세스 무한 생성(Fork Bomb) 시도 | `Impact/Impact-T1499-1.yaml` |
| Impact | T1499-2 | `sys_openat`, `sys_open`, `sys_sendto`, `security_file_open`, `tcp_connect` | `/dev/zero` 무한 읽기, UDP/ICMP 플러딩, 공유 메모리 고갈, API 서버 과다 요청 | `Impact/Impact-T1499-2.yaml` |
| Lateral Movement | T1550 | `sys_execve`, `security_file_open`, `tcp_connect` | 토큰·자격증명 탈취 도구 실행, ServiceAccount 토큰 접근 및 내부망 이동 통신 | `Lateral-Movement/Lateral-Movement-T1550.yaml` |

## 정책 설계 시 고려한 점

1. **파드 범위 한정 (`podSelector`)**: 호스트 일반 데몬 노이즈를 줄이기 위해 `k8s:io.kubernetes.pod.namespace` 라벨이 존재하는 파드 내부 이벤트만 감시합니다.
2. **구형 시스템콜 우회 대응**: BusyBox 같은 경량 컨테이너 바이너리가 `sys_openat` 대신 구형 `sys_open`, `sys_unlinkat` 대신 `sys_unlink`를 호출하는 경우를 놓치지 않도록 두 시스템콜을 병행 감시합니다 (`Impact-T1485`, `Impact-T1490`, `Impact-T1499-2`).
3. **실행·파일·네트워크 교차 관측**: `tcp_connect`만으로는 연결 실패나 사전 시도를 놓칠 수 있어, `sys_execve`와 `security_file_open`을 함께 배치해 준비 단계부터 통신 시점까지 이어서 볼 수 있게 구성했습니다.

## 적용 방법

클러스터 환경에 맞게 Kubernetes API 서버 ClusterIP(예: `10.96.0.1`)와 내부망 CIDR을 조정한 뒤 적용합니다.

```bash
kubectl apply -f Discover/
kubectl apply -f Impact/
kubectl apply -f Lateral-Movement/
```
