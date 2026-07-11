# PCAP TCP Sniffer

PCAP API와 C로 구현한 TCP 패킷 스니퍼입니다. 네트워크 인터페이스에서 패킷을 직접 캡처한 뒤 Ethernet, IPv4, TCP 헤더를 순서대로 파싱하고, TCP payload가 있으면 사람이 읽을 수 있는 형태로 출력합니다.

이 프로젝트의 핵심은 Wireshark 같은 도구로 보던 패킷을 코드에서 직접 바이트 단위로 해석해 보는 것입니다. 특히 IP header length와 TCP data offset을 사용해 가변 길이 헤더를 처리하는 부분에 초점을 맞췄습니다.

## Features

| Area | Description |
| --- | --- |
| Capture | `libpcap` live capture 사용 |
| Filter | BPF filter로 TCP 패킷만 수집 |
| Ethernet | source/destination MAC 주소 출력 |
| IPv4 | source/destination IP 주소 출력 |
| TCP | source/destination port 출력 |
| Payload | HTTP 같은 평문 payload를 최대 1024 bytes까지 출력 |
| Safety | 짧게 캡처된 패킷과 비정상 헤더 길이 방어 |

## Project Structure

```text
.
├── README.md
├── report.md
├── Makefile
├── pcap_tcp_sniffer.c
├── docs/
│   ├── implementation-notes.md
│   └── packet-structure.md
└── examples/
    └── sample-output.txt
```

## Requirements

- Linux or WSL2
- gcc
- make
- libpcap development headers

Ubuntu 기준 설치:

```bash
sudo apt-get update
sudo apt-get install -y build-essential libpcap-dev
```

## Build

```bash
make
```

빌드가 끝나면 `sniffer` 실행 파일이 생성됩니다.

```bash
make clean
```

## Run

패킷 캡처는 raw socket 권한이 필요하므로 `sudo`로 실행합니다.

```bash
sudo ./sniffer eth0
```

인터페이스 이름을 생략하면 libpcap이 찾은 첫 번째 인터페이스를 사용합니다.

```bash
sudo ./sniffer
```

사용 가능한 인터페이스는 아래 명령으로 확인할 수 있습니다.

```bash
ip link show
```

## Example

HTTP처럼 암호화되지 않은 TCP 트래픽을 발생시키면 payload 내용을 확인할 수 있습니다.

```bash
curl http://neverssl.com
```

출력 예시는 [examples/sample-output.txt](examples/sample-output.txt)에 정리했습니다.

## Implementation Notes

패킷은 아래 순서로 메모리에 들어옵니다.

```text
Ethernet Header -> IPv4 Header -> TCP Header -> Payload
```

Ethernet header는 14 bytes로 고정이지만, IPv4와 TCP header는 option 필드 때문에 길이가 달라질 수 있습니다. 그래서 `sizeof(struct ipheader)`에 의존하지 않고 다음 값을 직접 계산합니다.

```c
int ip_header_len = ip->iph_ihl * 4;
int tcp_header_len = TH_OFF(tcp) * 4;
```

자세한 정리는 아래 문서에 나눠두었습니다.

- [docs/packet-structure.md](docs/packet-structure.md)
- [docs/implementation-notes.md](docs/implementation-notes.md)
- [report.md](report.md)
