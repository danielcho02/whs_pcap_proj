<div align="center">

<h1>PCAP TCP Sniffer</h1>

<p><strong>C와 libpcap으로 구현한 TCP 패킷 분석기</strong></p>

<p>네트워크 인터페이스에서 TCP 패킷을 직접 캡처하고,<br>
Ethernet / IPv4 / TCP 헤더와 payload를 바이트 단위로 파싱합니다.</p>

<p>
  <img alt="C" src="https://img.shields.io/badge/C-00599C?style=flat-square&logo=c&logoColor=white">
  <img alt="libpcap" src="https://img.shields.io/badge/libpcap-packet_capture-2E7D32?style=flat-square">
  <img alt="Linux" src="https://img.shields.io/badge/Linux-111111?style=flat-square&logo=linux&logoColor=white">
  <img alt="Makefile" src="https://img.shields.io/badge/Makefile-build-6D4C41?style=flat-square">
  <img alt="TCP/IP" src="https://img.shields.io/badge/TCP%2FIP-header_parsing-1565C0?style=flat-square">
</p>

</div>

---

## Overview

이 프로젝트는 PCAP API를 사용해 live network traffic을 캡처하고, TCP 패킷의 주요 정보를 직접 해석하는 작은 네트워크 보안 실습 프로젝트입니다.

Wireshark가 자동으로 보여주는 정보를 C 코드에서 직접 계산해 보는 데 초점을 두었습니다. 특히 IPv4 IHL과 TCP Data Offset을 사용해 가변 길이 헤더를 처리하는 부분이 핵심입니다.

```text
Ethernet Header -> IPv4 Header -> TCP Header -> Payload
```

## Tech Stack

| Category | Stack |
| --- | --- |
| Language | C |
| Packet Capture | libpcap |
| Filter | BPF, `tcp` expression |
| Protocol | Ethernet, IPv4, TCP |
| Build | GCC, Makefile |
| Runtime | Linux, WSL2 |
| Test Traffic | HTTP request with `curl` |

## Features

| Feature | Description |
| --- | --- |
| Live Capture | 지정한 네트워크 인터페이스에서 실시간 패킷 캡처 |
| TCP Filtering | BPF filter로 TCP 패킷만 선별 |
| Ethernet Parsing | source / destination MAC 주소 출력 |
| IPv4 Parsing | source / destination IP 주소 출력 |
| TCP Parsing | source / destination port 출력 |
| Payload Preview | HTTP 같은 평문 TCP payload를 최대 1024 bytes까지 출력 |
| Defensive Parsing | 짧게 캡처된 packet, 비정상 header length 방어 |

## Quick Start

### 1. Install Dependencies

```bash
sudo apt-get update
sudo apt-get install -y build-essential libpcap-dev
```

### 2. Build

```bash
make
```

### 3. Run

```bash
sudo ./sniffer eth0
```

인터페이스 이름을 모르면 아래 명령으로 확인할 수 있습니다.

```bash
ip link show
```

인터페이스 인자를 생략하면 libpcap이 찾은 첫 번째 인터페이스를 사용합니다.

```bash
sudo ./sniffer
```

### 4. Generate HTTP Traffic

다른 터미널에서 평문 HTTP 요청을 보내면 payload를 확인하기 쉽습니다.

```bash
curl http://neverssl.com
```

## Sample Output

```text
============================================================
[Ethernet Header]
  Src MAC : 00:15:5d:12:34:56
  Dst MAC : 00:15:5d:65:43:21
[IP Header]
  Src IP  : 172.20.10.2
  Dst IP  : 34.223.124.45
[TCP Header]
  Src Port: 53342
  Dst Port: 80
[Message]
GET / HTTP/1.1
Host: neverssl.com
User-Agent: curl/8.5.0
Accept: */*
```

더 긴 예시는 [examples/sample-output.txt](examples/sample-output.txt)에 정리했습니다.

## Core Implementation

### Variable Header Length

Ethernet header는 14 bytes로 고정이지만 IPv4와 TCP header는 option 필드 때문에 길이가 달라질 수 있습니다. 그래서 고정된 구조체 크기에 의존하지 않고 packet 내부의 length field를 사용합니다.

```c
int ip_header_len = ip->iph_ihl * 4;
int tcp_header_len = TH_OFF(tcp) * 4;
```

### Payload Offset

Payload 시작 위치는 각 header의 실제 길이를 더해서 계산합니다.

```c
const u_char *payload =
    packet + ETHERNET_HEADER_LEN + ip_header_len + tcp_header_len;
```

### Packet Safety

캡처된 packet이 항상 정상이라고 가정하지 않고, 최소 header 길이와 captured length를 먼저 확인합니다. 이 검사를 통해 잘린 packet이나 비정상 packet에서 잘못된 메모리를 읽는 상황을 줄였습니다.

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

## Documents

| File | Description |
| --- | --- |
| [report.md](report.md) | 구현 과정과 학습 내용을 정리한 기록 |
| [docs/packet-structure.md](docs/packet-structure.md) | Ethernet / IPv4 / TCP packet 구조 정리 |
| [docs/implementation-notes.md](docs/implementation-notes.md) | libpcap 흐름, BPF filter, 권한, payload 처리 정리 |
| [examples/sample-output.txt](examples/sample-output.txt) | 익명화한 실행 출력 예시 |

## Notes

- 라이브 패킷 캡처는 raw socket 권한이 필요하므로 일반적으로 `sudo`로 실행합니다.
- HTTPS payload는 암호화되어 있어 사람이 읽을 수 있는 HTTP message로 출력되지 않습니다.
- 이 프로젝트는 TCP/IP header parsing 학습을 목적으로 하며, 저장된 pcap 파일 분석기가 아니라 live capture 기반 sniffer입니다.

## Cleanup

```bash
make clean
```
