# PCAP TCP Sniffer

## 프로젝트 개요

이 프로젝트는 C와 libpcap을 사용해서 TCP 패킷을 직접 캡처하고 분석하는 프로그램이다. 네트워크 인터페이스로 들어오는 packet에서 Ethernet, IPv4, TCP header를 순서대로 읽고, TCP payload가 있으면 터미널에 출력한다.

처음 목표는 단순히 packet 정보를 출력하는 것이었지만, 구현하면서 가장 중요했던 부분은 header의 실제 길이를 계산하는 일이었다. Ethernet header는 고정 길이지만 IPv4와 TCP header는 option 필드 때문에 길이가 달라질 수 있다. 이 부분을 제대로 처리해야 다음 계층의 시작 위치를 정확히 찾을 수 있다.

## 구현 목표

출력 대상으로 잡은 정보는 다음과 같다.

| Layer | 출력 정보 |
| --- | --- |
| Ethernet | source MAC, destination MAC |
| IPv4 | source IP, destination IP |
| TCP | source port, destination port |
| Application | TCP payload message |

캡처 대상은 TCP로 제한했다. `pcap_compile()`과 `pcap_setfilter()`를 사용해서 BPF filter를 적용했고, filter expression은 `tcp`로 두었다.

## libpcap 사용 흐름

프로그램은 아래 순서로 동작한다.

```text
1. 캡처할 네트워크 인터페이스 선택
2. pcap_open_live()로 live capture session 생성
3. BPF filter "tcp" 컴파일
4. filter를 capture session에 적용
5. pcap_loop()로 packet callback 반복 실행
6. 종료 시 pcap resource 정리
```

인터페이스 이름은 실행 인자로 받을 수 있게 했다.

```bash
sudo ./sniffer eth0
```

인자를 생략하면 `pcap_findalldevs()`로 찾은 첫 번째 인터페이스를 사용한다.

## Packet 구조 이해

캡처된 packet은 메모리에서 아래처럼 이어져 있다.

```text
Ethernet Header -> IPv4 Header -> TCP Header -> Payload
```

Ethernet header는 14 bytes라서 시작 위치 계산이 단순하다. 하지만 IPv4와 TCP header는 고정 길이가 아니다.

## IPv4 Header Length

IPv4 header의 길이는 IHL 필드를 사용해서 구한다.

```c
int ip_header_len = ip->iph_ihl * 4;
```

`iph_ihl` 값은 byte 단위가 아니라 4 bytes 단위다. 예를 들어 값이 5면 실제 header 길이는 20 bytes다. IP option이 붙으면 이 값이 커지고, header는 최대 60 bytes까지 늘어날 수 있다.

이 때문에 `sizeof(struct ipheader)`만 사용하면 안 된다. 구조체 크기는 기본 header 기준으로 고정되지만, 실제 packet에는 option이 붙어 있을 수 있기 때문이다. 이 값을 잘못 계산하면 TCP header 시작 위치가 틀어지고, port 번호나 payload 위치도 전부 잘못 읽게 된다.

## TCP Header Length

TCP도 같은 이유로 data offset 필드를 사용한다.

```c
int tcp_header_len = TH_OFF(tcp) * 4;
```

TCP header 역시 기본은 20 bytes지만 timestamp, SACK 같은 option이 붙을 수 있다. 그래서 TCP payload의 시작 위치는 아래처럼 계산했다.

```c
const u_char *payload =
    packet + ETHERNET_HEADER_LEN + ip_header_len + tcp_header_len;
```

Payload 길이는 IP 전체 길이에서 IP header와 TCP header 길이를 빼서 구한다.

```c
size_t payload_len = total_ip_len - ip_header_len - tcp_header_len;
```

## 출력 처리

MAC 주소는 6 bytes 배열을 `xx:xx:xx:xx:xx:xx` 형식으로 출력했다. IP 주소는 `inet_ntop()`을 사용해서 문자열로 변환했다. Port 번호와 IP 전체 길이처럼 network byte order로 들어오는 값은 `ntohs()`로 변환해서 사용했다.

Payload는 최대 1024 bytes까지만 출력한다. 줄바꿈과 printable ASCII는 그대로 보여주고, 터미널 출력이 깨질 수 있는 binary 값은 `.`으로 바꿨다. HTTP/1.1 요청이나 응답처럼 평문으로 오가는 데이터는 이 방식으로도 내용을 확인할 수 있다.

## 방어적으로 처리한 부분

처음에는 packet이 항상 정상적으로 들어온다고 생각하기 쉬운데, 실제로는 캡처 길이가 짧거나 header 값이 이상한 packet도 들어올 수 있다. 그래서 다음 경우는 무시하도록 했다.

- Ethernet header보다 짧은 packet
- IPv4 최소 header보다 짧은 packet
- IP header length가 20 bytes보다 작거나 60 bytes보다 큰 packet
- TCP header length가 20 bytes보다 작거나 60 bytes보다 큰 packet
- 계산한 TCP header 위치가 captured length를 넘어가는 packet

이 검사를 넣어두면 잘린 packet이나 비정상 packet 때문에 잘못된 메모리를 읽는 상황을 줄일 수 있다.

## 빌드와 실행

필요한 패키지는 `gcc`, `make`, `libpcap-dev`다.

```bash
sudo apt-get install -y build-essential libpcap-dev
```

빌드는 `make`로 한다.

```bash
make
```

실행은 root 권한이 필요하다.

```bash
sudo ./sniffer eth0
```

테스트할 때는 다른 터미널에서 HTTP 요청을 발생시키면 payload를 확인하기 쉽다.

```bash
curl http://neverssl.com
```

HTTPS 트래픽은 암호화되어 있으므로 이 프로그램에서 사람이 읽을 수 있는 HTTP message처럼 보이지 않는다.

## 정리

이번 구현을 통해 packet capture 자체보다 header offset 계산이 더 중요하다는 것을 체감했다. Ethernet은 고정 길이라 단순하지만, IPv4와 TCP는 header 안의 길이 필드를 읽어야 다음 layer를 정확히 찾을 수 있다.

결국 이 프로젝트의 핵심은 `pcap_loop()`로 packet을 받는 것보다, 받은 byte stream을 protocol 구조에 맞춰 조심스럽게 해석하는 과정이었다. Wireshark에서 자동으로 보여주던 정보를 C 코드로 직접 계산해 보면서 TCP/IP packet 구조를 더 구체적으로 이해할 수 있었다.
