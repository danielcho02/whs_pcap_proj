# Packet Structure

이 프로젝트는 Ethernet frame 안의 IPv4/TCP 패킷을 직접 파싱한다. 핵심은 각 계층의 시작 위치를 정확히 계산하는 것이다.

## Layout

```text
packet
  |
  +-- Ethernet Header   14 bytes
  +-- IPv4 Header       20-60 bytes
  +-- TCP Header        20-60 bytes
  +-- Payload           remaining bytes
```

## Ethernet Header

Ethernet header는 14 bytes로 고정이다.

```text
Destination MAC  6 bytes
Source MAC       6 bytes
EtherType        2 bytes
```

`EtherType`이 `0x0800`이면 IPv4 packet이다. 이 프로젝트는 IPv4 TCP packet만 분석하므로 그 외 frame은 무시한다.

## IPv4 Header

IPv4 header는 option 필드 때문에 길이가 고정되어 있지 않다.

```c
int ip_header_len = ip->iph_ihl * 4;
```

`iph_ihl`은 4 bytes 단위로 저장된다. 값이 5면 실제 header 길이는 20 bytes이고, option이 붙으면 최대 60 bytes까지 늘어날 수 있다.

`sizeof(struct ipheader)`에만 의존하면 option이 있는 패킷에서 TCP header 시작 위치를 잘못 계산할 수 있다.

## TCP Header

TCP header도 option 필드 때문에 길이가 달라질 수 있다.

```c
int tcp_header_len = TH_OFF(tcp) * 4;
```

TCP data offset도 4 bytes 단위다. 기본 header는 20 bytes이고, timestamp나 SACK option 등이 붙으면 더 길어진다.

## Payload

Payload 시작 위치는 Ethernet, IPv4, TCP header 길이를 모두 더해서 구한다.

```c
const u_char *payload =
    packet + ETHERNET_HEADER_LEN + ip_header_len + tcp_header_len;
```

Payload 길이는 IPv4 전체 길이에서 IP/TCP header 길이를 빼서 계산한다.

```c
size_t payload_len = total_ip_len - ip_header_len - tcp_header_len;
```

캡처된 packet 길이가 실제 packet 길이보다 짧을 수 있으므로, 코드는 `header->caplen`을 기준으로 한 번 더 범위를 확인한다.
