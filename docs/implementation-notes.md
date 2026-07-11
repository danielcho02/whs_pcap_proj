# Implementation Notes

## libpcap Flow

프로그램의 흐름은 단순하게 유지했다.

```text
pcap_findalldevs()
pcap_open_live()
pcap_lookupnet()
pcap_compile()
pcap_setfilter()
pcap_loop()
pcap_close()
```

인터페이스 이름을 인자로 넘기면 해당 인터페이스를 사용하고, 인자가 없으면 libpcap이 찾은 첫 번째 인터페이스를 사용한다.

## BPF Filter

캡처 필터는 `tcp` 하나만 사용한다.

```c
const char filter_exp[] = "tcp";
```

BPF filter는 커널 쪽에서 먼저 적용된다. TCP가 아닌 packet을 user space까지 복사하지 않아도 되므로 불필요한 처리 비용을 줄일 수 있다.

콜백 내부에서도 `iph_protocol != IPPROTO_TCP`인 경우를 다시 확인한다. 필터가 이미 걸려 있어도, packet parser는 입력을 신뢰하지 않는 쪽이 안전하다.

## Privilege

라이브 패킷 캡처는 일반적으로 raw socket 권한이 필요하다. 그래서 실행은 `sudo`를 기준으로 안내한다.

```bash
sudo ./sniffer eth0
```

권한이 없으면 `pcap_open_live()`에서 permission error가 발생한다.

## Payload Output

HTTP/1.1 같은 평문 트래픽은 payload를 그대로 출력해도 의미 있는 문자열을 확인할 수 있다.

반대로 HTTPS나 HTTP/2처럼 암호화되었거나 binary frame 기반인 트래픽은 이 프로그램만으로 application message를 사람이 읽을 수 있게 해석하기 어렵다. 이 프로젝트의 payload 출력은 "복호화"나 "프로토콜별 디코딩"이 아니라 캡처된 TCP payload를 안전하게 터미널에 보여주는 기능이다.

## Defensive Checks

캡처된 packet은 항상 완전하다고 가정하지 않았다.

- Ethernet header보다 짧으면 무시
- IPv4 최소 header보다 짧으면 무시
- IP/TCP header length가 정상 범위를 벗어나면 무시
- TCP header 위치가 캡처된 길이를 넘어가면 무시
- payload 출력 길이는 실제 IP length와 captured length 중 더 작은 쪽에 맞춤

이 검증 덕분에 snaplen, 비정상 packet, 잘린 packet 때문에 parser가 잘못된 메모리를 읽을 가능성을 줄일 수 있다.
