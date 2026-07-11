CC = gcc
CFLAGS = -Wall -Wextra -std=gnu99 -O2
LDLIBS = -lpcap

TARGET := sniffer
SRC := pcap_tcp_sniffer.c

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

clean:
	rm -f $(TARGET)
