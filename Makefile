CC      = gcc
CFLAGS  = -Wall -Wextra -g -Iinclude $(shell pkg-config --cflags libpcap)
LDFLAGS = $(shell pkg-config --libs libpcap)
SRC     = $(wildcard src/*.c)
OBJ     = $(SRC:src/%.c=build/%.o)
TARGET  = nettrace

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(OBJ) -o $@ $(LDFLAGS)

build/%.o: src/%.c | build
	$(CC) $(CFLAGS) -c $< -o $@

build:
	mkdir -p build

clean:
	rm -rf build $(TARGET)

.PHONY: all clean

test: build/packet_parser.o | build
	$(CC) $(CFLAGS) tests/test_parser.c build/packet_parser.o -o build/test_parser
	./build/test_parser
.PHONY: test
