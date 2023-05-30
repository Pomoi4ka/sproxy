CC=cc
CXX=g++
CFLAGS=-Wall -Wextra -Wswitch-enum -pipe -pedantic -O3 -fshort-enums -ggdb
OBJS=src/main.o

.SUFFIXES: .c .cpp .o

build: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS)

.c.o:
	$(CC) $(CFLAGS) -c -o $@ $<

.cpp.o:
	$(CXX) $(CFLAGS) -c -o $@ $<
