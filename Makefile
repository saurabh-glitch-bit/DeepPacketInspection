# Simple Makefile — use this if you don't have cmake.
#   make          build both 'dpi' and 'benchmark'
#   make clean    remove built files

CXX      = g++
CXXFLAGS = -std=c++17 -O2 -Wall
LDFLAGS  = -lpcap -pthread

COMMON   = src/inspector.cpp src/signature_engine.cpp

all: dpi benchmark

dpi: src/main.cpp $(COMMON)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

benchmark: src/benchmark.cpp $(COMMON)
	$(CXX) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

clean:
	rm -f dpi benchmark

.PHONY: all clean