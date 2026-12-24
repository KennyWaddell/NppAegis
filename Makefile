CC       = gcc
CXX      = g++
WINDRES  = windres
TARGET   = build/NppAegis.dll

ifeq ($(OS),Windows_NT)
    CLI_TARGET  = build/aegis.exe
    WIN_DEFS    = -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0601 -DNTDDI_VERSION=0x06010000
    CLI_LDFLAGS = -s -static -static-libgcc -static-libstdc++ -Wl,--nxcompat -Wl,--dynamicbase -Wl,--high-entropy-va
    CLI_LIBS    = -lbcrypt -lkernel32 -lshell32
else
    CLI_TARGET  = build/aegis
    WIN_DEFS    = -D_POSIX_C_SOURCE=200809L
    CLI_LDFLAGS = -s
    CLI_LIBS    =
endif

INCLUDES = -Iinclude -Ithird_party/npp -Ithird_party/monocypher -Ithird_party/miniz -Ithird_party/mlkem1024 -Ithird_party/pqclean_common

CFLAGS   = -O2 -Wall -Wextra -std=c11 -MMD -MP -fstack-protector-strong -fno-strict-overflow -D_FORTIFY_SOURCE=2 $(WIN_DEFS) $(INCLUDES)
CXXFLAGS = -O2 -Wall -Wextra -std=c++17 -MMD -MP -fstack-protector-strong -fno-strict-overflow -D_FORTIFY_SOURCE=2 -D_GLIBCXX_ASSERTIONS $(WIN_DEFS) $(INCLUDES)
LDFLAGS  = -shared -s -static -static-libgcc -static-libstdc++ -Wl,--kill-at -Wl,--nxcompat -Wl,--dynamicbase -Wl,--high-entropy-va
LIBS     = -lbcrypt -lwtsapi32 -lshell32 -luser32 -lgdi32 -lkernel32 -lcomdlg32

C_SRCS   = third_party/monocypher/monocypher.c \
           third_party/miniz/miniz.c \
           third_party/pqclean_common/fips202.c \
           $(wildcard third_party/mlkem1024/*.c)

CXX_SRCS = $(wildcard src/*.cpp)
CORE_CXX_SRCS = src/AegisCrypto.cpp src/AegisRandom.cpp src/AegisLang.cpp src/AegisConfig.cpp src/randombytes_win.cpp
CLI_CORE_SRCS = src/AegisCrypto.cpp src/AegisRandom.cpp src/randombytes_win.cpp

OBJS     = $(patsubst %.c,build/%.o,$(C_SRCS)) \
           $(patsubst %.cpp,build/%.o,$(CXX_SRCS)) \
           build/src/NppAegis.res.o

CORE_OBJS = $(patsubst %.c,build/%.o,$(C_SRCS)) \
            $(patsubst %.cpp,build/%.o,$(CORE_CXX_SRCS))

CLI_OBJS  = $(patsubst %.c,build/%.o,$(C_SRCS)) \
            $(patsubst %.cpp,build/%.o,$(CLI_CORE_SRCS)) \
            build/cli/main.o

all: $(TARGET)

$(TARGET): $(OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(LDFLAGS) -o $@ $^ $(LIBS)

build/src/NppAegis.res.o: src/NppAegis.rc include/Resource.h
	@mkdir -p $(dir $@)
	$(WINDRES) -Iinclude $< -O coff -o $@

build/test_crypto.exe: $(CORE_OBJS) build/tests/test_crypto.o
	@mkdir -p $(dir $@)
	$(CXX) -static -static-libgcc -static-libstdc++ -o $@ $^ $(LIBS)

test: build/test_crypto.exe
	./build/test_crypto.exe

cli: $(CLI_TARGET)

$(CLI_TARGET): $(CLI_OBJS)
	@mkdir -p $(dir $@)
	$(CXX) $(CLI_LDFLAGS) -o $@ $^ $(CLI_LIBS)

test-cli: $(CLI_TARGET)
	sh tests/test_cli.sh ./$(CLI_TARGET)

build/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

build/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

clean:
	rm -rf build

DEPS     = $(OBJS:.o=.d) $(CLI_OBJS:.o=.d) build/tests/test_crypto.d

-include $(DEPS)

.PHONY: all clean test cli test-cli
