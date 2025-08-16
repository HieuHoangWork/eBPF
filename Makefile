BPFT ?= $(shell command -v bpftool 2>/dev/null || echo /usr/lib/linux-tools-$(shell uname -r)/bpftool)
BPF_CLANG ?= clang
CC ?= gcc

PKG_CONFIG ?= pkg-config
PKG_CONFIG_PATH ?= /usr/local/lib/pkgconfig:$(PKG_CONFIG_PATH)

BPF_CFLAGS = -O2 -g -target bpf -Wall -Werror -D__TARGET_ARCH_x86
CFLAGS     = -O2 -g -Wall -Wextra
INCS       = $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_PATH) $(PKG_CONFIG) --cflags libbpf)
LIBS       = $(shell PKG_CONFIG_PATH=$(PKG_CONFIG_PATH) $(PKG_CONFIG) --libs libbpf) -lelf -lz

all: filemon

vmlinux.h:
	$(BPFT) btf dump file /sys/kernel/btf/vmlinux format c > $@

filemon.bpf.o: filemon.bpf.c shared.h vmlinux.h
	$(BPF_CLANG) $(BPF_CFLAGS) -I. $(INCS) -c $< -o $@

filemon.skel.h: filemon.bpf.o
	$(BPFT) gen skeleton $< > $@

filemon: filemon_user.c filemon.skel.h shared.h
	$(CC) $(CFLAGS) -I. $(INCS) $< -o $@ $(LIBS)

clean:
	rm -f filemon *.o vmlinux.h filemon.skel.h

.PHONY: all clean
