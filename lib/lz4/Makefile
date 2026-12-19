ccflags-y += -O3 \
    -DLZ4_FREESTANDING=1 -DLZ4_HEAPMODE=0 -DLZ4HC_HEAPMODE=0 \
    -DLZ4_memcpy=__builtin_memcpy \
    -DLZ4_memset=__builtin_memset \
    -DLZ4_memmove=__builtin_memmove \
    -DLZ4_FORCE_NOINLINE='static __attribute__((__noinline__))'

obj-y += lz4.o
obj-$(CONFIG_LZ4HC_COMPRESS) += lz4hc.o
