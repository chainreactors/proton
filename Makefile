UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
	LIB_EXT := dylib
else ifeq ($(OS),Windows_NT)
	LIB_EXT := dll
else
	LIB_EXT := so
endif

LIB_NAME := libproton.$(LIB_EXT)
RE2_TAGS := re2_cgo re2_static

.PHONY: libproton libproton-static clean

libproton:
	CGO_ENABLED=1 go build -tags "$(RE2_TAGS)" -buildmode=c-shared -o $(LIB_NAME) ./cmd/export/

libproton-static:
	CGO_ENABLED=1 go build -tags "$(RE2_TAGS)" -buildmode=c-archive -o libproton.a ./cmd/export/

clean:
	rm -f libproton.so libproton.dylib libproton.dll libproton.a libproton.h
