CC ?= cc
CFLAGS ?= -O2
CPPFLAGS ?=
LDFLAGS ?=
OUT ?= devmon-runtime

.PHONY: all clean

all: $(OUT)

$(OUT): devmon-runtime.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c99 -Wall -Wextra -Werror \
		$(LDFLAGS) -o $@ $<

clean:
	rm -f $(OUT)
