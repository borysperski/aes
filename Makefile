CC=gcc
CFLAGS=-O3 -Wall -Wextra -Wconversion -pedantic-errors -std=c89

all: clean test test-mul-lookup-tables

test:
	$(CC) $(CFLAGS) aes.c test.c -o $@
	./$@

test-mul-lookup-tables:
	$(CC) $(CFLAGS) -DAES_USE_MUL_LOOKUP_TABLES aes.c test.c -o $@
	./$@

clean:
	rm -f test test-mul-lookup-tables
