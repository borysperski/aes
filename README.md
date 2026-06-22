# AES Implementation

A minimal AES implementation in C89 supporting 128/192/256-bit keys and ECB, CBC and CTR modes.

## API

```c
typedef enum { AES_128, AES_192, AES_256 } key_size_t;

void aes_ecb_encrypt(key_size_t s, const uint8_t *key, uint8_t *buf);
void aes_ecb_decrypt(key_size_t s, const uint8_t *key, uint8_t *buf);

void aes_cbc_encrypt(key_size_t s, const uint8_t *key, uint8_t *buf, size_t len,
                     const uint8_t *iv);
void aes_cbc_decrypt(key_size_t s, const uint8_t *key, uint8_t *buf, size_t len,
                     const uint8_t *iv);

void aes_ctr_crypt(key_size_t s, const uint8_t *key, uint8_t *buf, size_t len,
                   const uint8_t *iv);
```

When using CBC `len` must be a multiple of 16.

## Build

```
gcc -O3 aes.c test.c -o test

gcc -O3 -DAES_USE_MUL_LOOKUP_TABLES aes.c test.c -o test
```

Defining `AES_USE_MUL_LOOKUP_TABLES` replaces runtime GF(2<sup>8</sup>) multiplication with precomputed lookup tables for faster execution.

## Test

Test vectors are taken from **NIST SP 800-38A** to validate correctness across all supported key sizes and modes of operation.

```shell
# build and run tests
make
```

## References

- https://en.wikipedia.org/wiki/Advanced_Encryption_Standard
- https://csrc.nist.gov/pubs/fips/197/final
- https://csrc.nist.gov/pubs/sp/800/38/a/final