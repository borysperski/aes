#ifndef AES_H
#define AES_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    AES_128,
    AES_192,
    AES_256
} key_size_t;

void aes_ecb_encrypt(key_size_t s, const uint8_t *key, uint8_t *buf);

void aes_ecb_decrypt(key_size_t s, const uint8_t *key, uint8_t *buf);

void aes_cbc_encrypt(key_size_t s, const uint8_t *key, uint8_t *buf, size_t len,
                     const uint8_t *iv);

void aes_cbc_decrypt(key_size_t s, const uint8_t *key, uint8_t *buf, size_t len,
                     const uint8_t *iv);

void aes_ctr_crypt(key_size_t s, const uint8_t *key, uint8_t *buf, size_t len,
                   const uint8_t *iv);

#endif
