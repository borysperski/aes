#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "aes.h"

typedef enum {
    ECB,
    CBC,
    CTR
} mode_of_operation_t;

typedef struct {
    mode_of_operation_t m;
    const char *name;
    const char *key;
    const char *iv;
    const char *pt;
    const char *ct;
} test_vector_t;

size_t hex2bin(const char *hex, uint8_t *bin)
{
    size_t len = 0;

    while (*hex) {
        uint8_t v[2];
        int i;

        for (i = 0; i < 2; ++i) {
            uint8_t c = (uint8_t) hex[i];

            if ('0' <= c && c <= '9')
                v[i] = c - '0';
            else
                v[i] = c - 'a' + 10;
        }

        bin[len++] = (v[0] << 4) | v[1];
        hex += 2;
    }

    return len;
}

int check(const char *name, const char *operation, const uint8_t *in,
          const uint8_t *out, size_t len)
{
    if (memcmp(in, out, len)) {
       printf("FAIL: %s.%s\n", name, operation);
       return 1;
    }

    printf("PASS: %s.%s\n", name, operation);
    return 0;
}

int test(const test_vector_t *tv)
{
    uint8_t key[32], iv[16], pt[64], ct[64], buf[64];
    size_t key_len = hex2bin(tv->key, key);
    size_t len = hex2bin(tv->pt, pt);
    int ret = 0;
    key_size_t s;

    hex2bin(tv->ct, ct);

    switch (key_len) {
    case 16:
        s = AES_128;
        break;
    case 24:
        s = AES_192;
        break;
    case 32:
        s = AES_256;
        break;
    default:
        return 1;
    }

    switch (tv->m) {
    case ECB:
        memcpy(buf, pt, len);
        aes_ecb_encrypt(s, key, buf);
        ret += check(tv->name, "Encrypt", buf, ct, len);

        memcpy(buf, ct, len);
        aes_ecb_decrypt(s, key, buf);
        ret += check(tv->name, "Decrypt", buf, pt, len);
        break;
    case CBC:
        hex2bin(tv->iv, iv);

        memcpy(buf, pt, len);
        aes_cbc_encrypt(s, key, buf, len, iv);
        ret += check(tv->name, "Encrypt", buf, ct, len);

        memcpy(buf, ct, len);
        aes_cbc_decrypt(s, key, buf, len, iv);
        ret += check(tv->name, "Decrypt", buf, pt, len);
        break;
    case CTR:
        hex2bin(tv->iv, iv);

        memcpy(buf, pt, len);
        aes_ctr_crypt(s, key, buf, len, iv);
        ret += check(tv->name, "Encrypt", buf, ct, len);

        memcpy(buf, ct, len);
        aes_ctr_crypt(s, key, buf, len, iv);
        ret += check(tv->name, "Decrypt", buf, pt, len);
    }

    return ret;
}

int main()
{
    const test_vector_t test_vectors[] = {
        {
            ECB,
            "ECB-AES128",
            "2b7e151628aed2a6abf7158809cf4f3c",
            NULL,
            "6bc1bee22e409f96e93d7e117393172a",
            "3ad77bb40d7a3660a89ecaf32466ef97"
        },
        {
            ECB,
            "ECB-AES192",
            "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            NULL,
            "6bc1bee22e409f96e93d7e117393172a",
            "bd334f1d6e45f25ff712a214571fa5cc"
        },
        {
            ECB,
            "ECB-AES256",
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            NULL,
            "6bc1bee22e409f96e93d7e117393172a",
            "f3eed1bdb5d2a03c064b5a7e3db181f8"
        },
        {
            CBC,
            "CBC-AES128",
            "2b7e151628aed2a6abf7158809cf4f3c",
            "000102030405060708090a0b0c0d0e0f",
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
            "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
            "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7"
        },
        {
            CBC,
            "CBC-AES192",
            "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            "000102030405060708090a0b0c0d0e0f",
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
            "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a"
            "571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd"
        },
        {
            CBC,
            "CBC-AES256",
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            "000102030405060708090a0b0c0d0e0f",
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
            "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
            "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b"
        },
        {
            CTR,
            "CTR-AES128",
            "2b7e151628aed2a6abf7158809cf4f3c",
            "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
            "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff"
            "5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee"
        },
        {
            CTR,
            "CTR-AES192",
            "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
            "1abc932417521ca24f2b0459fe7e6e0b090339ec0aa6faefd5ccc2c6f4ce8e94"
            "1e36b26bd1ebc670d1bd1d665620abf74f78a7f6d29809585a97daec58c6b050"
        },
        {
            CTR,
            "CTR-AES256",
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
            "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5"
            "2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6"
        }
    };
    int ret = 0;
    size_t i;

    for (i = 0; i < sizeof(test_vectors) / sizeof(test_vector_t); ++i)
        ret += test(&test_vectors[i]);

    return ret;
}
