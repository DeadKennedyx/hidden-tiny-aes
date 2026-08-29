#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "aes.h"

#define TABLE_XOR_KEY 0xA7
#define ENC_BYTE(x) ((uint8_t)((x) ^ TABLE_XOR_KEY))

static void print_hex(const uint8_t* data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        printf("%02X ", data[i]);
    }

    printf("\n");
}


static size_t pkcs7_pad(uint8_t* buffer, size_t len, size_t capacity)
{
    size_t padding = AES_BLOCKLEN - (len % AES_BLOCKLEN);

    if (len + padding > capacity) {
        return 0;
    }

    for (size_t i = 0; i < padding; i++) {
        buffer[len + i] = (uint8_t)padding;
    }

    return len + padding;
}

static size_t pkcs7_unpad(uint8_t* buffer, size_t len)
{
    if (len == 0 || len % AES_BLOCKLEN != 0) {
        return 0;
    }

    uint8_t padding = buffer[len - 1];

    if (padding == 0 || padding > AES_BLOCKLEN) {
        return 0;
    }

    for (size_t i = 0; i < padding; i++) {
        if (buffer[len - 1 - i] != padding) {
            return 0;
        }
    }

    return len - padding;
}


int main(void)
{
    uint8_t key[AES_KEYLEN] = {
        0x00, 0x01, 0x02, 0x03,
        0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B,
        0x0C, 0x0D, 0x0E, 0x0F,

        0x10, 0x11, 0x12, 0x13,
        0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B,
        0x1C, 0x1D, 0x1E, 0x1F
    };

    uint8_t iv[AES_BLOCKLEN] = {
        0x10, 0x11, 0x12, 0x13,
        0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B,
        0x1C, 0x1D, 0x1E, 0x1F
    };

    uint8_t buffer[128] = { 0 };

    const char* message =
        "Hello from tiny-AES. This message is longer than one block!";

    size_t message_len = strlen(message);

    memcpy(buffer, message, message_len);

    printf("Original text:\n%s\n\n", message);

    printf("Original bytes:\n");
    print_hex(buffer, message_len);

    size_t padded_len =
        pkcs7_pad(buffer, message_len, sizeof(buffer));

    if (padded_len == 0) {
        printf("Padding failed.\n");
        return 1;
    }

    printf("\nPadded bytes (%zu bytes):\n", padded_len);
    print_hex(buffer, padded_len);

    struct AES_ctx ctx;

    AES_init_ctx_iv(&ctx, key, iv);

    AES_CBC_encrypt_buffer(&ctx, buffer, padded_len);

    printf("\nCiphertext:\n");
    print_hex(buffer, padded_len);

    AES_init_ctx_iv(&ctx, key, iv);

    AES_CBC_decrypt_buffer(&ctx, buffer, padded_len);

    printf("\nDecrypted padded bytes:\n");
    print_hex(buffer, padded_len);

    size_t decrypted_len =
        pkcs7_unpad(buffer, padded_len);

    if (decrypted_len == 0) {
        printf("Invalid padding.\n");
        return 1;
    }

    printf("\nDecrypted text:\n");
    printf("%.*s\n", (int)decrypted_len, buffer);

    return 0;
}