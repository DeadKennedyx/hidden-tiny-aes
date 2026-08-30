# hidden-tiny-aes

An AES-256-CBC experiment based on [tiny-AES-c](https://github.com/kokke/tiny-AES-c). It stores XOR-encoded forward and inverse S-box tables in the executable, reconstructs them when an AES context is initialized, generates round constants during key expansion, and fully unrolls the encryption and decryption round schedules.

The transformation changes a recognizable on-disk table signature without changing the AES computation.

## Build and run

Open `tiny-aes.slnx` in Visual Studio and build the console project, or compile it directly with a C compiler:

```sh
gcc -std=c11 -Wall -Wextra -Wpedantic main.c aes.c -o hidden-tiny-aes
./hidden-tiny-aes
```

The demo pads a fixed message with PKCS#7, encrypts it in place with AES-256-CBC, decrypts it, validates the padding, and prints the recovered text.

## Attribution

The AES implementation is derived from [kokke/tiny-AES-c](https://github.com/kokke/tiny-AES-c), released into the public domain under the Unlicense. See `unlicense.txt`.
