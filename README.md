# hidden-tiny-aes

An AES-256-CBC experiment based on [tiny-AES-c](https://github.com/kokke/tiny-AES-c). It stores XOR-encoded forward and inverse S-box tables in the executable, then reconstructs the standard tables when an AES context is initialized.

The transformation changes a recognizable on-disk table signature without changing the AES computation. It is a static-analysis experiment, not a security boundary: the decoded tables and AES behavior remain observable at runtime.

## Build and run

Open `tiny-aes.slnx` in Visual Studio and build the console project, or compile it directly with a C compiler:

```sh
gcc -std=c11 -Wall -Wextra -Wpedantic main.c aes.c -o hidden-tiny-aes
./hidden-tiny-aes
```

The demo pads a fixed message with PKCS#7, encrypts it in place with AES-256-CBC, decrypts it, validates the padding, and prints the recovered text.

## Scope

The key and IV in `main.c` are fixed test values. Replace them with appropriately generated values and use an authenticated construction before adapting this code beyond the experiment.

## Attribution

The AES implementation is derived from [kokke/tiny-AES-c](https://github.com/kokke/tiny-AES-c), released into the public domain under the Unlicense. See `unlicense.txt`.
