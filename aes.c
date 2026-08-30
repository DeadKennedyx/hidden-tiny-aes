/*

This is an implementation of the AES algorithm, specifically ECB, CTR and CBC mode.
Block size can be chosen in aes.h - available choices are AES128, AES192, AES256.

The implementation is verified against the test vectors in:
  National Institute of Standards and Technology Special Publication 800-38A 2001 ED

ECB-AES128
----------

  plain-text:
    6bc1bee22e409f96e93d7e117393172a
    ae2d8a571e03ac9c9eb76fac45af8e51
    30c81c46a35ce411e5fbc1191a0a52ef
    f69f2445df4f9b17ad2b417be66c3710

  key:
    2b7e151628aed2a6abf7158809cf4f3c

  resulting cipher
    3ad77bb40d7a3660a89ecaf32466ef97
    f5d3d58503b9699de785895a96fdbaaf
    43b1cd7f598ece23881b00e3ed030688
    7b0c785e27e8ad3f8223207104725dd4


NOTE:   String length must be evenly divisible by 16byte (str_len % 16 == 0)
        You should pad the end of the string with zeros if this is not the case.
        For AES192/256 the key size is proportionally larger.

*/


/*****************************************************************************/
/* Includes:                                                                 */
/*****************************************************************************/
#include <string.h> // CBC mode, for memset
#include "aes.h"

/*****************************************************************************/
/* Defines:                                                                  */
/*****************************************************************************/
// The number of columns comprising a state in AES. This is a constant in AES. Value=4
#define Nb 4

#define TABLE_XOR_KEY 0xA7
#define ENC_BYTE(x) ((uint8_t)((x) ^ TABLE_XOR_KEY))

#if defined(AES256) && (AES256 == 1)
    #define Nk 8
    #define Nr 14
#elif defined(AES192) && (AES192 == 1)
    #define Nk 6
    #define Nr 12
#else
    #define Nk 4        // The number of 32 bit words in a key.
    #define Nr 10       // The number of rounds in AES Cipher.
#endif

// jcallan@github points out that declaring Multiply as a function
// reduces code size considerably with the Keil ARM compiler.
// See this link for more information: https://github.com/kokke/tiny-AES-C/pull/3
#ifndef MULTIPLY_AS_A_FUNCTION
  #define MULTIPLY_AS_A_FUNCTION 0
#endif




/*****************************************************************************/
/* Private variables:                                                        */
/*****************************************************************************/
// state - array holding the intermediate results during decryption.
typedef uint8_t state_t[4][4];

// The lookup-tables are marked const so they can be placed in read-only storage instead of RAM
// The numbers below can be computed dynamically trading ROM for RAM -
// This can be useful in (embedded) bootloader applications, where ROM is often limited.
static const uint8_t encoded_sbox[256] = {
  //0     1    2      3     4    5     6     7      8    9     A      B    C     D     E     F
  ENC_BYTE(0x63), ENC_BYTE(0x7c), ENC_BYTE(0x77), ENC_BYTE(0x7b), ENC_BYTE(0xf2), ENC_BYTE(0x6b), ENC_BYTE(0x6f), ENC_BYTE(0xc5), ENC_BYTE(0x30), ENC_BYTE(0x01), ENC_BYTE(0x67), ENC_BYTE(0x2b), ENC_BYTE(0xfe), ENC_BYTE(0xd7), ENC_BYTE(0xab), ENC_BYTE(0x76),
  ENC_BYTE(0xca), ENC_BYTE(0x82), ENC_BYTE(0xc9), ENC_BYTE(0x7d), ENC_BYTE(0xfa), ENC_BYTE(0x59), ENC_BYTE(0x47), ENC_BYTE(0xf0), ENC_BYTE(0xad), ENC_BYTE(0xd4), ENC_BYTE(0xa2), ENC_BYTE(0xaf), ENC_BYTE(0x9c), ENC_BYTE(0xa4), ENC_BYTE(0x72), ENC_BYTE(0xc0),
  ENC_BYTE(0xb7), ENC_BYTE(0xfd), ENC_BYTE(0x93), ENC_BYTE(0x26), ENC_BYTE(0x36), ENC_BYTE(0x3f), ENC_BYTE(0xf7), ENC_BYTE(0xcc), ENC_BYTE(0x34), ENC_BYTE(0xa5), ENC_BYTE(0xe5), ENC_BYTE(0xf1), ENC_BYTE(0x71), ENC_BYTE(0xd8), ENC_BYTE(0x31), ENC_BYTE(0x15),
  ENC_BYTE(0x04), ENC_BYTE(0xc7), ENC_BYTE(0x23), ENC_BYTE(0xc3), ENC_BYTE(0x18), ENC_BYTE(0x96), ENC_BYTE(0x05), ENC_BYTE(0x9a), ENC_BYTE(0x07), ENC_BYTE(0x12), ENC_BYTE(0x80), ENC_BYTE(0xe2), ENC_BYTE(0xeb), ENC_BYTE(0x27), ENC_BYTE(0xb2), ENC_BYTE(0x75),
  ENC_BYTE(0x09), ENC_BYTE(0x83), ENC_BYTE(0x2c), ENC_BYTE(0x1a), ENC_BYTE(0x1b), ENC_BYTE(0x6e), ENC_BYTE(0x5a), ENC_BYTE(0xa0), ENC_BYTE(0x52), ENC_BYTE(0x3b), ENC_BYTE(0xd6), ENC_BYTE(0xb3), ENC_BYTE(0x29), ENC_BYTE(0xe3), ENC_BYTE(0x2f), ENC_BYTE(0x84),
  ENC_BYTE(0x53), ENC_BYTE(0xd1), ENC_BYTE(0x00), ENC_BYTE(0xed), ENC_BYTE(0x20), ENC_BYTE(0xfc), ENC_BYTE(0xb1), ENC_BYTE(0x5b), ENC_BYTE(0x6a), ENC_BYTE(0xcb), ENC_BYTE(0xbe), ENC_BYTE(0x39), ENC_BYTE(0x4a), ENC_BYTE(0x4c), ENC_BYTE(0x58), ENC_BYTE(0xcf),
  ENC_BYTE(0xd0), ENC_BYTE(0xef), ENC_BYTE(0xaa), ENC_BYTE(0xfb), ENC_BYTE(0x43), ENC_BYTE(0x4d), ENC_BYTE(0x33), ENC_BYTE(0x85), ENC_BYTE(0x45), ENC_BYTE(0xf9), ENC_BYTE(0x02), ENC_BYTE(0x7f), ENC_BYTE(0x50), ENC_BYTE(0x3c), ENC_BYTE(0x9f), ENC_BYTE(0xa8),
  ENC_BYTE(0x51), ENC_BYTE(0xa3), ENC_BYTE(0x40), ENC_BYTE(0x8f), ENC_BYTE(0x92), ENC_BYTE(0x9d), ENC_BYTE(0x38), ENC_BYTE(0xf5), ENC_BYTE(0xbc), ENC_BYTE(0xb6), ENC_BYTE(0xda), ENC_BYTE(0x21), ENC_BYTE(0x10), ENC_BYTE(0xff), ENC_BYTE(0xf3), ENC_BYTE(0xd2),
  ENC_BYTE(0xcd), ENC_BYTE(0x0c), ENC_BYTE(0x13), ENC_BYTE(0xec), ENC_BYTE(0x5f), ENC_BYTE(0x97), ENC_BYTE(0x44), ENC_BYTE(0x17), ENC_BYTE(0xc4), ENC_BYTE(0xa7), ENC_BYTE(0x7e), ENC_BYTE(0x3d), ENC_BYTE(0x64), ENC_BYTE(0x5d), ENC_BYTE(0x19), ENC_BYTE(0x73),
  ENC_BYTE(0x60), ENC_BYTE(0x81), ENC_BYTE(0x4f), ENC_BYTE(0xdc), ENC_BYTE(0x22), ENC_BYTE(0x2a), ENC_BYTE(0x90), ENC_BYTE(0x88), ENC_BYTE(0x46), ENC_BYTE(0xee), ENC_BYTE(0xb8), ENC_BYTE(0x14), ENC_BYTE(0xde), ENC_BYTE(0x5e), ENC_BYTE(0x0b), ENC_BYTE(0xdb),
  ENC_BYTE(0xe0), ENC_BYTE(0x32), ENC_BYTE(0x3a), ENC_BYTE(0x0a), ENC_BYTE(0x49), ENC_BYTE(0x06), ENC_BYTE(0x24), ENC_BYTE(0x5c), ENC_BYTE(0xc2), ENC_BYTE(0xd3), ENC_BYTE(0xac), ENC_BYTE(0x62), ENC_BYTE(0x91), ENC_BYTE(0x95), ENC_BYTE(0xe4), ENC_BYTE(0x79),
  ENC_BYTE(0xe7), ENC_BYTE(0xc8), ENC_BYTE(0x37), ENC_BYTE(0x6d), ENC_BYTE(0x8d), ENC_BYTE(0xd5), ENC_BYTE(0x4e), ENC_BYTE(0xa9), ENC_BYTE(0x6c), ENC_BYTE(0x56), ENC_BYTE(0xf4), ENC_BYTE(0xea), ENC_BYTE(0x65), ENC_BYTE(0x7a), ENC_BYTE(0xae), ENC_BYTE(0x08),
  ENC_BYTE(0xba), ENC_BYTE(0x78), ENC_BYTE(0x25), ENC_BYTE(0x2e), ENC_BYTE(0x1c), ENC_BYTE(0xa6), ENC_BYTE(0xb4), ENC_BYTE(0xc6), ENC_BYTE(0xe8), ENC_BYTE(0xdd), ENC_BYTE(0x74), ENC_BYTE(0x1f), ENC_BYTE(0x4b), ENC_BYTE(0xbd), ENC_BYTE(0x8b), ENC_BYTE(0x8a),
  ENC_BYTE(0x70), ENC_BYTE(0x3e), ENC_BYTE(0xb5), ENC_BYTE(0x66), ENC_BYTE(0x48), ENC_BYTE(0x03), ENC_BYTE(0xf6), ENC_BYTE(0x0e), ENC_BYTE(0x61), ENC_BYTE(0x35), ENC_BYTE(0x57), ENC_BYTE(0xb9), ENC_BYTE(0x86), ENC_BYTE(0xc1), ENC_BYTE(0x1d), ENC_BYTE(0x9e),
  ENC_BYTE(0xe1), ENC_BYTE(0xf8), ENC_BYTE(0x98), ENC_BYTE(0x11), ENC_BYTE(0x69), ENC_BYTE(0xd9), ENC_BYTE(0x8e), ENC_BYTE(0x94), ENC_BYTE(0x9b), ENC_BYTE(0x1e), ENC_BYTE(0x87), ENC_BYTE(0xe9), ENC_BYTE(0xce), ENC_BYTE(0x55), ENC_BYTE(0x28), ENC_BYTE(0xdf),
  ENC_BYTE(0x8c), ENC_BYTE(0xa1), ENC_BYTE(0x89), ENC_BYTE(0x0d), ENC_BYTE(0xbf), ENC_BYTE(0xe6), ENC_BYTE(0x42), ENC_BYTE(0x68), ENC_BYTE(0x41), ENC_BYTE(0x99), ENC_BYTE(0x2d), ENC_BYTE(0x0f), ENC_BYTE(0xb0), ENC_BYTE(0x54), ENC_BYTE(0xbb), ENC_BYTE(0x16) };

static uint8_t sbox[256];

#if (defined(CBC) && CBC == 1) || (defined(ECB) && ECB == 1)
static const uint8_t encoded_rsbox[256] = {
  ENC_BYTE(0x52), ENC_BYTE(0x09), ENC_BYTE(0x6a), ENC_BYTE(0xd5), ENC_BYTE(0x30), ENC_BYTE(0x36), ENC_BYTE(0xa5), ENC_BYTE(0x38), ENC_BYTE(0xbf), ENC_BYTE(0x40), ENC_BYTE(0xa3), ENC_BYTE(0x9e), ENC_BYTE(0x81), ENC_BYTE(0xf3), ENC_BYTE(0xd7), ENC_BYTE(0xfb),
  ENC_BYTE(0x7c), ENC_BYTE(0xe3), ENC_BYTE(0x39), ENC_BYTE(0x82), ENC_BYTE(0x9b), ENC_BYTE(0x2f), ENC_BYTE(0xff), ENC_BYTE(0x87), ENC_BYTE(0x34), ENC_BYTE(0x8e), ENC_BYTE(0x43), ENC_BYTE(0x44), ENC_BYTE(0xc4), ENC_BYTE(0xde), ENC_BYTE(0xe9), ENC_BYTE(0xcb),
  ENC_BYTE(0x54), ENC_BYTE(0x7b), ENC_BYTE(0x94), ENC_BYTE(0x32), ENC_BYTE(0xa6), ENC_BYTE(0xc2), ENC_BYTE(0x23), ENC_BYTE(0x3d), ENC_BYTE(0xee), ENC_BYTE(0x4c), ENC_BYTE(0x95), ENC_BYTE(0x0b), ENC_BYTE(0x42), ENC_BYTE(0xfa), ENC_BYTE(0xc3), ENC_BYTE(0x4e),
  ENC_BYTE(0x08), ENC_BYTE(0x2e), ENC_BYTE(0xa1), ENC_BYTE(0x66), ENC_BYTE(0x28), ENC_BYTE(0xd9), ENC_BYTE(0x24), ENC_BYTE(0xb2), ENC_BYTE(0x76), ENC_BYTE(0x5b), ENC_BYTE(0xa2), ENC_BYTE(0x49), ENC_BYTE(0x6d), ENC_BYTE(0x8b), ENC_BYTE(0xd1), ENC_BYTE(0x25),
  ENC_BYTE(0x72), ENC_BYTE(0xf8), ENC_BYTE(0xf6), ENC_BYTE(0x64), ENC_BYTE(0x86), ENC_BYTE(0x68), ENC_BYTE(0x98), ENC_BYTE(0x16), ENC_BYTE(0xd4), ENC_BYTE(0xa4), ENC_BYTE(0x5c), ENC_BYTE(0xcc), ENC_BYTE(0x5d), ENC_BYTE(0x65), ENC_BYTE(0xb6), ENC_BYTE(0x92),
  ENC_BYTE(0x6c), ENC_BYTE(0x70), ENC_BYTE(0x48), ENC_BYTE(0x50), ENC_BYTE(0xfd), ENC_BYTE(0xed), ENC_BYTE(0xb9), ENC_BYTE(0xda), ENC_BYTE(0x5e), ENC_BYTE(0x15), ENC_BYTE(0x46), ENC_BYTE(0x57), ENC_BYTE(0xa7), ENC_BYTE(0x8d), ENC_BYTE(0x9d), ENC_BYTE(0x84),
  ENC_BYTE(0x90), ENC_BYTE(0xd8), ENC_BYTE(0xab), ENC_BYTE(0x00), ENC_BYTE(0x8c), ENC_BYTE(0xbc), ENC_BYTE(0xd3), ENC_BYTE(0x0a), ENC_BYTE(0xf7), ENC_BYTE(0xe4), ENC_BYTE(0x58), ENC_BYTE(0x05), ENC_BYTE(0xb8), ENC_BYTE(0xb3), ENC_BYTE(0x45), ENC_BYTE(0x06),
  ENC_BYTE(0xd0), ENC_BYTE(0x2c), ENC_BYTE(0x1e), ENC_BYTE(0x8f), ENC_BYTE(0xca), ENC_BYTE(0x3f), ENC_BYTE(0x0f), ENC_BYTE(0x02), ENC_BYTE(0xc1), ENC_BYTE(0xaf), ENC_BYTE(0xbd), ENC_BYTE(0x03), ENC_BYTE(0x01), ENC_BYTE(0x13), ENC_BYTE(0x8a), ENC_BYTE(0x6b),
  ENC_BYTE(0x3a), ENC_BYTE(0x91), ENC_BYTE(0x11), ENC_BYTE(0x41), ENC_BYTE(0x4f), ENC_BYTE(0x67), ENC_BYTE(0xdc), ENC_BYTE(0xea), ENC_BYTE(0x97), ENC_BYTE(0xf2), ENC_BYTE(0xcf), ENC_BYTE(0xce), ENC_BYTE(0xf0), ENC_BYTE(0xb4), ENC_BYTE(0xe6), ENC_BYTE(0x73),
  ENC_BYTE(0x96), ENC_BYTE(0xac), ENC_BYTE(0x74), ENC_BYTE(0x22), ENC_BYTE(0xe7), ENC_BYTE(0xad), ENC_BYTE(0x35), ENC_BYTE(0x85), ENC_BYTE(0xe2), ENC_BYTE(0xf9), ENC_BYTE(0x37), ENC_BYTE(0xe8), ENC_BYTE(0x1c), ENC_BYTE(0x75), ENC_BYTE(0xdf), ENC_BYTE(0x6e),
  ENC_BYTE(0x47), ENC_BYTE(0xf1), ENC_BYTE(0x1a), ENC_BYTE(0x71), ENC_BYTE(0x1d), ENC_BYTE(0x29), ENC_BYTE(0xc5), ENC_BYTE(0x89), ENC_BYTE(0x6f), ENC_BYTE(0xb7), ENC_BYTE(0x62), ENC_BYTE(0x0e), ENC_BYTE(0xaa), ENC_BYTE(0x18), ENC_BYTE(0xbe), ENC_BYTE(0x1b),
  ENC_BYTE(0xfc), ENC_BYTE(0x56), ENC_BYTE(0x3e), ENC_BYTE(0x4b), ENC_BYTE(0xc6), ENC_BYTE(0xd2), ENC_BYTE(0x79), ENC_BYTE(0x20), ENC_BYTE(0x9a), ENC_BYTE(0xdb), ENC_BYTE(0xc0), ENC_BYTE(0xfe), ENC_BYTE(0x78), ENC_BYTE(0xcd), ENC_BYTE(0x5a), ENC_BYTE(0xf4),
  ENC_BYTE(0x1f), ENC_BYTE(0xdd), ENC_BYTE(0xa8), ENC_BYTE(0x33), ENC_BYTE(0x88), ENC_BYTE(0x07), ENC_BYTE(0xc7), ENC_BYTE(0x31), ENC_BYTE(0xb1), ENC_BYTE(0x12), ENC_BYTE(0x10), ENC_BYTE(0x59), ENC_BYTE(0x27), ENC_BYTE(0x80), ENC_BYTE(0xec), ENC_BYTE(0x5f),
  ENC_BYTE(0x60), ENC_BYTE(0x51), ENC_BYTE(0x7f), ENC_BYTE(0xa9), ENC_BYTE(0x19), ENC_BYTE(0xb5), ENC_BYTE(0x4a), ENC_BYTE(0x0d), ENC_BYTE(0x2d), ENC_BYTE(0xe5), ENC_BYTE(0x7a), ENC_BYTE(0x9f), ENC_BYTE(0x93), ENC_BYTE(0xc9), ENC_BYTE(0x9c), ENC_BYTE(0xef),
  ENC_BYTE(0xa0), ENC_BYTE(0xe0), ENC_BYTE(0x3b), ENC_BYTE(0x4d), ENC_BYTE(0xae), ENC_BYTE(0x2a), ENC_BYTE(0xf5), ENC_BYTE(0xb0), ENC_BYTE(0xc8), ENC_BYTE(0xeb), ENC_BYTE(0xbb), ENC_BYTE(0x3c), ENC_BYTE(0x83), ENC_BYTE(0x53), ENC_BYTE(0x99), ENC_BYTE(0x61),
  ENC_BYTE(0x17), ENC_BYTE(0x2b), ENC_BYTE(0x04), ENC_BYTE(0x7e), ENC_BYTE(0xba), ENC_BYTE(0x77), ENC_BYTE(0xd6), ENC_BYTE(0x26), ENC_BYTE(0xe1), ENC_BYTE(0x69), ENC_BYTE(0x14), ENC_BYTE(0x63), ENC_BYTE(0x55), ENC_BYTE(0x21), ENC_BYTE(0x0c), ENC_BYTE(0x7d) };

static uint8_t rsbox[256];
#endif

static void decode_tables(void)
{
  for (size_t i = 0; i < 256; i++) {
    sbox[i] = encoded_sbox[i] ^ TABLE_XOR_KEY;

#if (defined(CBC) && CBC == 1) || (defined(ECB) && ECB == 1)
    rsbox[i] = encoded_rsbox[i] ^ TABLE_XOR_KEY;
#endif
  }
}

// Round constants are generated on demand during key expansion.

/*
 * Jordan Goulder points out in PR #12 (https://github.com/kokke/tiny-AES-C/pull/12),
 * that you can remove most of the elements in the Rcon array, because they are unused.
 *
 * From Wikipedia's article on the Rijndael key schedule @ https://en.wikipedia.org/wiki/Rijndael_key_schedule#Rcon
 *
 * "Only the first some of these constants are actually used – up to rcon[10] for AES-128 (as 11 round keys are needed),
 *  up to rcon[8] for AES-192, up to rcon[7] for AES-256. rcon[0] is not used in AES algorithm."
 */


/*****************************************************************************/
/* Private functions:                                                        */
/*****************************************************************************/
/*
static uint8_t getSBoxValue(uint8_t num)
{
  return sbox[num];
}
*/
#define getSBoxValue(num) (sbox[(num)])

static uint8_t rcon_next(uint8_t x)
{
    if (x & 0x80) {
        return (uint8_t)((x << 1) ^ 0x1B);
    }

    return (uint8_t)(x << 1);
}

// This function produces Nb(Nr+1) round keys. The round keys are used in each round to decrypt the states.
static void KeyExpansion(uint8_t* RoundKey, const uint8_t* Key)
{
    unsigned i, j, k;
    uint8_t tempa[4];

    uint8_t rcon = 0x01;

  // The first round key is the key itself.
  for (i = 0; i < Nk; ++i)
  {
    RoundKey[(i * 4) + 0] = Key[(i * 4) + 0];
    RoundKey[(i * 4) + 1] = Key[(i * 4) + 1];
    RoundKey[(i * 4) + 2] = Key[(i * 4) + 2];
    RoundKey[(i * 4) + 3] = Key[(i * 4) + 3];
  }

  // All other round keys are found from the previous round keys.
  for (i = Nk; i < Nb * (Nr + 1); ++i)
  {
    {
      k = (i - 1) * 4;
      tempa[0]=RoundKey[k + 0];
      tempa[1]=RoundKey[k + 1];
      tempa[2]=RoundKey[k + 2];
      tempa[3]=RoundKey[k + 3];

    }

    if (i % Nk == 0)
    {
      // This function shifts the 4 bytes in a word to the left once.
      // [a0,a1,a2,a3] becomes [a1,a2,a3,a0]

      // Function RotWord()
      {
        const uint8_t u8tmp = tempa[0];
        tempa[0] = tempa[1];
        tempa[1] = tempa[2];
        tempa[2] = tempa[3];
        tempa[3] = u8tmp;
      }

      // SubWord() is a function that takes a four-byte input word and
      // applies the S-box to each of the four bytes to produce an output word.

      // Function Subword()
      {
        tempa[0] = getSBoxValue(tempa[0]);
        tempa[1] = getSBoxValue(tempa[1]);
        tempa[2] = getSBoxValue(tempa[2]);
        tempa[3] = getSBoxValue(tempa[3]);
      }

      tempa[0] ^= rcon;
      rcon = rcon_next(rcon);
    }
#if defined(AES256) && (AES256 == 1)
    if (i % Nk == 4)
    {
      // Function Subword()
      {
        tempa[0] = getSBoxValue(tempa[0]);
        tempa[1] = getSBoxValue(tempa[1]);
        tempa[2] = getSBoxValue(tempa[2]);
        tempa[3] = getSBoxValue(tempa[3]);
      }
    }
#endif
    j = i * 4; k=(i - Nk) * 4;
    RoundKey[j + 0] = RoundKey[k + 0] ^ tempa[0];
    RoundKey[j + 1] = RoundKey[k + 1] ^ tempa[1];
    RoundKey[j + 2] = RoundKey[k + 2] ^ tempa[2];
    RoundKey[j + 3] = RoundKey[k + 3] ^ tempa[3];
  }
}

void AES_init_ctx(struct AES_ctx* ctx, const uint8_t* key)
{
    decode_tables();

    KeyExpansion(ctx->RoundKey, key);
}

#if (defined(CBC) && (CBC == 1)) || (defined(CTR) && (CTR == 1))
void AES_init_ctx_iv(
    struct AES_ctx* ctx,
    const uint8_t* key,
    const uint8_t* iv)
{
    decode_tables();

    KeyExpansion(ctx->RoundKey, key);

    memcpy(ctx->Iv, iv, AES_BLOCKLEN);
}
void AES_ctx_set_iv(struct AES_ctx* ctx, const uint8_t* iv)
{
  memcpy (ctx->Iv, iv, AES_BLOCKLEN);
}
#endif

// This function adds the round key to state.
// The round key is added to the state by an XOR function.
static void AddRoundKey(uint8_t round, state_t* state, const uint8_t* RoundKey)
{
  uint8_t i,j;
  for (i = 0; i < 4; ++i)
  {
    for (j = 0; j < 4; ++j)
    {
      (*state)[i][j] ^= RoundKey[(round * Nb * 4) + (i * Nb) + j];
    }
  }
}

// The SubBytes Function Substitutes the values in the
// state matrix with values in an S-box.
static void SubBytes(state_t* state)
{
  uint8_t i, j;
  for (i = 0; i < 4; ++i)
  {
    for (j = 0; j < 4; ++j)
    {
      (*state)[j][i] = getSBoxValue((*state)[j][i]);
    }
  }
}

// The ShiftRows() function shifts the rows in the state to the left.
// Each row is shifted with different offset.
// Offset = Row number. So the first row is not shifted.
static void ShiftRows(state_t* state)
{
  uint8_t temp;

  // Rotate first row 1 columns to left
  temp           = (*state)[0][1];
  (*state)[0][1] = (*state)[1][1];
  (*state)[1][1] = (*state)[2][1];
  (*state)[2][1] = (*state)[3][1];
  (*state)[3][1] = temp;

  // Rotate second row 2 columns to left
  temp           = (*state)[0][2];
  (*state)[0][2] = (*state)[2][2];
  (*state)[2][2] = temp;

  temp           = (*state)[1][2];
  (*state)[1][2] = (*state)[3][2];
  (*state)[3][2] = temp;

  // Rotate third row 3 columns to left
  temp           = (*state)[0][3];
  (*state)[0][3] = (*state)[3][3];
  (*state)[3][3] = (*state)[2][3];
  (*state)[2][3] = (*state)[1][3];
  (*state)[1][3] = temp;
}

static uint8_t xtime(uint8_t x)
{
  return ((x<<1) ^ (((x>>7) & 1) * 0x1b));
}

// MixColumns function mixes the columns of the state matrix
static void MixColumns(state_t* state)
{
  uint8_t i;
  uint8_t Tmp, Tm, t;
  for (i = 0; i < 4; ++i)
  {
    t   = (*state)[i][0];
    Tmp = (*state)[i][0] ^ (*state)[i][1] ^ (*state)[i][2] ^ (*state)[i][3] ;
    Tm  = (*state)[i][0] ^ (*state)[i][1] ; Tm = xtime(Tm);  (*state)[i][0] ^= Tm ^ Tmp ;
    Tm  = (*state)[i][1] ^ (*state)[i][2] ; Tm = xtime(Tm);  (*state)[i][1] ^= Tm ^ Tmp ;
    Tm  = (*state)[i][2] ^ (*state)[i][3] ; Tm = xtime(Tm);  (*state)[i][2] ^= Tm ^ Tmp ;
    Tm  = (*state)[i][3] ^ t ;              Tm = xtime(Tm);  (*state)[i][3] ^= Tm ^ Tmp ;
  }
}

// Multiply is used to multiply numbers in the field GF(2^8)
// Note: The last call to xtime() is unneeded, but often ends up generating a smaller binary
//       The compiler seems to be able to vectorize the operation better this way.
//       See https://github.com/kokke/tiny-AES-c/pull/34
#if MULTIPLY_AS_A_FUNCTION
static uint8_t Multiply(uint8_t x, uint8_t y)
{
  return (((y & 1) * x) ^
       ((y>>1 & 1) * xtime(x)) ^
       ((y>>2 & 1) * xtime(xtime(x))) ^
       ((y>>3 & 1) * xtime(xtime(xtime(x)))) ^
       ((y>>4 & 1) * xtime(xtime(xtime(xtime(x)))))); /* this last call to xtime() can be omitted */
  }
#else
#define Multiply(x, y)                                \
      (  ((y & 1) * x) ^                              \
      ((y>>1 & 1) * xtime(x)) ^                       \
      ((y>>2 & 1) * xtime(xtime(x))) ^                \
      ((y>>3 & 1) * xtime(xtime(xtime(x)))) ^         \
      ((y>>4 & 1) * xtime(xtime(xtime(xtime(x))))))   \

#endif

#if (defined(CBC) && CBC == 1) || (defined(ECB) && ECB == 1)
/*
static uint8_t getSBoxInvert(uint8_t num)
{
  return rsbox[num];
}
*/
#define getSBoxInvert(num) (rsbox[(num)])

// MixColumns function mixes the columns of the state matrix.
// The method used to multiply may be difficult to understand for the inexperienced.
// Please use the references to gain more information.
static void InvMixColumns(state_t* state)
{
  int i;
  uint8_t a, b, c, d;
  for (i = 0; i < 4; ++i)
  {
    a = (*state)[i][0];
    b = (*state)[i][1];
    c = (*state)[i][2];
    d = (*state)[i][3];

    (*state)[i][0] = Multiply(a, 0x0e) ^ Multiply(b, 0x0b) ^ Multiply(c, 0x0d) ^ Multiply(d, 0x09);
    (*state)[i][1] = Multiply(a, 0x09) ^ Multiply(b, 0x0e) ^ Multiply(c, 0x0b) ^ Multiply(d, 0x0d);
    (*state)[i][2] = Multiply(a, 0x0d) ^ Multiply(b, 0x09) ^ Multiply(c, 0x0e) ^ Multiply(d, 0x0b);
    (*state)[i][3] = Multiply(a, 0x0b) ^ Multiply(b, 0x0d) ^ Multiply(c, 0x09) ^ Multiply(d, 0x0e);
  }
}


// The SubBytes Function Substitutes the values in the
// state matrix with values in an S-box.
static void InvSubBytes(state_t* state)
{
  uint8_t i, j;
  for (i = 0; i < 4; ++i)
  {
    for (j = 0; j < 4; ++j)
    {
      (*state)[j][i] = getSBoxInvert((*state)[j][i]);
    }
  }
}

static void InvShiftRows(state_t* state)
{
  uint8_t temp;

  // Rotate first row 1 columns to right
  temp = (*state)[3][1];
  (*state)[3][1] = (*state)[2][1];
  (*state)[2][1] = (*state)[1][1];
  (*state)[1][1] = (*state)[0][1];
  (*state)[0][1] = temp;

  // Rotate second row 2 columns to right
  temp = (*state)[0][2];
  (*state)[0][2] = (*state)[2][2];
  (*state)[2][2] = temp;

  temp = (*state)[1][2];
  (*state)[1][2] = (*state)[3][2];
  (*state)[3][2] = temp;

  // Rotate third row 3 columns to right
  temp = (*state)[0][3];
  (*state)[0][3] = (*state)[1][3];
  (*state)[1][3] = (*state)[2][3];
  (*state)[2][3] = (*state)[3][3];
  (*state)[3][3] = temp;
}
#endif // #if (defined(CBC) && CBC == 1) || (defined(ECB) && ECB == 1)

// Cipher is the main function that encrypts the PlainText.
#define CIPHER_ROUND(round_index)             \
  {                                           \
    SubBytes(state);                          \
    ShiftRows(state);                         \
    MixColumns(state);                        \
    AddRoundKey((round_index), state, RoundKey); \
  }

#define CIPHER_FINAL_ROUND(round_index)       \
  {                                           \
    SubBytes(state);                          \
    ShiftRows(state);                         \
    AddRoundKey((round_index), state, RoundKey); \
  }

static void Cipher(state_t* state, const uint8_t* RoundKey)
{
  // Add the First round key to the state before starting the rounds.
  AddRoundKey(0, state, RoundKey);

  // Expand every full round at compile time. The selected AES variant controls
  // which extra calls survive preprocessing; the generated code has no round loop.
  CIPHER_ROUND(1);
  CIPHER_ROUND(2);
  CIPHER_ROUND(3);
  CIPHER_ROUND(4);
  CIPHER_ROUND(5);
  CIPHER_ROUND(6);
  CIPHER_ROUND(7);
  CIPHER_ROUND(8);
  CIPHER_ROUND(9);

#if Nr > 10
  CIPHER_ROUND(10);
  CIPHER_ROUND(11);
#endif

#if Nr > 12
  CIPHER_ROUND(12);
  CIPHER_ROUND(13);
#endif

  // The final round omits MixColumns.
  CIPHER_FINAL_ROUND(Nr);
}

#undef CIPHER_FINAL_ROUND
#undef CIPHER_ROUND

#if (defined(CBC) && CBC == 1) || (defined(ECB) && ECB == 1)
#define INV_CIPHER_ROUND(round_index)         \
  {                                           \
    InvShiftRows(state);                      \
    InvSubBytes(state);                       \
    AddRoundKey((round_index), state, RoundKey); \
    InvMixColumns(state);                     \
  }

#define INV_CIPHER_FINAL_ROUND()              \
  {                                           \
    InvShiftRows(state);                      \
    InvSubBytes(state);                       \
    AddRoundKey(0, state, RoundKey);           \
  }

static void InvCipher(state_t* state, const uint8_t* RoundKey)
{
  // Add the First round key to the state before starting the rounds.
  AddRoundKey(Nr, state, RoundKey);

  // Expand the inverse schedule in descending round-key order.
#if Nr > 12
  INV_CIPHER_ROUND(13);
  INV_CIPHER_ROUND(12);
#endif

#if Nr > 10
  INV_CIPHER_ROUND(11);
  INV_CIPHER_ROUND(10);
#endif

  INV_CIPHER_ROUND(9);
  INV_CIPHER_ROUND(8);
  INV_CIPHER_ROUND(7);
  INV_CIPHER_ROUND(6);
  INV_CIPHER_ROUND(5);
  INV_CIPHER_ROUND(4);
  INV_CIPHER_ROUND(3);
  INV_CIPHER_ROUND(2);
  INV_CIPHER_ROUND(1);

  // The final inverse round omits InvMixColumns.
  INV_CIPHER_FINAL_ROUND();
}

#undef INV_CIPHER_FINAL_ROUND
#undef INV_CIPHER_ROUND
#endif // #if (defined(CBC) && CBC == 1) || (defined(ECB) && ECB == 1)

/*****************************************************************************/
/* Public functions:                                                         */
/*****************************************************************************/
#if defined(ECB) && (ECB == 1)


void AES_ECB_encrypt(const struct AES_ctx* ctx, uint8_t* buf)
{
  // The next function call encrypts the PlainText with the Key using AES algorithm.
  Cipher((state_t*)buf, ctx->RoundKey);
}

void AES_ECB_decrypt(const struct AES_ctx* ctx, uint8_t* buf)
{
  // The next function call decrypts the PlainText with the Key using AES algorithm.
  InvCipher((state_t*)buf, ctx->RoundKey);
}


#endif // #if defined(ECB) && (ECB == 1)





#if defined(CBC) && (CBC == 1)


static void XorWithIv(uint8_t* buf, const uint8_t* Iv)
{
  uint8_t i;
  for (i = 0; i < AES_BLOCKLEN; ++i) // The block in AES is always 128bit no matter the key size
  {
    buf[i] ^= Iv[i];
  }
}

void AES_CBC_encrypt_buffer(struct AES_ctx *ctx, uint8_t* buf, size_t length)
{
  size_t i;
  uint8_t *Iv = ctx->Iv;
  for (i = 0; i < length; i += AES_BLOCKLEN)
  {
    XorWithIv(buf, Iv);
    Cipher((state_t*)buf, ctx->RoundKey);
    Iv = buf;
    buf += AES_BLOCKLEN;
  }
  /* store Iv in ctx for next call */
  memcpy(ctx->Iv, Iv, AES_BLOCKLEN);
}

void AES_CBC_decrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length)
{
  size_t i;
  uint8_t storeNextIv[AES_BLOCKLEN];
  for (i = 0; i < length; i += AES_BLOCKLEN)
  {
    memcpy(storeNextIv, buf, AES_BLOCKLEN);
    InvCipher((state_t*)buf, ctx->RoundKey);
    XorWithIv(buf, ctx->Iv);
    memcpy(ctx->Iv, storeNextIv, AES_BLOCKLEN);
    buf += AES_BLOCKLEN;
  }

}

#endif // #if defined(CBC) && (CBC == 1)



#if defined(CTR) && (CTR == 1)

/* Symmetrical operation: same function for encrypting as for decrypting. Note any IV/nonce should never be reused with the same key */
void AES_CTR_xcrypt_buffer(struct AES_ctx* ctx, uint8_t* buf, size_t length)
{
  uint8_t buffer[AES_BLOCKLEN];

  size_t i;
  int bi;
  for (i = 0, bi = AES_BLOCKLEN; i < length; ++i, ++bi)
  {
    if (bi == AES_BLOCKLEN) /* we need to regen xor compliment in buffer */
    {

      memcpy(buffer, ctx->Iv, AES_BLOCKLEN);
      Cipher((state_t*)buffer,ctx->RoundKey);

      /* Increment Iv and handle overflow */
      for (bi = (AES_BLOCKLEN - 1); bi >= 0; --bi)
      {
	/* inc will overflow */
        if (ctx->Iv[bi] == 255)
	{
          ctx->Iv[bi] = 0;
          continue;
        }
        ctx->Iv[bi] += 1;
        break;
      }
      bi = 0;
    }

    buf[i] = (buf[i] ^ buffer[bi]);
  }
}

#endif // #if defined(CTR) && (CTR == 1)
