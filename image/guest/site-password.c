/* Debian/amd64 guest; stdin: exactly 32 bytes of site secret + 16 salt bytes.
 * The native password is the lower-case hex encoding of the first 32 bytes.
 * Emit only the native verifier, never the password. No secret on argv or in env. */
#include <crypt.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    unsigned char raw[48], key[64], salt64[25], key64[89];
    char password[65], salt[CRYPT_GENSALT_OUTPUT_SIZE];
    static const char digits[] = "0123456789abcdef";
    int ok = 0;
    if (argc != 2 || fread(raw, 1, sizeof raw, stdin) != sizeof raw || fgetc(stdin) != EOF || ferror(stdin)) return 1;
    for (size_t i = 0; i < 32; ++i) {
        password[2*i] = digits[raw[i] >> 4]; password[2*i+1] = digits[raw[i] & 15];
    }
    password[64] = 0;
    if (!strcmp(argv[1], "qbt-pbkdf")) {
        ok = PKCS5_PBKDF2_HMAC(password, 64, raw+32, 16, 100000, EVP_sha512(), sizeof key, key) &&
            EVP_EncodeBlock(salt64, raw+32, 16) == 24 && EVP_EncodeBlock(key64, key, sizeof key) == 88 &&
            printf("@ByteArray(%s:%s)", salt64, key64) > 0;
    } else if (!strcmp(argv[1], "bcrypt")) {
        if (crypt_gensalt_rn("$2b$", 12, (char *)(raw+32), 16, salt, sizeof salt)) {
            char *hash = crypt(password, salt);
            ok = hash && strlen(hash) == 60 && strncmp(hash, "$2b$12$", 7) == 0 && fputs(hash, stdout) >= 0;
        }
    }
    OPENSSL_cleanse(key, sizeof key); OPENSSL_cleanse(raw, sizeof raw); OPENSSL_cleanse(password, sizeof password);
    return ok && fflush(stdout) == 0 ? 0 : 1;
}
