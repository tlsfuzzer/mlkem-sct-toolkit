#include <memory.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>

#include <prerror.h>
#include <secerr.h>
#include <seccomon.h>
#include <pk11pub.h>
#include <keyhi.h>
#include <keythi.h>
#include <nss.h>
#include "readpem.h"

void help(char *name) {
    printf("Usage: %s -i file -s file -o file -k file -n num [-h]\n", name);
    printf("\n");
    printf(" -i file    File with concatenated ciphertexts to decrypt\n");
    printf(" -s file    File with concatenated resulting secret keys\n");
    printf(" -o file    File where to write the time to decrypt the ciphertext\n");
    printf(" -k file    File with the RSA private key in PEM format\n");
    printf(" -n num     Length of individual ciphertexts in bytes\n");
    printf(" -h         This message\n");
}

/* Get an architecture specific most precise clock source with the lowest
 * overhead. Should be executed at the start of the measurement period
 * (because of barriers against speculative execution
 */
uint64_t get_time_before() {
    uint64_t time_before = 0;
#if defined( __s390x__ )
    /* The 64 bit TOD (time-of-day) value is running at 4096.000MHz, but
     * on some machines not all low bits are updated (the effective frequency
     * remains though)
     */

    /* use STCKE as it has lower overhead,
     * see http://publibz.boulder.ibm.com/epubs/pdf/dz9zr007.pdf
     */
    //asm volatile (
    //    "stck    %0": "=Q" (time_before) :: "memory", "cc");

    uint8_t clk[16];
    asm volatile (
          "stcke %0" : "=Q" (clk) :: "memory", "cc");
    /* since s390x is big-endian we can just do a byte-by-byte copy,
     * First byte is the epoch number (143 year cycle) while the following
     * 8 bytes are the same as returned by STCK */
    time_before = *(uint64_t *)(clk + 1);
#elif defined( __PPC64__ )
    asm volatile (
        "mftb    %0": "=r" (time_before) :: "memory", "cc");
#elif defined( __aarch64__ )
    asm volatile (
        "mrs %0, cntvct_el0": "=r" (time_before) :: "memory", "cc");
#elif defined( __x86_64__ )
    uint32_t time_before_high = 0, time_before_low = 0;
    asm volatile (
        "CPUID\n\t"
        "RDTSC\n\t"
        "mov %%edx, %0\n\t"
        "mov %%eax, %1\n\t" : "=r" (time_before_high),
        "=r" (time_before_low)::
        "%rax", "%rbx", "%rcx", "%rdx");
    time_before = (uint64_t)time_before_high<<32 | time_before_low;
#else
#error Unsupported architecture
#endif /* ifdef __s390x__ */
    return time_before;
}

/* Get an architecture specific most precise clock source with the lowest
 * overhead. Should be executed at the end of the measurement period
 * (because of barriers against speculative execution
 */
uint64_t get_time_after() {
    uint64_t time_after = 0;
#if defined( __s390x__ )
    /* The 64 bit TOD (time-of-day) value is running at 4096.000MHz, but
     * on some machines not all low bits are updated (the effective frequency
     * remains though)
     */

    /* use STCKE as it has lower overhead,
     * see http://publibz.boulder.ibm.com/epubs/pdf/dz9zr007.pdf
     */
    //asm volatile (
    //    "stck    %0": "=Q" (time_before) :: "memory", "cc");

    uint8_t clk[16];
    asm volatile (
          "stcke %0" : "=Q" (clk) :: "memory", "cc");
    /* since s390x is big-endian we can just do a byte-by-byte copy,
     * First byte is the epoch number (143 year cycle) while the following
     * 8 bytes are the same as returned by STCK */
    time_after = *(uint64_t *)(clk + 1);
#elif defined( __PPC64__ )
    /* Note: mftb can be used with a single instruction on ppc64, for ppc32
     * it's necessary to read upper and lower 32bits of the values in two
     * separate calls and verify that we didn't do that during low value
     * overflow
     */
    asm volatile (
        "mftb    %0": "=r" (time_after) :: "memory", "cc");
#elif defined( __aarch64__ )
    asm volatile (
        "mrs %0, cntvct_el0": "=r" (time_after) :: "memory", "cc");
#elif defined( __x86_64__ )
    uint32_t time_after_high = 0, time_after_low = 0;
    asm volatile (
        "RDTSCP\n\t"
        "mov %%edx, %0\n\t"
        "mov %%eax, %1\n\t"
        "CPUID\n\t": "=r" (time_after_high),
        "=r" (time_after_low)::
        "%rax", "%rbx", "%rcx", "%rdx");
    time_after = (uint64_t)time_after_high<<32 | time_after_low;
#else
#error Unsupported architecture
#endif /* ifdef __s390x__ */
    return time_after;
}

#define SS_LEN 32

void
dumpItem(const char *label, const SECItem *item)
{
    int i;
    printf("%s ", label);
    if (item == NULL) {
        printf("NULL\n");
        return;
    }
    printf("(%d) ", item->len);
    for (i=0; i < item->len; i++) {
        printf("%02x", item->data[i]);
    }
    printf("\n");
}

int main(int argc, char *argv[]) {
    int result = 1, r_ret;
    size_t ciphertext_len = 0;
    FILE *fp;
    char *key_file_name = NULL, *in_file_name = NULL, *out_file_name = NULL;
    char *in_ss_file_name = NULL;
    int in_fd = -1, out_fd = -1, in_ss_fd = -1;
    SECItem ciphertext = { siBuffer, NULL, 0 };
    SECItem expected_key = { siBuffer, NULL, 0 };
    SECKEYPrivateKey *pkey = NULL;
    PK11SymKey *outkey = NULL;
    SECStatus rv;
    int opt;
    int nsserr = 0;
    uint64_t time_before, time_after, time_diff;

    while ((opt = getopt(argc, argv, "i:s:o:k:n:h")) != -1 ) {
        switch (opt) {
            case 'i':
                in_file_name = optarg;
                break;
            case 'o':
                out_file_name = optarg;
                break;
            case 's':
                in_ss_file_name = optarg;
                break;
            case 'k':
                key_file_name = optarg;
                break;
            case 'n':
                sscanf(optarg, "%zi", &ciphertext_len);
                break;
            case 'h':
                help(argv[0]);
                exit(0);
                break;
            default:
                fprintf(stderr, "Unknown option: %c\n", opt);
                help(argv[0]);
                exit(1);
                break;
        }
    }

    if (!in_file_name || !out_file_name || !key_file_name || !ciphertext_len ||
        !in_ss_file_name ) {
        fprintf(stderr, "Missing parameters!\n");
        help(argv[0]);
        exit(1);
    }
    PORT_SetError(0);

    in_fd = open(in_file_name, O_RDONLY);
    if (in_fd == -1) {
        fprintf(stderr, "can't open input file %s\n", in_file_name);
        goto err;
    }

    out_fd = open(out_file_name, O_WRONLY|O_TRUNC|O_CREAT, 0666);
    if (out_fd == -1) {
        fprintf(stderr, "can't open output file %s\n", out_file_name);
        goto err;
    }

    in_ss_fd = open(in_ss_file_name, O_RDONLY);
    if (in_ss_fd == -1) {
        fprintf(stderr, "can't open input file %s\n", in_ss_file_name);
        goto err;
    }

    fprintf(stderr, "malloc(ciphertext)\n");
    ciphertext.data = malloc(ciphertext_len);
    if (!ciphertext.data)
        goto err;

    ciphertext.len = ciphertext_len;

    fprintf(stderr, "malloc(expected_key)\n");
    expected_key.data = malloc(SS_LEN);
    if (!expected_key.data)
        goto err;
    expected_key.len = SS_LEN;

    /* init NSS */
    fprintf(stderr, "Initialize NSS\n");
    rv = NSS_NoDB_Init(NULL);
    if (rv != SECSuccess) {
        goto err;
    }

    fprintf(stderr, "fopen()\n");
    fp = fopen(key_file_name, "r");
    if (!fp) {
        fprintf(stderr, "Can't open key file %s\n", key_file_name);
        goto err;
    }

    fprintf(stderr, "read_PrivateKey()\n");

    if ((pkey = read_PrivateKey(fp)) == NULL)
        goto err;

    fprintf(stderr, "fclose()\n");
    if (fclose(fp) != 0)
        goto err;

    fprintf(stderr, "Decrypting ciphertexts...\n");

    while ((r_ret = read(in_fd, ciphertext.data, ciphertext.len)) > 0) {
        const SECItem *key_data = NULL;
        if (r_ret != ciphertext.len) {
            fprintf(stderr, "read less data than expected (truncated file?)\n");
            goto err;
        }
        r_ret = read(in_ss_fd, expected_key.data, expected_key.len);
        if (r_ret != expected_key.len) {
            fprintf(stderr, "Shared secret file error (truncated file?)\n");
            goto err;
        }
        /* dumpItem("ciphertext:", &ciphertext); */

        time_before = get_time_before();

        rv = PK11_Decapsulate(pkey, &ciphertext, CKM_HKDF_DERIVE,
                PK11_ATTR_SESSION | PK11_ATTR_INSENSITIVE, CKF_DERIVE,
                &outkey);

        time_after = get_time_after();

        if (rv != SECSuccess) {
            fprintf(stderr, "Decapsulation failure\n");
            fprintf(stderr, "%x\n", ciphertext.data[0]);
            goto err;
        }

        rv = PK11_ExtractKeyValue(outkey);
        if (rv != SECSuccess) {
            fprintf(stderr, "Coudn't extract key data\n");
            PK11_FreeSymKey(outkey);
            goto err;
        }
        key_data = PK11_GetKeyData(outkey);
        if (SECITEM_CompareItem(key_data, &expected_key) != 0) {
            fprintf(stderr, "Unexpected shared secret\n");
            dumpItem(" outkey:", key_data);
            dumpItem(" expkey:", &expected_key);
            PK11_FreeSymKey(outkey);
            goto err;
        }
        PK11_FreeSymKey(outkey);

        time_diff = time_after - time_before;

        r_ret = write(out_fd, &time_diff, sizeof(time_diff));
        if (r_ret <= 0) {
            fprintf(stderr, "Write error\n");
            goto err;
        }
    }

    result = 0;
    fprintf(stderr, "finished\n");
    goto out;

    err:
    fprintf(stderr, "failed!\n");
    nsserr= PORT_GetError();
    if (nsserr != 0) {
        fprintf(stderr, "%s: %s (%d)\n", PR_ErrorToName(nsserr),
                PORT_ErrorToString(nsserr), nsserr);
    } else {
        perror("clib fail");
    }
    result = 1;

    out:
    if (ciphertext.data)
        free(ciphertext.data);
    if (expected_key.data)
        free(expected_key.data);
    if (pkey)
        SECKEY_DestroyPrivateKey(pkey);
    if (in_fd >= 0)
        close(in_fd);
    if (in_ss_fd >= 0)
        close(in_ss_fd);
    if (out_fd >= 0)
        close(out_fd);
    return result;
}

