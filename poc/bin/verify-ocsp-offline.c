/* Build: cc -Wall -Wextra -Werror -o verify-ocsp-offline verify-ocsp-offline.c $(pkg-config --cflags --libs openssl)
 * Inputs are operator-supplied local files. Roots are an explicit trust input.
 * A direct issuer and trusted roots are required. Extra intermediates are untrusted.
 * It requires nextUpdate and limits thisUpdate age to seven days.
 * Exit 0 = verified good, 1 = verified revoked, 2 = unverified.
 */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <openssl/ocsp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

enum { MAX_STAPLE_BYTES = 65536, MAX_STATUS_AGE = 7 * 24 * 60 * 60,
    MAX_UNTRUSTED_BYTES = 128 * 1024, MAX_UNTRUSTED_CERTS = 8 };

static X509 *read_cert(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL)
        return NULL;
    X509 *cert = PEM_read_X509(file, NULL, NULL, NULL);
    fclose(file);
    return cert;
}

// Additional CA certificates help construct the path; they never enter the trust store.
static int add_untrusted_chain(STACK_OF(X509) *chain, const char *path)
{
    if (path == NULL)
        return 1;
    static const char begin[] = "-----BEGIN CERTIFICATE-----";
    static const char end[] = "-----END CERTIFICATE-----";
    char bytes[MAX_UNTRUSTED_BYTES + 1];
    FILE *file = fopen(path, "rb");
    if (file == NULL)
        return 0;
    size_t length = fread(bytes, 1, sizeof(bytes), file);
    int complete = feof(file) && !ferror(file);
    fclose(file);
    if (!complete || length == 0 || length > MAX_UNTRUSTED_BYTES || memchr(bytes, '\0', length) != NULL)
        return 0;
    bytes[length] = '\0';

    const char *cursor = bytes;
    int added = 0;
    for (;;) {
        cursor += strspn(cursor, " \t\r\n");
        if (*cursor == '\0')
            return added > 0;
        if (added >= MAX_UNTRUSTED_CERTS || strncmp(cursor, begin, sizeof(begin) - 1) != 0)
            return 0;
        const char *body = cursor + sizeof(begin) - 1;
        const char *boundary = strstr(body, end);
        if ((*body != '\n' && *body != '\r') || boundary == NULL || boundary == body
            || boundary[-1] != '\n' || body + strspn(body,
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\r\n") != boundary)
            return 0;
        boundary += sizeof(end) - 1;
        if (*boundary != '\0' && *boundary != '\r' && *boundary != '\n')
            return 0;
        BIO *pem = BIO_new_mem_buf(cursor, (int)(boundary - cursor));
        X509 *cert = pem == NULL ? NULL : PEM_read_bio_X509(pem, NULL, NULL, NULL);
        BIO_free(pem);
        int accepted = cert != NULL && X509_check_ca(cert) > 0
            && !(X509_check_issued(cert, cert) == X509_V_OK && X509_verify(cert, X509_get0_pubkey(cert)) == 1);
        for (int index = 0; accepted && index < sk_X509_num(chain); index++)
            accepted = X509_cmp(cert, sk_X509_value(chain, index)) != 0;
        if (!accepted || sk_X509_push(chain, cert) == 0) {
            X509_free(cert);
            return 0;
        }
        added++;
        cursor = boundary;
    }
}

static OCSP_RESPONSE *read_response(const char *path)
{
    unsigned char data[MAX_STAPLE_BYTES + 1];
    FILE *file = fopen(path, "rb");
    if (file == NULL)
        return NULL;
    size_t length = fread(data, 1, sizeof(data), file);
    int complete = feof(file) && !ferror(file);
    fclose(file);
    if (!complete || length == 0 || length > MAX_STAPLE_BYTES)
        return NULL;

    const unsigned char *cursor = data;
    OCSP_RESPONSE *response = d2i_OCSP_RESPONSE(NULL, &cursor, (long)length);
    if (cursor == data + length)
        return response;
    OCSP_RESPONSE_free(response);
    return NULL;
}

static int at_or_before(const ASN1_TIME *first, const ASN1_TIME *second)
{
    if (first == NULL || second == NULL)
        return 0;
    int order = ASN1_TIME_compare(first, second);
    return order == -1 || order == 0;
}

static int allowed_signature(const OCSP_BASICRESP *response)
{
    const X509_ALGOR *algorithm = OCSP_resp_get0_tbs_sigalg(response);
    const ASN1_OBJECT *oid = NULL;
    if (algorithm != NULL)
        X509_ALGOR_get0(&oid, NULL, NULL, algorithm);
    if (oid == NULL)
        return 0;
    switch (OBJ_obj2nid(oid)) {
    case NID_sha256WithRSAEncryption: case NID_sha384WithRSAEncryption: case NID_sha512WithRSAEncryption:
    case NID_ecdsa_with_SHA256: case NID_ecdsa_with_SHA384: case NID_ecdsa_with_SHA512:
    case NID_ED25519: case NID_ED448:
        return 1;
    default:
        return 0;
    }
}

static int verified_status(X509 *leaf, X509 *issuer, X509_STORE *roots, OCSP_BASICRESP *response, const char *chain_path)
{
    int outcome = 2;
    X509_STORE_CTX *context = X509_STORE_CTX_new();
    STACK_OF(X509) *chain = sk_X509_new_null();
    OCSP_CERTID *sha1_id = OCSP_cert_to_id(EVP_sha1(), leaf, issuer);
    OCSP_CERTID *sha256_id = OCSP_cert_to_id(EVP_sha256(), leaf, issuer);
    time_t clock = time(NULL);
    ASN1_TIME *now = clock == (time_t)-1 ? NULL : ASN1_TIME_set(NULL, clock);
    if (context == NULL || chain == NULL || sha1_id == NULL || sha256_id == NULL || now == NULL
        || X509_check_issued(issuer, leaf) != X509_V_OK || X509_verify(leaf, X509_get0_pubkey(issuer)) != 1
        || sk_X509_push(chain, issuer) == 0 || !add_untrusted_chain(chain, chain_path)
        || X509_STORE_CTX_init(context, roots, leaf, chain) != 1
        || X509_verify_cert(context) != 1 || !allowed_signature(response)
        || OCSP_basic_verify(response, chain, roots, OCSP_NOEXPLICIT) != 1
        || OCSP_BASICRESP_get_ext_by_critical(response, 1, -1) != -1)
        goto cleanup;

    OCSP_SINGLERESP *match = NULL;
    for (int index = 0; index < OCSP_resp_count(response); index++) {
        OCSP_SINGLERESP *item = OCSP_resp_get0(response, index);
        const OCSP_CERTID *id = item == NULL ? NULL : OCSP_SINGLERESP_get0_id(item);
        if (id == NULL)
            goto cleanup;
        if (OCSP_id_cmp(sha1_id, id) != 0 && OCSP_id_cmp(sha256_id, id) != 0)
            continue;
        if (match != NULL || OCSP_SINGLERESP_get_ext_by_critical(item, 1, -1) != -1)
            goto cleanup;
        match = item;
    }
    if (match == NULL)
        goto cleanup;

    ASN1_GENERALIZEDTIME *revoked_at = NULL, *this_update = NULL, *next_update = NULL;
    const ASN1_GENERALIZEDTIME *produced_at = OCSP_resp_get0_produced_at(response);
    int status = OCSP_single_get0_status(match, NULL, &revoked_at, &this_update, &next_update);
    if (this_update == NULL || next_update == NULL || produced_at == NULL
        || OCSP_check_validity(this_update, next_update, 0, MAX_STATUS_AGE) != 1
        || !at_or_before(this_update, produced_at) || !at_or_before(produced_at, now)
        || ASN1_TIME_compare(now, next_update) != -1)
        goto cleanup;

    if (status == V_OCSP_CERTSTATUS_GOOD)
        outcome = 0;
    if (status == V_OCSP_CERTSTATUS_REVOKED && at_or_before(revoked_at, this_update))
        outcome = 1;

cleanup:
    ASN1_TIME_free(now);
    OCSP_CERTID_free(sha1_id);
    OCSP_CERTID_free(sha256_id);
    X509_STORE_CTX_free(context);
    while (sk_X509_num(chain) > 1)
        X509_free(sk_X509_pop(chain));
    sk_X509_free(chain);
    return outcome;
}

int main(int argc, char **argv)
{
    if (argc != 5 && argc != 6) {
        fprintf(stderr, "Usage: %s leaf.pem issuer.pem trusted-roots.pem response.der [untrusted-chain.pem]\n", argv[0]);
        return 2;
    }

    int outcome = 2;
    X509 *leaf = read_cert(argv[1]);
    X509 *issuer = read_cert(argv[2]);
    X509_STORE *roots = X509_STORE_new();
    OCSP_RESPONSE *response = read_response(argv[4]);
    OCSP_BASICRESP *basic = NULL;
    if (roots != NULL)
        X509_VERIFY_PARAM_set_auth_level(X509_STORE_get0_param(roots), 2);
    if (leaf != NULL && issuer != NULL && roots != NULL && X509_STORE_load_file(roots, argv[3]) == 1
        && response != NULL && OCSP_response_status(response) == OCSP_RESPONSE_STATUS_SUCCESSFUL)
        basic = OCSP_response_get1_basic(response);
    if (basic != NULL)
        outcome = verified_status(leaf, issuer, roots, basic, argc == 6 ? argv[5] : NULL);

    OCSP_BASICRESP_free(basic);
    OCSP_RESPONSE_free(response);
    X509_STORE_free(roots);
    X509_free(issuer);
    X509_free(leaf);
    puts(outcome == 0 ? "verified-good" : outcome == 1 ? "verified-revoked" : "unverified");
    return outcome;
}
