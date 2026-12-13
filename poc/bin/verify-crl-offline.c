/* Build: cc -Wall -Wextra -Werror -o verify-crl-offline verify-crl-offline.c $(pkg-config --cflags --libs openssl)
 * Verify a direct CRL covering all reasons for the supplied leaf and its issuer.
 * An IDP partition requires a URI matching a signed certificate distribution point.
 * The operator supplies the root bundle. Inputs are local files only.
 * Exit 0 = verified not listed, 1 = verified revoked, 2 = unverified.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

enum { MAX_CRL_BYTES = 8 * 1024 * 1024, MAX_CRL_AGE_DAYS = 7,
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

static X509_CRL *read_crl(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL)
        return NULL;
    unsigned char *data = malloc(MAX_CRL_BYTES + 1);
    X509_CRL *crl = NULL;
    if (data != NULL) {
        size_t length = fread(data, 1, MAX_CRL_BYTES + 1, file);
        if (feof(file) && !ferror(file) && length > 0 && length <= MAX_CRL_BYTES) {
            const unsigned char *cursor = data;
            crl = d2i_X509_CRL(NULL, &cursor, (long)length);
            if (cursor != data + length) {
                X509_CRL_free(crl);
                crl = NULL;
            }
        }
    }
    free(data);
    fclose(file);
    return crl;
}

static int at_or_before(const ASN1_TIME *first, const ASN1_TIME *second)
{
    if (first == NULL || second == NULL)
        return 0;
    int order = ASN1_TIME_compare(first, second);
    return order == -1 || order == 0;
}

static int allowed_signature(const X509_CRL *crl)
{
    switch (X509_CRL_get_signature_nid(crl)) {
    case NID_sha256WithRSAEncryption: case NID_sha384WithRSAEncryption: case NID_sha512WithRSAEncryption:
    case NID_ecdsa_with_SHA256: case NID_ecdsa_with_SHA384: case NID_ecdsa_with_SHA512:
    case NID_ED25519: case NID_ED448:
        return 1;
    default:
        return 0;
    }
}

static int has_uri(const GENERAL_NAME *name)
{
    if (name == NULL || name->type != GEN_URI || name->d.uniformResourceIdentifier == NULL)
        return 0;
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
    return ASN1_STRING_get_length(name->d.uniformResourceIdentifier) > 0;
#else
    return ASN1_STRING_length(name->d.uniformResourceIdentifier) > 0;
#endif
}

static int valid_idp(const ISSUING_DIST_POINT *idp, X509 *leaf)
{
    if (idp == NULL || idp->distpoint == NULL || idp->distpoint->type != 0
        || idp->onlysomereasons != NULL || idp->indirectCRL || idp->onlyattr
        || (idp->onlyuser && idp->onlyCA))
        return 0;
    int is_ca = X509_check_ca(leaf) > 0;
    if ((idp->onlyuser && is_ca) || (idp->onlyCA && !is_ca))
        return 0;

    const GENERAL_NAMES *names = idp->distpoint->name.fullname;
    if (names == NULL || sk_GENERAL_NAME_num(names) <= 0)
        return 0;
    for (int index = 0; index < sk_GENERAL_NAME_num(names); index++) {
        const GENERAL_NAME *name = sk_GENERAL_NAME_value(names, index);
        if (!has_uri(name))
            return 0;
    }
    return 1;
}

static int idp_matches(const ISSUING_DIST_POINT *idp, const DIST_POINT_NAME *point)
{
    if (point->type != 0 || point->name.fullname == NULL)
        return 0;
    const GENERAL_NAMES *names = point->name.fullname;
    const GENERAL_NAMES *idp_names = idp->distpoint->name.fullname;
    for (int i = 0; i < sk_GENERAL_NAME_num(names); i++) {
        const GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
        if (!has_uri(name))
            continue;
        for (int j = 0; j < sk_GENERAL_NAME_num(idp_names); j++) {
            const GENERAL_NAME *candidate = sk_GENERAL_NAME_value(idp_names, j);
            if (ASN1_STRING_cmp(name->d.uniformResourceIdentifier, candidate->d.uniformResourceIdentifier) == 0)
                return 1;
        }
    }
    return 0;
}

static int certificate_scope(const X509 *leaf, const ISSUING_DIST_POINT *idp)
{
    int critical = -1;
    CRL_DIST_POINTS *points = X509_get_ext_d2i(leaf, NID_crl_distribution_points, &critical, NULL);
    if (points == NULL)
        return critical == -1 && idp == NULL;

    int supported = sk_DIST_POINT_num(points) > 0;
    int matched = idp == NULL;
    for (int index = 0; index < sk_DIST_POINT_num(points); index++) {
        DIST_POINT *point = sk_DIST_POINT_value(points, index);
        if (point == NULL || point->distpoint == NULL || point->reasons != NULL || point->CRLissuer != NULL)
            supported = 0;
        else if (idp != NULL && idp_matches(idp, point->distpoint))
            matched = 1;
    }
    CRL_DIST_POINTS_free(points);
    return supported && matched;
}

static int complete_scope(X509 *leaf, const X509_CRL *crl)
{
    if (X509_CRL_get_version(crl) != 1 || X509_get_ext_by_NID(leaf, NID_freshest_crl, -1) >= 0)
        return 0;

    /* Delta indicators, freshestCRL and extensions with unknown scope are unsupported. */
    int has_aki = 0, has_number = 0, has_idp = 0;
    for (int index = 0; index < X509_CRL_get_ext_count(crl); index++) {
        const X509_EXTENSION *ext = X509_CRL_get_ext(crl, index);
        int nid = OBJ_obj2nid(X509_EXTENSION_get_object((X509_EXTENSION *)ext));
        int critical = X509_EXTENSION_get_critical(ext);
        if (nid == NID_authority_key_identifier && !critical && !has_aki)
            has_aki = 1;
        else if (nid == NID_crl_number && !critical && !has_number)
            has_number = 1;
        else if (nid == NID_issuing_distribution_point && critical && !has_idp)
            has_idp = 1;
        else
            return 0;
    }
    if (!has_aki || !has_number)
        return 0;

    if (!has_idp)
        return certificate_scope(leaf, NULL);
    ISSUING_DIST_POINT *idp = X509_CRL_get_ext_d2i(crl, NID_issuing_distribution_point, NULL, NULL);
    int supported = valid_idp(idp, leaf) && certificate_scope(leaf, idp);
    ISSUING_DIST_POINT_free(idp);
    return supported;
}

static int valid_authority(const X509_CRL *crl, X509 *issuer)
{
    if (X509_NAME_cmp(X509_CRL_get_issuer(crl), X509_get_subject_name(issuer)) != 0)
        return 0;
    ASN1_BIT_STRING *usage = X509_get_ext_d2i(issuer, NID_key_usage, NULL, NULL);
    int may_sign_crl = usage != NULL && ASN1_BIT_STRING_get_bit(usage, 6) == 1;
    ASN1_BIT_STRING_free(usage);
    if (!may_sign_crl)
        return 0;
    AUTHORITY_KEYID *aki = X509_CRL_get_ext_d2i(crl, NID_authority_key_identifier, NULL, NULL);
    ASN1_INTEGER *number = X509_CRL_get_ext_d2i(crl, NID_crl_number, NULL, NULL);
    const ASN1_OCTET_STRING *issuer_key_id = X509_get0_subject_key_id(issuer);
    int matched = aki != NULL && aki->keyid != NULL && issuer_key_id != NULL
        && ASN1_OCTET_STRING_cmp(aki->keyid, issuer_key_id) == 0 && X509_check_akid(issuer, aki) == X509_V_OK
        && number != NULL && ASN1_STRING_type(number) == V_ASN1_INTEGER;
    ASN1_INTEGER_free(number);
    AUTHORITY_KEYID_free(aki);
    return matched;
}

static int listed_status(X509_CRL *crl, const X509 *leaf)
{
    const STACK_OF(X509_REVOKED) *entries = X509_CRL_get_REVOKED(crl);
    int count = entries == NULL ? 0 : sk_X509_REVOKED_num(entries);
    int listed = 0;
    for (int index = 0; index < count; index++) {
        const X509_REVOKED *entry = sk_X509_REVOKED_value(entries, index);
        if (entry == NULL || !at_or_before(X509_REVOKED_get0_revocationDate(entry), X509_CRL_get0_lastUpdate(crl)))
            return -1;
        int has_reason = 0, has_invalidity_date = 0;
        for (int ext_index = 0; ext_index < X509_REVOKED_get_ext_count(entry); ext_index++) {
            const X509_EXTENSION *ext = X509_REVOKED_get_ext(entry, ext_index);
            int nid = OBJ_obj2nid(X509_EXTENSION_get_object((X509_EXTENSION *)ext));
            if (X509_EXTENSION_get_critical(ext))
                return -1;
            if (nid == NID_crl_reason && !has_reason)
                has_reason = 1;
            else if (nid == NID_invalidity_date && !has_invalidity_date)
                has_invalidity_date = 1;
            else
                return -1;
        }
        if (has_reason) {
            ASN1_ENUMERATED *reason = X509_REVOKED_get_ext_d2i(entry, NID_crl_reason, NULL, NULL);
            long value = reason == NULL ? -1 : ASN1_ENUMERATED_get(reason);
            ASN1_ENUMERATED_free(reason);
            if (value < 0 || value > 10 || value == 7 || value == CRL_REASON_REMOVE_FROM_CRL)
                return -1;
        }
        if (has_invalidity_date) {
            ASN1_GENERALIZEDTIME *date = X509_REVOKED_get_ext_d2i(entry, NID_invalidity_date, NULL, NULL);
            int valid = date != NULL && ASN1_TIME_check(date) == 1;
            ASN1_GENERALIZEDTIME_free(date);
            if (!valid)
                return -1;
        }
        const ASN1_INTEGER *serial = X509_REVOKED_get0_serialNumber(entry);
        if (serial == NULL || ASN1_STRING_type(serial) != V_ASN1_INTEGER)
            return -1;
        if (ASN1_INTEGER_cmp(serial, X509_get0_serialNumber(leaf)) == 0 && ++listed > 1)
            return -1;
    }
    return listed;
}

static int verify_crl(X509 *leaf, X509 *issuer, X509_STORE *roots, X509_CRL *crl, const char *chain_path)
{
    int outcome = 2;
    X509_STORE_CTX *context = X509_STORE_CTX_new();
    STACK_OF(X509) *chain = sk_X509_new_null();
    STACK_OF(X509_CRL) *crls = sk_X509_CRL_new_null();
    time_t clock = time(NULL);
    ASN1_TIME *now = clock == (time_t)-1 ? NULL : ASN1_TIME_set(NULL, clock);
    ASN1_TIME *oldest = clock == (time_t)-1 ? NULL : ASN1_TIME_adj(NULL, clock, -MAX_CRL_AGE_DAYS, 0);
    const ASN1_TIME *last_update = X509_CRL_get0_lastUpdate(crl);
    const ASN1_TIME *next_update = X509_CRL_get0_nextUpdate(crl);

    if (context == NULL || chain == NULL || crls == NULL || now == NULL || oldest == NULL
        || !complete_scope(leaf, crl) || !valid_authority(crl, issuer) || !allowed_signature(crl)
        || !at_or_before(oldest, last_update) || !at_or_before(last_update, now)
        || next_update == NULL || ASN1_TIME_compare(now, next_update) != -1
        || X509_check_issued(issuer, leaf) != X509_V_OK || X509_verify(leaf, X509_get0_pubkey(issuer)) != 1
        || X509_CRL_verify(crl, X509_get0_pubkey(issuer)) != 1
        || sk_X509_push(chain, issuer) == 0 || !add_untrusted_chain(chain, chain_path) || sk_X509_CRL_push(crls, crl) == 0
        || X509_STORE_CTX_init(context, roots, leaf, chain) != 1 || X509_verify_cert(context) != 1)
        goto cleanup;

    int listed = listed_status(crl, leaf);
    X509_STORE_CTX_cleanup(context);
    if (listed < 0 || X509_STORE_CTX_init(context, roots, leaf, chain) != 1
        || X509_VERIFY_PARAM_set_flags(X509_STORE_CTX_get0_param(context), X509_V_FLAG_CRL_CHECK) != 1)
        goto cleanup;
    X509_STORE_CTX_set0_crls(context, crls);
    int verified = X509_verify_cert(context);
    if (listed == 0 && verified == 1)
        outcome = 0;
    if (listed == 1 && verified == 0 && X509_STORE_CTX_get_error(context) == X509_V_ERR_CERT_REVOKED
        && X509_STORE_CTX_get_error_depth(context) == 0)
        outcome = 1;

cleanup:
    X509_STORE_CTX_free(context);
    sk_X509_CRL_free(crls);
    while (sk_X509_num(chain) > 1)
        X509_free(sk_X509_pop(chain));
    sk_X509_free(chain);
    ASN1_TIME_free(oldest);
    ASN1_TIME_free(now);
    return outcome;
}

int main(int argc, char **argv)
{
    if (argc != 5 && argc != 6) {
        fprintf(stderr, "Usage: %s leaf.pem issuer.pem trusted-roots.pem crl.der [untrusted-chain.pem]\n", argv[0]);
        return 2;
    }
    int outcome = 2;
    X509 *leaf = read_cert(argv[1]);
    X509 *issuer = read_cert(argv[2]);
    X509_STORE *roots = X509_STORE_new();
    X509_CRL *crl = read_crl(argv[4]);
    if (leaf != NULL && issuer != NULL && crl != NULL && roots != NULL && X509_STORE_load_file(roots, argv[3]) == 1) {
        X509_VERIFY_PARAM_set_auth_level(X509_STORE_get0_param(roots), 2);
        outcome = verify_crl(leaf, issuer, roots, crl, argc == 6 ? argv[5] : NULL);
    }
    X509_CRL_free(crl);
    X509_STORE_free(roots);
    X509_free(issuer);
    X509_free(leaf);
    puts(outcome == 0 ? "verified-not-listed" : outcome == 1 ? "verified-revoked" : "unverified");
    return outcome;
}
