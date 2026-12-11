#include "gmsa.h"
#include <stdlib.h>
#include <winldap.h>
#include <wchar.h>

// MSDS-MANAGEDPASSWORD_BLOB header, MS-ADTS 2.2.19.
typedef struct {
    USHORT version, reserved;
    ULONG length;
    USHORT current, previous, query_interval, unchanged_interval;
} blob_header;

// Writes an LDAP filter matching the gMSA, escaping filter metacharacters.
static BOOL make_filter(wchar_t *filter, size_t capacity, const wchar_t *name)
{
    int len = swprintf(filter, capacity,
                       L"(&(objectClass=msDS-GroupManagedServiceAccount)(sAMAccountName=");
    for (; *name && len + 4 < (int)capacity; name++)
        len += wcschr(L"*()\\", *name) ? swprintf(filter + len, capacity - len, L"\\%02x", *name)
                                       : swprintf(filter + len, capacity - len, L"%c", *name);
    return !*name && swprintf(filter + len, capacity - len, L"))") > 0;
}

DWORD gmsa_password(const wchar_t *name, const wchar_t *domain, wchar_t **password,
                    ULONGLONG *query_interval)
{
    *query_interval = 0;
    wchar_t filter[512];
    if (!make_filter(filter, ARRAYSIZE(filter), name))
        return ERROR_INVALID_PARAMETER;

    *password = NULL;
    LDAP *conn = ldap_initW((PWSTR)domain, LDAP_PORT);
    if (!conn)
        return LdapMapErrorToWin32(LdapGetLastError());

    // AD only returns msDS-ManagedPassword over a signed and sealed connection.
    ULONG proto_ver = LDAP_VERSION3;
    ldap_set_optionW(conn, LDAP_OPT_PROTOCOL_VERSION, &proto_ver);
    ldap_set_optionW(conn, LDAP_OPT_SIGN, LDAP_OPT_ON);
    ldap_set_optionW(conn, LDAP_OPT_ENCRYPT, LDAP_OPT_ON);

    LDAPMessage *result = NULL;
    wchar_t **naming_context = NULL;
    struct berval **password_values = NULL;
    DWORD ec = NO_ERROR;
    ULONG ldap_status = ldap_bind_sW(conn, NULL, NULL, LDAP_AUTH_NEGOTIATE);

    // The domain's naming context comes from the RootDSE.
    wchar_t *naming_context_attrs[] = {L"defaultNamingContext", NULL};
    if (ldap_status == LDAP_SUCCESS)
        ldap_status = ldap_search_sW(conn, L"", LDAP_SCOPE_BASE, L"(objectClass=*)",
                                     naming_context_attrs, 0, &result);
    if (ldap_status == LDAP_SUCCESS
        && !(naming_context =
                 ldap_get_valuesW(conn, ldap_first_entry(conn, result), naming_context_attrs[0])))
        ldap_status = LDAP_NO_SUCH_ATTRIBUTE;
    ldap_msgfree(result);
    result = NULL;

    wchar_t *password_attrs[] = {L"msDS-ManagedPassword", NULL};
    if (ldap_status == LDAP_SUCCESS)
        ldap_status = ldap_search_sW(conn, naming_context[0], LDAP_SCOPE_SUBTREE, filter,
                                     password_attrs, 0, &result);
    if (ldap_status != LDAP_SUCCESS) {
        ec = LdapMapErrorToWin32(ldap_status);
        goto done;
    }

    LDAPMessage *entry = ldap_first_entry(conn, result);
    if (!entry) {
        ec = ERROR_NO_SUCH_USER;
        goto done;
    }
    // The attribute is silently omitted if the caller may not read it.
    if (!(password_values = ldap_get_values_lenW(conn, entry, password_attrs[0]))) {
        ec = ERROR_ACCESS_DENIED;
        goto done;
    }

    blob_header header;
    const struct berval *blob = password_values[0];
    if (blob->bv_len < sizeof header) {
        ec = ERROR_INVALID_DATA;
        goto done;
    }
    memcpy(&header, blob->bv_val, sizeof header);
    if (header.length > blob->bv_len || header.current < sizeof header
        || header.current >= header.length) {
        ec = ERROR_INVALID_DATA;
        goto done;
    }

    // The password is a NUL-terminated UTF-16 string.
    const wchar_t *current = (const wchar_t *)(blob->bv_val + header.current);
    size_t password_len = wcsnlen(current, (header.length - header.current) / sizeof(wchar_t));
    *password = malloc((password_len + 1) * sizeof(wchar_t));
    if (!*password) {
        ec = ERROR_OUTOFMEMORY;
        goto done;
    }
    memcpy(*password, current, password_len * sizeof(wchar_t));
    (*password)[password_len] = 0;

    // The header holds the offset of the 64-bit QueryPasswordInterval.
    if (header.query_interval >= sizeof header
        && header.query_interval + sizeof(ULONGLONG) <= header.length)
        memcpy(query_interval, blob->bv_val + header.query_interval, sizeof(ULONGLONG));

done:
    if (password_values) {
        SecureZeroMemory(password_values[0]->bv_val, password_values[0]->bv_len);
        ldap_value_free_len(password_values);
    }
    ldap_value_freeW(naming_context);
    ldap_msgfree(result);
    ldap_unbind(conn);
    return ec;
}
