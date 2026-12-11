#include "credstore.h"
#include <wincred.h>
#include <wchar.h>

// Attribute holding the expiry time: 8 bytes, UTC FILETIME ticks.
static const wchar_t expires_keyword[] = L"runas-net_expires";

ULONGLONG cred_now(void)
{
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    return (ULONGLONG)now.dwHighDateTime << 32 | now.dwLowDateTime;
}

DWORD cred_load(const wchar_t *target, wchar_t *password, DWORD capacity, BOOL *expired)
{
    PCREDENTIALW cred;
    *expired = FALSE;
    if (!CredReadW(target, CRED_TYPE_GENERIC, 0, &cred))
        return GetLastError();

    DWORD ec = NO_ERROR, len = cred->CredentialBlobSize / sizeof(wchar_t);
    if (len >= capacity) {
        ec = ERROR_INSUFFICIENT_BUFFER;
    } else {
        memcpy(password, cred->CredentialBlob, len * sizeof(wchar_t));
        password[len] = 0;
    }
    for (DWORD i = 0; i < cred->AttributeCount; i++) {
        const CREDENTIAL_ATTRIBUTEW *attr = &cred->Attributes[i];
        ULONGLONG expires;
        if (!_wcsicmp(attr->Keyword, expires_keyword) && attr->ValueSize == sizeof expires) {
            memcpy(&expires, attr->Value, sizeof expires);
            *expired = cred_now() >= expires;
        }
    }
    if (cred->CredentialBlob)
        SecureZeroMemory(cred->CredentialBlob, cred->CredentialBlobSize);
    CredFree(cred);
    return ec;
}

DWORD cred_save(const wchar_t *target, const wchar_t *user, const wchar_t *password,
                ULONGLONG expires)
{
    CREDENTIAL_ATTRIBUTEW attr = {(wchar_t *)expires_keyword, 0, sizeof expires, (BYTE *)&expires};
    CREDENTIALW cred = {0};
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = (wchar_t *)target;
    cred.Comment = L"runas-net";
    cred.CredentialBlobSize = (DWORD)(wcslen(password) * sizeof(wchar_t));
    cred.CredentialBlob = (BYTE *)password;
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
    cred.UserName = (wchar_t *)user;
    if (expires) {
        cred.AttributeCount = 1;
        cred.Attributes = &attr;
    }
    return CredWriteW(&cred, 0) ? NO_ERROR : GetLastError();
}

DWORD cred_delete(const wchar_t *target)
{
    return CredDeleteW(target, CRED_TYPE_GENERIC, 0) ? NO_ERROR : GetLastError();
}
