#pragma once

#include <windows.h>

// Reads the current password of the gMSA `name` (sAMAccountName, ending in '$')
// from Active Directory. `domain` is a DNS domain name, or NULL for the current
// domain. On success *password receives a `malloc`-ed string the caller must
// wipe and free. *query_interval receives the time, in 100 ns units, after
// which the password should be read again (it may have rotated), or 0 if AD
// did not say. Returns a Win32 error code.
DWORD gmsa_password(const wchar_t *name, const wchar_t *domain, wchar_t **password,
                    ULONGLONG *query_interval);
