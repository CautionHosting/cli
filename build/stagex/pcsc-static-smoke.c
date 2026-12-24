/* SPDX-FileCopyrightText: 2026 Caution SEZC
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
 */
#include <stdio.h>
#include <winscard.h>

/* BuildKit has no pcscd/socket. The real static client must report an absent
 * service, not attempt to dlopen libpcsclite_real.so.1 and terminate. */
int main(void)
{
    SCARDCONTEXT context = 0;
    LONG result = SCardEstablishContext(SCARD_SCOPE_SYSTEM, NULL, NULL, &context);
    if (result != SCARD_E_NO_SERVICE) {
        fprintf(stderr, "Expected SCARD_E_NO_SERVICE, got 0x%08lx\n",
                (unsigned long)result);
        if (result == SCARD_S_SUCCESS)
            SCardReleaseContext(context);
        return 1;
    }
    puts("PASS: statically linked PC/SC client reports no service without dlopen");
    return 0;
}
