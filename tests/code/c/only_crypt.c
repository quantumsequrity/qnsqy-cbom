/* The only cryptography of this file is the old password function. */
#include <string.h>
#include <unistd.h>

int allowed(const char *typed, const char *stored)
{
    const char *made = crypt(typed, stored); /* expect: Unknown (chosen at run time) */
    return made != 0 && strcmp(made, stored) == 0;
}
