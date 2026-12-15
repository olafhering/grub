/^#@INSERT_SYS_SELECT_H@/ d
/^@FALLBACK_SOCKLEN_T@/ d
/^# *include <stdlib\.h>/ d
/^# *include <string\.h>/ d
/^# *include <winsock2\.h>/ d
/^# *include <ws2tcpip\.h>/ d
/^# *include <time\.h>/ d
/^# *include <sys\/socket\.h>/ d
/^# *include <sys\/time\.h>/ d
/^  typedef long ssize_t;/ d
/^  typedef int  pid_t;/ d
/^# *include <gpg-error\.h>/ s,#include <gpg-error.h>,#include <grub/gcrypt/gpg-error.h>,
/^typedef gpg_error_t gcry_error_t;/ d
/^typedef gpg_err_code_t gcry_err_code_t;/ d
/^typedef struct gcry_mpi \*gcry_mpi_t;/ d
/^#error  gcrypt.h already included/ d
# Use grub_size_t, which is what libgcrypt is compiled with (see
# cipher_wrap.h), instead of the compiler's size_t: they may be distinct
# types (e.g. unsigned int vs. unsigned long on i386-elf).
s/^size_t\([^[:alnum:]_]\)/grub_size_t\1/
s/\([^[:alnum:]_]\)size_t\([^[:alnum:]_]\)/\1grub_size_t\2/g
s/\([^[:alnum:]_]\)size_t\([^[:alnum:]_]\)/\1grub_size_t\2/g
s/\([^[:alnum:]_]\)size_t$/\1grub_size_t/
p
