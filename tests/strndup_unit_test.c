/*
 *  GRUB  --  GRand Unified Bootloader
 *  Copyright (C) 2026  Free Software Foundation, Inc.
 *
 *  GRUB is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  GRUB is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with GRUB.  If not, see <http://www.gnu.org/licenses/>.
 */

/*
 * Native unit test for grub_strndup() in grub-core/kern/misc.c.  It checks
 * the result for strings shorter than, equal to and longer than n, and that
 * no more than n bytes of the source are read: callers pass buffers that are
 * not NUL-terminated within n bytes, such as fixed-size on-disk labels.
 */

#include <config.h>

#include <grub/misc.h>
#include <grub/mm.h>
#include <grub/test.h>
#include <grub/types.h>

#include <string.h>

#ifdef HAVE_SYS_MMAN_H
#include <sys/mman.h>
#include <unistd.h>
#if !defined (MAP_ANONYMOUS) && defined (MAP_ANON)
#define MAP_ANONYMOUS MAP_ANON
#endif
#endif

static void
check (const char *s, grub_size_t n, const char *expected)
{
  char *p = grub_strndup (s, n);

  grub_test_assert (p != NULL, "grub_strndup (\"%s\", %" PRIuGRUB_SIZE ") failed",
		    expected, n);
  if (p == NULL)
    return;

  grub_test_assert (grub_strcmp (p, expected) == 0,
		    "grub_strndup (..., %" PRIuGRUB_SIZE ") returned \"%s\", expected \"%s\"",
		    n, p, expected);
  grub_free (p);
}

/*
 * Place an unterminated buffer immediately before an inaccessible page, so
 * that reading even one byte beyond n faults instead of passing silently.
 */
static void
check_bounded_read (void)
{
#if defined (HAVE_SYS_MMAN_H) && defined (MAP_ANONYMOUS)
  static const char data[] = { 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H',
			       'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P' };
  long page = sysconf (_SC_PAGESIZE);
  char *map;
  char *buf;

  if (page <= 0)
    return;

  map = mmap (NULL, 2 * page, PROT_READ | PROT_WRITE,
	      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  grub_test_assert (map != MAP_FAILED, "mmap failed");
  if (map == MAP_FAILED)
    return;

  if (mprotect (map + page, page, PROT_NONE) == 0)
    {
      buf = map + page - sizeof (data);
      memcpy (buf, data, sizeof (data));

      check (buf, sizeof (data), "ABCDEFGHIJKLMNOP");
      check (buf, 5, "ABCDE");
      check (buf + sizeof (data), 0, "");
    }
  else
    grub_test_assert (0, "mprotect failed");

  munmap (map, 2 * page);
#endif
}

static void
strndup_test (void)
{
  /* An array of exactly its initializer's length has no terminating NUL.  */
  static const char label[8] = { 'L', 'A', 'B', 'E', 'L', '1', '2', '3' };

  check ("abcdef", 3, "abc");
  check ("abc", 3, "abc");
  check ("abc", 100, "abc");
  check ("abc", 0, "");
  check ("", 10, "");
  check ("ab\0cd", 5, "ab");
  check (label, sizeof (label), "LABEL123");
  check (label, 5, "LABEL");

  check_bounded_read ();
}

GRUB_UNIT_TEST ("strndup_unit_test", strndup_test);
