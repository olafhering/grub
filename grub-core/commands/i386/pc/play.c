/* play.c - command to play a tune  */
/*
 *  GRUB  --  GRand Unified Bootloader
 *  Copyright (C) 2005,2007,2009  Free Software Foundation, Inc.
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

/* Lots of this file is borrowed from GNU/Hurd generic-speaker driver.  */

#include <grub/dl.h>
#include <grub/file.h>
#include <grub/disk.h>
#include <grub/term.h>
#include <grub/misc.h>
#include <grub/cpu/io.h>
#include <grub/command.h>
#include <grub/i18n.h>
#include <grub/env.h>
#include <grub/time.h>
#include <grub/menu_viewer.h>
#include <grub/speaker.h>

GRUB_MOD_LICENSE ("GPLv3+");

#define BASE_TEMPO (60 * 1000)


#define T_REST			((grub_uint16_t) 0)
#define T_FINE			((grub_uint16_t) -1)

struct note
{
  grub_uint16_t pitch;
  grub_uint16_t duration;
};

/* Returns whether playing should continue.  */
static int
play (unsigned tempo, struct note *note)
{
  grub_uint64_t to;

  if (note->pitch == T_FINE || grub_getkey_noblock () != GRUB_TERM_NO_KEY)
    return 1;

  grub_dprintf ("play", "pitch = %d, duration = %d\n", note->pitch,
                note->duration);

  switch (note->pitch)
    {
      case T_REST:
        grub_speaker_beep_off ();
        break;

      default:
        grub_speaker_beep_on (note->pitch);
        break;
    }

  to = grub_get_time_ms () + BASE_TEMPO * note->duration / tempo;
  while ((grub_get_time_ms () <= to)
	 && (grub_getkey_noblock () == GRUB_TERM_NO_KEY));

  return 0;
}

static grub_err_t
grub_cmd_play (grub_command_t cmd __attribute__ ((unused)),
	       int argc, char **args)
{

  if (argc < 1)
    return grub_error (GRUB_ERR_BAD_ARGUMENT,
		       /* TRANSLATORS: It's musical notes, not the notes
			  you take. Play command expects arguments which can
			  be either a filename or tempo+notes.
			  This error happens if none is specified.  */
		       N_("filename or tempo and notes expected"));

  if (argc == 1)
    {
      struct note buf;
      grub_uint32_t tempo;
      grub_file_t file;

      file = grub_file_open (args[0], GRUB_FILE_TYPE_AUDIO);

      if (! file)
        return grub_errno;

      if (grub_file_read (file, &tempo, sizeof (tempo)) != sizeof (tempo))
        {
          grub_file_close (file);
	  if (!grub_errno)
	    grub_error (GRUB_ERR_FILE_READ_ERROR, N_("premature end of file %s"),
			args[0]);
          return grub_errno;
        }

      if (!tempo)
        {
          grub_file_close (file);
	  grub_error (GRUB_ERR_BAD_ARGUMENT, N_("Invalid tempo in %s"),
		      args[0]);
          return grub_errno;
        }

      tempo = grub_le_to_cpu32 (tempo);
      grub_dprintf ("play","tempo = %d\n", tempo);

      while (grub_file_read (file, &buf,
                             sizeof (struct note)) == sizeof (struct note))
        {
          buf.pitch = grub_le_to_cpu16 (buf.pitch);
          buf.duration = grub_le_to_cpu16 (buf.duration);

          if (play (tempo, &buf))
            break;
        }

      grub_file_close (file);
    }
  else
    {
      const char *end;
      unsigned tempo;
      struct note note;
      int i;

      tempo = grub_strtoul (args[0], &end, 0);

      if (!tempo)
        {
	  grub_error (GRUB_ERR_BAD_ARGUMENT, N_("Invalid tempo in %s"),
		      args[0]);
          return grub_errno;
        }

      if (*end)
        /* Was not a number either, assume it was supposed to be a file name.  */
        return grub_error (GRUB_ERR_FILE_NOT_FOUND, N_("file `%s' not found"), args[0]);

      grub_dprintf ("play","tempo = %d\n", tempo);

      for (i = 1; i + 1 < argc; i += 2)
        {
          note.pitch = grub_strtoul (args[i], &end, 0);
	  if (grub_errno)
	    break;
          if (*end)
            {
              grub_error (GRUB_ERR_BAD_NUMBER, N_("unrecognized number"));
              break;
            }

          note.duration = grub_strtoul (args[i + 1], &end, 0);
	  if (grub_errno)
	    break;
          if (*end)
            {
              grub_error (GRUB_ERR_BAD_NUMBER, N_("unrecognized number"));
              break;
            }

          if (play (tempo, &note))
            break;
        }
    }

  grub_speaker_beep_off ();

  return 0;
}

/* Limits of the audible menu entry indication.  */
#define MENU_TONES_MAX		16
#define MENU_BEEPS_MAX		16
#define MENU_BEEP_MS		55
#define MENU_PITCH_MIN		20
#define MENU_PITCH_MAX		20000

/*
 * Parse the whitespace separated list of frequencies in Hz stored in the
 * menu_tones environment variable.  Return the number of frequencies stored
 * in FREQS, which is zero if the variable is unset or contains anything but
 * up to MENU_TONES_MAX numbers from the range MENU_PITCH_MIN to
 * MENU_PITCH_MAX.
 */
static unsigned
get_menu_tones (grub_uint16_t freqs[MENU_TONES_MAX])
{
  const char *str = grub_env_get ("menu_tones");
  unsigned count = 0;

  if (str == NULL)
    return 0;

  while (grub_isspace (*str))
    str++;

  while (*str)
    {
      const char *end;
      unsigned long freq;

      if (count == MENU_TONES_MAX)
	return 0;

      freq = grub_strtoul (str, &end, 0);
      if (grub_errno != GRUB_ERR_NONE
	  || freq < MENU_PITCH_MIN || freq > MENU_PITCH_MAX
	  || (*end != '\0' && !grub_isspace (*end)))
	return 0;

      freqs[count++] = freq;

      str = end;
      while (grub_isspace (*str))
	str++;
    }

  return count;
}

/*
 * Indicate the focused menu entry by a series of beeps, one more than the
 * entry number, cycling through the tones from the menu_tones variable.  Each
 * beep lasts MENU_BEEP_MS followed by a pause of the same length.  The series
 * is limited to MENU_BEEPS_MAX beeps to keep the menu responsive.  Nothing is
 * played unless menu_tones is set to a valid list.
 */
static void
indicate_menu_entry (int entry)
{
  grub_uint16_t freqs[MENU_TONES_MAX];
  grub_err_t saved_errno = grub_errno;
  unsigned count, beeps, i;

  grub_errno = GRUB_ERR_NONE;

  count = get_menu_tones (freqs);
  if (count != 0 && entry >= 0)
    {
      beeps = (unsigned) entry < MENU_BEEPS_MAX ? entry + 1 : MENU_BEEPS_MAX;

      for (i = 0; i < beeps; i++)
	{
	  grub_speaker_beep_on (freqs[i % count]);
	  grub_millisleep (MENU_BEEP_MS);
	  grub_speaker_beep_off ();
	  grub_millisleep (MENU_BEEP_MS);
	}
    }

  /* A malformed menu_tones is not worth an error message during navigation.  */
  grub_errno = saved_errno;
}

static grub_command_t cmd;

GRUB_MOD_INIT(play)
{
  grub_menu_entry_focus_hook = indicate_menu_entry;

  cmd = grub_register_command ("play", grub_cmd_play,
			       N_("FILE | TEMPO [PITCH1 DURATION1] [PITCH2 DURATION2] ... "),
			       N_("Play a tune."));
}

GRUB_MOD_FINI(play)
{
  if (grub_menu_entry_focus_hook == indicate_menu_entry)
    grub_menu_entry_focus_hook = NULL;
  grub_unregister_command (cmd);
}
