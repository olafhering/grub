/*
 *  GRUB  --  GRand Unified Bootloader
 *  Copyright (C) 2013 Free Software Foundation, Inc.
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

#include <config.h>

#include <grub/util/install.h>
#include <grub/emu/hostdisk.h>
#include <grub/util/misc.h>
#include <grub/misc.h>
#include <grub/i18n.h>
#include <grub/emu/exec.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <dirent.h>
#include <string.h>
#include <errno.h>
#include <grub/util/ofpath.h>
#include <stdbool.h>

#define BOOTDEV_BUFFER  1000

static char *
get_ofpathname (const char *dev)
{
  size_t alloced = 4096;
  char *ret = xmalloc (alloced);
  size_t offset = 0;
  int fd;
  pid_t pid;

  pid = grub_util_exec_pipe ((const char * []){ "ofpathname", dev, NULL }, &fd);
  if (!pid)
    goto fail;

  FILE *fp = fdopen (fd, "r");
  if (!fp)
    goto fail;

  while (!feof (fp))
    {
      size_t r;
      if (alloced == offset)
       {
         alloced *= 2;
         ret = xrealloc (ret, alloced);
       }
      r = fread (ret + offset, 1, alloced - offset, fp);
      offset += r;
    }

  if (offset > 0 && ret[offset - 1] == '\n')
    offset--;
  if (offset > 0 && ret[offset - 1] == '\r')
    offset--;
  if (alloced == offset)
    {
      alloced++;
      ret = xrealloc (ret, alloced);
    }
  ret[offset] = '\0';

  fclose (fp);

  return ret;

 fail:
  grub_util_error (_("couldn't find IEEE1275 device path for %s.\nYou will have to set `boot-device' variable manually"),
		   dev);
}

static int
grub_install_efi_is_registered (const char *efifile_path, int *registered)
{
  int fd;
  pid_t pid = grub_util_exec_pipe ((const char * []){ "efibootmgr", NULL }, &fd);
  char *line = NULL;
  size_t len = 0;
  int rc = 0;

  if (!pid)
    {
      grub_util_warn (_("Unable to open stream from %s: %s"),
		      "efibootmgr", strerror (errno));
      return errno;
    }

  FILE *fp = fdopen (fd, "r");
  if (!fp)
    {
      grub_util_warn (_("Unable to open stream from %s: %s"),
		      "efibootmgr", strerror (errno));
      return errno;
    }

  line = xmalloc (80);
  len = 80;
  while (1)
    {
      int ret;
      ret = getline (&line, &len, fp);
      if (ret == -1)
	break;
      if (grub_memcmp (line, "Boot", sizeof ("Boot") - 1) != 0
	  || line[sizeof ("Boot") - 1] < '0'
	  || line[sizeof ("Boot") - 1] > '9')
	continue;
      if (!strcasestr (line, efifile_path))
	continue;

      if (verbosity)
        {
          grub_util_info (_("EFI already registered: path = `%s'"), efifile_path);
        }

      ++(*registered);
    }

  free (line);
  fclose (fp);
  return rc;
}

int
grub_install_register_efi (grub_device_t efidir_grub_dev,
			   const char *efifile_path,
			   const char *efi_distributor)
{
  const char * efidir_disk;
  int efidir_part;
  int ret;
  efidir_disk = grub_util_biosdisk_get_osdev (efidir_grub_dev->disk);
  efidir_part = efidir_grub_dev->disk->partition ? efidir_grub_dev->disk->partition->number + 1 : 1;

  if (grub_util_exec_redirect_null ((const char * []){ "efibootmgr", "--version", NULL }))
    {
      /* TRANSLATORS: This message is shown when required executable `%s'
	 isn't found.  */
      grub_util_error (_("%s: not found"), "efibootmgr");
    }

  /* On Linux, we need the efivars kernel modules.  */
#ifdef __linux__
  grub_util_exec ((const char * []){ "modprobe", "-q", "efivars", NULL });
#endif
  int registered = 0;
  ret = grub_install_efi_is_registered (efifile_path, &registered);
  if (ret)
    return ret;

  if (registered)
    {
      grub_util_warn (_("GRUB already registered with EFI at `%s', not modifying configuration.\n"
                        "Use %s to check your boot configuration"), efifile_path, "efibootmgr");
      return 0;
    }

  char *efidir_part_str = xasprintf ("%d", efidir_part);

  if (!verbosity)
    ret = grub_util_exec ((const char * []){ "efibootmgr", "-q",
	  "-c", "-d", efidir_disk,
	  "-p", efidir_part_str, "-w",
	  "-L", efi_distributor, "-l",
	  efifile_path, NULL });
  else
    ret = grub_util_exec ((const char * []){ "efibootmgr",
	  "-c", "-d", efidir_disk,
	  "-p", efidir_part_str, "-w",
	  "-L", efi_distributor, "-l",
	  efifile_path, NULL });
  free (efidir_part_str);
  return ret;
}


char *
add_multiple_nvme_bootdevices (const char *install_device)
{
  char *sysfs_path, *nvme_ns, *ptr, *non_splitter_path;
  unsigned int nsid;
  char *multipath_boot, *ofpath, *ext_dir;
  struct dirent *ep, *splitter_ep;
  DIR *dp, *splitter_dp;
  char *cntl_id, *dirR1 = NULL, *dirR2 = NULL, *splitter_info_path;
  bool is_FC = false, is_splitter = false;

  nvme_ns = grub_strstr (install_device, "nvme");
  if (nvme_ns == NULL)
    return NULL;
  nsid = of_path_get_nvme_nsid (nvme_ns);
  if (nsid == 0)
    return NULL;

  sysfs_path = nvme_get_syspath (nvme_ns);
  ofpath = get_ofpathname (nvme_ns);

  if (grub_strstr (ofpath, "fibre-channel"))
    {
      char *tmp = xasprintf ("%s/device", sysfs_path);
      free (sysfs_path);
      sysfs_path = tmp;
      is_FC = true;
    }
  else
    {
      char *tmp = xasprintf ("%s/subsystem", sysfs_path);
      free (sysfs_path);
      sysfs_path = tmp;
      is_FC = false;
    }
  free (ofpath);

  if (is_FC == false)
    {
      cntl_id = grub_strstr (nvme_ns, "e");
      dirR1 = xasprintf ("nvme%c",cntl_id[1]);

      splitter_info_path = xasprintf ("/sys/block/%s/device", nvme_ns);
      splitter_dp = opendir (splitter_info_path);
      free (splitter_info_path);
      if (!splitter_dp)
        {
	  free (sysfs_path);
          free (dirR1);
          return NULL;
        }

      while ((splitter_ep = readdir (splitter_dp)) != NULL)
        {
          if (grub_strstr (splitter_ep->d_name, "nvme"))
	    {
	      if (grub_strstr (splitter_ep->d_name, dirR1))
	        continue;

              ext_dir = grub_strchr (splitter_ep->d_name, 'e');
              if (grub_strchr (ext_dir, 'n') == NULL)
	        {
                  dirR2 = xasprintf("%s", splitter_ep->d_name);
	          is_splitter = true;
	          break;
	        }
	    }
        }
      closedir (splitter_dp);
    }
  {
    char *tmp = xrealpath (sysfs_path);
    free (sysfs_path);
    sysfs_path = tmp;
  }
  dp = opendir (sysfs_path);
  if (!dp)
    {
      free (sysfs_path);
      free (dirR1);
      free (dirR2);
      return NULL;
    }

  ptr = multipath_boot = xmalloc (BOOTDEV_BUFFER);
  *ptr = '\0';
  if (is_splitter == false && is_FC == false)
    {
      size_t len;
      char *p = get_ofpathname (dirR1);
      non_splitter_path = xasprintf ("%s/namespace@%x:1 ", p, nsid);
      free (p);
      len = strlen (non_splitter_path);
      if (len < BOOTDEV_BUFFER)
	{
	  memcpy (ptr, non_splitter_path, len);
	  ptr += len;
	  *ptr = '\0';
	}
      else
	grub_util_warn (_("Maximum size of bootlist exceeded"));
      free (non_splitter_path);
    }
  else
    {
      while ((ep = readdir (dp)) != NULL)
        {
          char *path;

          if (grub_strstr (ep->d_name, "nvme") != NULL)
            {
	      char *p;
              if (is_FC == false && grub_strstr (ep->d_name, dirR1) == NULL &&
                  grub_strstr (ep->d_name, dirR2) == NULL)
                continue;
	      p = get_ofpathname (ep->d_name);
              path = xasprintf ("%s/namespace@%x ", p, nsid);
	      free (p);
              if ((strlen (multipath_boot) + strlen (path)) >= BOOTDEV_BUFFER)
                {
                  grub_util_warn (_("Maximum five entries are allowed in the bootlist"));
                  free (path);
                  break;
                }
              memcpy (ptr, path, strlen (path));
              ptr += strlen (path);
	      *ptr = '\0';
              free (path);
            }
        }
    }

  /* Remove trailing space if present */
  if (ptr > multipath_boot && *(ptr - 1) == ' ')
    *(ptr - 1) = '\0';

  closedir (dp);
  free (sysfs_path);
  free (dirR1);
  free (dirR2);

  if (*multipath_boot == '\0')
    {
      free (multipath_boot);
      return NULL;
    }

  return multipath_boot;
}


/* Maximum number of boot-device paths written to NVRAM. */
#define BOOTDEV_MAX_PATHS 5

/* Read /sys/block/<mddev>/md/level and check if it is a supported RAID level. */
static int
is_raid_level_supported (const char *mddev)
{
  char *level_path;
  FILE *fp;
  char level_buf[16];
  int ok;

  level_path = xasprintf ("/sys/block/%s/md/level", mddev);
  fp = fopen (level_path, "r");
  free (level_path);
  if (!fp)
    return 0;

  ok = (fgets (level_buf, sizeof (level_buf), fp) != NULL);
  fclose (fp);
  if (!ok)
    return 0;

  level_buf[strcspn (level_buf, "\n")] = '\0';
  return (strcmp (level_buf, "raid1") == 0
	  || strcmp (level_buf, "raid5") == 0
	  || strcmp (level_buf, "raid6") == 0
	  || strcmp (level_buf, "raid10") == 0);
}

/*
 * Return the parent disk name for a partition name.
 *
 * SCSI/SAS:  "sda3"      -> "sda"
 * NVMe:      "nvme4n1p5" -> "nvme4n1"
 *
 * NVMe partition names use a 'p' separator before the partition number
 * (e.g. nvme4n1p5).  After stripping trailing digits we also strip a
 * trailing 'p' so the result is the bare namespace device name.
 */
static char *
raid_parent_disk (const char *partname)
{
  const char *end;
  char *sysblock;
  struct stat st;
  int whole_disk;

  end = partname + strlen (partname) - 1;
  sysblock = xasprintf ("/sys/block/%s", partname);
  whole_disk = (stat (sysblock, &st) == 0);
  free (sysblock);

  /*
   * Whole disks (e.g. "nvme1n1") have their own /sys/block entry;
   * partitions do not.  Stripping digits here would corrupt the name.
   */
  if (whole_disk)
    return NULL;

  while (end > partname && *end >= '0' && *end <= '9')
    end--;

  /*
   * NVMe/mmcblk/md: strip the 'p' partition separator (e.g. "nvme4n1p" ->
   * "nvme4n1"), but only after a digit so disks such as "sdp" or "sdap"
   * keep their final letter.
   */
  if (end > partname && *end == 'p' && end[-1] >= '0' && end[-1] <= '9')
    end--;

  if (end == partname + strlen (partname) - 1)
    return NULL;

  return strndup (partname, (size_t) (end - partname + 1));
}

/* Resolve a /dev/mapper/<name> path to the kernel dm-N block device name. */
static char *
dm_name_from_mapper (const char *mapper_path)
{
  const char *mname;
  DIR *sys_block_dp;
  struct dirent *ep;
  char *result = NULL;

  mname = strrchr (mapper_path, '/');
  mname = mname ? mname + 1 : mapper_path;

  if (grub_strncmp (mname, "dm-", 3) == 0)
    return xstrdup (mname);

  sys_block_dp = opendir ("/sys/block");
  if (!sys_block_dp)
    return NULL;

  while ((ep = readdir (sys_block_dp)) != NULL)
    {
      char *namepath;
      FILE *fp;
      char buf[256];

      if (grub_strncmp (ep->d_name, "dm-", 3) != 0)
	continue;

      namepath = xasprintf ("/sys/block/%s/dm/name", ep->d_name);
      fp = fopen (namepath, "r");
      free (namepath);
      if (!fp)
	continue;

      if (fgets (buf, sizeof (buf), fp))
	{
	  buf[strcspn (buf, "\n")] = '\0';
	  if (strcmp (buf, mname) == 0)
	    {
	      result = xstrdup (ep->d_name);
	      fclose (fp);
	      break;
	    }
	}
      fclose (fp);
    }
  closedir (sys_block_dp);
  return result;
}

/* Read /sys/block/<dm_name>/dm/name to get the /dev/mapper name (e.g. "mpatha" or "mpatha1"). */
static char *
dm_mapper_name (const char *dm_name)
{
  const char *base;
  char *namepath;
  FILE *fp;
  char *result = NULL;
  char buf[256];

  base = strrchr (dm_name, '/');
  base = base ? base + 1 : dm_name;

  namepath = xasprintf ("/sys/block/%s/dm/name", base);
  fp = fopen (namepath, "r");
  free (namepath);
  if (!fp)
    return NULL;

  if (fgets (buf, sizeof (buf), fp))
    {
      buf[strcspn (buf, "\n")] = '\0';
      result = xstrdup (buf);
    }
  fclose (fp);
  return result;
}

/*
 * If dm_name is a DM partition (e.g. dm-2 for mpatha1), return its parent DM disk
 * (e.g. dm-0 for mpatha) found in /sys/block/<dm_name>/slaves/.
 * If dm_name is already a parent DM disk, return a duplicate of dm_name.
 * Returns NULL if not a DM device.
 */
static char *
dm_get_parent_dm (const char *dm_name)
{
  const char *base;
  char *slaves_path;
  DIR *dp;
  struct dirent *ep;
  char *parent = NULL;

  base = strrchr (dm_name, '/');
  base = base ? base + 1 : dm_name;

  slaves_path = xasprintf ("/sys/block/%s/slaves", base);
  dp = opendir (slaves_path);
  free (slaves_path);
  if (!dp)
    return NULL;

  while ((ep = readdir (dp)) != NULL)
    {
      if (grub_strncmp (ep->d_name, "dm-", 3) == 0)
	{
	  parent = xstrdup (ep->d_name);
	  break;
	}
    }
  closedir (dp);

  if (!parent)
    {
      char *dm_dir;
      struct stat st;

      dm_dir = xasprintf ("/sys/block/%s/dm", base);
      if (stat (dm_dir, &st) == 0 && S_ISDIR (st.st_mode))
	parent = xstrdup (base);
      free (dm_dir);
    }

  return parent;
}

char *
add_multiple_fc_bootdevices (const char *install_device)
{
  char *devnode, *dm_name, *parent_dm, *slaves_path;
  char *multipath_boot, *ptr;
  struct dirent *ep;
  DIR *holders_dp, *slaves_dp;
  char *seen[BOOTDEV_MAX_PATHS];
  int seen_count = 0;
  int i;

  devnode = strrchr (install_device, '/');
  devnode = devnode ? devnode + 1 : (char *) install_device;

  dm_name = NULL;

  if (grub_strncmp (devnode, "dm-", 3) == 0)
    {
      dm_name = xstrdup (devnode);
    }
  else if (grub_strstr (install_device, "/mapper/") || grub_strncmp (devnode, "mpath", 5) == 0)
    {
      dm_name = dm_name_from_mapper (install_device);
    }
  else
    {
      /* Plain sd* device: find the dm-* holder via sysfs. */
      char *holders_path = xasprintf ("/sys/block/%s/holders", devnode);
      holders_dp = opendir (holders_path);
      free (holders_path);

      if (!holders_dp)
	return NULL;

      while ((ep = readdir (holders_dp)) != NULL)
	{
	  if (grub_strncmp (ep->d_name, "dm-", 3) == 0)
	    {
	      dm_name = xstrdup (ep->d_name);
	      break;
	    }
	}
      closedir (holders_dp);
    }

  if (!dm_name)
    return NULL;

  /* Resolve partition DM device (e.g. dm-2) to whole-disk DM device (e.g. dm-0). */
  parent_dm = dm_get_parent_dm (dm_name);
  free (dm_name);
  if (!parent_dm)
    return NULL;

  /* Walk dm-N/slaves/ to enumerate all member sd* paths. */
  slaves_path = xasprintf ("/sys/block/%s/slaves", parent_dm);
  free (parent_dm);
  slaves_dp = opendir (slaves_path);
  free (slaves_path);
  if (!slaves_dp)
    return NULL;

  multipath_boot = xmalloc (BOOTDEV_BUFFER);
  ptr = multipath_boot;
  *ptr = '\0';

  while ((ep = readdir (slaves_dp)) != NULL)
    {
      int is_dup;
      char *ofpath;

      if (grub_strncmp (ep->d_name, "sd", 2) != 0)
	continue;

      ofpath = get_ofpathname (ep->d_name);
      if (!ofpath || !*ofpath)
	{
	  free (ofpath);
	  continue;
	}

      /* Deduplicate: two FC ports to the same WWPN yield the same OF path. */
      is_dup = 0;
      for (i = 0; i < seen_count; i++)
	{
	  if (strcmp (seen[i], ofpath) == 0)
	    {
	      is_dup = 1;
	      break;
	    }
	}
      if (is_dup)
	{
	  free (ofpath);
	  continue;
	}

      if (seen_count >= BOOTDEV_MAX_PATHS)
	{
	  grub_util_warn (_("FC multipath: more than %d paths found, "
			    "truncating boot-device list"),
			  BOOTDEV_MAX_PATHS);
	  free (ofpath);
	  break;
	}

      if ((size_t) (ptr - multipath_boot) + strlen (ofpath) + 2 > BOOTDEV_BUFFER)
	{
	  grub_util_warn (_("FC multipath: boot-device buffer full, "
			    "truncating path list"));
	  free (ofpath);
	  break;
	}

      if (ptr != multipath_boot)
	*ptr++ = ' ';
      ptr = grub_stpcpy (ptr, ofpath);

      seen[seen_count++] = ofpath;
    }
  closedir (slaves_dp);

  for (i = 0; i < seen_count; i++)
    free (seen[i]);

  if (ptr == multipath_boot)
    {
      free (multipath_boot);
      return NULL;
    }

  return multipath_boot;
}

/*
 * Resolve the NVRAM boot-device OF path for a disk name.
 *
 * For SCSI/SAS (e.g. "sda"):
 *   ofpathname returns the full bootable path directly.
 *
 * For FC multipath (e.g. "mpatha" or "dm-0"):
 *   add_multiple_fc_bootdevices() returns all unique FC boot paths.
 *
 * For PCIe NVMe (e.g. "nvme4n1"):
 *   ofpathname called on bare namespace device returns .../namespace@<nsid>,
 *   and appending ":1" gives the bootable PReP partition path.
 */
static char *
nvram_ofpath_for_disk (const char *diskname)
{
  if (grub_strncmp (diskname, "nvme", 4) == 0)
    {
      char *ns_ofpath = get_ofpathname (diskname);
      char *full;

      if (!ns_ofpath || !*ns_ofpath)
	{
	  free (ns_ofpath);
	  return NULL;
	}
      full = xasprintf ("%s:1", ns_ofpath);
      free (ns_ofpath);
      return full;
    }

  if (grub_strncmp (diskname, "dm-", 3) == 0
      || grub_strstr (diskname, "mpath") != NULL)
    {
      char *fc_paths = add_multiple_fc_bootdevices (diskname);
      if (fc_paths)
	return fc_paths;
    }

  /* SCSI/SAS/FC single path: ofpathname gives the bootable path directly. */
  return get_ofpathname (diskname);
}

char *
add_multiple_raid_bootdevices (const char *install_device)
{
  char *devnode;
  char *multipath_boot, *ptr;
  DIR *dev_dp, *holders_dp, *slaves_dp;
  struct dirent *ep, *hep, *sep;
  char *seen_disks[BOOTDEV_MAX_PATHS];
  int seen_count = 0;
  char *own_ofpaths;
  char *dm_name = NULL, *parent_dm = NULL;
  char *parent_disk = NULL;
  int i;

  devnode = strrchr (install_device, '/');
  devnode = devnode ? devnode + 1 : (char *) install_device;

  multipath_boot = xmalloc (BOOTDEV_BUFFER);
  ptr = multipath_boot;
  *ptr = '\0';

  if (grub_strncmp (devnode, "md", 2) == 0
      && devnode[2] >= '0' && devnode[2] <= '9')
    {
      char *slaves_path;

      if (!is_raid_level_supported (devnode))
	goto done;

      slaves_path = xasprintf ("/sys/block/%s/slaves", devnode);
      slaves_dp = opendir (slaves_path);
      free (slaves_path);
      if (!slaves_dp)
	goto done;

      while ((sep = readdir (slaves_dp)) != NULL)
	{
	  char *member_disk = NULL, *member_ofpaths;
	  char *sptr = NULL, *tok;

	  if (sep->d_name[0] == '.')
	    continue;

	  if (grub_strncmp (sep->d_name, "dm-", 3) == 0)
	    {
	      char *pdm = dm_get_parent_dm (sep->d_name);
	      if (pdm)
		{
		  char *pmname = dm_mapper_name (pdm);
		  if (pmname)
		    {
		      free (pdm);
		      member_disk = pmname;
		    }
		  else
		    member_disk = pdm;
		}
	    }
	  else
	    member_disk = raid_parent_disk (sep->d_name);

	  if (!member_disk)
	    continue;

	  member_ofpaths = nvram_ofpath_for_disk (member_disk);
	  free (member_disk);
	  if (!member_ofpaths)
	    continue;

	  tok = strtok_r (member_ofpaths, " ", &sptr);
	  while (tok)
	    {
	      int is_dup = 0;
	      for (i = 0; i < seen_count; i++)
		{
		  if (strcmp (seen_disks[i], tok) == 0)
		    {
		      is_dup = 1;
		      break;
		    }
		}
	      if (!is_dup)
		{
		  if (seen_count >= BOOTDEV_MAX_PATHS)
		    {
		      grub_util_warn (_("RAID: more than %d boot paths found, "
					"truncating boot-device list"),
				      BOOTDEV_MAX_PATHS);
		      free (member_ofpaths);
		      closedir (slaves_dp);
		      goto done;
		    }
		  if ((size_t) (ptr - multipath_boot) + strlen (tok) + 2 > BOOTDEV_BUFFER)
		    {
		      grub_util_warn (_("RAID: boot-device buffer full, "
					"truncating path list"));
		      free (member_ofpaths);
		      closedir (slaves_dp);
		      goto done;
		    }
		  if (ptr != multipath_boot)
		    *ptr++ = ' ';
		  ptr = grub_stpcpy (ptr, tok);
		  seen_disks[seen_count++] = xstrdup (tok);
		}
	      tok = strtok_r (NULL, " ", &sptr);
	    }
	  free (member_ofpaths);
	}
      closedir (slaves_dp);
      goto done;
    }

  if (grub_strncmp (devnode, "dm-", 3) == 0)
    dm_name = xstrdup (devnode);
  else if (grub_strstr (install_device, "/mapper/") || grub_strncmp (devnode, "mpath", 5) == 0)
    dm_name = dm_name_from_mapper (install_device);

  if (dm_name)
    {
      parent_dm = dm_get_parent_dm (dm_name);
      free (dm_name);
      if (!parent_dm)
	{
	  free (multipath_boot);
	  return NULL;
	}
      devnode = parent_dm;
    }
  else
    {
      parent_disk = raid_parent_disk (devnode);
      if (parent_disk)
	devnode = parent_disk;
    }

  /* The install disk (and its multipath paths, if FC) is first. */
  own_ofpaths = nvram_ofpath_for_disk (devnode);
  if (!own_ofpaths)
    {
      free (parent_dm);
      free (parent_disk);
      free (multipath_boot);
      return NULL;
    }

  /* own_ofpaths may contain space-separated paths (e.g. FC multipath) */
  {
    char *saveptr = NULL;
    char *token = strtok_r (own_ofpaths, " ", &saveptr);
    while (token && seen_count < BOOTDEV_MAX_PATHS)
      {
	if (ptr != multipath_boot)
	  *ptr++ = ' ';
	ptr = grub_stpcpy (ptr, token);
	seen_disks[seen_count++] = xstrdup (token);
	token = strtok_r (NULL, " ", &saveptr);
      }
    free (own_ofpaths);
  }

  if (parent_dm)
    {
      /* DM disk: partition devices are in /sys/block/<parent_dm>/holders/ */
      char *holders_dir = xasprintf ("/sys/block/%s/holders", parent_dm);
      dev_dp = opendir (holders_dir);
      free (holders_dir);
      if (!dev_dp)
	goto done;

      while ((ep = readdir (dev_dp)) != NULL)
	{
	  char *part_holders;

	  if (grub_strncmp (ep->d_name, "dm-", 3) != 0)
	    continue;

	  /* Check /sys/block/<part_dm>/holders/ for md<N> */
	  part_holders = xasprintf ("/sys/block/%s/holders", ep->d_name);
	  holders_dp = opendir (part_holders);
	  free (part_holders);
	  if (!holders_dp)
	    continue;

	  while ((hep = readdir (holders_dp)) != NULL)
	    {
	      char *slaves_path;

	      if (grub_strncmp (hep->d_name, "md", 2) != 0
		  || hep->d_name[2] < '0' || hep->d_name[2] > '9')
		continue;

	      if (!is_raid_level_supported (hep->d_name))
		continue;

	      /* Walk /sys/block/md<N>/slaves/ to find peer disks */
	      slaves_path = xasprintf ("/sys/block/%s/slaves", hep->d_name);
	      slaves_dp = opendir (slaves_path);
	      free (slaves_path);
	      if (!slaves_dp)
		continue;

	      while ((sep = readdir (slaves_dp)) != NULL)
		{
		  char *peer_disk = NULL, *peer_ofpaths;
		  char *sptr = NULL, *tok;

		  if (sep->d_name[0] == '.')
		    continue;

		  if (grub_strncmp (sep->d_name, "dm-", 3) == 0)
		    {
		      char *pdm = dm_get_parent_dm (sep->d_name);
		      if (pdm && (!parent_dm || strcmp (pdm, parent_dm) != 0)
			      && strcmp (pdm, devnode) != 0)
			{
			  char *pmname = dm_mapper_name (pdm);
			  if (pmname)
			    {
			      free (pdm);
			      peer_disk = pmname;
			    }
			  else
			    peer_disk = pdm;
			}
		      else if (pdm)
			free (pdm);
		    }
		  else
		    {
		      peer_disk = raid_parent_disk (sep->d_name);
		      if (peer_disk && ((parent_dm && strcmp (peer_disk, parent_dm) == 0)
					|| strcmp (peer_disk, devnode) == 0))
			{
			  free (peer_disk);
			  peer_disk = NULL;
			}
		    }

		  if (!peer_disk)
		    continue;

		  peer_ofpaths = nvram_ofpath_for_disk (peer_disk);
		  free (peer_disk);
		  if (!peer_ofpaths)
		    continue;

		  /* Add peer path(s) */
		  tok = strtok_r (peer_ofpaths, " ", &sptr);
		  while (tok)
		    {
		      int is_dup = 0;
		      for (i = 0; i < seen_count; i++)
			{
			  if (strcmp (seen_disks[i], tok) == 0)
			    {
			      is_dup = 1;
			      break;
			    }
			}
		      if (!is_dup)
			{
			  if (seen_count >= BOOTDEV_MAX_PATHS)
			    {
			      grub_util_warn (_("RAID: more than %d boot paths found, "
						"truncating boot-device list"),
					      BOOTDEV_MAX_PATHS);
			      free (peer_ofpaths);
			      closedir (slaves_dp);
			      closedir (holders_dp);
			      closedir (dev_dp);
			      goto done;
			    }
			  if ((size_t) (ptr - multipath_boot) + strlen (tok) + 2 > BOOTDEV_BUFFER)
			    {
			      grub_util_warn (_("RAID: boot-device buffer full, "
						"truncating path list"));
			      free (peer_ofpaths);
			      closedir (slaves_dp);
			      closedir (holders_dp);
			      closedir (dev_dp);
			      goto done;
			    }
			  if (ptr != multipath_boot)
			    *ptr++ = ' ';
			  ptr = grub_stpcpy (ptr, tok);
			  seen_disks[seen_count++] = xstrdup (tok);
			}
		      tok = strtok_r (NULL, " ", &sptr);
		    }
		  free (peer_ofpaths);
		}
	      closedir (slaves_dp);
	    }
	  closedir (holders_dp);
	}
      closedir (dev_dp);
    }
  else
    {
      /* Non-DM disk: scan /sys/block/<devnode>/ */
      char *dev_sysfs = xasprintf ("/sys/block/%s", devnode);
      dev_dp = opendir (dev_sysfs);
      free (dev_sysfs);
      if (!dev_dp)
	goto done;

      while ((ep = readdir (dev_dp)) != NULL)
	{
	  const char *suffix;
	  char *holders_path;

	  if (grub_strncmp (ep->d_name, devnode, strlen (devnode)) != 0)
	    continue;
	  suffix = ep->d_name + strlen (devnode);
	  /*
	   * Accept both "sda1" (suffix starts with digit) and
	   * "nvme4n1p1" (suffix starts with 'p' followed by digit).
	   */
	  if (*suffix == 'p')
	    suffix++;
	  if (*suffix < '0' || *suffix > '9')
	    continue;

	  /* Check /sys/block/<disk>/<part>/holders/ for md<N> holders. */
	  holders_path = xasprintf ("/sys/block/%s/%s/holders",
				    devnode, ep->d_name);
	  holders_dp = opendir (holders_path);
	  free (holders_path);
	  if (!holders_dp)
	    continue;

	  while ((hep = readdir (holders_dp)) != NULL)
	    {
	      char *slaves_path;

	      if (grub_strncmp (hep->d_name, "md", 2) != 0
		  || hep->d_name[2] < '0' || hep->d_name[2] > '9')
		continue;

	      if (!is_raid_level_supported (hep->d_name))
		continue;

	      /* Walk /sys/block/md<N>/slaves/ to find peer disks. */
	      slaves_path = xasprintf ("/sys/block/%s/slaves",
				       hep->d_name);
	      slaves_dp = opendir (slaves_path);
	      free (slaves_path);
	      if (!slaves_dp)
		continue;

	      while ((sep = readdir (slaves_dp)) != NULL)
		{
		  char *peer_disk = NULL, *peer_ofpaths;
		  char *sptr = NULL, *tok;

		  if (sep->d_name[0] == '.')
		    continue;

		  if (grub_strncmp (sep->d_name, "dm-", 3) == 0)
		    {
		      char *pdm = dm_get_parent_dm (sep->d_name);
		      if (pdm && (!parent_dm || strcmp (pdm, parent_dm) != 0)
			      && strcmp (pdm, devnode) != 0)
			{
			  char *pmname = dm_mapper_name (pdm);
			  if (pmname)
			    {
			      free (pdm);
			      peer_disk = pmname;
			    }
			  else
			    peer_disk = pdm;
			}
		      else if (pdm)
			free (pdm);
		    }
		  else
		    {
		      peer_disk = raid_parent_disk (sep->d_name);
		      if (peer_disk && ((parent_dm && strcmp (peer_disk, parent_dm) == 0)
					|| strcmp (peer_disk, devnode) == 0))
			{
			  free (peer_disk);
			  peer_disk = NULL;
			}
		    }

		  if (!peer_disk)
		    continue;

		  peer_ofpaths = nvram_ofpath_for_disk (peer_disk);
		  free (peer_disk);
		  if (!peer_ofpaths)
		    continue;

		  tok = strtok_r (peer_ofpaths, " ", &sptr);
		  while (tok)
		    {
		      int is_dup = 0;
		      for (i = 0; i < seen_count; i++)
			{
			  if (strcmp (seen_disks[i], tok) == 0)
			    {
			      is_dup = 1;
			      break;
			    }
			}
		      if (!is_dup)
			{
			  if (seen_count >= BOOTDEV_MAX_PATHS)
			    {
			      grub_util_warn (_("RAID: more than %d boot paths found, "
						"truncating boot-device list"),
					      BOOTDEV_MAX_PATHS);
			      free (peer_ofpaths);
			      closedir (slaves_dp);
			      closedir (holders_dp);
			      closedir (dev_dp);
			      goto done;
			    }

			  if ((size_t) (ptr - multipath_boot) + strlen (tok) + 2
			      > BOOTDEV_BUFFER)
			    {
			      grub_util_warn (_("RAID: boot-device buffer full, "
						"truncating path list"));
			      free (peer_ofpaths);
			      closedir (slaves_dp);
			      closedir (holders_dp);
			      closedir (dev_dp);
			      goto done;
			    }

			  if (ptr != multipath_boot)
			    *ptr++ = ' ';
			  ptr = grub_stpcpy (ptr, tok);

			  seen_disks[seen_count++] = xstrdup (tok);
			}
		      tok = strtok_r (NULL, " ", &sptr);
		    }
		  free (peer_ofpaths);
		}
	      closedir (slaves_dp);
	    }
	  closedir (holders_dp);
	}
      closedir (dev_dp);
    }

 done:
  free (parent_dm);
  free (parent_disk);

  for (i = 0; i < seen_count; i++)
    free (seen_disks[i]);

  if (ptr == multipath_boot)
    {
      free (multipath_boot);
      return NULL;
    }

  return multipath_boot;
}

/* Find PReP partitions on RAID member disks matching the install partition number. */
char **
grub_install_raid_prep_peers (const char *install_device)
{
  char *devnode, *partnode;
  char *part_suffix = NULL;
  DIR *dev_dp, *holders_dp, *slaves_dp;
  struct dirent *ep, *hep, *sep;
  char *peer_disks[BOOTDEV_MAX_PATHS];
  int peer_disk_count = 0;
  char *peers[BOOTDEV_MAX_PATHS];
  int peer_count = 0;
  char **result;
  int i;
  char *dm_name = NULL, *parent_dm = NULL;
  char *dm_mname = NULL, *parent_mname = NULL;

  /* Strip /dev/ to get the bare partition name (e.g. "sda1"), then derive disk name. */
  partnode = strrchr (install_device, '/');
  partnode = partnode ? partnode + 1 : (char *) install_device;

  if (grub_strncmp (partnode, "dm-", 3) == 0)
    dm_name = xstrdup (partnode);
  else if (grub_strstr (install_device, "/mapper/") || grub_strncmp (partnode, "mpath", 5) == 0)
    dm_name = dm_name_from_mapper (install_device);

  if (dm_name)
    {
      char *dev_sysfs;

      parent_dm = dm_get_parent_dm (dm_name);
      if (!parent_dm)
	{
	  free (dm_name);
	  return NULL;
	}
      dm_mname = dm_mapper_name (dm_name);
      parent_mname = dm_mapper_name (parent_dm);
      free (dm_name);

      if (dm_mname && parent_mname && grub_strncmp (dm_mname, parent_mname, strlen (parent_mname)) == 0)
	part_suffix = xstrdup (dm_mname + strlen (parent_mname));
      else
	{
	  const char *str = dm_mname ? dm_mname : partnode;
	  const char *p = str + strlen (str);
	  while (p > str && p[-1] >= '0' && p[-1] <= '9')
	    p--;
	  part_suffix = xstrdup (p);
	}

      /* Scan partition holders in /sys/block/<parent_dm>/holders/ */
      dev_sysfs = xasprintf ("/sys/block/%s/holders", parent_dm);
      dev_dp = opendir (dev_sysfs);
      free (dev_sysfs);
      if (!dev_dp)
	{
	  free (parent_dm);
	  free (dm_mname);
	  free (parent_mname);
	  free (part_suffix);
	  return NULL;
	}

      while ((ep = readdir (dev_dp)) != NULL)
	{
	  char *holders_path;

	  if (grub_strncmp (ep->d_name, "dm-", 3) != 0)
	    continue;

	  holders_path = xasprintf ("/sys/block/%s/holders", ep->d_name);
	  holders_dp = opendir (holders_path);
	  free (holders_path);
	  if (!holders_dp)
	    continue;

	  while ((hep = readdir (holders_dp)) != NULL)
	    {
	      char *slaves_path;

	      if (grub_strncmp (hep->d_name, "md", 2) != 0
		  || hep->d_name[2] < '0' || hep->d_name[2] > '9')
		continue;

	      /* Confirm this md array is a supported RAID level */
	      if (!is_raid_level_supported (hep->d_name))
		continue;

	      /* Walk /sys/block/md<N>/slaves/ to find peer disks */
	      slaves_path = xasprintf ("/sys/block/%s/slaves", hep->d_name);
	      slaves_dp = opendir (slaves_path);
	      free (slaves_path);
	      if (!slaves_dp)
		continue;

	      while ((sep = readdir (slaves_dp)) != NULL)
		{
		  char *peer_disk = NULL;
		  int is_dup;

		  if (sep->d_name[0] == '.')
		    continue;

		  if (grub_strncmp (sep->d_name, "dm-", 3) == 0)
		    {
		      char *pdm = dm_get_parent_dm (sep->d_name);
		      if (pdm && strcmp (pdm, parent_dm) != 0)
			{
			  char *pmname = dm_mapper_name (pdm);
			  if (pmname)
			    {
			      free (pdm);
			      peer_disk = pmname;
			    }
			  else
			    peer_disk = pdm;
			}
		      else if (pdm)
			free (pdm);
		    }
		  else
		    {
		      peer_disk = raid_parent_disk (sep->d_name);
		      if (peer_disk && strcmp (peer_disk, parent_dm) == 0)
			{
			  free (peer_disk);
			  peer_disk = NULL;
			}
		    }

		  if (!peer_disk)
		    continue;

		  /* Deduplicate peer disks across multiple md arrays. */
		  is_dup = 0;
		  for (i = 0; i < peer_disk_count; i++)
		    {
		      if (strcmp (peer_disks[i], peer_disk) == 0)
			{
			  is_dup = 1;
			  break;
			}
		    }
		  if (is_dup)
		    {
		      free (peer_disk);
		      continue;
		    }

		  if (peer_disk_count >= BOOTDEV_MAX_PATHS)
		    {
		      free (peer_disk);
		      continue;
		    }
		  peer_disks[peer_disk_count++] = peer_disk;
		}
	      closedir (slaves_dp);
	    }
	  closedir (holders_dp);
	}
      closedir (dev_dp);

      free (parent_dm);
      free (dm_mname);
      free (parent_mname);
    }
  else
    {
      char *dev_sysfs;

      devnode = raid_parent_disk (partnode);
      if (!devnode)
	return NULL;

      part_suffix = xstrdup (partnode + strlen (devnode));

      /* Open /sys/block/<disk>/ to enumerate sibling partitions for md membership. */
      dev_sysfs = xasprintf ("/sys/block/%s", devnode);
      dev_dp = opendir (dev_sysfs);
      free (dev_sysfs);
      if (!dev_dp)
	{
	  free (devnode);
	  free (part_suffix);
	  return NULL;
	}

      while ((ep = readdir (dev_dp)) != NULL)
	{
	  const char *sfx;
	  char *holders_path;

	  if (grub_strncmp (ep->d_name, devnode, strlen (devnode)) != 0)
	    continue;
	  sfx = ep->d_name + strlen (devnode);
	  /* Accept both "sda1" (digit) and "nvme4n1p1" ('p' + digit). */
	  if (*sfx == 'p')
	    sfx++;
	  if (*sfx < '0' || *sfx > '9')
	    continue;

	  /* Open /sys/block/<disk>/<sibling>/holders/. */
	  holders_path = xasprintf ("/sys/block/%s/%s/holders",
				    devnode, ep->d_name);
	  holders_dp = opendir (holders_path);
	  free (holders_path);
	  if (!holders_dp)
	    continue;

	  while ((hep = readdir (holders_dp)) != NULL)
	    {
	      char *slaves_path;

	      if (grub_strncmp (hep->d_name, "md", 2) != 0
		  || hep->d_name[2] < '0' || hep->d_name[2] > '9')
		continue;

	      /* Confirm this md array is a supported RAID level. */
	      if (!is_raid_level_supported (hep->d_name))
		continue;

	      /* Walk /sys/block/md<N>/slaves/ to find the peer disk. */
	      slaves_path = xasprintf ("/sys/block/%s/slaves",
				       hep->d_name);
	      slaves_dp = opendir (slaves_path);
	      free (slaves_path);
	      if (!slaves_dp)
		continue;

	      while ((sep = readdir (slaves_dp)) != NULL)
		{
		  char *peer_disk = NULL;
		  int is_dup;

		  if (sep->d_name[0] == '.')
		    continue;

		  if (grub_strncmp (sep->d_name, "dm-", 3) == 0)
		    {
		      char *pdm = dm_get_parent_dm (sep->d_name);
		      if (pdm && strcmp (pdm, devnode) != 0)
			{
			  char *pmname = dm_mapper_name (pdm);
			  if (pmname)
			    {
			      free (pdm);
			      peer_disk = pmname;
			    }
			  else
			    peer_disk = pdm;
			}
		      else if (pdm)
			free (pdm);
		    }
		  else
		    {
		      peer_disk = raid_parent_disk (sep->d_name);
		      if (peer_disk && strcmp (peer_disk, devnode) == 0)
			{
			  free (peer_disk);
			  peer_disk = NULL;
			}
		    }

		  if (!peer_disk)
		    continue;

		  /* Deduplicate peer disks across multiple md arrays. */
		  is_dup = 0;
		  for (i = 0; i < peer_disk_count; i++)
		    {
		      if (strcmp (peer_disks[i], peer_disk) == 0)
			{
			  is_dup = 1;
			  break;
			}
		    }
		  if (is_dup)
		    {
		      free (peer_disk);
		      continue;
		    }

		  if (peer_disk_count >= BOOTDEV_MAX_PATHS)
		    {
		      free (peer_disk);
		      continue;
		    }
		  peer_disks[peer_disk_count++] = peer_disk;
		}
	      closedir (slaves_dp);
	    }
	  closedir (holders_dp);
	}
      closedir (dev_dp);
      free (devnode);
    }

  /*
   * Build peer partition paths:
   * For DM peer disks (e.g. "mpathb"): /dev/mapper/<peer_disk><part_suffix>
   * For non-DM peer disks (e.g. "sdb", "nvme1n1"): /dev/<peer_disk><part_suffix>
   */
  for (i = 0; i < peer_disk_count; i++)
    {
      int j, is_dup;
      char *peer_path;
      if (grub_strncmp (peer_disks[i], "mpath", 5) == 0)
	peer_path = xasprintf ("/dev/mapper/%s%s", peer_disks[i], part_suffix);
      else
	peer_path = xasprintf ("/dev/%s%s", peer_disks[i], part_suffix);

      is_dup = 0;
      for (j = 0; j < peer_count; j++)
	{
	  if (strcmp (peers[j], peer_path) == 0)
	    {
	      is_dup = 1;
	      break;
	    }
	}
      if (is_dup)
	{
	  free (peer_path);
	  free (peer_disks[i]);
	  continue;
	}

      if (peer_count >= BOOTDEV_MAX_PATHS)
	{
	  grub_util_warn (_("RAID: more than %d peer PReP "
			    "partitions found, truncating"),
			  BOOTDEV_MAX_PATHS);
	  free (peer_path);
	  free (peer_disks[i]);
	  for (j = i + 1; j < peer_disk_count; j++)
	    free (peer_disks[j]);
	  goto build_result;
	}

      peers[peer_count++] = peer_path;
      free (peer_disks[i]);
    }

 build_result:
  free (part_suffix);

  if (peer_count == 0)
    return NULL;

  result = xcalloc (peer_count + 1, sizeof (char *));
  for (i = 0; i < peer_count; i++)
    result[i] = peers[i];
  result[peer_count] = NULL;
  return result;
}

void
grub_install_register_ieee1275 (int is_prep, const char *install_device,
				int partno, const char *relpath)
{
  char *boot_device;

  if (grub_util_exec_redirect_null ((const char * []){ "ofpathname", "--version", NULL }))
    {
      /* TRANSLATORS: This message is shown when required executable `%s'
	 isn't found.  */
      grub_util_error (_("%s: not found"), "ofpathname");
    }

  /* Get the Open Firmware device tree path translation.  */
  if (!is_prep)
    {
      char *ptr;
      char *ofpath;
      const char *iptr;

      ofpath = get_ofpathname (install_device);
      boot_device = xmalloc (strlen (ofpath) + 1
			     + sizeof ("XXXXXXXXXXXXXXXXXXXX")
			     + 1 + strlen (relpath) + 1);
      ptr = grub_stpcpy (boot_device, ofpath);
      *ptr++ = ':';
      grub_snprintf (ptr, sizeof ("XXXXXXXXXXXXXXXXXXXX"), "%d",
		     partno);
      ptr += strlen (ptr);
      *ptr++ = ',';
      for (iptr = relpath; *iptr; iptr++, ptr++)
	{
	  if (*iptr == '/')
	    *ptr = '\\';
	  else
	    *ptr = *iptr;
	}
      *ptr = '\0';
    }
  else
    {
      /* Check if this disk is a RAID member (SCSI, NVMe, or FC multipath). */
      char *raid = add_multiple_raid_bootdevices (install_device);
      if (raid && grub_strstr (raid, " "))
	boot_device = raid;
      else
        {
	  free (raid);
	  if (grub_strstr (install_device, "nvme"))
	    {
	      boot_device = add_multiple_nvme_bootdevices (install_device);
	      if (boot_device == NULL)
		grub_util_error (_("couldn't find IEEE1275 device path for %s.\nYou will have to set `boot-device' variable manually"),
				 install_device);
	    }
	  else
	    {
	      const char *devbase;

	      devbase = strrchr (install_device, '/');
	      devbase = devbase ? devbase + 1 : install_device;

	      if (grub_strncmp (devbase, "md", 2) == 0
		  && devbase[2] >= '0' && devbase[2] <= '9')
		{
		  /* md device: OF paths resolved from physical member disks. */
		  boot_device = add_multiple_raid_bootdevices (install_device);
		  if (!boot_device)
		    grub_util_error (_("could not determine OF boot-device path "
				       "for RAID device %s"), install_device);
		}
	      else
		{
		  boot_device = get_ofpathname (install_device);
		  if (boot_device && (grub_strstr (boot_device, "fibre-channel")
				      || grub_strstr (boot_device, "vfc-client")))
		    {
		      char *mp = add_multiple_fc_bootdevices (install_device);
		      if (mp)
			{
			  free (boot_device);
			  boot_device = mp;
			}
		    }
		  else if (boot_device && grub_strstr (boot_device, "nvme-of"))
		    {
		      free (boot_device);
		      boot_device = add_multiple_nvme_bootdevices (install_device);
		      if (boot_device == NULL)
			grub_util_error (_("couldn't find IEEE1275 device path for %s.\nYou will have to set `boot-device' variable manually"),
					 install_device);
		    }
		}
	    }
        }
    }

  if (grub_util_exec ((const char * []){ "nvsetenv", "boot-device",
	  boot_device, NULL }))
    {
      char *cmd = xasprintf ("setenv boot-device %s", boot_device);
      grub_util_error (_("`nvsetenv' failed. \nYou will have to set `boot-device' variable manually.  At the IEEE1275 prompt, type:\n  %s\n"),
		       cmd);
      free (cmd);
    }

  free (boot_device);
}

void
grub_install_sgi_setup (const char *install_device,
			const char *imgfile, const char *destname)
{
  grub_util_exec ((const char * []){ "dvhtool", "-d",
	install_device, "--unix-to-vh",
	imgfile, destname, NULL });
  grub_util_warn ("%s", _("You will have to set `SystemPartition' and `OSLoader' manually."));
}
