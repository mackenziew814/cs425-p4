#include "lab.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif

static void usage(FILE *f)
{
  fprintf(f, "Usage: myapp [-s] <capture>\n"
             "\n"
             "  -s         print only the flow summary\n"
             "  <capture>  a pcap file of Ethernet frames\n");
}

/* Read a whole file into a malloc'd buffer. Returns 0 on success. */
static int read_file(const char *path, uint8_t **out, size_t *out_len)
{
  FILE *f = fopen(path, "rb");
  if (f == NULL)
  {
    return -1;
  }

  size_t cap = 65536, len = 0;
  uint8_t *buf = malloc(cap);
  if (buf == NULL)
  {
    fclose(f);
    return -1;
  }

  for (;;)
  {
    if (len == cap)
    {
      size_t ncap = cap * 2;
      uint8_t *n = realloc(buf, ncap);
      if (n == NULL)
      {
        free(buf);
        fclose(f);
        errno = ENOMEM;
        return -1;
      }
      buf = n;
      cap = ncap;
    }
    size_t got = fread(buf + len, 1, cap - len, f);
    len += got;
    if (got == 0)
    {
      break;
    }
  }

  int failed = ferror(f);
  fclose(f);
  if (failed)
  {
    free(buf);
    errno = EIO;
    return -1;
  }
  *out = buf;
  *out_len = len;
  return 0;
}

int main(int argc, char *argv[])
{
  if (argc == 1)
  {
    usage(stdout);
    return EXIT_OK;
  }

  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    switch (opt)
    {
    case 's':
      summary_only = true;
      break;
    default:
      usage(stderr);
      return EXIT_USAGE;
    }
  }

  if (optind != argc - 1)
  {
    usage(stderr);
    return EXIT_USAGE;
  }

  const char *path = argv[optind];
  uint8_t *buf = NULL;
  size_t len = 0;
  if (read_file(path, &buf, &len) != 0)
  {
    fprintf(stderr, "%s: %s\n", path, strerror(errno));
    return EXIT_BADFILE;
  }

  int rc = process_capture(buf, len, summary_only, stdout, stderr);
  free(buf);
  return rc;
}
