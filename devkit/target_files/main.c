/*
 * target_files: file operations on a DevKit's own storage, driven from host0:.
 *
 * Launched by path over LOADP (psp2_input.py "launch host0:/target_files.bin"), it reads
 * host0:/target_files.txt, one command a line, and reports each on the TTY as
 * "[target-files] ..." and in host0:/target_files.out:
 *
 *   df DEV        DEV's size and free space ("ux0:")
 *   need DEV MIB  stop here (and fail) unless DEV has MIB MiB free
 *   ls DIR        the entries of DIR: size, d for a directory, modification time
 *   mkdir DIR     DIR made, its parent there already; one that exists is fine
 *   rm FILE       FILE removed; one that is not there is fine
 *   copy SRC DST  SRC to DST, created or truncated: host0: to the target installs a file,
 *                 the target to host0: fetches one
 *   over SRC DST  write SRC over the existing DST in place, without truncating or
 *                 reallocating it (a disk image whose card extents something else
 *                 recorded), then read DST back against SRC; the sizes must match
 *
 * It ends with "[target-files] done N failed" and exits.
 */
#include <psp2/io/devctl.h>
#include <psp2/io/dirent.h>
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/kernel/clib.h>
#include <psp2/kernel/processmgr.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define CHUNK (256 * 1024)

static char a[CHUNK], b[CHUNK];
static char script[16 * 1024];
static SceUID out = -1;
static int failed;

static void report(const char *fmt, ...)
{
    char line[512];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(line, sizeof(line) - 1, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if (n > (int)sizeof(line) - 2)
        n = sizeof(line) - 2;
    line[n++] = '\n';
    line[n] = 0;
    sceClibPrintf("[target-files] %s", line);
    if (out >= 0)
        sceIoWrite(out, line, n);
}

static int read_full(SceUID fd, char *buf, int size)
{
    int done = 0;

    while (done < size) {
        int n = sceIoRead(fd, buf + done, size - done);

        if (n < 0)
            return n;
        if (n == 0)
            break;
        done += n;
    }
    return done;
}

static int write_full(SceUID fd, const char *buf, int size)
{
    int done = 0;

    while (done < size) {
        int n = sceIoWrite(fd, buf + done, size - done);

        if (n <= 0)
            return n < 0 ? n : -1;
        done += n;
    }
    return done;
}

static long long cmd_df(const char *dev)
{
    SceIoDevInfo info;
    int ret;

    memset(&info, 0, sizeof(info));
    ret = sceIoDevctl(dev, 0x3001, NULL, 0, &info, sizeof(info));
    if (ret < 0) {
        report("df %s: 0x%08X", dev, ret);
        failed++;
        return -1;
    }
    report("df %s: %lld MiB, %lld MiB free, %u-byte clusters", dev, (long long)info.max_size >> 20,
           (long long)info.free_size >> 20, (unsigned)info.cluster_size);
    return (long long)info.free_size >> 20;
}

static void cmd_ls(const char *dir)
{
    SceUID d = sceIoDopen(dir);
    SceIoDirent e;
    int n;

    if (d < 0) {
        report("ls %s: 0x%08X", dir, d);
        failed++;
        return;
    }
    report("ls %s", dir);
    memset(&e, 0, sizeof(e));
    while ((n = sceIoDread(d, &e)) > 0) {
        report("  %12llu %c %04d-%02d-%02d %02d:%02d:%02d %s", (unsigned long long)e.d_stat.st_size,
               SCE_S_ISDIR(e.d_stat.st_mode) ? 'd' : '-', e.d_stat.st_mtime.year,
               e.d_stat.st_mtime.month, e.d_stat.st_mtime.day, e.d_stat.st_mtime.hour,
               e.d_stat.st_mtime.minute, e.d_stat.st_mtime.second, e.d_name);
        memset(&e, 0, sizeof(e));
    }
    sceIoDclose(d);
    if (n < 0) {
        report("ls %s: read 0x%08X", dir, n);
        failed++;
    }
}

static void cmd_mkdir(const char *dir)
{
    SceIoStat st;
    int ret = sceIoMkdir(dir, 0777);

    if (ret >= 0)
        report("mkdir %s: made", dir);
    else if (sceIoGetstat(dir, &st) >= 0 && SCE_S_ISDIR(st.st_mode))
        report("mkdir %s: there already", dir);
    else {
        report("mkdir %s: 0x%08X", dir, ret);
        failed++;
    }
}

static void cmd_rm(const char *file)
{
    SceIoStat st;
    int ret;

    if (sceIoGetstat(file, &st) < 0) {
        report("rm %s: not there", file);
        return;
    }
    if (SCE_S_ISDIR(st.st_mode)) {
        report("rm %s: a directory, not removed", file);
        failed++;
        return;
    }
    ret = sceIoRemove(file);
    if (ret >= 0)
        report("rm %s: removed", file);
    else {
        report("rm %s: 0x%08X", file, ret);
        failed++;
    }
}

static void cmd_copy(const char *src, const char *dst)
{
    SceUID in = sceIoOpen(src, SCE_O_RDONLY, 0), o;
    SceInt64 t0 = sceKernelGetProcessTimeWide(), us;
    long long total = 0;
    int n = 0;

    if (in < 0) {
        report("copy %s: open 0x%08X", src, in);
        failed++;
        return;
    }
    o = sceIoOpen(dst, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
    if (o < 0) {
        report("copy %s -> %s: open 0x%08X", src, dst, o);
        sceIoClose(in);
        failed++;
        return;
    }
    while ((n = read_full(in, a, CHUNK)) > 0) {
        int w = write_full(o, a, n);

        if (w < 0) {
            n = w;
            break;
        }
        total += n;
    }
    sceIoClose(in);
    if (sceIoClose(o) < 0 && n == 0)
        n = -1;
    us = sceKernelGetProcessTimeWide() - t0;
    report("copy %s -> %s: %lld bytes in %lld ms (%lld KiB/s)%s", src, dst, total, us / 1000,
           us ? total * 1000000 / us / 1024 : 0, n < 0 ? ", FAILED" : "");
    if (n < 0)
        failed++;
}

static void cmd_over(const char *src, const char *dst)
{
    SceIoStat ss, ds;
    SceUID in, o;
    long long total = 0;
    int n = 0, ret;

    if ((ret = sceIoGetstat(src, &ss)) < 0 || (ret = sceIoGetstat(dst, &ds)) < 0) {
        report("over %s -> %s: stat 0x%08X", src, dst, ret);
        failed++;
        return;
    }
    if (ss.st_size != ds.st_size) {
        report("over %s -> %s: sizes differ (%llu, %llu), not written", src, dst,
               (unsigned long long)ss.st_size, (unsigned long long)ds.st_size);
        failed++;
        return;
    }
    in = sceIoOpen(src, SCE_O_RDONLY, 0);
    o = sceIoOpen(dst, SCE_O_WRONLY, 0);
    if (in < 0 || o < 0) {
        report("over %s -> %s: open 0x%08X 0x%08X", src, dst, in, o);
        if (in >= 0)
            sceIoClose(in);
        if (o >= 0)
            sceIoClose(o);
        failed++;
        return;
    }
    while ((n = read_full(in, a, CHUNK)) > 0) {
        int w = write_full(o, a, n);

        if (w < 0) {
            n = w;
            break;
        }
        total += n;
    }
    sceIoClose(in);
    if ((ret = sceIoClose(o)) < 0 && n == 0)
        n = ret;
    if (n < 0 || total != (long long)ss.st_size) {
        report("over %s -> %s: 0x%08X after %lld bytes", src, dst, n, total);
        failed++;
        return;
    }

    in = sceIoOpen(src, SCE_O_RDONLY, 0);
    o = sceIoOpen(dst, SCE_O_RDONLY, 0);
    total = 0;
    while (in >= 0 && o >= 0) {
        int x = read_full(in, a, CHUNK), y = read_full(o, b, CHUNK);

        if (x < 0 || x != y || memcmp(a, b, x)) {
            report("over %s -> %s: read-back differs at %lld", src, dst, total);
            failed++;
            total = -1;
            break;
        }
        if (x == 0)
            break;
        total += x;
    }
    if (in >= 0)
        sceIoClose(in);
    if (o >= 0)
        sceIoClose(o);
    if (total >= 0)
        report("over %s -> %s: %lld bytes, read back equal", src, dst, total);
}

int main(void)
{
    SceUID fd = sceIoOpen("host0:/target_files.txt", SCE_O_RDONLY, 0);
    char *line, *next;
    int n;

    out = sceIoOpen("host0:/target_files.out", SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
    if (fd < 0) {
        report("host0:/target_files.txt: 0x%08X", fd);
        sceKernelExitProcess(1);
        return 0;
    }
    n = read_full(fd, script, sizeof(script) - 1);
    sceIoClose(fd);
    script[n > 0 ? n : 0] = 0;

    for (line = script; line && *line; line = next) {
        char *argv[3] = {0};
        int argc = 0;
        char *p;

        next = strchr(line, '\n');
        if (next)
            *next++ = 0;
        for (p = strtok(line, " \t\r"); p && argc < 3; p = strtok(NULL, " \t\r"))
            argv[argc++] = p;
        if (!argc || argv[0][0] == '#')
            continue;
        if (!strcmp(argv[0], "df") && argc == 2)
            cmd_df(argv[1]);
        else if (!strcmp(argv[0], "need") && argc == 3) {
            long long free_mib = cmd_df(argv[1]);

            if (free_mib < atoll(argv[2])) {
                report("need %s MiB on %s: not there, stopping", argv[2], argv[1]);
                failed++;
                break;
            }
        }
        else if (!strcmp(argv[0], "ls") && argc == 2)
            cmd_ls(argv[1]);
        else if (!strcmp(argv[0], "mkdir") && argc == 2)
            cmd_mkdir(argv[1]);
        else if (!strcmp(argv[0], "rm") && argc == 2)
            cmd_rm(argv[1]);
        else if (!strcmp(argv[0], "copy") && argc == 3)
            cmd_copy(argv[1], argv[2]);
        else if (!strcmp(argv[0], "over") && argc == 3)
            cmd_over(argv[1], argv[2]);
        else {
            report("unknown command: %s", argv[0]);
            failed++;
        }
    }
    report("done %d failed", failed);
    if (out >= 0)
        sceIoClose(out);
    sceKernelExitProcess(failed != 0);
    return 0;
}
