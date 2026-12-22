#define _GNU_SOURCE
#include <sys/utsname.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <netpacket/packet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <dlfcn.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdarg.h>
#include <errno.h>
#include <dirent.h>
#include <ctype.h>
#include <pthread.h>

/*
 * QQ/NapCat Linux environment compatibility shim.
 * Loaded only into the QQ process tree via LD_PRELOAD.
 *
 * Covers:
 *  - uname release/version spoof
 *  - /proc/self/exe and /proc/1/exe readlink spoof
 *  - Android init / cgroup / mountinfo / environ spoofing
 *  - /proc/net/dev, route, if_inet6, arp interface filtering
 *  - getifaddrs / if_nameindex filtering + MAC normalization
 *  - /proc/self/maps & smaps NapCat/frida path filtering
 *  - hidden LD_PRELOAD / QQ_FAKE_* environment values
 *  - getaddrinfo blocking for QQ auto-update hosts (without /etc/hosts)
 */

static char g_fake_release[128];
static char g_fake_version[128];
static unsigned char g_fake_mac[6];
static int g_fake_mac_valid;
static char g_fake_mac_colon[18];
static char g_fake_mac_line[32];
static int g_inited;
static __thread int tl_in_hook;
extern char **environ;

static const char FAKE_INIT_CMDLINE[] =
    "/usr/lib/systemd/systemd\0--system\0--deserialize=24\0";
static const char FAKE_INIT_COMM[] = "systemd\n";
static const char FAKE_INIT_CGROUP[] = "0::/init.scope\n";
static const char FAKE_INIT_ENVIRON[] =
    "HOME=/root\0LANG=C.UTF-8\0"
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\0";
static const char FAKE_INIT_STATUS[] =
    "Name:\tsystemd\n"
    "Umask:\t0000\n"
    "State:\tS (sleeping)\n"
    "Tgid:\t1\n"
    "Ngid:\t0\n"
    "Pid:\t1\n"
    "PPid:\t0\n"
    "TracerPid:\t0\n"
    "Uid:\t0\t0\t0\t0\n"
    "Gid:\t0\t0\t0\t0\n"
    "FDSize:\t256\n"
    "Threads:\t1\n";
static const char FAKE_SELF_CGROUP[] =
    "0::/user.slice/user-0.slice/session-1.scope\n";
static const char SYNTH_MOUNTINFO[] =
    "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
    "23 22 0:20 / /proc rw,nosuid,nodev,noexec,relatime shared:2 - proc proc rw\n"
    "24 22 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:3 - sysfs sysfs rw\n"
    "25 22 0:22 / /dev rw,nosuid,relatime shared:4 - devtmpfs udev rw,size=4096k,nr_inodes=1048576,mode=755\n"
    "26 22 0:23 / /run rw,nosuid,nodev,relatime shared:5 - tmpfs tmpfs rw,size=1600000k,mode=755\n"
    "27 22 0:24 / /tmp rw,nosuid,nodev,relatime shared:6 - tmpfs tmpfs rw,size=1600000k\n"
    "28 22 0:25 / /dev/shm rw,nosuid,nodev shared:7 - tmpfs tmpfs rw\n"
    "29 22 0:26 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:8 - cgroup2 cgroup2 rw\n";
static const char SYNTH_MOUNTS[] =
    "/dev/sda1 / ext4 rw,relatime 0 0\n"
    "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
    "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"
    "udev /dev devtmpfs rw,nosuid,relatime,size=4096k,nr_inodes=1048576,mode=755 0 0\n"
    "tmpfs /run tmpfs rw,nosuid,nodev,relatime,size=1600000k,mode=755 0 0\n"
    "tmpfs /tmp tmpfs rw,nosuid,nodev,relatime,size=1600000k 0 0\n"
    "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
    "cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime 0 0\n";
static const char CHROOT_PREFIX[] =
    "/data/data/com.termux/files/usr/var/lib/chroot-distro/containers/ubuntu/rootfs";

struct buf {
    char *p;
    size_t len;
    size_t cap;
};

static const char *env_lookup(const char *name)
{
    if (!name || !environ)
        return NULL;
    size_t n = strlen(name);
    for (char **e = environ; *e; e++) {
        if (strncmp(*e, name, n) == 0 && (*e)[n] == '=')
            return *e + n + 1;
    }
    return NULL;
}

static int env_key_hidden(const char *entry)
{
    const char *eq = strchr(entry, '=');
    if (!eq)
        return 0;
    size_t n = (size_t)(eq - entry);
#define KEY_IS(k) (n == sizeof(k) - 1 && strncmp(entry, k, n) == 0)
    return KEY_IS("LD_PRELOAD") ||
           KEY_IS("QQ_FAKE_KERNEL_RELEASE") ||
           KEY_IS("QQ_FAKE_KERNEL_VERSION") ||
           KEY_IS("QQ_FAKE_MAC") ||
           KEY_IS("QQ_SPOOF_UNAME") ||
           KEY_IS("NAPCAT_FAKE_KERNEL_RELEASE") ||
           KEY_IS("NAPCAT_FAKE_KERNEL_VERSION") ||
           KEY_IS("NAPCAT_FAKE_MAC") ||
           KEY_IS("NAPCAT_LINUX_SHIM_DIR");
#undef KEY_IS
}

static int raw_openat(int dirfd, const char *path, int flags, mode_t mode)
{
    return (int)syscall(SYS_openat, dirfd, path, flags, mode);
}

static ssize_t raw_read(int fd, void *buf, size_t n)
{
    return syscall(SYS_read, fd, buf, n);
}

static ssize_t raw_write(int fd, const void *buf, size_t n)
{
    return syscall(SYS_write, fd, buf, n);
}

static int raw_close(int fd)
{
    return (int)syscall(SYS_close, fd);
}

static char *read_whole(const char *path, size_t *out_len)
{
    int fd = raw_openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0)
        return NULL;
    size_t cap = 65536, len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        raw_close(fd);
        return NULL;
    }
    for (;;) {
        if (len + 8192 > cap) {
            if (cap > 8 * 1024 * 1024)
                break;
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb)
                break;
            buf = nb;
        }
        ssize_t n = raw_read(fd, buf + len, cap - len);
        if (n <= 0)
            break;
        len += (size_t)n;
    }
    raw_close(fd);
    *out_len = len;
    return buf;
}

static void buf_init(struct buf *b)
{
    b->p = NULL;
    b->len = 0;
    b->cap = 0;
}

static int buf_reserve(struct buf *b, size_t extra)
{
    if (b->len + extra + 1 <= b->cap)
        return 1;
    size_t nc = b->cap ? b->cap : 4096;
    while (nc < b->len + extra + 1)
        nc *= 2;
    char *np = realloc(b->p, nc);
    if (!np)
        return 0;
    b->p = np;
    b->cap = nc;
    return 1;
}

static void buf_add(struct buf *b, const void *data, size_t n)
{
    if (!n || !buf_reserve(b, n))
        return;
    memcpy(b->p + b->len, data, n);
    b->len += n;
    b->p[b->len] = '\0';
}

static void buf_adds(struct buf *b, const char *s)
{
    buf_add(b, s, strlen(s));
}

static int contains_ci(const char *line, const char *kw)
{
    return strcasestr(line, kw) != NULL;
}

static int hidden_line(const char *line)
{
    static const char *kws[] = {
        "frida", "napcat", "napi2native", "onebot", "moehoo",
        "uname-spoof", "qq-headed-lock", "libqq-compat", "env-shim",
        "termux", "chroot-distro", "rootfs", NULL
    };
    for (int i = 0; kws[i]; i++) {
        if (contains_ci(line, kws[i]))
            return 1;
    }
    return 0;
}

static int iface_allowed(const char *name)
{
    if (!name || !*name)
        return 0;
    if (strcmp(name, "lo") == 0 || strcmp(name, "eth0") == 0 ||
        strcmp(name, "wlan0") == 0)
        return 1;
    if (strncmp(name, "en", 2) == 0 || strncmp(name, "wl", 2) == 0)
        return 1;
    return 0;
}

static int proc_self_leaf(const char *path, const char *leaf)
{
    char tmp[160];
    snprintf(tmp, sizeof(tmp), "/proc/self/%s", leaf);
    if (strcmp(path, tmp) == 0)
        return 1;
    snprintf(tmp, sizeof(tmp), "/proc/thread-self/%s", leaf);
    if (strcmp(path, tmp) == 0)
        return 1;
    snprintf(tmp, sizeof(tmp), "/proc/%d/%s", (int)getpid(), leaf);
    if (strcmp(path, tmp) == 0)
        return 1;
    return 0;
}

static int is_maps_header(const char *line)
{
    if (!line || !isxdigit((unsigned char)line[0]))
        return 0;
    const char *dash = strchr(line, '-');
    return dash && strchr(line, ' ') != NULL;
}

static int transform_maps(const char *path, char **out, size_t *outlen)
{
    size_t inlen = 0;
    char *in = read_whole(path, &inlen);
    if (!in)
        return 0;
    int is_smaps = (strstr(path, "smaps") != NULL);
    struct buf b;
    buf_init(&b);
    char *p = in;
    char *end = in + inlen;
    int skip_block = 0;
    while (p < end) {
        char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p + 1) : (size_t)(end - p);
        char *line = malloc(ll + 1);
        if (!line)
            break;
        memcpy(line, p, ll);
        line[ll] = '\0';
        int header = is_maps_header(line);
        if (is_smaps && header)
            skip_block = 0;

        char *rline = line;
        char *pref = strstr(line, CHROOT_PREFIX);
        if (pref) {
            size_t before = (size_t)(pref - line);
            size_t rest = strlen(pref + strlen(CHROOT_PREFIX));
            char *tmp = malloc(before + rest + 1);
            if (tmp) {
                memcpy(tmp, line, before);
                memcpy(tmp + before, pref + strlen(CHROOT_PREFIX), rest + 1);
                rline = tmp;
            }
        }
        if (is_smaps && header)
            skip_block = hidden_line(rline);
        if (is_smaps && !header && skip_block) {
            if (rline != line)
                free(rline);
            free(line);
            p += ll;
            continue;
        }
        if (!hidden_line(rline))
            buf_add(&b, rline, strlen(rline));
        if (rline != line)
            free(rline);
        free(line);
        p += ll;
    }
    free(in);
    if (!b.p) {
        *out = strdup("");
        *outlen = 0;
        return 1;
    }
    *out = b.p;
    *outlen = b.len;
    return 1;
}

static int transform_net_dev(const char *path, char **out, size_t *outlen)
{
    size_t inlen = 0;
    char *in = read_whole(path, &inlen);
    if (!in)
        return 0;
    struct buf b;
    buf_init(&b);
    char *p = in, *end = in + inlen;
    while (p < end) {
        char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p + 1) : (size_t)(end - p);
        char *line = malloc(ll + 1);
        if (!line)
            break;
        memcpy(line, p, ll);
        line[ll] = '\0';
        if (strstr(line, "Inter-|") || strstr(line, "face |")) {
            buf_add(&b, line, ll);
        } else {
            char *q = line;
            while (*q == ' ' || *q == '\t')
                q++;
            char *colon = strchr(q, ':');
            if (colon) {
                char saved = *colon;
                *colon = '\0';
                int ok = iface_allowed(q);
                *colon = saved;
                if (ok)
                    buf_add(&b, line, ll);
            }
        }
        free(line);
        p += ll;
    }
    free(in);
    if (!b.p) {
        *out = strdup("");
        *outlen = 0;
        return 1;
    }
    *out = b.p;
    *outlen = b.len;
    return 1;
}

static int transform_net_simple(const char *path, int mode, char **out, size_t *outlen)
{
    size_t inlen = 0;
    char *in = read_whole(path, &inlen);
    if (!in)
        return 0;
    struct buf b;
    buf_init(&b);
    char *p = in, *end = in + inlen;
    while (p < end) {
        char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p + 1) : (size_t)(end - p);
        char *line = malloc(ll + 1);
        if (!line)
            break;
        memcpy(line, p, ll);
        line[ll] = '\0';
        int keep = 0;
        if (mode == 0) { /* route: Iface first token */
            if (strncmp(line, "Iface", 5) == 0) {
                keep = 1;
            } else {
                char *q = line;
                while (*q == ' ' || *q == '\t')
                    q++;
                char *sp = q;
                while (*sp && *sp != ' ' && *sp != '\t' && *sp != '\n')
                    sp++;
                char saved = *sp;
                *sp = '\0';
                keep = iface_allowed(q);
                *sp = saved;
            }
        } else if (mode == 1) { /* if_inet6: last token */
            char *e = line + strlen(line);
            while (e > line && (e[-1] == '\n' || e[-1] == ' ' || e[-1] == '\t'))
                e--;
            char *s = e;
            while (s > line && s[-1] != ' ' && s[-1] != '\t')
                s--;
            char saved = *e;
            *e = '\0';
            keep = iface_allowed(s);
            *e = saved;
        } else { /* arp: last token */
            char *e = line + strlen(line);
            while (e > line && (e[-1] == '\n' || e[-1] == ' ' || e[-1] == '\t'))
                e--;
            char *s = e;
            while (s > line && s[-1] != ' ' && s[-1] != '\t')
                s--;
            char saved = *e;
            *e = '\0';
            keep = iface_allowed(s);
            *e = saved;
            if (strncmp(line, "IP address", 10) == 0)
                keep = 1;
        }
        if (keep)
            buf_add(&b, line, ll);
        free(line);
        p += ll;
    }
    free(in);
    if (!b.p) {
        *out = strdup("");
        *outlen = 0;
        return 1;
    }
    *out = b.p;
    *outlen = b.len;
    return 1;
}

static int make_spoof(const char *path, char **out, size_t *outlen, int *dynamic)
{
    *out = NULL;
    *outlen = 0;
    *dynamic = 0;
    if (!path || path[0] != '/')
        return 0;

    if (strcmp(path, "/proc/1/cmdline") == 0) {
        *out = (char *)FAKE_INIT_CMDLINE;
        *outlen = sizeof(FAKE_INIT_CMDLINE) - 1;
        return 1;
    }
    if (strcmp(path, "/proc/1/comm") == 0) {
        *out = (char *)FAKE_INIT_COMM;
        *outlen = sizeof(FAKE_INIT_COMM) - 1;
        return 1;
    }
    if (strcmp(path, "/proc/1/cgroup") == 0) {
        *out = (char *)FAKE_INIT_CGROUP;
        *outlen = sizeof(FAKE_INIT_CGROUP) - 1;
        return 1;
    }
    if (strcmp(path, "/proc/1/environ") == 0) {
        *out = (char *)FAKE_INIT_ENVIRON;
        *outlen = sizeof(FAKE_INIT_ENVIRON) - 1;
        return 1;
    }
    if (strcmp(path, "/proc/1/status") == 0) {
        *out = (char *)FAKE_INIT_STATUS;
        *outlen = sizeof(FAKE_INIT_STATUS) - 1;
        return 1;
    }
    if (proc_self_leaf(path, "cgroup")) {
        *out = (char *)FAKE_SELF_CGROUP;
        *outlen = sizeof(FAKE_SELF_CGROUP) - 1;
        return 1;
    }
    if (strcmp(path, "/proc/1/mountinfo") == 0 ||
        proc_self_leaf(path, "mountinfo")) {
        *out = (char *)SYNTH_MOUNTINFO;
        *outlen = sizeof(SYNTH_MOUNTINFO) - 1;
        return 1;
    }
    if (strcmp(path, "/proc/mounts") == 0 ||
        strcmp(path, "/proc/1/mounts") == 0 ||
        proc_self_leaf(path, "mounts")) {
        *out = (char *)SYNTH_MOUNTS;
        *outlen = sizeof(SYNTH_MOUNTS) - 1;
        return 1;
    }
    if (strcmp(path, "/sys/class/net/wlan0/address") == 0 && g_fake_mac_valid) {
        *out = g_fake_mac_line;
        *outlen = strlen(g_fake_mac_line);
        return 1;
    }
    if (strcmp(path, "/sys/class/net/lo/address") == 0) {
        *out = (char *)"00:00:00:00:00:00\n";
        *outlen = 18;
        return 1;
    }
    if (proc_self_leaf(path, "environ")) {
        struct buf b;
        buf_init(&b);
        if (environ) {
            for (char **e = environ; *e; e++) {
                if (!env_key_hidden(*e))
                    buf_add(&b, *e, strlen(*e) + 1);
            }
        }
        if (!b.p) {
            *out = strdup("");
            *outlen = 0;
        } else {
            *out = b.p;
            *outlen = b.len;
        }
        *dynamic = 1;
        return 1;
    }
    if (proc_self_leaf(path, "maps")) {
        if (transform_maps(path, out, outlen)) {
            *dynamic = 1;
            return 1;
        }
        return 0;
    }
    if (proc_self_leaf(path, "smaps") || proc_self_leaf(path, "smaps_rollup")) {
        if (transform_maps(path, out, outlen)) {
            *dynamic = 1;
            return 1;
        }
        return 0;
    }
    if (strcmp(path, "/proc/net/dev") == 0) {
        if (transform_net_dev(path, out, outlen)) {
            *dynamic = 1;
            return 1;
        }
        return 0;
    }
    if (strcmp(path, "/proc/net/route") == 0) {
        if (transform_net_simple(path, 0, out, outlen)) {
            *dynamic = 1;
            return 1;
        }
        return 0;
    }
    if (strcmp(path, "/proc/net/if_inet6") == 0) {
        if (transform_net_simple(path, 1, out, outlen)) {
            *dynamic = 1;
            return 1;
        }
        return 0;
    }
    if (strcmp(path, "/proc/net/arp") == 0) {
        if (transform_net_simple(path, 2, out, outlen)) {
            *dynamic = 1;
            return 1;
        }
        return 0;
    }
    return 0;
}

static int spoof_open_common(const char *path, int flags, int *out_fd)
{
    if (!path || tl_in_hook || (flags & O_ACCMODE) != O_RDONLY)
        return 0;
    char *content = NULL;
    size_t len = 0;
    int dynamic = 0;
    tl_in_hook = 1;
    int matched = make_spoof(path, &content, &len, &dynamic);
    tl_in_hook = 0;
    if (!matched)
        return 0;
    int fd = (int)syscall(SYS_memfd_create, "qq-compat", MFD_CLOEXEC);
    if (fd < 0) {
        if (dynamic)
            free(content);
        return 0;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t n = raw_write(fd, content + off, len - off);
        if (n <= 0)
            break;
        off += (size_t)n;
    }
    lseek(fd, 0, SEEK_SET);
    if (!(flags & O_CLOEXEC))
        fcntl(fd, F_SETFD, 0);
    if (dynamic)
        free(content);
    *out_fd = fd;
    return 1;
}

static char *read_whole(const char *path, size_t *out_len);

static char *read_small_file(const char *path)
{
    int fd = raw_openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0)
        return NULL;
    char *buf = malloc(256);
    if (!buf) {
        raw_close(fd);
        return NULL;
    }
    ssize_t n = raw_read(fd, buf, 255);
    raw_close(fd);
    if (n <= 0) {
        free(buf);
        return NULL;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
        buf[--n] = '\0';
    return buf;
}

static char g_shim_dir[512];

static void init_shim_dir(void)
{
    const char *envdir = env_lookup("NAPCAT_LINUX_SHIM_DIR");
    if (envdir && *envdir) {
        snprintf(g_shim_dir, sizeof(g_shim_dir), "%s", envdir);
        return;
    }
    Dl_info info;
    if (dladdr((void *)&uname, &info) && info.dli_fname) {
        snprintf(g_shim_dir, sizeof(g_shim_dir), "%s", info.dli_fname);
        char *slash = strrchr(g_shim_dir, '/');
        if (slash)
            *slash = '\0';
    }
}

static char *read_candidate_file(const char *filename)
{
    char path[1200];
    const char *envdir = env_lookup("NAPCAT_LINUX_SHIM_DIR");
    if (envdir && *envdir) {
        snprintf(path, sizeof(path), "%s/%s", envdir, filename);
        char *r = read_small_file(path);
        if (r)
            return r;
    }
    if (g_shim_dir[0]) {
        snprintf(path, sizeof(path), "%s/%s", g_shim_dir, filename);
        char *r = read_small_file(path);
        if (r)
            return r;
        char parent[600];
        snprintf(parent, sizeof(parent), "%s", g_shim_dir);
        char *slash = strrchr(parent, '/');
        if (slash) {
            *slash = '\0';
            snprintf(path, sizeof(path), "%s/%s", parent, filename);
            r = read_small_file(path);
            if (r)
                return r;
        }
    }
    snprintf(path, sizeof(path), "/root/.local/share/qq-headed-lock/%s", filename);
    return read_small_file(path);
}

static int parse_mac_string(const char *s)
{
    unsigned int b[6];
    if (!s)
        return 0;
    if (sscanf(s, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6 &&
        sscanf(s, "%x-%x-%x-%x-%x-%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
        return 0;
    for (int i = 0; i < 6; i++)
        g_fake_mac[i] = (unsigned char)b[i];
    g_fake_mac_valid = 1;
    snprintf(g_fake_mac_colon, sizeof(g_fake_mac_colon),
             "%02x:%02x:%02x:%02x:%02x:%02x",
             g_fake_mac[0], g_fake_mac[1], g_fake_mac[2],
             g_fake_mac[3], g_fake_mac[4], g_fake_mac[5]);
    snprintf(g_fake_mac_line, sizeof(g_fake_mac_line), "%s\n", g_fake_mac_colon);
    return 1;
}

static int parse_machine_info_mac_file(const char *path)
{
    int fd = raw_openat(AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0)
        return 0;
    unsigned char buf[128];
    ssize_t n = raw_read(fd, buf, sizeof(buf));
    raw_close(fd);
    if (n < 5)
        return 0;
    size_t len = ((size_t)buf[0] << 24) | ((size_t)buf[1] << 16) |
                 ((size_t)buf[2] << 8) | (size_t)buf[3];
    if (len == 0 || len > 64 || 4 + len > (size_t)n)
        return 0;
    char mac[65];
    for (size_t i = 0; i < len; i++) {
        char c = (char)buf[4 + i];
        if (c >= 'a' && c <= 'z')
            c = (char)('a' + (c - 'a' + 13) % 26);
        else if (c >= 'A' && c <= 'Z')
            c = (char)('A' + (c - 'A' + 13) % 26);
        mac[i] = c;
    }
    mac[len] = '\0';
    return parse_mac_string(mac);
}

__attribute__((constructor)) static void envshim_init(void)
{
    if (g_inited)
        return;
    init_shim_dir();
    const char *r = env_lookup("NAPCAT_FAKE_KERNEL_RELEASE");
    const char *v = env_lookup("NAPCAT_FAKE_KERNEL_VERSION");
    if (!r || !*r)
        r = env_lookup("QQ_FAKE_KERNEL_RELEASE");
    if (!v || !*v)
        v = env_lookup("QQ_FAKE_KERNEL_VERSION");
    char *rf = read_candidate_file("kernel-release");
    char *vf = read_candidate_file("kernel-version");
    if ((!r || !*r) && rf && *rf)
        r = rf;
    if ((!v || !*v) && vf && *vf)
        v = vf;
    if (!r || !*r)
        r = "6.14.0-24-generic";
    if (!v || !*v)
        v = "#24-Ubuntu SMP PREEMPT_DYNAMIC Thu May 15 14:00:00 UTC 2025";
    snprintf(g_fake_release, sizeof(g_fake_release), "%s", r);
    snprintf(g_fake_version, sizeof(g_fake_version), "%s", v);
    free(rf);
    free(vf);

    const char *macenv = env_lookup("NAPCAT_FAKE_MAC");
    if (macenv && parse_mac_string(macenv)) {
        /* parsed from env */
    } else {
        char *mf = read_candidate_file("mac-address");
        if (mf) {
            parse_mac_string(mf);
            free(mf);
        }
    }
    if (!g_fake_mac_valid) {
        const char *home = env_lookup("HOME");
        char mp[1024];
        if (home && *home) {
            snprintf(mp, sizeof(mp), "%s/.config/QQ/global/nt_data/msf/machine-info", home);
            parse_machine_info_mac_file(mp);
        }
        if (!g_fake_mac_valid)
            parse_machine_info_mac_file("/root/.config/QQ/global/nt_data/msf/machine-info");
    }
    g_inited = 1;
}

int uname(struct utsname *buf)
{
    static int (*real_uname)(struct utsname *);
    if (!real_uname)
        real_uname = (int (*)(struct utsname *))dlsym(RTLD_NEXT, "uname");
    if (!real_uname)
        return -1;
    int rc = real_uname(buf);
    if (rc == 0 && buf) {
        if (g_fake_release[0]) {
            strncpy(buf->release, g_fake_release, sizeof(buf->release) - 1);
            buf->release[sizeof(buf->release) - 1] = '\0';
        }
        if (g_fake_version[0]) {
            strncpy(buf->version, g_fake_version, sizeof(buf->version) - 1);
            buf->version[sizeof(buf->version) - 1] = '\0';
        }
    }
    return rc;
}

static const char *fake_link_target(const char *path, void *caller)
{
    if (!path)
        return NULL;
    if (proc_self_leaf(path, "exe")) {
        int from_napcat = 0;
        Dl_info info;
        if (caller && dladdr(caller, &info) && info.dli_fname &&
            (strstr(info.dli_fname, "napi2native") != NULL ||
             strstr(info.dli_fname, "napcat") != NULL))
            from_napcat = 1;
        if (from_napcat) {
            char real[512];
            ssize_t n = syscall(SYS_readlinkat, AT_FDCWD, "/proc/self/exe",
                                real, sizeof(real) - 1);
            if (n > 0) {
                real[n] = '\0';
                if (strstr(real, "/QQ/qq") != NULL ||
                    (n >= 3 && strcmp(real + n - 3, "/qq") == 0))
                    return "/opt/QQ/qq";
            }
        }
        return NULL;
    }
    if (strcmp(path, "/proc/1/exe") == 0)
        return "/usr/lib/systemd/systemd";
    if (strcmp(path, "/proc/1/root") == 0 || strcmp(path, "/proc/1/cwd") == 0)
        return "/";
    return NULL;
}

static ssize_t copy_link(const char *target, char *buf, size_t bufsiz)
{
    if (bufsiz == 0) {
        errno = EINVAL;
        return -1;
    }
    size_t n = strlen(target);
    if (n > bufsiz)
        n = bufsiz;
    memcpy(buf, target, n);
    return (ssize_t)n;
}

ssize_t readlink(const char *path, char *buf, size_t bufsiz)
{
    const char *fake = fake_link_target(path, __builtin_return_address(0));
    if (fake)
        return copy_link(fake, buf, bufsiz);
    return syscall(SYS_readlinkat, AT_FDCWD, path, buf, bufsiz);
}

ssize_t readlinkat(int dirfd, const char *path, char *buf, size_t bufsiz)
{
    const char *fake = fake_link_target(path, __builtin_return_address(0));
    if (fake)
        return copy_link(fake, buf, bufsiz);
    return syscall(SYS_readlinkat, dirfd, path, buf, bufsiz);
}

char *getenv(const char *name)
{
    if (name && (strcmp(name, "LD_PRELOAD") == 0 ||
                 strcmp(name, "QQ_FAKE_KERNEL_RELEASE") == 0 ||
                 strcmp(name, "QQ_FAKE_KERNEL_VERSION") == 0 ||
                 strcmp(name, "QQ_FAKE_MAC") == 0 ||
                 strcmp(name, "QQ_SPOOF_UNAME") == 0 ||
                 strcmp(name, "NAPCAT_FAKE_KERNEL_RELEASE") == 0 ||
                 strcmp(name, "NAPCAT_FAKE_KERNEL_VERSION") == 0 ||
                 strcmp(name, "NAPCAT_FAKE_MAC") == 0 ||
                 strcmp(name, "NAPCAT_LINUX_SHIM_DIR") == 0))
        return NULL;
    static char *(*real_getenv)(const char *);
    if (!real_getenv)
        real_getenv = (char *(*)(const char *))dlsym(RTLD_NEXT, "getenv");
    return real_getenv ? real_getenv(name) : NULL;
}

int open(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    int fd;
    if (spoof_open_common(path, flags, &fd))
        return fd;
    static int (*real_open)(const char *, int, ...);
    if (!real_open)
        real_open = (int (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open");
    if (real_open) {
        if (flags & (O_CREAT | O_TMPFILE))
            return real_open(path, flags, mode);
        return real_open(path, flags);
    }
    return raw_openat(AT_FDCWD, path, flags, mode);
}

int open64(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    int fd;
    if (spoof_open_common(path, flags, &fd))
        return fd;
    static int (*real_open64)(const char *, int, ...);
    if (!real_open64)
        real_open64 = (int (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open64");
    if (real_open64) {
        if (flags & (O_CREAT | O_TMPFILE))
            return real_open64(path, flags, mode);
        return real_open64(path, flags);
    }
    return raw_openat(AT_FDCWD, path, flags, mode);
}

int openat(int dirfd, const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    int fd;
    if (path && path[0] == '/' && spoof_open_common(path, flags, &fd))
        return fd;
    static int (*real_openat)(int, const char *, int, ...);
    if (!real_openat)
        real_openat = (int (*)(int, const char *, int, ...))dlsym(RTLD_NEXT, "openat");
    if (real_openat) {
        if (flags & (O_CREAT | O_TMPFILE))
            return real_openat(dirfd, path, flags, mode);
        return real_openat(dirfd, path, flags);
    }
    return raw_openat(dirfd, path, flags, mode);
}

int openat64(int dirfd, const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    int fd;
    if (path && path[0] == '/' && spoof_open_common(path, flags, &fd))
        return fd;
    static int (*real_openat64)(int, const char *, int, ...);
    if (!real_openat64)
        real_openat64 = (int (*)(int, const char *, int, ...))dlsym(RTLD_NEXT, "openat64");
    if (real_openat64) {
        if (flags & (O_CREAT | O_TMPFILE))
            return real_openat64(dirfd, path, flags, mode);
        return real_openat64(dirfd, path, flags);
    }
    return raw_openat(dirfd, path, flags, mode);
}

FILE *fopen(const char *path, const char *mode)
{
    if (mode && !strpbrk(mode, "wa+")) {
        int fd;
        if (spoof_open_common(path, O_RDONLY, &fd)) {
            FILE *f = fdopen(fd, "r");
            if (f)
                return f;
            raw_close(fd);
            return NULL;
        }
    }
    static FILE *(*real_fopen)(const char *, const char *);
    if (!real_fopen)
        real_fopen = (FILE *(*)(const char *, const char *))dlsym(RTLD_NEXT, "fopen");
    if (real_fopen)
        return real_fopen(path, mode);
    return NULL;
}

FILE *fopen64(const char *path, const char *mode)
{
    if (mode && !strpbrk(mode, "wa+")) {
        int fd;
        if (spoof_open_common(path, O_RDONLY, &fd)) {
            FILE *f = fdopen(fd, "r");
            if (f)
                return f;
            raw_close(fd);
            return NULL;
        }
    }
    static FILE *(*real_fopen64)(const char *, const char *);
    if (!real_fopen64)
        real_fopen64 = (FILE *(*)(const char *, const char *))dlsym(RTLD_NEXT, "fopen64");
    if (real_fopen64)
        return real_fopen64(path, mode);
    return NULL;
}

static DIR *g_netdirs[64];
static int g_netdir_count;
static pthread_mutex_t g_netdir_mu = PTHREAD_MUTEX_INITIALIZER;

static int dir_is_net(DIR *d)
{
    int found = 0;
    pthread_mutex_lock(&g_netdir_mu);
    for (int i = 0; i < g_netdir_count; i++) {
        if (g_netdirs[i] == d) {
            found = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_netdir_mu);
    return found;
}

static void dir_untrack(DIR *d)
{
    pthread_mutex_lock(&g_netdir_mu);
    for (int i = 0; i < g_netdir_count; i++) {
        if (g_netdirs[i] == d) {
            g_netdirs[i] = g_netdirs[--g_netdir_count];
            break;
        }
    }
    pthread_mutex_unlock(&g_netdir_mu);
}

DIR *opendir(const char *name)
{
    static DIR *(*real_opendir)(const char *);
    if (!real_opendir)
        real_opendir = (DIR *(*)(const char *))dlsym(RTLD_NEXT, "opendir");
    if (!real_opendir)
        return NULL;
    DIR *d = real_opendir(name);
    if (d && name && strcmp(name, "/sys/class/net") == 0) {
        pthread_mutex_lock(&g_netdir_mu);
        if (g_netdir_count < 64)
            g_netdirs[g_netdir_count++] = d;
        pthread_mutex_unlock(&g_netdir_mu);
    }
    return d;
}

struct dirent *readdir(DIR *dirp)
{
    static struct dirent *(*real_readdir)(DIR *);
    if (!real_readdir)
        real_readdir = (struct dirent *(*)(DIR *))dlsym(RTLD_NEXT, "readdir");
    if (!real_readdir)
        return NULL;
    int net = dir_is_net(dirp);
    for (;;) {
        struct dirent *e = real_readdir(dirp);
        if (!e) {
            if (net)
                dir_untrack(dirp);
            return NULL;
        }
        if (!net || iface_allowed(e->d_name))
            return e;
    }
}

struct dirent64 *readdir64(DIR *dirp)
{
    static struct dirent64 *(*real_readdir64)(DIR *);
    if (!real_readdir64)
        real_readdir64 = (struct dirent64 *(*)(DIR *))dlsym(RTLD_NEXT, "readdir64");
    if (!real_readdir64)
        return NULL;
    int net = dir_is_net(dirp);
    for (;;) {
        struct dirent64 *e = real_readdir64(dirp);
        if (!e) {
            if (net)
                dir_untrack(dirp);
            return NULL;
        }
        if (!net || iface_allowed(e->d_name))
            return e;
    }
}

int closedir(DIR *dirp)
{
    static int (*real_closedir)(DIR *);
    if (!real_closedir)
        real_closedir = (int (*)(DIR *))dlsym(RTLD_NEXT, "closedir");
    dir_untrack(dirp);
    if (!real_closedir)
        return -1;
    return real_closedir(dirp);
}

int getifaddrs(struct ifaddrs **ifap)
{
    static int (*real_getifaddrs)(struct ifaddrs **);
    if (!real_getifaddrs)
        real_getifaddrs = (int (*)(struct ifaddrs **))dlsym(RTLD_NEXT, "getifaddrs");
    if (!real_getifaddrs)
        return -1;
    int rc = real_getifaddrs(ifap);
    if (rc != 0 || !ifap)
        return rc;
    struct ifaddrs **pp = ifap;
    while (*pp) {
        struct ifaddrs *cur = *pp;
        if (!iface_allowed(cur->ifa_name)) {
            *pp = cur->ifa_next;
            continue;
        }
        if (cur->ifa_addr && cur->ifa_addr->sa_family == AF_PACKET &&
            strcmp(cur->ifa_name, "lo") != 0 && g_fake_mac_valid) {
            struct sockaddr_ll *sll = (struct sockaddr_ll *)cur->ifa_addr;
            if (sll->sll_halen >= 6) {
                memcpy(sll->sll_addr, g_fake_mac, 6);
                sll->sll_halen = 6;
            }
        }
        pp = &cur->ifa_next;
    }
    return rc;
}

struct if_nameindex *if_nameindex(void)
{
    static struct if_nameindex *(*real_if_nameindex)(void);
    if (!real_if_nameindex)
        real_if_nameindex = (struct if_nameindex *(*)(void))dlsym(RTLD_NEXT, "if_nameindex");
    if (!real_if_nameindex)
        return NULL;
    struct if_nameindex *arr = real_if_nameindex();
    if (!arr)
        return NULL;
    size_t w = 0;
    for (size_t r = 0; arr[r].if_index != 0 || arr[r].if_name != NULL; r++) {
        if (iface_allowed(arr[r].if_name)) {
            if (w != r)
                arr[w] = arr[r];
            w++;
        }
    }
    arr[w].if_index = 0;
    arr[w].if_name = NULL;
    return arr;
}

static int host_blocked(const char *h)
{
    if (!h)
        return 0;
    static const char *blocked[] = {
        "qqdl.gtimg.cn",
        "dldir1.qq.com",
        "dldir1v6.qq.com",
        "dldir1.qq.com.cn",
        "1251316161-010weehr75.in.ap-guangzhou.tencentscf.com",
        NULL
    };
    for (int i = 0; blocked[i]; i++) {
        if (strcasecmp(h, blocked[i]) == 0)
            return 1;
    }
    return 0;
}

int getaddrinfo(const char *node, const char *service,
                const struct addrinfo *hints, struct addrinfo **res)
{
    if (host_blocked(node))
        return EAI_NONAME;
    static int (*real_getaddrinfo)(const char *, const char *,
                                   const struct addrinfo *, struct addrinfo **);
    if (!real_getaddrinfo)
        real_getaddrinfo = (int (*)(const char *, const char *,
                                    const struct addrinfo *, struct addrinfo **))
                               dlsym(RTLD_NEXT, "getaddrinfo");
    if (!real_getaddrinfo) {
        errno = ENOSYS;
        return EAI_SYSTEM;
    }
    return real_getaddrinfo(node, service, hints, res);
}
