#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <arpa/inet.h>
#include "../src/dns.h"
#include "../src/misc.h"

struct header {
    i64 update_time;
    u32 hashv;
    i32 ttl;
    i32 ttl_r;
    u16 msg_len;
    u8 qnamelen;
    // msg: [msg_len]u8, // {header, question, answer, authority, additional}
};

#define alignto(n) __attribute__((aligned(n)))
#define printf_exit(msg, args...) ({ fprintf(stderr, msg "\n", ##args); exit(1); })

static bool next(FILE *file,
    struct header *h,
    void *msg, /* optional */
    char *name /* ascii name */)
{
    if (fread(h, sizeof(*h), 1, file) != 1)
        return false;

    char qname[DNS_NAME_WIRE_MAXLEN];

    if (msg) {
        if (fread(msg, h->msg_len, 1, file) < 1)
            printf_exit("fread(msg) failed");
        memcpy(qname, msg + dns_header_len(), h->qnamelen);
    } else {
        if (fseek(file, dns_header_len(), SEEK_CUR) < 0)
            printf_exit("skip dns_header failed: %m");
        if (fread(qname, h->qnamelen, 1, file) != 1)
            printf_exit("fread(qname) failed");
        if (fseek(file, h->msg_len - dns_header_len() - h->qnamelen, SEEK_CUR) < 0)
            printf_exit("skip dns_msg failed: %m");
    }

    if (!dns_wire_to_ascii(qname, h->qnamelen, name))
        printf_exit("invalid qname format");

    return true;
}

static void extract_answer_ips(const unsigned char *msg, size_t msg_len, int qnamelen, char *out, size_t out_cap) {
    out[0] = '\0';
    if (msg_len < 12 || qnamelen <= 0)
        return;
    size_t pos = 12 + (size_t)qnamelen + 4;
    if (pos > msg_len)
        return;
    unsigned int ancount = ((unsigned int)msg[6] << 8) | msg[7];
    size_t used = 0;
    int ip_count = 0;
    for (unsigned int i = 0; i < ancount && ip_count < 4; i++) {
        int steps = 0;
        while (pos < msg_len && steps++ < 128) {
            unsigned char b = msg[pos];
            if ((b & 0xC0) == 0xC0) {
                if (pos + 2 > msg_len) return;
                pos += 2;
                break;
            }
            if (b == 0) {
                pos += 1;
                break;
            }
            if (pos + 1 + b > msg_len) return;
            pos += 1 + b;
        }
        if (pos + 10 > msg_len) return;
        unsigned int rtype = ((unsigned int)msg[pos] << 8) | msg[pos + 1];
        unsigned int rdlen = ((unsigned int)msg[pos + 8] << 8) | msg[pos + 9];
        pos += 10;
        if (pos + rdlen > msg_len) return;
        char ipbuf[INET6_ADDRSTRLEN];
        const char *res = NULL;
        if (rtype == DNS_TYPE_A && rdlen == 4) {
            res = inet_ntop(AF_INET, msg + pos, ipbuf, sizeof(ipbuf));
        } else if (rtype == DNS_TYPE_AAAA && rdlen == 16) {
            res = inet_ntop(AF_INET6, msg + pos, ipbuf, sizeof(ipbuf));
        }
        if (res) {
            size_t rlen = strlen(res);
            size_t need = (ip_count > 0 ? 1 : 0) + rlen;
            if (used + need < out_cap) {
                if (ip_count > 0) out[used++] = ',';
                memcpy(out + used, res, rlen);
                used += rlen;
                out[used] = '\0';
                ip_count++;
            }
        }
        pos += rdlen;
    }
}

static void list(FILE *file, bool tsv_with_ips) {
    struct header *h;
    char buf[sizeof(*h)] alignto(__alignof__(*h));
    h = (void *)buf;

    void *msg = malloc(DNS_MSG_MAXSIZE);
    char name[DNS_NAME_MAXLEN + 1];
    char ips[256];

    i64 now = time(NULL);
    while (next(file, h, msg, name)) {
        i32 rem_ttl = h->ttl - (i32)(now - h->update_time);
        u16 qtype = dns_get_qtype(msg, h->qnamelen);
        if (tsv_with_ips) {
            extract_answer_ips((const unsigned char *)msg, h->msg_len, h->qnamelen, ips, sizeof(ips));
            printf("%s\t%u\t%d\t%u\t%u\t%s\n",
                name, qtype, rem_ttl, h->msg_len, (unsigned)dns_get_rcode(msg), ips);
        } else {
            printf("%-60s qtype:%-5u ttl:%-10d size:%u\n",
                name, qtype, rem_ttl, h->msg_len);
        }
    }

    free(msg);
}

static void delete(FILE *file, const char *suffixes[], int suffix_n, const char *filepath) {
    struct header *h;
    char buf[sizeof(*h)] alignto(__alignof__(*h));
    h = (void *)buf;

    void *msg = malloc(DNS_MSG_MAXSIZE);
    char name[DNS_NAME_MAXLEN + 1];

    char tmp_filename[512];
    if (snprintf(tmp_filename, sizeof(tmp_filename), "%s.tmp.XXXXXX", filepath) >= (int)sizeof(tmp_filename))
        printf_exit("filepath too long: %s", filepath);
    int tmp_fd = mkstemp(tmp_filename);
    if (tmp_fd < 0)
        printf_exit("mkstemp('%s') failed: %m", tmp_filename);

next:
    while (next(file, h, msg, name)) {
        size_t namelen = strlen(name);
        for (int i = 0; i < suffix_n; i++) {
            const char *suffix = suffixes[i];
            size_t suffixlen = strlen(suffix);
            if (namelen >= suffixlen
                && strncasecmp(name + namelen - suffixlen, suffix, suffixlen) == 0
                && (namelen == suffixlen || name[namelen - suffixlen - 1] == '.'))
            {
                printf("%s\n", name);
                goto next;
            }
        }
        /* write to tmp file */
        if (write(tmp_fd, h, sizeof(*h)) != (ssize_t)sizeof(*h) ||
            write(tmp_fd, msg, h->msg_len) != (ssize_t)h->msg_len) {
            close(tmp_fd);
            unlink(tmp_filename);
            printf_exit("write() failed: %m");
        }
    }

    free(msg);

    close(tmp_fd);
    if (rename(tmp_filename, filepath) < 0) {
        unlink(tmp_filename);
        printf_exit("rename(old:'%s', new:'%s') failed: %m", tmp_filename, filepath);
    }
}

int main(int argc, char *argv[]) {
    const char *path = "dns-cache.db";
    const char *suffixes[64];
    int suffix_n = 0;
    bool tsv_with_ips = false;

    for (int i = 1; i < argc; i++) {
        #define next_arg() ({ \
            if (++i >= argc) \
                printf_exit("missing opt-value for '%s'", argv[i - 1]); \
            argv[i]; \
        })

        const char *arg = argv[i];
        if (strcmp(arg, "-f") == 0) {
            /* db file path */
            path = next_arg();
        } else if (strcmp(arg, "-i") == 0) {
            /* TSV output with parsed answer IPs and rcode */
            tsv_with_ips = true;
        } else if (strcmp(arg, "-r") == 0) {
            /* remove cache */
            if (suffix_n < (int)array_n(suffixes))
                suffixes[suffix_n++] = next_arg();
            else
                printf_exit("too many `-r suffix` options");
        } else {
            printf_exit(
                "unknown option or argument: '%s'\n"
                "\n"
                "list cache:\n"
                "- usage: %s [-f db] [-i]\n"
                "\n"
                "remove cache:\n"
                "- usage: %s [-f db] <-r suffix> ..."
                , arg, argv[0], argv[0]);
        }

        #undef next_arg
    }

    FILE *file = fopen(path, suffix_n ? "rb+" : "rb");
    if (!file)
        printf_exit("fopen('%s'): %m", path);

    if (suffix_n)
        delete(file, suffixes, suffix_n, path);
    else
        list(file, tsv_with_ips);

    fclose(file);

    return 0;
}
