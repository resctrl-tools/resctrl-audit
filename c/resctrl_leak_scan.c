/*
 * resctrl_leak_scan.c — Fast standalone read-only /sys/fs/resctrl root-leak scanner.
 * License: Apache-2.0
 *
 * Written from scratch using standard POSIX & documented Linux /sys/fs/resctrl
 * and /proc read-only file interfaces. Performs zero system writes, zero kernel
 * module loading, and opens zero network sockets.
 */

#ifdef __linux__
#define _GNU_SOURCE
#elif defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include <ctype.h>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SCAN_VERSION    "0.1.0"
#define MAX_GROUPS      64
#define MAX_ROOT_PROCS  512
#define MAX_PATH_LEN    512

typedef struct {
    char     name[64];
    int      is_root;
    uint32_t l3_mask;
    uint32_t l3_ways;
    uint32_t user_tids;
    uint32_t kernel_tids;
} group_stat_t;

typedef struct {
    int  pid;
    char comm[64];
    int  root_threads;
} leak_proc_t;

static uint32_t count_bits(uint32_t v) {
    uint32_t n = 0;
    while (v) {
        n += (v & 1u);
        v >>= 1;
    }
    return n;
}

static int read_first_hex(const char *path, uint32_t *out) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    unsigned int v = 0;
    int ok = (fscanf(f, "%x", &v) == 1);
    fclose(f);
    if (ok) *out = (uint32_t)v;
    return ok;
}

static int parse_schemata_l3(const char *path, uint32_t *out_mask) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[512];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "L3:", 3) == 0) {
            char *eq = strchr(line, '=');
            if (eq) {
                unsigned int m = 0;
                if (sscanf(eq + 1, "%x", &m) == 1) {
                    *out_mask = (uint32_t)m;
                    found = 1;
                    break;
                }
            }
        }
    }
    fclose(f);
    return found;
}

static int inspect_task_proc(const char *proc_root, int tid, int *out_tgid, char *out_comm, size_t comm_sz) {
    /* Returns 1 if kernel thread, 0 if user-space thread. */
    char path[MAX_PATH_LEN];
    *out_tgid = tid;
    snprintf(out_comm, comm_sz, "tid-%d", tid);

    int ppid = -1;
    int kthread_flag = 0;

    snprintf(path, sizeof(path), "%s/%d/status", proc_root, tid);
    FILE *fs = fopen(path, "r");
    if (fs) {
        char line[256];
        while (fgets(line, sizeof(line), fs)) {
            if (strncmp(line, "Tgid:", 5) == 0) {
                *out_tgid = atoi(line + 5);
            } else if (strncmp(line, "PPid:", 5) == 0) {
                ppid = atoi(line + 5);
            } else if (strncmp(line, "Kthread:", 8) == 0) {
                if (atoi(line + 8) == 1) kthread_flag = 1;
            } else if (strncmp(line, "Name:", 5) == 0) {
                char *p = line + 5;
                while (*p == ' ' || *p == '\t') p++;
                size_t len = strcspn(p, "\r\n");
                if (len >= comm_sz) len = comm_sz - 1;
                memcpy(out_comm, p, len);
                out_comm[len] = '\0';
            }
        }
        fclose(fs);
    }

    int has_cmdline = 0;
    snprintf(path, sizeof(path), "%s/%d/cmdline", proc_root, tid);
    FILE *fc = fopen(path, "rb");
    if (fc) {
        int ch = fgetc(fc);
        if (ch != EOF) has_cmdline = 1;
        fclose(fc);
    }

    if (!has_cmdline && (kthread_flag || *out_tgid == 2 || ppid == 2)) {
        return 1;
    }
    return 0;
}

static void record_root_proc(leak_proc_t *list, int *count, int pid, const char *comm) {
    for (int i = 0; i < *count; ++i) {
        if (list[i].pid == pid) {
            list[i].root_threads++;
            return;
        }
    }
    if (*count < MAX_ROOT_PROCS) {
        list[*count].pid = pid;
        snprintf(list[*count].comm, sizeof(list[*count].comm), "%s", comm);
        list[*count].root_threads = 1;
        (*count)++;
    }
}

static int cmp_leak_desc(const void *a, const void *b) {
    const leak_proc_t *pa = (const leak_proc_t *)a;
    const leak_proc_t *pb = (const leak_proc_t *)b;
    if (pb->root_threads != pa->root_threads) return pb->root_threads - pa->root_threads;
    return pa->pid - pb->pid;
}

static void scan_group_tasks(
    const char *tasks_path,
    const char *proc_root,
    group_stat_t *gs,
    leak_proc_t *root_procs,
    int *root_proc_cnt
) {
    FILE *f = fopen(tasks_path, "r");
    if (!f) return;
    char line[64];
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (!isdigit((unsigned char)*p)) continue;
        int tid = atoi(p);
        if (tid <= 0) continue;
        int tgid = tid;
        char comm[64];
        int is_kern = inspect_task_proc(proc_root, tid, &tgid, comm, sizeof(comm));
        if (is_kern) {
            gs->kernel_tids++;
        } else {
            gs->user_tids++;
            if (gs->is_root) {
                record_root_proc(root_procs, root_proc_cnt, tgid, comm);
            }
        }
    }
    fclose(f);
}

static void json_str(const char *s) {
    putchar('"');
    for (; s && *s; ++s) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            putchar('\\');
            putchar((char)c);
        } else if (c >= 0x20u) {
            putchar((char)c);
        }
    }
    putchar('"');
}

static void print_usage(const char *prog) {
    fprintf(stderr,
        "resctrl-leak-scan v%s (Apache-2.0, 100%% Read-Only)\n"
        "Usage: %s [--demo] [--json] [--resctrl-root PATH] [--proc-root PATH]\n",
        SCAN_VERSION, prog);
}

int main(int argc, char **argv) {
    int demo = 0;
    int as_json = 0;
    const char *resctrl_root = "/sys/fs/resctrl";
    const char *proc_root = "/proc";

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--demo") == 0) demo = 1;
        else if (strcmp(argv[i], "--json") == 0) as_json = 1;
        else if (strcmp(argv[i], "--resctrl-root") == 0 && i + 1 < argc) resctrl_root = argv[++i];
        else if (strcmp(argv[i], "--proc-root") == 0 && i + 1 < argc) proc_root = argv[++i];
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    group_stat_t groups[MAX_GROUPS];
    leak_proc_t root_procs[MAX_ROOT_PROCS];
    int n_groups = 0;
    int n_root_procs = 0;
    uint32_t full_mask = 0;
    uint32_t total_ways = 0;
    int resctrl_mounted = 0;

    if (demo) {
        resctrl_mounted = 1;
        full_mask = 0xFFFu;
        total_ways = 12u;
        groups[0] = (group_stat_t){ "/", 1, 0xFFFu, 12u, 74u, 140u };
        groups[1] = (group_stat_t){ "oltp-critical", 0, 0x0FFu, 8u, 142u, 0u };
        groups[2] = (group_stat_t){ "batch-bulk", 0, 0xF00u, 4u, 38u, 0u };
        n_groups = 3;
        root_procs[0] = (leak_proc_t){ 41892, "zstd", 18 };
        root_procs[1] = (leak_proc_t){ 39104, "pg_basebackup", 14 };
        root_procs[2] = (leak_proc_t){ 28411, "otelcol-contrib", 12 };
        root_procs[3] = (leak_proc_t){ 51029, "clickhouse-load", 11 };
        root_procs[4] = (leak_proc_t){ 19044, "vector", 9 };
        n_root_procs = 5;
    } else {
        char path[MAX_PATH_LEN];
        snprintf(path, sizeof(path), "%s/info/L3/cbm_mask", resctrl_root);
        if (read_first_hex(path, &full_mask) && full_mask != 0u) {
            resctrl_mounted = 1;
            total_ways = count_bits(full_mask);
        }

        if (resctrl_mounted) {
            /* Root group */
            memset(&groups[0], 0, sizeof(groups[0]));
            snprintf(groups[0].name, sizeof(groups[0].name), "/");
            groups[0].is_root = 1;
            groups[0].l3_mask = full_mask;
            snprintf(path, sizeof(path), "%s/schemata", resctrl_root);
            parse_schemata_l3(path, &groups[0].l3_mask);
            groups[0].l3_ways = count_bits(groups[0].l3_mask);
            snprintf(path, sizeof(path), "%s/tasks", resctrl_root);
            scan_group_tasks(path, proc_root, &groups[0], root_procs, &n_root_procs);
            n_groups = 1;

            /* Child control groups */
            DIR *d = opendir(resctrl_root);
            if (d) {
                struct dirent *de;
                while ((de = readdir(d)) != NULL && n_groups < MAX_GROUPS) {
                    if (de->d_name[0] == '.') continue;
                    if (strcmp(de->d_name, "info") == 0 ||
                        strcmp(de->d_name, "mon_data") == 0 ||
                        strcmp(de->d_name, "mon_groups") == 0) {
                        continue;
                    }
                    snprintf(path, sizeof(path), "%s/%s/tasks", resctrl_root, de->d_name);
                    struct stat st;
                    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;

                    group_stat_t *g = &groups[n_groups];
                    memset(g, 0, sizeof(*g));
                    snprintf(g->name, sizeof(g->name), "%s", de->d_name);
                    g->is_root = 0;
                    g->l3_mask = full_mask;

                    char spath[MAX_PATH_LEN];
                    snprintf(spath, sizeof(spath), "%s/%s/schemata", resctrl_root, de->d_name);
                    parse_schemata_l3(spath, &g->l3_mask);
                    g->l3_ways = count_bits(g->l3_mask);

                    scan_group_tasks(path, proc_root, g, root_procs, &n_root_procs);
                    n_groups++;
                }
                closedir(d);
            }
            if (n_root_procs > 1) {
                qsort(root_procs, (size_t)n_root_procs, sizeof(leak_proc_t), cmp_leak_desc);
            }
        }
    }

    uint32_t total_user = 0, confined_user = 0, leaked_user = 0, kern_ignored = 0;
    for (int i = 0; i < n_groups; ++i) {
        total_user += groups[i].user_tids;
        kern_ignored += groups[i].kernel_tids;
        if (groups[i].is_root) leaked_user += groups[i].user_tids;
        else confined_user += groups[i].user_tids;
    }

    double coverage = (total_user > 0u) ? (100.0 * (double)confined_user / (double)total_user) : 100.0;
    const char *verdict = "CLEAN";
    if (!resctrl_mounted) {
        verdict = "RESCTRL_UNAVAILABLE";
        coverage = 0.0;
    } else if (n_groups <= 1 && leaked_user > 0u) {
        verdict = "UNCONFINED";
    } else if (leaked_user > 0u) {
        verdict = "PARTIAL_LEAK";
    }

    if (as_json) {
        printf("{\n");
        printf("  \"tool\": \"resctrl-leak-scan\",\n");
        printf("  \"version\": \"%s\",\n", SCAN_VERSION);
        printf("  \"mode\": \"%s\",\n", demo ? "demo" : "live");
        printf("  \"read_only\": true,\n");
        printf("  \"verdict\": \"%s\",\n", verdict);
        printf("  \"l3_cbm_mask_hex\": \"0x%x\",\n", (unsigned)full_mask);
        printf("  \"l3_way_count\": %u,\n", (unsigned)total_ways);
        printf("  \"coverage_pct\": %.1f,\n", coverage);
        printf("  \"total_user_tids\": %u,\n", (unsigned)total_user);
        printf("  \"confined_user_tids\": %u,\n", (unsigned)confined_user);
        printf("  \"leaked_root_user_tids\": %u,\n", (unsigned)leaked_user);
        printf("  \"kernel_tids_ignored\": %u,\n", (unsigned)kern_ignored);
        printf("  \"top_root_leaks\": [\n");
        int lim = (n_root_procs < 10) ? n_root_procs : 10;
        for (int i = 0; i < lim; ++i) {
            printf("    {\"pid\": %d, \"comm\": ", root_procs[i].pid);
            json_str(root_procs[i].comm);
            printf(", \"root_threads\": %d}%s\n", root_procs[i].root_threads, (i + 1 < lim) ? "," : "");
        }
        printf("  ],\n");
        printf("  \"footer\": \"Read-only open-source diagnostic. Looking for autonomous zero-toil sched_ext + resctrl isolation? -> https://firmcore.dev\"\n");
        printf("}\n");
    } else {
        printf("resctrl-leak-scan v%s (%s, 100%% read-only)\n", SCAN_VERSION, demo ? "demo" : "live");
        printf("VERDICT: %s | Coverage: %.1f%% (%u/%u user threads) | Root leaks: %u\n",
               verdict, coverage, (unsigned)confined_user, (unsigned)total_user, (unsigned)leaked_user);
        int lim = (n_root_procs < 10) ? n_root_procs : 10;
        for (int i = 0; i < lim; ++i) {
            printf("  PID %-7d  threads=%-4d  comm=%s\n",
                   root_procs[i].pid, root_procs[i].root_threads, root_procs[i].comm);
        }
        printf("Read-only open-source diagnostic. Looking for autonomous zero-toil sched_ext + resctrl isolation? -> https://firmcore.dev\n");
    }
    return 0;
}
