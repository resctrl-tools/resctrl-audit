/*
 * resctrl_leak_scan.c — Fast standalone read-only /sys/fs/resctrl root-leak scanner.
 * License: Apache-2.0
 *
 * Written from scratch using standard POSIX & documented Linux /sys/fs/resctrl
 * and /proc read-only file interfaces. Performs zero system writes, zero kernel
 * module loading, and opens zero network sockets.
 *
 * Handles:
 *   - CDP mounts (schemata L3CODE / L3DATA lines, info/L3CODE or info/L3DATA),
 *   - CPU-assigned groups (cpus_list): a root-group thread whose Cpus_allowed_list lies
 *     entirely on CPUs assigned to child groups uses those groups' masks, not the root one,
 *   - --fail-on-leak exit codes: 0 clean, 1 leak, 2 resctrl missing/unreadable or usage error.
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

#define SCAN_VERSION    "0.2.0"
#define MAX_GROUPS      64
#define MAX_ROOT_PROCS  512
#define MAX_PATH_LEN    512
#define MAX_CPUS        4096
#define CPU_WORDS       (MAX_CPUS / 64)

#define EXIT_CLEAN       0
#define EXIT_LEAK        1
#define EXIT_ENVIRONMENT 2

typedef struct {
    uint64_t w[CPU_WORDS];
} cpuset_t;

typedef struct {
    char     name[64];
    int      is_root;
    uint32_t l3_mask;      /* L3 line, or with CDP the union of code and data */
    uint32_t code_mask;    /* CDP only */
    uint32_t data_mask;    /* CDP only */
    uint32_t l3_ways;
    uint32_t user_tids;
    uint32_t kernel_tids;
    int      cdp;
    int      ncpus;
    cpuset_t cpus;
} group_stat_t;

typedef struct {
    int  pid;
    char comm[64];
    int  root_threads;
} leak_proc_t;

typedef struct {
    uint32_t cpu_confined;
    uint32_t cpu_partial;
} cpu_stats_t;

static group_stat_t groups[MAX_GROUPS];
static leak_proc_t root_procs[MAX_ROOT_PROCS];

static uint32_t count_bits(uint32_t v) {
    uint32_t n = 0;
    while (v) {
        n += (v & 1u);
        v >>= 1;
    }
    return n;
}

static void cpuset_add(cpuset_t *s, long cpu) {
    if (cpu >= 0 && cpu < MAX_CPUS) s->w[cpu / 64] |= (uint64_t)1 << (cpu % 64);
}

/* Parse a Linux cpulist such as "0-3,8,10-11". Returns the number of CPUs set. */
static int parse_cpulist(const char *text, cpuset_t *out) {
    memset(out, 0, sizeof(*out));
    int n = 0;
    const char *p = text;
    while (p && *p) {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        if (!isdigit((unsigned char)*p)) break;
        char *end = NULL;
        long lo = strtol(p, &end, 10);
        long hi = lo;
        p = end;
        if (*p == '-') {
            hi = strtol(p + 1, &end, 10);
            p = end;
        }
        for (long c = lo; c <= hi && c < MAX_CPUS; ++c) {
            cpuset_add(out, c);
            n++;
        }
    }
    return n;
}

static int read_cpulist_file(const char *path, cpuset_t *out) {
    memset(out, 0, sizeof(*out));
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char buf[8192];
    size_t len = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[len] = '\0';
    return parse_cpulist(buf, out);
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

/* First-domain mask of the L3 line, or of L3CODE / L3DATA with CDP. Returns 0 if the file is unreadable. */
static int parse_schemata(const char *path, group_stat_t *g) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[1024];
    int has_l3 = 0, has_code = 0, has_data = 0;
    uint32_t l3 = 0;
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        char *eq = strchr(p, '=');
        unsigned int m = 0;
        if (!eq || sscanf(eq + 1, "%x", &m) != 1) continue;
        if (strncmp(p, "L3CODE:", 7) == 0 && !has_code) {
            g->code_mask = (uint32_t)m;
            has_code = 1;
        } else if (strncmp(p, "L3DATA:", 7) == 0 && !has_data) {
            g->data_mask = (uint32_t)m;
            has_data = 1;
        } else if (strncmp(p, "L3:", 3) == 0 && !has_l3) {
            l3 = (uint32_t)m;
            has_l3 = 1;
        }
    }
    fclose(f);
    if (has_l3) {
        g->l3_mask = l3;
    } else if (has_code || has_data) {
        g->cdp = 1;
        g->l3_mask = g->code_mask | g->data_mask;
    }
    return 1;
}

static int inspect_task_proc(const char *proc_root, int tid, int *out_tgid, char *out_comm, size_t comm_sz,
                             cpuset_t *allowed, int *allowed_known) {
    /* Returns 1 if kernel thread, 0 if user-space thread. */
    char path[MAX_PATH_LEN];
    *out_tgid = tid;
    *allowed_known = 0;
    snprintf(out_comm, comm_sz, "tid-%d", tid);

    int ppid = -1;
    int kthread_flag = 0;

    snprintf(path, sizeof(path), "%s/%d/status", proc_root, tid);
    FILE *fs = fopen(path, "r");
    if (fs) {
        char line[8192];
        while (fgets(line, sizeof(line), fs)) {
            if (strncmp(line, "Tgid:", 5) == 0) {
                *out_tgid = atoi(line + 5);
            } else if (strncmp(line, "PPid:", 5) == 0) {
                ppid = atoi(line + 5);
            } else if (strncmp(line, "Kthread:", 8) == 0) {
                if (atoi(line + 8) == 1) kthread_flag = 1;
            } else if (strncmp(line, "Cpus_allowed_list:", 18) == 0) {
                *allowed_known = parse_cpulist(line + 18, allowed) > 0;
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

/* Returns 0 if the tasks file could not be read. */
static int scan_group_tasks(
    const char *tasks_path,
    const char *proc_root,
    group_stat_t *gs,
    const cpuset_t *assigned,
    int any_assigned,
    leak_proc_t *procs,
    int *proc_cnt,
    cpu_stats_t *cs
) {
    FILE *f = fopen(tasks_path, "r");
    if (!f) return 0;
    char line[64];
    while (fgets(line, sizeof(line), f)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (!isdigit((unsigned char)*p)) continue;
        int tid = atoi(p);
        if (tid <= 0) continue;
        int tgid = tid;
        char comm[64];
        cpuset_t allowed;
        int allowed_known = 0;
        memset(&allowed, 0, sizeof(allowed));
        int is_kern = inspect_task_proc(proc_root, tid, &tgid, comm, sizeof(comm), &allowed, &allowed_known);
        if (is_kern) {
            gs->kernel_tids++;
            continue;
        }
        gs->user_tids++;
        if (!gs->is_root) continue;
        if (any_assigned && allowed_known) {
            int inside = 0, outside = 0;
            for (int w = 0; w < CPU_WORDS; ++w) {
                if (allowed.w[w] & assigned->w[w]) inside = 1;
                if (allowed.w[w] & ~assigned->w[w]) outside = 1;
            }
            if (inside && !outside) {
                cs->cpu_confined++;
                continue;
            }
            if (inside && outside) cs->cpu_partial++;
        }
        record_root_proc(procs, proc_cnt, tgid, comm);
    }
    fclose(f);
    return 1;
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
        "Usage: %s [--demo] [--json] [--fail-on-leak] [--resctrl-root PATH] [--proc-root PATH]\n"
        "  --fail-on-leak  exit 0 = clean, 1 = root leaks, 2 = resctrl not mounted/unreadable\n",
        SCAN_VERSION, prog);
}

int main(int argc, char **argv) {
    int demo = 0;
    int as_json = 0;
    int fail_on_leak = 0;
    const char *resctrl_root = "/sys/fs/resctrl";
    const char *proc_root = "/proc";

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--demo") == 0) demo = 1;
        else if (strcmp(argv[i], "--json") == 0) as_json = 1;
        else if (strcmp(argv[i], "--fail-on-leak") == 0) fail_on_leak = 1;
        else if (strcmp(argv[i], "--resctrl-root") == 0 && i + 1 < argc) resctrl_root = argv[++i];
        else if (strcmp(argv[i], "--proc-root") == 0 && i + 1 < argc) proc_root = argv[++i];
        else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return EXIT_CLEAN;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            print_usage(argv[0]);
            return EXIT_ENVIRONMENT;
        }
    }

    int n_groups = 0;
    int n_root_procs = 0;
    uint32_t full_mask = 0;
    uint32_t total_ways = 0;
    int resctrl_mounted = 0;
    int unreadable = 0;
    int cdp = 0;
    cpu_stats_t cs = {0, 0};

    if (demo) {
        resctrl_mounted = 1;
        full_mask = 0xFFFu;
        total_ways = 12u;
        memset(groups, 0, sizeof(groups[0]) * 3);
        snprintf(groups[0].name, sizeof(groups[0].name), "/");
        groups[0].is_root = 1; groups[0].l3_mask = 0xFFFu; groups[0].l3_ways = 12u;
        groups[0].user_tids = 74u; groups[0].kernel_tids = 140u;
        snprintf(groups[1].name, sizeof(groups[1].name), "oltp-critical");
        groups[1].l3_mask = 0x0FFu; groups[1].l3_ways = 8u; groups[1].user_tids = 142u;
        snprintf(groups[2].name, sizeof(groups[2].name), "batch-bulk");
        groups[2].l3_mask = 0xF00u; groups[2].l3_ways = 4u; groups[2].user_tids = 38u;
        n_groups = 3;
        root_procs[0] = (leak_proc_t){ 41892, "zstd", 18 };
        root_procs[1] = (leak_proc_t){ 39104, "pg_basebackup", 14 };
        root_procs[2] = (leak_proc_t){ 28411, "otelcol-contrib", 12 };
        root_procs[3] = (leak_proc_t){ 51029, "clickhouse-load", 11 };
        root_procs[4] = (leak_proc_t){ 19044, "vector", 9 };
        n_root_procs = 5;
    } else {
        char path[MAX_PATH_LEN];
        static const char *info_dirs[] = { "L3", "L3CODE", "L3DATA" };
        for (int k = 0; k < 3 && !resctrl_mounted; ++k) {
            snprintf(path, sizeof(path), "%s/info/%s/cbm_mask", resctrl_root, info_dirs[k]);
            if (read_first_hex(path, &full_mask) && full_mask != 0u) {
                resctrl_mounted = 1;
                total_ways = count_bits(full_mask);
                if (k > 0) cdp = 1;
            }
        }
        snprintf(path, sizeof(path), "%s/tasks", resctrl_root);
        struct stat rst;
        if (resctrl_mounted && (stat(path, &rst) != 0 || !S_ISREG(rst.st_mode))) resctrl_mounted = 0;

        if (resctrl_mounted) {
            /* Root group */
            memset(&groups[0], 0, sizeof(groups[0]));
            snprintf(groups[0].name, sizeof(groups[0].name), "/");
            groups[0].is_root = 1;
            groups[0].l3_mask = full_mask;
            snprintf(path, sizeof(path), "%s/schemata", resctrl_root);
            if (!parse_schemata(path, &groups[0])) unreadable = 1;
            groups[0].l3_ways = count_bits(groups[0].l3_mask);
            n_groups = 1;

            /* Child control groups: masks and CPU assignment first (needed to classify root threads). */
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
                    if (!parse_schemata(spath, g)) unreadable = 1;
                    g->l3_ways = count_bits(g->l3_mask);
                    snprintf(spath, sizeof(spath), "%s/%s/cpus_list", resctrl_root, de->d_name);
                    g->ncpus = read_cpulist_file(spath, &g->cpus);
                    n_groups++;
                }
                closedir(d);
            }

            cpuset_t assigned;
            memset(&assigned, 0, sizeof(assigned));
            int any_assigned = 0;
            for (int i = 1; i < n_groups; ++i) {
                if (groups[i].ncpus > 0) any_assigned = 1;
                for (int w = 0; w < CPU_WORDS; ++w) assigned.w[w] |= groups[i].cpus.w[w];
            }

            snprintf(path, sizeof(path), "%s/tasks", resctrl_root);
            if (!scan_group_tasks(path, proc_root, &groups[0], &assigned, any_assigned, root_procs, &n_root_procs, &cs)) {
                unreadable = 1;
            }
            for (int i = 1; i < n_groups; ++i) {
                snprintf(path, sizeof(path), "%s/%s/tasks", resctrl_root, groups[i].name);
                if (!scan_group_tasks(path, proc_root, &groups[i], &assigned, any_assigned, root_procs, &n_root_procs, &cs)) {
                    unreadable = 1;
                }
            }
            for (int i = 0; i < n_groups; ++i) {
                if (groups[i].cdp) cdp = 1;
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
    /* Root threads confined by CPU-assigned groups are not leaks. */
    leaked_user -= cs.cpu_confined;
    confined_user += cs.cpu_confined;

    double coverage = (total_user > 0u) ? (100.0 * (double)confined_user / (double)total_user) : 100.0;
    const char *verdict = "CLEAN";
    if (!resctrl_mounted) {
        verdict = "RESCTRL_UNAVAILABLE";
        coverage = 0.0;
    } else if (unreadable) {
        verdict = "RESCTRL_UNREADABLE";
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
        printf("  \"l3_cdp\": %s,\n", cdp ? "true" : "false");
        printf("  \"coverage_pct\": %.1f,\n", coverage);
        printf("  \"total_user_tids\": %u,\n", (unsigned)total_user);
        printf("  \"confined_user_tids\": %u,\n", (unsigned)confined_user);
        printf("  \"leaked_root_user_tids\": %u,\n", (unsigned)leaked_user);
        printf("  \"cpu_confined_root_tids\": %u,\n", (unsigned)cs.cpu_confined);
        printf("  \"cpu_partial_root_tids\": %u,\n", (unsigned)cs.cpu_partial);
        printf("  \"kernel_tids_ignored\": %u,\n", (unsigned)kern_ignored);
        printf("  \"groups\": [\n");
        for (int i = 0; i < n_groups; ++i) {
            printf("    {\"name\": ");
            json_str(groups[i].name);
            printf(", \"l3_mask_hex\": \"0x%x\", \"l3_ways\": %u", (unsigned)groups[i].l3_mask, (unsigned)groups[i].l3_ways);
            if (groups[i].cdp) {
                printf(", \"l3code_mask_hex\": \"0x%x\", \"l3data_mask_hex\": \"0x%x\"",
                       (unsigned)groups[i].code_mask, (unsigned)groups[i].data_mask);
            }
            printf(", \"assigned_cpus\": %d, \"user_tids\": %u}%s\n", groups[i].ncpus,
                   (unsigned)groups[i].user_tids, (i + 1 < n_groups) ? "," : "");
        }
        printf("  ],\n");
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
        printf("resctrl-leak-scan v%s (%s, 100%% read-only)%s\n", SCAN_VERSION, demo ? "demo" : "live",
               cdp ? " | CDP: L3CODE/L3DATA" : "");
        printf("VERDICT: %s | Coverage: %.1f%% (%u/%u user threads) | Root leaks: %u\n",
               verdict, coverage, (unsigned)confined_user, (unsigned)total_user, (unsigned)leaked_user);
        if (cs.cpu_confined > 0u) {
            printf("Root threads confined by CPU-assigned groups (cpus_list): %u\n", (unsigned)cs.cpu_confined);
        }
        int lim = (n_root_procs < 10) ? n_root_procs : 10;
        for (int i = 0; i < lim; ++i) {
            printf("  PID %-7d  threads=%-4d  comm=%s\n",
                   root_procs[i].pid, root_procs[i].root_threads, root_procs[i].comm);
        }
        printf("Read-only open-source diagnostic. Looking for autonomous zero-toil sched_ext + resctrl isolation? -> https://firmcore.dev\n");
    }

    if (!fail_on_leak) return EXIT_CLEAN;
    if (!resctrl_mounted || unreadable) return EXIT_ENVIRONMENT;
    if (leaked_user > 0u) return EXIT_LEAK;
    return EXIT_CLEAN;
}
