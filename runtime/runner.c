// Static x86-64 Linux launcher. Build offline and install outside the project.
// No submitted code is loaded before all restrictions are in place.
#define _GNU_SOURCE
#include <linux/landlock.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <seccomp.h>
#include <unistd.h>
#include <signal.h>
#include <stdlib.h>
#include <fcntl.h>
#include <string.h>

static void check(int rc) { if(rc < 0) _exit(125); }
static void limit(int resource, char *value) {
    rlim_t n = strtoull(value, NULL, 10);
    struct rlimit cap = {n,n};
    check(setrlimit(resource,&cap));
}
static void allow(int rules, const char *path, unsigned long long rights) {
    struct landlock_path_beneath_attr attr = {
        .allowed_access = rights, .parent_fd = open(path,O_PATH|O_CLOEXEC|O_NOFOLLOW)
    };
    check(attr.parent_fd);
    check(syscall(SYS_landlock_add_rule,rules,LANDLOCK_RULE_PATH_BENEATH,&attr,0));
    close(attr.parent_fd);
}
int main(int argc,char **argv) {
    if(argc<7) return 125;
    check(prctl(PR_SET_PDEATHSIG,SIGKILL));
    if(getppid()!=atoi(argv[1])) return 125;
    check(prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0));
    check(syscall(SYS_close_range,3U,~0U,0));
    limit(RLIMIT_CORE,"0");
    limit(RLIMIT_CPU,argv[2]);
    limit(RLIMIT_AS,argv[3]);
    limit(RLIMIT_FSIZE,argv[4]);
    limit(RLIMIT_NOFILE,"64");
    signal(SIGXFSZ,SIG_DFL);
    struct landlock_ruleset_attr attr = {.handled_access_fs=(1ULL<<15)-1};
    int rules=syscall(SYS_landlock_create_ruleset,&attr,sizeof(attr),0);
    check(rules);
    allow(rules,"program",LANDLOCK_ACCESS_FS_EXECUTE|LANDLOCK_ACCESS_FS_READ_FILE);
    allow(rules,"request.toml",LANDLOCK_ACCESS_FS_READ_FILE);
    allow(rules,"inputs",LANDLOCK_ACCESS_FS_READ_FILE);
    allow(rules,"scratch/data", LANDLOCK_ACCESS_FS_WRITE_FILE|LANDLOCK_ACCESS_FS_READ_FILE|LANDLOCK_ACCESS_FS_TRUNCATE);
    int n=atoi(argv[5]);
    if(n<1 || 6+n>argc) return 125;
    for(int i=6;i<6+n;i++)
        allow(rules,argv[i],LANDLOCK_ACCESS_FS_WRITE_FILE|LANDLOCK_ACCESS_FS_READ_FILE|LANDLOCK_ACCESS_FS_TRUNCATE);
    check(syscall(SYS_landlock_restrict_self,rules,0));
    close(rules);
    scmp_filter_ctx ctx=seccomp_init(SCMP_ACT_ERRNO(1));
    if(!ctx) return 125;
    int calls[]={SYS_getrandom,SYS_read,SYS_write,SYS_close,SYS_lseek,SYS_fstat,
        SYS_brk,SYS_mmap,SYS_mprotect,SYS_munmap,SYS_mremap,SYS_madvise,
        SYS_arch_prctl,SYS_set_tid_address,SYS_set_robust_list,SYS_rseq,SYS_futex,
        SYS_rt_sigaction,SYS_rt_sigprocmask,SYS_rt_sigreturn,SYS_sigaltstack,
        SYS_pread64,SYS_readv,SYS_writev,SYS_exit,SYS_exit_group,SYS_execve};
    for(unsigned i=0;i<sizeof(calls)/sizeof(calls[0]);i++)
        check(seccomp_rule_add(ctx,SCMP_ACT_ALLOW,calls[i],0));
    // libc probes. No metadata lookup of arbitrary host paths.
    check(seccomp_rule_add(ctx,SCMP_ACT_ALLOW,SYS_openat,1,SCMP_A2(SCMP_CMP_MASKED_EQ,O_PATH,0)));
    check(seccomp_load(ctx));
    argv[5+n]="program";
    char *env[]={"LANG=C","TZ=UTC",NULL};
    execve("./program",&argv[5+n],env);
    return 125;
}
