#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/reboot.h>
#include <sys/utsname.h>

static void run(char *const argv[])
{
	int st = 0, i;
	pid_t p;

	printf("T3-RUN:");
	for (i = 0; argv[i]; i++)
		printf(" %s", argv[i]);
	printf("\n");
	fflush(stdout);
	p = fork();
	if (p == 0) {
		execv(argv[0], argv);
		perror("execv");
		_exit(127);
	}
	waitpid(p, &st, 0);
	printf("T3-EXIT: %d\n", WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
	fflush(stdout);
}

int main(void)
{
	struct utsname u;
	char buf[64] = "";
	FILE *f;

	mkdir("/proc", 0755); mkdir("/sys", 0755); mkdir("/dev", 0755); mkdir("/tmp", 01777); mkdir("/run", 0755);
	mount("proc", "/proc", "proc", 0, 0);
	mount("sysfs", "/sys", "sysfs", 0, 0);
	mount("devtmpfs", "/dev", "devtmpfs", 0, 0);
	mount("tmpfs", "/tmp", "tmpfs", 0, 0);
	mount("tmpfs", "/run", "tmpfs", 0, 0);
	mount("bpffs", "/sys/fs/bpf", "bpf", 0, 0);
	mount("debugfs", "/sys/kernel/debug", "debugfs", 0, 0);
	mount("tracefs", "/sys/kernel/tracing", "tracefs", 0, 0);
	mkdir("/sys/fs/cgroup", 0755);
	mount("cgroup2", "/sys/fs/cgroup", "cgroup2", 0, 0);
	setenv("PATH", "/bin:/sbin:/usr/bin", 1);
	uname(&u);
	printf("T3-KERNEL: %s %s %s\n", u.release, u.version, u.machine);
	f = fopen("/proc/sys/net/core/bpf_jit_enable", "r");
	if (f) { fgets(buf, sizeof(buf), f); fclose(f); }
	printf("T3-JIT: bpf_jit_enable=%s", buf);
	chdir("/bpf");
	run((char *[]){ "./test_progs", "-a", "tailcalls/tailcall_3", NULL });
	run((char *[]){ "./test_progs", "-a", "verifier_runtime_jit", NULL });
	run((char *[]){ "./test_progs", "-a", "jit_insns/tail_call", NULL });
	run((char *[]){ "./test_progs", "-a", "jit_insns/shift_counts", NULL });
	run((char *[]){ "./test_progs", "-a", "jit_insns", NULL });
	printf("T3-DONE\n");
	fflush(stdout);
	sync();
	reboot(RB_POWER_OFF);
	return 0;
}
