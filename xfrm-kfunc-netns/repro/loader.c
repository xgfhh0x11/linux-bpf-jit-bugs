#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sched.h>
#include <pthread.h>
#include <stdint.h>
#include <sys/mman.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

/* struct bpf_xfrm_state_opts layout (UAPI-stable for this test) */
struct opts {
	int32_t  error;
	int32_t  netns_id;
	uint32_t mark;
	uint8_t  daddr[16];
	uint32_t spi;
	uint8_t  proto;
	uint16_t family;
};

static volatile int stop;
static volatile int32_t *netns_id_ptr;

static void *flipper(void *arg)
{
	(void)arg;
	/* Flip between -1 (skip get) and 0 (do put): the dangerous window is
	 * get-gate reading -1 and put-gate reading 0 -> put_net() with no
	 * matching get -> underflow of dev_net's namespace. */
	while (!stop) {
		*netns_id_ptr = -1;
		*netns_id_ptr = 0;
	}
	return NULL;
}

int main(int argc, char **argv)
{
	long runs = argc > 1 ? atol(argv[1]) : 200000;
	int nthreads = argc > 2 ? atoi(argv[2]) : 2;

	/* Fresh netns so dev_net (loopback's net) starts with a low refcount
	 * and an unmatched put_net() shows up fast. */
	if (unshare(CLONE_NEWNET))
		fprintf(stderr, "unshare(NEWNET): %s (continuing)\n", strerror(errno));

	struct bpf_object *obj = bpf_object__open_file("prog.bpf.o", NULL);
	if (!obj) { fprintf(stderr, "open: %s\n", strerror(errno)); return 1; }
	if (bpf_object__load(obj)) { fprintf(stderr, "load: %s\n", strerror(errno)); return 1; }

	struct bpf_program *prog = bpf_object__find_program_by_name(obj, "getx");
	struct bpf_map *map = bpf_object__find_map_by_name(obj, "optsmap");
	int prog_fd = bpf_program__fd(prog);
	int map_fd = bpf_map__fd(map);

	struct opts *o = mmap(NULL, sysconf(_SC_PAGESIZE), PROT_READ | PROT_WRITE,
			      MAP_SHARED, map_fd, 0);
	if (o == MAP_FAILED) { fprintf(stderr, "mmap: %s\n", strerror(errno)); return 1; }
	memset(o, 0, sizeof(*o));
	o->netns_id = -1;
	o->family = 2; /* AF_INET */
	netns_id_ptr = &o->netns_id;

	pthread_t th[8];
	for (int i = 0; i < nthreads; i++)
		pthread_create(&th[i], NULL, flipper, NULL);

	uint8_t pkt[64];
	memset(pkt, 0, sizeof(pkt));
	pkt[12] = 0x08; /* ethertype IPv4 */
	struct bpf_test_run_opts topts;
	memset(&topts, 0, sizeof(topts));
	topts.sz = sizeof(topts);
	topts.data_in = pkt;
	topts.data_size_in = sizeof(pkt);
	topts.repeat = 1;

	printf("start runs=%ld threads=%d\n", runs, nthreads);
	fflush(stdout);
	for (long i = 0; i < runs; i++) {
		int err = bpf_prog_test_run_opts(prog_fd, &topts);
		if (err) {
			fprintf(stderr, "test_run %ld: err=%d errno=%d\n", i, err, errno);
			break;
		}
		if ((i & 0xffff) == 0) { printf("i=%ld\n", i); fflush(stdout); }
	}
	stop = 1;
	for (int i = 0; i < nthreads; i++)
		pthread_join(th[i], NULL);
	printf("done\n");
	fflush(stdout);
	return 0;
}
