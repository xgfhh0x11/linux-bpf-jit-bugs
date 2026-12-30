#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

/* opts lives in a mmapable array map so user space can flip netns_id
 * concurrently while the kfunc double-fetches it. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct bpf_xfrm_state_opts);
	__uint(map_flags, BPF_F_MMAPABLE);
} optsmap SEC(".maps");

extern struct xfrm_state *
bpf_xdp_get_xfrm_state(struct xdp_md *ctx, struct bpf_xfrm_state_opts *opts,
		       __u32 opts__sz) __ksym;
extern void bpf_xdp_xfrm_state_release(struct xfrm_state *x) __ksym;

volatile __u64 calls = 0;

SEC("xdp")
int getx(struct xdp_md *ctx)
{
	__u32 k = 0;
	struct bpf_xfrm_state_opts *o = bpf_map_lookup_elem(&optsmap, &k);
	struct xfrm_state *x;

	if (!o)
		return XDP_PASS;
	calls++;
	x = bpf_xdp_get_xfrm_state(ctx, o, sizeof(*o));
	if (x)
		bpf_xdp_xfrm_state_release(x);
	return XDP_PASS;
}
