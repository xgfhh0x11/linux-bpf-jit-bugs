"""xfrm kfunc: network-namespace reference imbalance (Tier C: concurrency model).
Fixes 8f0ec8c68175 ("bpf: xfrm: Add bpf_xdp_get_xfrm_state() kfunc").

bpf_xdp_get_xfrm_state() reads opts->netns_id once to decide whether to take a
namespace reference (get gate) and again to decide whether to drop it (put gate).
opts can be a BPF map value, so a concurrent writer can flip netns_id between the
two reads, unbalancing the get/put pair and underflowing the netns refcount. The
fix snapshots every input field once. This models the get/put balance; the
authoritative proof is the runtime refcount_t underflow in the repository.
"""
def refcount_delta(read_get, read_put, snapshot):
    "net refcount change (should be 0): +1 leaks, -1 underflows toward use-after-free"
    if snapshot:
        v = read_get                      # fix: both gates read one snapshot
        did_get = did_put = (v >= 0)
    else:
        did_get = (read_get >= 0)         # bug: two independent reads
        did_put = (read_put >= 0)
    return (1 if did_get else 0) - (1 if did_put else 0)

def check():
    cur = -1                               # BPF_F_CURRENT_NETNS: no get, no put
    ident = 0                              # a real namespace id: get and put
    underflow = refcount_delta(cur, ident, snapshot=False)   # skip get, do put
    leak      = refcount_delta(ident, cur, snapshot=False)   # do get, skip put
    fixed_u   = refcount_delta(cur, ident, snapshot=True)
    fixed_l   = refcount_delta(ident, cur, snapshot=True)
    bug_real = (underflow != 0 or leak != 0)
    fix_ok = (fixed_u == 0 and fixed_l == 0)
    return dict(name='xfrm-kfunc-netns', tier='C', bug_real=bug_real,
                fix_correct=fix_ok, ndiv=2,
                witness="flip id after get-gate: delta=%d (underflow); flip before: delta=%d (leak); with one snapshot: %d/%d"
                        % (underflow, leak, fixed_u, fixed_l))

if __name__ == '__main__':
    import json; print(json.dumps(check(), indent=2))
