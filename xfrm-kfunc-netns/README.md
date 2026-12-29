# xfrm: network namespace reference imbalance in `bpf_xdp_get_xfrm_state()` (kfunc, not a JIT bug)

The kfunc reads `opts->netns_id` once to decide whether to take a reference on a network namespace and again to decide whether to drop it. `opts` can be a BPF map value, so another CPU or user space can change it in between. One order drops a reference that was never taken, the other leaks one. The patch reads every input field once.

The conntrack kfuncs had the same bug, fixed in `fdeba03fea78`. That fix did not cover xfrm.

## Evidence

Found by reading the source. **It has not been reproduced on a running kernel**, so there are no logs here. Loading a program that calls the kfunc needs privileges (`CAP_BPF` and `CAP_NET_ADMIN`).

## Status

Under review, not merged: [PATCH bpf](https://lore.kernel.org/bpf/20261229233225.1738174-1-utkuerol71@gmail.com/)

Fixes: `8f0ec8c68175`
