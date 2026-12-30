# xfrm: network namespace reference imbalance in `bpf_xdp_get_xfrm_state()` (kfunc, not a JIT bug)

The kfunc reads `opts->netns_id` once to decide whether to take a reference on a network namespace and again to decide whether to drop it. `opts` can be a BPF map value, so another CPU or user space can change it in between. One order drops a reference that was never taken, the other leaks one. The patch reads every input field once.

The conntrack kfuncs had the same bug, fixed in `fdeba03fea78`. That fix did not cover xfrm.
The conntrack bug is CVE-2026-74715 (scored 7.8 by the kernel CNA and 4.7 by Red Hat).
The xfrm bug has the same mechanism and needs the same privileges; it has no CVE.

## Reproducer

`repro/prog.bpf.c` is an XDP program that calls the kfunc with `opts` in a
`BPF_F_MMAPABLE` array map. `repro/loader.c` does `unshare(CLONE_NEWNET)` so
that `dev_net(xdp->rxq->dev)` is a fresh namespace with a low reference count,
mmaps the map value, then flips `opts->netns_id` between -1 and 0 from a couple
of threads while driving the program with `BPF_PROG_TEST_RUN`. The dangerous
interleaving is the get gate reading `netns_id < 0` (so `get_net_ns_by_id()` is
skipped) and the put gate reading `netns_id >= 0` (so `put_net()` runs on
`dev_net()` with no matching get).

## Evidence

Reproduced on a KASAN kernel (bpf-next @ 204d9a62039b, x86_64,
`CONFIG_KASAN_INLINE=y`, `CONFIG_BUG_ON_DATA_CORRUPTION=y`) under virtme-ng /
QEMU-KVM, three-way:

- `evidence/splat_unpatched.log` — within a few tens of thousands of iterations,
  `refcount_t: underflow; use-after-free` / `kernel BUG at lib/refcount.c:37`,
  call trace `bpf_test_run -> getx (XDP) -> bpf_xdp_get_xfrm_state -> put_net ->
  refcount_warn_saturate`, then panic.
- `evidence/control_noflip.log` — the same program and kernel with the flipping
  thread disabled (`netns_id` held at -1): runs to completion, no splat.
- `evidence/patched_nosplat.log` — with the fix applied and the flip active,
  2,000,000 iterations: no splat, clean exit.

So the bug appears only with the concurrent flip, and the fix closes it. The
kernel halts at the `refcount_t` underflow (`CONFIG_BUG_ON_DATA_CORRUPTION`), so
what is shown is the corrupted reference count that precedes a use-after-free, not
an access to freed memory. The build machine name was replaced in the logs. Loading a program that calls the
kfunc needs privileges (`CAP_BPF` and `CAP_NET_ADMIN`).

## Status

Posted, not merged: [PATCH bpf](https://lore.kernel.org/bpf/20261229233225.1738174-1-utkuerol71@gmail.com/), with a [reproduction follow-up](https://lore.kernel.org/bpf/20261230001716.1777119-1-utkuerol71@gmail.com/)

Fixes: `8f0ec8c68175`
