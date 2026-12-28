# powerpc64 BPF JIT: shifts by register are not masked

## Özet
`arch/powerpc/net/bpf_jit_comp64.c`, `BPF_ALU/ALU64 | LSH/RSH/ARSH | BPF_X`
komutlarında shift sayımını maskelemiyor. RFC 9669 §4.1 sayımın ALU32'de `& 31`,
ALU64'te `& 63` ile maskelenmesini tanımlar; interpreter bunu uygular, ppc64 JIT
ham `slw/srw/sraw/sld/srd/srad` emit eder ve sayım operand genişliğini aştığında
sonuç 0'a süpürülür.

## Etki
Sessiz semantik ıraksama. Verifier, register ile shift sonucunu tam aralığa
genişlettiği için bellek güvenliği doğrudan kırılmaz; sınır kontrolleri tutar.
Shift sonucuna dayanan program mantığı (hash, bucket, boy hesabı) yanlış çalışır.

## Repro
4 instruction: `r1 = 32; r7 = 1; w7 <<= w1; exit`
- interpreter / x86-64: 1
- ppc64 JIT: 0

Harita üzerinden varyant: `repro/ppc_bpf_oob.c` (map value'ya yazar, geri okur).

## Kanıt
- `evidence/divergence_before_fix.log` — yamasız: JIT=0, INTERP=1
- `evidence/divergence_after_fix.log` — yamalı: JIT=1, INTERP=1
- `evidence/after_fix_3boots.log` — 3/3 boot, yamalı
- `evidence/x86_reference.log` — x86-64 referansı, uyumlu

## Durum
- ppc64: yama hazır (`0001-*.patch`), checkpatch temiz.
- ppc32 (`bpf_jit_comp32.c`): aynı hata + 64-bit formlarda sayım < 32 varsayımı.
  Ayrı yama gerekir, bu pakete dahil değil.
- Upstream'e gönderilmedi. Öncelik: bu klasör + SHA256SUMS.txt.

## Çalıştırma
`VMLINUX=<yol> ./run_qemu.sh` — yamalı ve yamasız çekirdek karşılaştırması için
`VMLINUX` değişkenini değiştir.
