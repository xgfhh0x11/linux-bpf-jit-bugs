cd <dir>/mdebs
rm -f Packages.gz
for s in bookworm; do timeout 90 curl -sL http://deb.debian.org/debian/dists/$s/main/binary-mips64el/Packages.xz -o Packages.xz; done
ls -la Packages.xz; xz -dc Packages.xz > Packages 2>/dev/null; wc -l Packages
for p in libc6 libc6-dev linux-libc-dev libgcc-s1 libelf-dev libelf1 zlib1g-dev zlib1g libzstd-dev libzstd1 libcrypt1 libcrypt-dev; do
  u=$(awk -v p=$p '$1=="Package:"{ok=($2==p)} ok&&$1=="Filename:"{print $2; exit}' Packages)
  echo "$p $u"
  [ -n "$u" ] && { [ -f "$(basename $u)" ] || timeout 180 curl -sLO "http://deb.debian.org/debian/$u"; dpkg-deb -x "$(basename $u)" <dir>/msys; }
done
cd <dir>/msys; ls; ls usr/lib/mips64el-linux-gnuabi64 | grep -E "^(libc\.so|crt1\.o|libelf\.(a|so)|libz\.(a|so)|libzstd\.(a|so))"; ls lib/mips64el-linux-gnuabi64 2>/dev/null | head -5; ls usr/include | head -5; ls usr/include/mips64el-linux-gnuabi64 | head -4
