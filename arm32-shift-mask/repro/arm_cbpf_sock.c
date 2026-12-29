/* cBPF shift by register through SO_ATTACH_FILTER as uid 65534,
   with bpf_jit_enable=0 and 1 in the same boot. */
typedef unsigned int u32; typedef unsigned long long u64; typedef unsigned char u8;
void *memset(void*s,int c,unsigned long n){u8*p=s;while(n--)*p++=(u8)c;return s;}
void *memcpy(void*d,const void*s,unsigned long n){u8*a=d;const u8*b=s;while(n--)*a++=*b++;return d;}
#define SYS_exit 1
#define SYS_write 4
#define SYS_open 5
#define SYS_close 6
#define SYS_mount 21
#define SYS_reboot 88
#define SYS_bpf 386
static inline long _sc(long n,long a,long b,long c,long d,long e){
  register long r7 asm("r7")=n,r0 asm("r0")=a,r1 asm("r1")=b,r2 asm("r2")=c,r3 asm("r3")=d,r4 asm("r4")=e;
  asm volatile("svc #0":"+r"(r0):"r"(r7),"r"(r1),"r"(r2),"r"(r3),"r"(r4):"memory"); return r0; }
#define SC1(n,a) _sc(n,(long)(a),0,0,0,0)
#define SC3(n,a,b,c) _sc(n,(long)(a),(long)(b),(long)(c),0,0)
#define SC5(n,a,b,c,d,e) _sc(n,(long)(a),(long)(b),(long)(c),(long)(d),(long)(e))
static u32 slen(const char*s){u32 n=0;while(s[n])n++;return n;}
static void out(const char*s){ SC3(SYS_write,1,s,slen(s)); }
static void hex(u32 v){ char b[11]; b[0]='0';b[1]='x'; for(int i=0;i<8;i++){ u32 nib=(v>>((7-i)*4))&0xf; b[2+i]=nib<10?'0'+nib:'a'+nib-10; } b[10]=0; out(b); }
static void set_jit(const char*v){ int fd=(int)SC3(SYS_open,"/proc/sys/net/core/bpf_jit_enable",1,0); if(fd<0){out("JITENOPEN\n");return;} SC3(SYS_write,fd,v,1); SC1(SYS_close,fd); }

struct sock_filter{ unsigned short code; u8 jt,jf; u32 k; };
struct sock_fprog{ unsigned short len; struct sock_filter*f; };
static void dec(long v){ char b[12]; int i=11; unsigned long u=v<0?-v:v; b[i]=0; do{b[--i]='0'+u%10;u/=10;}while(u); if(v<0)b[--i]='-'; out(b+i); }
static void show_jit(void){ char c[4]={0}; int fd=(int)SC3(SYS_open,"/proc/sys/net/core/bpf_jit_enable",0,0); if(fd>=0){SC3(3,fd,c,1);SC1(SYS_close,fd);} out(c); }
static void one(u32 cnt){
  struct sock_filter f[4]={{0x00,0,0,1},{0x01,0,0,cnt},{0x6c,0,0,0},{0x16,0,0,0}};
  struct sock_fprog p={4,f}; int sv[2]; long tv[2]={0,500000}; char buf[16];
  long e=_sc(288,1,2,0,(long)sv,0); if(e<0){out(" socketpair=");dec(e);out("\n");return;}
  long a=_sc(294,sv[1],1,26,(long)&p,sizeof(p));
  long t=_sc(294,sv[1],1,20,(long)tv,sizeof(tv));
  long s=_sc(289,sv[0],(long)"abcd",4,0,0);
  long r=_sc(291,sv[1],(long)buf,sizeof(buf),0,0);
  out(" count=");dec(cnt);out(" attach=");dec(a);out(" timeo=");dec(t);out(" send=");dec(s);out(" recv=");dec(r);out("\n");
  SC1(SYS_close,sv[0]);SC1(SYS_close,sv[1]);
}
static void mode(const char*v){
  set_jit(v);
  long pid=_sc(2,0,0,0,0,0);
  if(pid==0){
    _sc(206,0,0,0,0,0);
    _sc(210,65534,65534,65534,0,0); _sc(208,65534,65534,65534,0,0);
    static const u32 C[]={32,1};
    for(int i=0;i<2;i++){ out("CBPF jit=");show_jit();out(" uid=");dec(_sc(199,0,0,0,0,0)); one(C[i]); }
    SC1(SYS_exit,0);
  }
  if(pid<0){out("FORKERR\n");return;}
  _sc(114,pid,0,0,0,0);
}
void _start(void){
  SC5(SYS_mount,"proc","/proc","proc",0,0);
  out("CBPF-START\n"); mode("0"); mode("1"); out("CBPF-DONE\n");
  SC5(SYS_reboot,0xfee1dead,672274793,0x4321fedc,0,0); SC1(SYS_exit,0);
}
