/* agent_audit.c — minimal C11 verifier proving the SAME canonical format and
 * Merkle root as the Python/JS SDKs (bit-for-bit). Rebuilds the 4-event demo
 * chain and prints each receipt hash + the Merkle root; must equal Python's
 * root ce45d00b...1ee0b6. Zero deps. Build: cc -O2 -std=c11 agent_audit.c -o aa && ./aa */
#include <stdio.h>
#include <stdint.h>
#include <string.h>

/* ---- SHA-256 (NIST FIPS 180-4) ---- */
static const uint32_t K[64]={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))
static void sha256(const uint8_t*m,size_t len,uint8_t out[32]){
    uint32_t h[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    uint64_t bits=(uint64_t)len*8; size_t tot=len+1; while(tot%64!=56)tot++; tot+=8;
    uint8_t blk[64];
    for(size_t off=0;off<tot;off+=64){
        for(int i=0;i<64;i++){ size_t idx=off+i; uint8_t b;
            if(idx<len)b=m[idx]; else if(idx==len)b=0x80;
            else if(idx>=tot-8){int sh=(int)(tot-1-idx)*8;b=(uint8_t)(bits>>sh);} else b=0;
            blk[i]=b; }
        uint32_t w[64];
        for(int i=0;i<16;i++)w[i]=((uint32_t)blk[i*4]<<24)|((uint32_t)blk[i*4+1]<<16)|((uint32_t)blk[i*4+2]<<8)|blk[i*4+3];
        for(int i=16;i<64;i++){uint32_t s0=ROR(w[i-15],7)^ROR(w[i-15],18)^(w[i-15]>>3);
            uint32_t s1=ROR(w[i-2],17)^ROR(w[i-2],19)^(w[i-2]>>10);w[i]=w[i-16]+s0+w[i-7]+s1;}
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for(int i=0;i<64;i++){uint32_t t1=hh+(ROR(e,6)^ROR(e,11)^ROR(e,25))+((e&f)^((~e)&g))+K[i]+w[i];
            uint32_t t2=(ROR(a,2)^ROR(a,13)^ROR(a,22))+((a&b)^(a&c)^(b&c));
            hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;}
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    for(int i=0;i<8;i++){out[i*4]=(uint8_t)(h[i]>>24);out[i*4+1]=(uint8_t)(h[i]>>16);out[i*4+2]=(uint8_t)(h[i]>>8);out[i*4+3]=(uint8_t)h[i];}
}
static void hex(const uint8_t*b,int n,char*o){for(int i=0;i<n;i++){sprintf(o+i*2,"%02x",b[i]);}o[n*2]=0;}
static void unhex(const char*s,uint8_t*o,int n){for(int i=0;i<n;i++){unsigned v;sscanf(s+i*2,"%2x",&v);o[i]=(uint8_t)v;}}

#define US "\x1f"
/* commit = sha256(salt US value) -> hex */
static void commit(const char*value,const char*salt,char out[65]){
    char buf[512]; int p=0;
    p+=sprintf(buf+p,"%s",salt); buf[p++]='\x1f'; p+=sprintf(buf+p,"%s",value?value:"");
    uint8_t d[32]; sha256((uint8_t*)buf,p,d); hex(d,32,out);
}
/* receipt hash = sha256(canonical) */
static void receipt_hash(int seq,const char*prev,const char*mc,const char*ic,const char*oc,long ts,char out[65]){
    char buf[1024]; int p=0;
    p+=sprintf(buf+p,"agent-audit/1"); buf[p++]='\x1f';
    p+=sprintf(buf+p,"%d",seq); buf[p++]='\x1f';
    p+=sprintf(buf+p,"%s",prev?prev:""); buf[p++]='\x1f';
    p+=sprintf(buf+p,"%s",mc); buf[p++]='\x1f';
    p+=sprintf(buf+p,"%s",ic); buf[p++]='\x1f';
    p+=sprintf(buf+p,"%s",oc); buf[p++]='\x1f';
    p+=sprintf(buf+p,"%ld",ts);
    uint8_t d[32]; sha256((uint8_t*)buf,p,d); hex(d,32,out);
}
static void leaf(const char*hhex,uint8_t out[32]){uint8_t b[33];b[0]=0;unhex(hhex,b+1,32);sha256(b,33,out);}
static void node(const uint8_t*l,const uint8_t*r,uint8_t out[32]){uint8_t b[65];b[0]=1;memcpy(b+1,l,32);memcpy(b+33,r,32);sha256(b,65,out);}

int main(void){
    const char*model[4]={"gpt-4o","gpt-4o","claude-opus-4-8","claude-opus-4-8"};
    const char*prompt[4]={"Approve loan #901?","credit_score_api(user=901)","risk_check(amount=15000)","final decision"};
    const char*resp[4]={"reviewing","745","low risk","APPROVED $15,000"};
    const char*salt[4]={"s0","s1","s2","s3"}; long ts[4]={1700000000,1700000001,1700000002,1700000003};
    char rh[4][65]; char prev[65]="";
    printf("=== C verifier (must match Python/JS) ===\n");
    for(int i=0;i<4;i++){
        char mc[65],ic[65],oc[65];
        commit(model[i],salt[i],mc); commit(prompt[i],salt[i],ic); commit(resp[i],salt[i],oc);
        receipt_hash(i,i?prev:"",mc,ic,oc,ts[i],rh[i]);
        printf("  seq %d  hash %.16s...\n",i,rh[i]);
        strcpy(prev,rh[i]);
    }
    /* Merkle root over 4 leaves */
    uint8_t L[4][32]; for(int i=0;i<4;i++)leaf(rh[i],L[i]);
    uint8_t n01[32],n23[32],root[32]; node(L[0],L[1],n01); node(L[2],L[3],n23); node(n01,n23,root);
    char rhex[65]; hex(root,32,rhex);
    printf("  Merkle root: %s\n",rhex);
    const char*expect="ce45d00bbd19ce909027d37355309d9ffc861412fbfe7e310012cfd97e1ee0b6";
    printf("  expected   : %s\n  MATCH: %s\n",expect,strcmp(rhex,expect)==0?"YES (bit-for-bit with Python/JS)":"NO");
    return strcmp(rhex,expect)==0?0:1;
}
