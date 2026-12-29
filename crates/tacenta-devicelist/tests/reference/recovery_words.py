"""Independent reference for the known answers in src/words.rs.

Python standard library only (hashlib, hmac) and affine P-256 arithmetic, so
the expected words and recovery keys do not come from the Rust code. Run:

    python3 recovery_words.py <english.txt>

where english.txt is BIP-39's English list, one word per line (SHA-256
2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda).
Prints, per case: account, seed, the 13 words, the compressed public key.
"""
import hashlib, hmac, sys
W=open(sys.argv[1]).read().split()
p=2**256-2**224+2**192+2**96-1
n=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
a=p-3
G=(0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
def add(P,Q):
    if P is None: return Q
    if Q is None: return P
    if P[0]==Q[0] and (P[1]+Q[1])%p==0: return None
    l=((3*P[0]*P[0]+a)*pow(2*P[1],-1,p) if P==Q else (Q[1]-P[1])*pow(Q[0]-P[0],-1,p))%p
    x=(l*l-P[0]-Q[0])%p; return (x,(l*(P[0]-x)-P[1])%p)
def mul(k,P):
    R=None
    while k:
        if k&1: R=add(R,P)
        P=add(P,P); k>>=1
    return R
def hkdf(ikm,salt,info,L):
    prk=hmac.new(salt,ikm,hashlib.sha256).digest(); t=b'';o=b'';i=1
    while len(o)<L:
        t=hmac.new(prk,t+info+bytes([i]),hashlib.sha256).digest(); o+=t;i+=1
    return o[:L]
for acct_hex,seed_hex in [('11'*16,'42'*16),('00112233445566778899aabbccddeeff','000102030405060708090a0b0c0d0e0f'),('ff'*16,'ff'*16)]:
    acct=bytes.fromhex(acct_hex); seed=bytes.fromhex(seed_hex)
    chk=int.from_bytes(hashlib.sha256(b'tacenta:recovery-check:v1'+acct+seed).digest()[:2],'big')>>1
    bits=(int.from_bytes(seed,'big')<<15)|chk
    words=[W[(bits>>(143-11*(i+1)))&0x7ff] for i in range(13)]
    d=(int.from_bytes(hkdf(seed,acct,b'tacenta:recovery-key:v1',48),'big')%(n-1))+1
    X,Y=mul(d,G); pub=bytes([2+(Y&1)])+X.to_bytes(32,'big')
    print(acct_hex,seed_hex,' '.join(words),pub.hex())
