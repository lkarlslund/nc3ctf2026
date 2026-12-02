import numpy as np, sys, time
from PIL import Image
ZIG=np.array([0,1,8,16,9,2,3,10,17,24,32,25,18,11,4,5,12,19,26,33,40,48,41,34,27,20,13,6,7,14,21,28,
 35,42,49,56,57,50,43,36,29,22,15,23,30,37,44,51,58,59,52,45,38,31,39,46,53,60,61,54,47,55,62,63])
class BR:
    """bit reader over a destuffed buffer, LSB-first within byte"""
    def __init__(s,b,p):
        s.b=b; s.p=p; s.bit=0
    def sym(s,t):
        code=0
        while True:
            code=(code<<1)|(s.b[s.p]>>s.bit&1); s.bit+=1
            if s.bit==8: s.bit=0; s.p+=1
            if s.bit==0 and s.b[s.p-1]==0xFF: s.p+=1
            v=t.get(code)
            if v is not None: return v,-1 if False else v
            s._l=getattr(s,'_l',0)+1
            if s._l>16: s._l=0; return None
    def sbits(s,n):
        v=0
        for _ in range(n):
            v=(v<<1)|(s.b[s.p]>>s.bit&1); s.bit+=1
            if s.bit==8: s.bit=0; s.p+=1
            if s.bit==0 and s.b[s.p-1]==0xFF: s.p+=1
        if n and v<1<<(n-1): v-=(1<<n)-1
        return v
def build(b,i):
    ln=b[i+2]<<8|b[i+3]; cnt=b[i+5:i+21]; syms=b[i+21:i+2+ln]
    code=0
    root={}
    k=0
    for L in range(1,17):
        for _ in range(cnt[L-1]):
            root[(code,L)]=syms[k]; k+=1; code+=1
        code<<=1
    return root
def hsym(st,t):
    code=0
    for L in range(1,17):
        code=(code<<1)|(st[0]>>st[1]&1); st[1]+=1
        if st[1]==8: st[1]=0; st[0]+=1
        if st[1]==0 and st[2][st[0]-1]==0xFF: st[0]+=1
        v=t.get((code,L))
        if v is not None: return v
    return None
def sbits(st,n):
    v=0
    b=st[2]
    for _ in range(n):
        v=(v<<1)|(b[st[0]]>>st[1]&1); st[1]+=1
        if st[1]==8: st[1]=0; st[0]+=1
        if st[1]==0 and b[st[0]-1]==0xFF: st[0]+=1
    if n and v<1<<(n-1): v-=(1<<n)-1
    return v
def destuff(b,a,end):
    o=bytearray(); i=a
    while i<end:
        o.append(b[i]); i+=1
        if b[i-1]==0xFF: i+=1
    return bytes(o)
def load(fn):
    d=open(fn,'rb').read()
    return d
def hbuild(b,i):
    ln=b[i+2]<<8|b[i+3]; cnt=b[i+5:i+21]; syms=b[i+21:i+2+ln]
    t={}; code=0; k=0
    for L in range(1,17):
        for _ in range(cnt[L-1]):
            t[(code,L)]=syms[k]; k+=1; code+=1
        code<<=1
    return t
P=load('../../human/files/PROGRESS.JPG'); C2=load('../../human/files/strongbox_2.0.jpg')
dY=hbuild(P,3133); aY=hbuild(P,3166); dC=hbuild(C2,3723); aC=hbuild(C2,3756)
END=len(P)-2
raw=bytearray(P[3349:END])
st=[0,0,bytes(raw)]
N=4096
QY=np.zeros((N*4,64)); QCb=np.zeros((N,64)); QCr=np.zeros((N,64))
t0=time.time()
pred=0
for m in range(N):
    for j in range(4):
        s=hsym(st,dY)
        if s is None: N=m; break
        F=QY[m*4+j]; F[:]=0.0
        if s: F[0]=pred+sbits(st,s); pred=F[0]
        k=1
        while k<64:
            a=hsym(st,aY)
            if a is None: break
            rs,rl=a>>4,a&15
            if rs==0 and rl==0: break
            k+=rs
            if k>=64: break
            if rl: F[ZIG[k]]=sbits(st,rl)
            k+=1
    else:
        for arr in (QCb,QCr):
            s=hsym(st,dC)
            if s is None: N=m; break
            arr[m][:]=0.0
            if s: arr[m][0]=sbits(st,s)
            k=1
            while k<64:
                a=hsym(st,aC)
                if a is None: break
                rs,rl=a>>4,a&15
                if rs==0 and rl==0: break
                k+=rs
                if k>=64: break
                if rl: arr[m][ZIG[k]]=sbits(st,rl)
                k+=1
        continue
    break
print('MCUs',N,'bytes consumed',st[0],'of',END-3349,'elapsed %.1fs'%(time.time()-t0),flush=True)
np.save('qd_Y.npy',QY[:N*4]); np.save('qd_Cb.npy',QCb[:N]); np.save('qd_Cr.npy',QCr[:N])
print('AC terms per luma block, mean:',int((QY[:N*4]!=0).sum(1).mean()),flush=True)
print('DC range',QY[:,0].min(),QY[:,0].max(),flush=True)
