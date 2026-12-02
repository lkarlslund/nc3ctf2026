import numpy as np
from PIL import Image
exec(open('qdec2.py').read().split("P=load(")[0])
P=open('../../human/files/PROGRESS.JPG','rb').read(); S=open('../../human/files/strongbox_2.0.jpg','rb').read()
dY=hbuild(P,3133); aY=hbuild(P,3166); dC=hbuild(S,3723); aC=hbuild(S,3756)
def dec(buf,start,nmax):
    st=[start,0,buf]; Y=[];Cb=[];Cr=[]
    for _ in range(nmax):
        try:
            yb=[]
            for j in range(4):
                s=hsym(st,dY)
                if s is None: raise StopIteration
                c=np.zeros(64,np.int32)
                if s: c[0]=sbits(st,s)
                k=1
                while k<64:
                    a=hsym(st,aY)
                    if a is None: raise StopIteration
                    rs,rl=a>>4,a&15
                    if rs==0 and rl==0: break
                    k+=rs
                    if k>=64: break
                    if rl: c[ZIG[k]]=sbits(st,rl)
                    k+=1
                yb.append(c)
            ch=[]
            for _ in range(2):
                s=hsym(st,dC)
                if s is None: raise StopIteration
                c=np.zeros(64,np.int32)
                if s: c[0]=sbits(st,s)
                k=1
                while k<64:
                    a=hsym(st,aC)
                    if a is None: raise StopIteration
                    rs,rl=a>>4,a&15
                    if rs==0 and rl==0: break
                    k+=rs
                    if k>=64: break
                    if rl: c[ZIG[k]]=sbits(st,rl)
                    k+=1
                ch.append(c)
        except (StopIteration,IndexError): break
        Y+=yb; Cb.append(ch[0]); Cr.append(ch[1])
    return np.array(Y),np.array(Cb),np.array(Cr)
Y1,C1,R1=dec(P,3349,4096); Y2,C2,R2=dec(S,213797,600); Y3,C3,R3=dec(P,213365,200)
Y=np.concatenate([Y1,Y2,Y3]); CB=np.concatenate([C1,C2,C3]); CR=np.concatenate([R1,R2,R3])
np.savez('asm_planes.npz',Y=Y,Cb=CB,Cr=CR)
print('blocks',len(Y),'chroma',len(CB))
def dcmap(arr,w,name,up=6):
    n=len(arr)//w; g=arr[:n*w,0].reshape(n,w).astype(float)
    lo,hi=np.percentile(g,[1,99]); im=np.clip((g-lo)/max(hi-lo,1)*255,0,255).astype(np.uint8)
    Image.fromarray(im,'L').resize((w*up,n*up),Image.NEAREST).save(name)
    gv=float(np.abs(np.diff(g,axis=1)).mean()); gh=float(np.abs(np.diff(g,axis=0)).mean())
    print('%-24s grid %dx%d  horiz-grad %.2f vert-grad %.2f ratio %.2f'%(name,w,n,gv,gh,gv/max(gh,.01)))
for w in (128,150,96,100):
    dcmap(Y,w,'dcY_w%d.png'%w)
dcmap(CB,64,'dcCb_w64.png'); dcmap(CB,75,'dcCb_w75.png')
