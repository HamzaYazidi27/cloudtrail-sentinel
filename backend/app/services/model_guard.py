"""Vérifier une fois les structures numériques avant de les mettre en cache."""
import math

def validate(model, width):
    def require(ok):
        if not ok:
            raise ValueError('Artefact incompatible')
    vocab=model.get('vocab')
    require(isinstance(vocab,list) and all(isinstance(v,str) for v in vocab))
    require(0<len(vocab)<=5000 and len(set(vocab))==len(vocab))
    for key in ('threshold','rf_threshold','norm'):
        val=model.get(key)
        require(type(val) in (int,float) and math.isfinite(val))
        require(val>0 if key=='norm' else 0<=val<=1)
    for name,ncols in [('rf',len(vocab)),('iforest',width)]:
        forest=model[name]
        require(isinstance(forest,list) and 0<len(forest)<=1024)
        for tree in forest:
            require(len(tree)==5)
            left,right,features,thresholds,values=tree
            n=len(left)
            require(0<n<100000 and all(isinstance(a,list) and len(a)==n for a in tree))
            depths=[0]*n
            for i,(l,r,f,t,v) in enumerate(zip(*tree)):
                require(all(type(x)==int for x in (l,r,f)))
                require(math.isfinite(t) and math.isfinite(v) and v>=0 and (name!='rf' or v<=1.0000001))
                if l==r==-1:continue
                require(i<l<n and i<r<n and l!=r and 0<=f<ncols)
                require(depths[i]<61 and not depths[l] and not depths[r])
                depths[l]=depths[r]=depths[i]+1
            require(all(depths[1:]))
