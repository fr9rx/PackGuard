const _0xa={'aaaaa':function(a,b){return a+b;},'bbbbb':function(f,x){return f(x);},'ccccc':'deep'};
const _0xb={'aaaaa':function(a,b){return _0xa['aaaaa'](a,b);},'bbbbb':_0xa['ccccc'],'ddddd':function(a,b){return a*b;}};
function run(x,y){return _0xa['bbbbb'](String,_0xb['ddddd'](_0xb['aaaaa'](x,y),_0xb['bbbbb']));}
const _0xc={};
_0xc['aaaaa']=function(a){return-a;};
console['log'](run(1,2),_0xc['aaaaa'](_0xa['aaaaa'](3,4)));
