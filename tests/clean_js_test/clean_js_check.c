#include "ast_view.h"
#include "clean.h"
#include "jslex.h"
#include "jsparse.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define HOSTILE_BYTES ((size_t)1 << 20)
#ifndef HOSTILE_SECONDS
#define HOSTILE_SECONDS 1.0
#endif
#define ANY_REASON (-1)
#define CUTS 50

typedef enum { EXACT, TOKENS } compare_kind;

/* One case: source, expected and second accepted output (NULL: unchanged, none), and stats, -1 where not checked. */
typedef struct {
    const char *name;
    const char *src;
    const char *want;
    const char *alt;
    compare_kind compare;
    int solved;
    int unsolved;
    int reason;
    int left;
} clean_case;

/* A growing text buffer for the hostile inputs. */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
} text_buffer;

#define STORED "['hello','toUpperCase','world','100aa','50bb','30cc','8dd','log']"
#define STORED_LOWER "['AgvSBg8','Dg9vChbLCKnHC2u','D29YBgq','mtaWywe','ntbIyG','mZbJyW','ogrK','Bg9N']"
#define STORED_UPPER "['aGVsbG8','dG9VcHBlckNhc2U','d29ybGQ','MTAwYWE','NTBiYg','MzBjYw','OGRk','bG9n']"
#define STORED_ACCENT "['AmoPBgXV','Dg9vChbLCKnHC2u','D8o2CMXKiokCKW','mtaWywe','ntbIyG','mZbJyW','ogrK','Bg9N']"
#define STORED_RC4 \
    "['kSo2acDp','u8kRlfaoW7OOW7JdVvxcQG','vYuKWPZcUW','WRbZWPiViG','WPxcUudcUa','wGBcQ8k4','W4ZdG8oH'," \
    "'ACk2fW']"

#define FN_TABLE(name, list) "function " name "(){const a=" list ";" name "=function(){return a;};return " name "();}"

#define DIRECT_FN "function _0x1ce4(i,k){i=i-0x1a0;const a=_0x1b38();let v=a[i];return v;}"
#define DIRECT_VAR "function _0x1ce4(i,k){i=i-0x1a0;let v=_0x1b38[i];return v;}"
#define SELF_FN \
    "function _0x1ce4(x,y){const t=_0x1b38();return _0x1ce4=function(i,k){i=i-0x1a0;let v=t[i];return v;}," \
    "_0x1ce4(x,y);}"
#define SELF_VAR \
    "function _0x1ce4(x,y){return _0x1ce4=function(i,k){i=i-0x1a0;let v=_0x1b38[i];return v;},_0x1ce4(x,y);}"
#define CONST_VAR "const _0x1ce4=function(i,k){i=i-0x1a0;let v=_0x1b38[i];return v;};"

#define SUM(a, b, c, d) \
    "parseInt(" a ")/0x1+parseInt(" b ")/0x2+-parseInt(" c ")/0x3*(parseInt(" d ")/0x4)"
#define PLAIN_SUM SUM("d(0x1a0)", "d(0x1a1)", "d(0x1a2)", "d(0x1a3)")
#define RC4_SUM SUM("d(0x1a0,'a1$B')", "d(0x1a1,'Zq9!')", "d(0x1a2,'m)k2')", "d(0x1a3,'Ty#7')")

#define LOOP(sum) \
    "while(!![]){try{const n=" sum ";if(n===s)break;else a['push'](a['shift']());}" \
    "catch(e){a['push'](a['shift']());}}"
#define ROTATE_FN(sum, goal) "(function(f,s){const d=_0x1ce4,a=f();" LOOP(sum) "}(_0x1b38," goal "));"
#define ROTATE_VAR(sum, goal) "(function(a,s){const d=_0x1ce4;" LOOP(sum) "}(_0x1b38," goal "));"

#define USE "console[_0x1ce4(0x1a4)](_0x1ce4(0x1a5)[_0x1ce4(0x1a6)](),_0x1ce4(0x1a7));"
#define USED "console.log('hello'.toUpperCase(),'world');"

#define B64(alphabet) \
    "function(s){const t='" alphabet "';let o='',e='';" \
    "for(let c=0x0,b,r,x=0x0;r=s['charAt'](x++);~r&&(b=c%0x4?b*0x40+r:r,c++%0x4)?" \
    "o+=String['fromCharCode'](0xff&b>>(-0x2*c&0x6)):0x0){r=t['indexOf'](r);}" \
    "for(let y=0x0,z=o['length'];y<z;y++){e+='%'+('00'+o['charCodeAt'](y)['toString'](0x10))['slice'](-0x2);}" \
    "return decodeURIComponent(e);}"
#define LOWER_FIRST "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="
#define UPPER_FIRST "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="

#define CACHED(call) \
    "const h=a[0x0],j=i+h,c=_0x1ce4['cc'][j];" \
    "return c===undefined?(v=" call ",_0x1ce4['cc'][j]=v):v=c,v;}"
#define DECODER64(alphabet) \
    "function _0x1ce4(i,k){i=i-0x1a0;const a=_0x1b38();let v=a[i];if(_0x1ce4['on']===undefined){" \
    "var g=" B64(alphabet) ";_0x1ce4['fn']=g,_0x1ce4['cc']={},_0x1ce4['on']=!![];}" CACHED("_0x1ce4['fn'](v)")
#define RC4 \
    "function(q,key){let m=[],n=0x0,w,o='';q=g(q);let p;for(p=0x0;p<0x100;p++){m[p]=p;}" \
    "for(p=0x0;p<0x100;p++){n=(n+m[p]+key['charCodeAt'](p%key['length']))%0x100,w=m[p],m[p]=m[n],m[n]=w;}" \
    "p=0x0,n=0x0;for(let u=0x0;u<q['length'];u++){p=(p+0x1)%0x100,n=(n+m[p])%0x100,w=m[p],m[p]=m[n],m[n]=w," \
    "o+=String['fromCharCode'](q['charCodeAt'](u)^m[(m[p]+m[n])%0x100]);}return o;}"
#define DECODER_RC4 \
    "function _0x1ce4(i,k){i=i-0x1a0;const a=_0x1b38();let v=a[i];if(_0x1ce4['on']===undefined){" \
    "var g=" B64(LOWER_FIRST) ";_0x1ce4['fn']=" RC4 ",_0x1ce4['cc']={},_0x1ce4['on']=!![];}" \
    CACHED("_0x1ce4['fn'](v,k)")

#define PLAIN_TABLE "const _0x1b38=['zero','one','two'];" \
    "const _0x1ce4=function(i,k){i=i-0x0;let v=_0x1b38[i];return v;};"

#define WHOLE(table, decoder, rotate) table decoder rotate USE

#define ADD_OBJ "const _0xo={'aaaaa':function(a,b){return a+b;},'bbbbb':function(a,b){return a*b;}," \
    "'ccccc':function(a,b){return a-b;},'eeeee':function(f,x){return f(x);}," \
    "'fffff':function(a,b){return a**b;},'ggggg':function(a,b){return a\?\?b;},'hhhhh':function(a,b){return a||b;}," \
    "'iiiii':function(a,b){return a in b;},'jjjjj':function(f){return f();},'kkkkk':'text'," \
    "'lllll':function(a,b){return a&&b;},'mmmmm':function(a,b){return a===b;}};"
#define RUN(body) "function run(x,y,z){" body "}console.log(run(2,3,4));"
#define TEXT_OBJ "{'aaaaa':'x','bbbbb':function(a,b){return a+b;}}"
#define THIS_OBJ "const _0xa={'aaaaa':function(){return this.ccccc;},'bbbbb':function(a,b){return a+b;},'ccccc':'x'};"

#define SOLVED(name, src, want) { name, src, want, NULL, TOKENS, 1, 0, CLEAN_FINE, 0 }
#define EITHER(name, src, want, alt) { name, src, want, alt, TOKENS, 1, 0, -1, 0 }
#define LOOKUP(name, body, want) SOLVED(name, ADD_OBJ RUN(body), RUN(want))
#define JOIN(name, src, want) { name, src, want, NULL, EXACT, 0, 0, CLEAN_FINE, 0 }
#define ODD_JOIN(name, src, want) { name, src, want, NULL, TOKENS, 0, 0, CLEAN_FINE, 0 }
#define KEPT(name, src) { name, src, NULL, NULL, EXACT, 0, 0, CLEAN_FINE, -1 }
#define UNSOLVED(name, src, why) { name, src, NULL, NULL, EXACT, 0, 1, why, -1 }

static const clean_case cases[] = {
    SOLVED("A1 function table, direct decoder, checksum",
           WHOLE(FN_TABLE("_0x1b38", STORED), DIRECT_FN, ROTATE_FN(PLAIN_SUM, "0x69")), USED),
    SOLVED("A1 variable table, direct decoder, checksum",
           WHOLE("const _0x1b38=" STORED ";", DIRECT_VAR, ROTATE_VAR(PLAIN_SUM, "0x69")), USED),
    SOLVED("A1 variable table, const decoder, checksum",
           WHOLE("var _0x1b38=" STORED ";", CONST_VAR, ROTATE_VAR(PLAIN_SUM, "0x69")), USED),
    SOLVED("A1 function table, self-replacing decoder",
           WHOLE(FN_TABLE("_0x1b38", STORED), SELF_FN, ROTATE_FN(PLAIN_SUM, "0x69")), USED),
    SOLVED("A1 variable table, self-replacing decoder",
           WHOLE("const _0x1b38=" STORED ";", SELF_VAR, ROTATE_VAR(PLAIN_SUM, "0x69")), USED),
    SOLVED("A1 rotation before the table and decoder",
           ROTATE_FN(PLAIN_SUM, "0x69") USE DIRECT_FN FN_TABLE("_0x1b38", STORED), USED),
    SOLVED("A1 aliases and aliases of aliases",
           FN_TABLE("_0x1b38", STORED) DIRECT_FN ROTATE_FN(PLAIN_SUM, "0x69")
           "const _0xaa=_0x1ce4;const _0xbb=_0xaa;function show(){const _0xcc=_0xbb,_0xdd=_0xcc;"
           "console[_0xdd(0x1a4)](_0xcc(0x1a5),_0xbb(0x1a7));}show();",
           "function show(){console.log('hello','world');}show();"),
    SOLVED("A1 wrappers with swapped and shifted arguments",
           FN_TABLE("_0x1b38", STORED) DIRECT_FN ROTATE_FN(PLAIN_SUM, "0x69")
           "function _0xw1(a,b,c,e){return _0x1ce4(c- -0x10,e);}function _0xw2(a,b){return _0x1ce4(b-0xbb,a);}"
           "console[_0xw1(0x1,0x2,0x194,0x3)](_0xw2(0x1,0x260),_0xw1(0x9,0x8,0x197,0x7));",
           "console.log('hello','world');"),
    SOLVED("A1 wrappers with offsets in an object",
           FN_TABLE("_0x1b38", STORED) DIRECT_FN ROTATE_FN(PLAIN_SUM, "0x69")
           "const _0xof={_0xa1:0x10,_0xb2:0xbb};function _0xw1(a,b){return _0x1ce4(b- -_0xof._0xa1,a);}"
           "function _0xw2(a,b){return _0x1ce4(a-_0xof._0xb2,b);}"
           "console[_0xw1(0x1,0x194)](_0xw2(0x260,0x1),_0xw1(0x2,0x197));",
           "console.log('hello','world');"),
    SOLVED("A1 wrappers of wrappers, declared after their use",
           FN_TABLE("_0x1b38", STORED) DIRECT_FN ROTATE_FN(PLAIN_SUM, "0x69")
           "function show(){function _0xw2(a,b){return _0xw1(b,a- -0x2);}"
           "console[_0xw2(0xa2,0x10)](_0xw2(0xa3,0x10));function _0xw1(a,b){return _0x1ce4(b- -0x100,a);}}"
           "show();",
           "function show(){console.log('hello');}show();"),
    SOLVED("A1 wrappers inside the rotation",
           FN_TABLE("_0x1b38", STORED) DIRECT_FN
           "(function(f,s){function w(a,b){return _0x1ce4(a- -0x1a0,b);}const a=f();"
           LOOP(SUM("w(0x0,0x1)", "w(0x1,0x2)", "w(0x2,0x3)", "w(0x3,0x4)")) "}(_0x1b38,0x69));" USE,
           USED),
    SOLVED("A1 fixed rotation, string arguments",
           "const _0x1b38=['c','d','a','b'];(function(a,n){const r=function(k){while(--k){"
           "a['push'](a['shift']());}};r(++n);}(_0x1b38,0x6));"
           "const _0x1ce4=function(i,k){i=i-0x0;let v=_0x1b38[i];return v;};"
           "console['log'](_0x1ce4('0x0'),_0x1ce4('0x1'),_0x1ce4('0x2'),_0x1ce4('0x3'));",
           "console.log('a','b','c','d');"),
    SOLVED("A1 no rotation, variable table",
           PLAIN_TABLE "console['log'](_0x1ce4(0x0),_0x1ce4('0x1'),_0x1ce4(0x2));",
           "console.log('zero','one','two');"),
    SOLVED("A1 no rotation, function table",
           FN_TABLE("_0x1b38", "['zero','one']") "function _0x1ce4(i,k){i=i-0xf;const a=_0x1b38();return a[i];}"
           "console['log'](_0x1ce4(0xf),_0x1ce4(0x10));",
           "console.log('zero','one');"),
    SOLVED("A1 base64, lower case first",
           WHOLE(FN_TABLE("_0x1b38", STORED_LOWER), DECODER64(LOWER_FIRST), ROTATE_FN(PLAIN_SUM, "0x69")), USED),
    SOLVED("A1 base64, upper case first",
           WHOLE(FN_TABLE("_0x1b38", STORED_UPPER), DECODER64(UPPER_FIRST), ROTATE_FN(PLAIN_SUM, "0x69")), USED),
    SOLVED("A1 base64, non-ASCII strings",
           WHOLE(FN_TABLE("_0x1b38", STORED_ACCENT), DECODER64(LOWER_FIRST), ROTATE_FN(PLAIN_SUM, "0x69")),
           "console.log('h\xc3\xa9llo'.toUpperCase(),'w\xc3\xb6rld \xe2\x9c\x93');"),
    SOLVED("A1 RC4 with a key per call",
           FN_TABLE("_0x1b38", STORED_RC4) DECODER_RC4 ROTATE_FN(RC4_SUM, "0x69")
           "console[_0x1ce4(0x1a4,'pp0@')](_0x1ce4(0x1a5,'Lx[3')[_0x1ce4(0x1a6,'u&Vn')](),"
           "_0x1ce4(0x1a7,'0e]R'));",
           USED),
    SOLVED("A1 strings that need quoting",
           "const _0x1b38=['it\\x27s','say \\x22hi\\x22','a\\x0ab','back\\x5cslash'];" CONST_VAR
           "console['log'](_0x1ce4(0x1a0),_0x1ce4(0x1a1),_0x1ce4(0x1a2),_0x1ce4(0x1a3));",
           "console.log(\"it's\",'say \"hi\"','a\\nb','back\\\\slash');"),
    SOLVED("A1 tidying of a recognised file",
           PLAIN_TABLE "var o={'a':!![],'b':![]};console['log'](o['a'],o['b'],_0x1ce4(0x0),'x\\x20y');",
           "var o={'a':true,'b':false};console.log(o.a,o.b,'zero','x y');"),
    SOLVED("A1 self-defending block",
           FN_TABLE("_0x1b38", "['toString','(((.+)+)+)+$','search','constructor','apply','done']")
           DIRECT_FN
           "const _0xsd=(function(){let f=!![];return function(c,g){const r=f?function(){if(g){"
           "const q=g[_0x1ce4(0x1a4)](c,arguments);return g=null,q;}}:function(){};return f=![],r;};}()),"
           "_0xck=_0xsd(this,function(){return _0xck[_0x1ce4(0x1a0)]()[_0x1ce4(0x1a2)](_0x1ce4(0x1a1))"
           "[_0x1ce4(0x1a0)]()[_0x1ce4(0x1a3)](_0xck)[_0x1ce4(0x1a2)](_0x1ce4(0x1a1));});_0xck();"
           "console['log'](_0x1ce4(0x1a5));",
           "console.log('done');"),
    SOLVED("A1 a shadowed name keeps its call",
           PLAIN_TABLE "function g(_0x1ce4){return _0x1ce4(0x0);}console['log'](g(String),_0x1ce4(0x0));",
           "function g(_0x1ce4){return _0x1ce4(0x0);}console.log(g(String),'zero');"),
    { "A1 a call with a variable argument stays with its table",
      PLAIN_TABLE "var n=Math.min(1,2);console.log(_0x1ce4(0x0),_0x1ce4(n));",
      PLAIN_TABLE "var n=Math.min(1,2);console.log('zero',_0x1ce4(n));", NULL, TOKENS, 1, -1, -1, 1 },
    { "A1 a call that does something in an argument it does not use stays",
      PLAIN_TABLE "var n=0;console.log(_0x1ce4(0x0,n++),n);", NULL, NULL, EXACT, -1, -1, -1, -1 },

    SOLVED("statement removal does not glue the lines before",
           "console.log('a')\nconst _0x1b38=['zero','one']\n"
           "const _0x1ce4=function(i,k){i=i-0x0;return _0x1b38[i];};\n[1,2].forEach(function(v){"
           "console.log(_0x1ce4(0x0),v)})",
           "console.log('a');[1,2].forEach(function(v){console.log('zero',v)});"),
    SOLVED("statement removal does not glue the lines around a function",
           "var x=String\n" FN_TABLE("_0x1b38", STORED) "\n(x)\n" DIRECT_FN "\n"
           ROTATE_FN(PLAIN_SUM, "0x69") "\n(function(){console.log(_0x1ce4(0x1a5))})()",
           "var x=String;(x);(function(){console.log('hello')})();"),
    SOLVED("statement removal does not glue around the rotation",
           "const _0x1b38=" STORED "\n" DIRECT_VAR "\nvar y=String;" ROTATE_VAR(PLAIN_SUM, "0x69")
           "\n`t`.length\n-1\nconsole.log(_0x1ce4(0x1a5),y)",
           "var y=String;`t`.length-1;console.log('hello',y);"),
    EITHER("statement removal leaves a body in an if",
           PLAIN_TABLE "if(Math.abs(1))var _0xal=_0x1ce4;console.log(_0x1ce4(0x0));",
           "if(Math.abs(1));console.log('zero');",
           PLAIN_TABLE "if(Math.abs(1))var _0xal=_0x1ce4;console.log('zero');"),

    LOOKUP("A2 operators", "return _0xo['aaaaa'](x,y);", "return x+y;"),
    LOOKUP("A2 brackets for a lower operator", "return _0xo['bbbbb'](_0xo['aaaaa'](x,y),z);",
           "return(x+y)*z;"),
    LOOKUP("A2 no brackets for a higher operator", "return _0xo['aaaaa'](_0xo['bbbbb'](x,y),z);",
           "return x*y+z;"),
    LOOKUP("A2 brackets under a unary minus", "return-_0xo['aaaaa'](x,y);", "return-(x+y);"),
    LOOKUP("A2 brackets on the right", "return _0xo['ccccc'](x,_0xo['ccccc'](y,z));", "return x-(y-z);"),
    LOOKUP("A2 no brackets on the left", "return _0xo['ccccc'](_0xo['ccccc'](x,y),z);", "return x-y-z;"),
    LOOKUP("A2 two minus signs stay apart", "return _0xo['ccccc'](x,-y);", "return x- -y;"),
    LOOKUP("A2 comma argument", "return _0xo['eeeee'](String,(x,y));", "return String((x,y));"),
    LOOKUP("A2 comma operand", "return _0xo['aaaaa']((x,y),z);", "return(x,y)+z;"),
    LOOKUP("A2 conditional operand", "return _0xo['aaaaa'](x?y:z,x);", "return(x?y:z)+x;"),
    LOOKUP("A2 assignment operand", "return _0xo['aaaaa'](x=y,z);", "return(x=y)+z;"),
    LOOKUP("A2 unary under a power", "return _0xo['fffff'](-x,y);", "return(-x)**y;"),
    LOOKUP("A2 power under a unary minus", "return-_0xo['fffff'](x,y);", "return-(x**y);"),
    LOOKUP("A2 power to the right", "return _0xo['fffff'](x,_0xo['fffff'](y,z));", "return x**y**z;"),
    LOOKUP("A2 power to the left", "return _0xo['fffff'](_0xo['fffff'](x,y),z);", "return(x**y)**z;"),
    LOOKUP("A2 nullish over or", "return _0xo['ggggg'](_0xo['hhhhh'](x,y),z);", "return(x||y)\?\?z;"),
    LOOKUP("A2 or over nullish", "return _0xo['hhhhh'](x,_0xo['ggggg'](y,z));", "return x||(y\?\?z);"),
    LOOKUP("A2 and over nullish", "return _0xo['lllll'](_0xo['ggggg'](x,y),z);", "return(x\?\?y)&&z;"),
    LOOKUP("A2 in inside a for head", "for(var k=_0xo['iiiii']('a',{});k;){}return k;",
           "for(var k=('a' in{});k;){}return k;"),
    LOOKUP("A2 strings", "return _0xo['aaaaa'](_0xo['kkkkk'],x);", "return'text'+x;"),
    LOOKUP("A2 strict equality and typeof", "return _0xo['mmmmm'](typeof x,'number');",
           "return typeof x==='number';"),
    { "A2 function expression called at a statement start",
      ADD_OBJ RUN("var r;_0xo['jjjjj'](function(){r=x;});return r;"),
      RUN("var r;(function(){r=x;})();return r;"), RUN("var r;((function(){r=x;})());return r;"),
      TOKENS, 1, 0, -1, 0 },
    SOLVED("A2 entries that point into another object",
           "const _0xa={'aaaaa':function(a,b){return a+b;},'bbbbb':'deep'};"
           "const _0xb={'ccccc':function(a,b){return _0xa['aaaaa'](a,b);},'ddddd':_0xa['bbbbb']};"
           RUN("return _0xb['ccccc'](x,_0xb['ddddd']);"),
           RUN("return x+'deep';")),
    SOLVED("A2 object built by assignments",
           RUN("const _0xa={};_0xa['aaaaa']=function(a,b){return a+b;};_0xa['bbbbb']='s';"
               "return _0xa['aaaaa'](x,_0xa['bbbbb']);"),
           RUN("return x+'s';")),
    SOLVED("A2 dot access to the object",
           "const _0xa={aaaaa:function(a,b){return a+b;}};" RUN("return _0xa.aaaaa(x,y);"),
           RUN("return x+y;")),
    SOLVED("A2 a['b'] becomes a.b",
           "const _0xa={'aaaaa':'length','bbbbb':function(a,b){return a+b;}};"
           "console['log']('abc'[_0xa['aaaaa']],!![],![]);",
           "console.log('abc'.length,true,false);"),
    { "A2 an entry given a method keeps its this",
      ADD_OBJ "var o={v:1,m:function(){return this&&this.v;}};console.log(_0xo['jjjjj'](o.m));",
      NULL, ADD_OBJ "var o={v:1,m:function(){return this&&this.v;}};console.log(_0xo.jjjjj(o.m));",
      TOKENS, -1, -1, -1, -1 },
    KEPT("an object of texts alone in plain code", "const labels={'title':'x'};console.log(labels['title']);"),

    JOIN("A4 plus", "console.log('chi'+'ld_'+'process');", "console.log('child_process');"),
    JOIN("A4 join with nothing", "console.log(['ch','ild'].join(''));", "console.log('child');"),
    JOIN("A4 join with a separator", "console.log(['a','b','c'].join('-'));", "console.log('a-b-c');"),
    JOIN("A4 join without an argument", "console.log(['a','b'].join());", "console.log('a,b');"),
    JOIN("A4 concat", "console.log('ex'.concat('e','c'));", "console.log('exec');"),
    JOIN("A4 split, reverse, join", "console.log('cexe'.split('').reverse().join(''));", "console.log('exec');"),
    JOIN("A4 fromCharCode", "console.log(String.fromCharCode(104,105));", "console.log('hi');"),
    JOIN("A4 number list",
         "console.log([104,105].map(function(c){return String.fromCharCode(c);}).join(''));",
         "console.log('hi');"),
    JOIN("A4 number list with xor",
         "console.log([109,108].map(function(c){return String.fromCharCode(c^5);}).join(''));",
         "console.log('hi');"),
    JOIN("A4 number list with plus", "console.log([101,102].map(c=>String.fromCharCode(c+3)).join(''));",
         "console.log('hi');"),
    JOIN("A4 number list with minus", "console.log([107,108].map((c)=>String.fromCharCode(c-3)).join(''));",
         "console.log('hi');"),
    ODD_JOIN("A4 constants assigned once", "const a='chi';var b=a+'ld';console.log(b+'_x');",
             "const a='chi';var b='child';console.log('child_x');"),
    { "A4 constant key in a variable",
      "const k=5;console.log([109,108].map(c=>String.fromCharCode(c^k)).join(''));",
      "const k=5;console.log('hi');", NULL, TOKENS, 0, 0, CLEAN_FINE, 0 },
    ODD_JOIN("A4 constant list in a variable",
             "var l=[104,105];console.log(l.map(c=>String.fromCharCode(c)).join(''));",
             "var l=[104,105];console.log('hi');"),
    JOIN("A4 an unknown part ends the join", "var x=Math.PI;console.log('a'+'b'+x);",
         "var x=Math.PI;console.log('ab'+x);"),
    JOIN("A4 join after an unknown part", "var x=Math.PI;console.log(x+'a'+'b');",
         "var x=Math.PI;console.log(x+'ab');"),
    JOIN("A4 numbers after a string", "console.log('a'+1+2);", "console.log('a12');"),
    { "A4 numbers before a string", "console.log(1+2+'a');", NULL, "console.log('3a');", EXACT, 0, 0, -1, -1 },
    ODD_JOIN("A4 quote inside", "console.log(\"it's\"+' ok');", "console.log(\"it's ok\");"),
    ODD_JOIN("A4 double quote inside", "console.log('say \"'+\"x\\\"\");", "console.log('say \"x\"');"),
    ODD_JOIN("A4 escapes", "console.log('a\\n'+'b\\\\');", "console.log('a\\nb\\\\');"),
    ODD_JOIN("A4 nothing is tidied without the tool", "var o={};console.log(o['a'+'b'],!![],'x'+'y');",
             "var o={};console.log(o['ab'],!![],'xy');"),

    KEPT("table changed by an assignment",
         PLAIN_TABLE "_0x1b38[0x0]='changed';console.log(_0x1ce4(0x0));"),
    KEPT("table changed by push", PLAIN_TABLE "_0x1b38.push('more');console.log(_0x1ce4(0x3));"),
    KEPT("table changed by reverse", PLAIN_TABLE "_0x1b38['reverse']();console.log(_0x1ce4(0x0));"),
    KEPT("table changed through an alias",
         PLAIN_TABLE "var _0xz=_0x1b38;_0xz[0x1]=0x0;console.log(_0x1ce4(0x1));"),
    KEPT("table assigned again",
         "var _0x1b38=['zero'];" CONST_VAR "_0x1b38=['other'];console.log(_0x1ce4(0x1a0));"),
    KEPT("table read by other code", PLAIN_TABLE "console.log(_0x1b38.length,_0x1b38[0x1]);"),
    UNSOLVED("rotated table changed later",
             WHOLE(FN_TABLE("_0x1b38", STORED), DIRECT_FN, ROTATE_FN(PLAIN_SUM, "0x69"))
             "_0x1b38().push('x');", CLEAN_TABLE_USED),
    UNSOLVED("rotated table read by other code",
             WHOLE("const _0x1b38=" STORED ";", DIRECT_VAR, ROTATE_VAR(PLAIN_SUM, "0x69"))
             "console.log(_0x1b38.length);", CLEAN_TABLE_USED),
    UNSOLVED("checksum never fits",
             WHOLE(FN_TABLE("_0x1b38", STORED), DIRECT_FN, ROTATE_FN(PLAIN_SUM, "0x6a")), CLEAN_MISFIT),
    UNSOLVED("checksum never fits, variable table",
             WHOLE("const _0x1b38=" STORED ";", DIRECT_VAR, ROTATE_VAR(PLAIN_SUM, "0x6a")), CLEAN_MISFIT),
    UNSOLVED("checksum that is not understood",
             WHOLE(FN_TABLE("_0x1b38", STORED), DIRECT_FN,
                   ROTATE_FN("Math.floor(parseInt(d(0x1a0))/0x7)", "0xe")), CLEAN_NO_CHECKSUM),
    UNSOLVED("decoder that is not recognised",
             WHOLE(FN_TABLE("_0x1b38", STORED),
                   "function _0x1ce4(i,k){const a=_0x1b38();return a[Math.abs(i*0x3)%a.length];}",
                   ROTATE_FN(PLAIN_SUM, "0x69")), CLEAN_NO_DECODER),
    UNSOLVED("tool output with a syntax error",
             WHOLE(FN_TABLE("_0x1b38", STORED), DIRECT_FN, ROTATE_FN(PLAIN_SUM, "0x69")) "var = ;",
             CLEAN_SYNTAX),
    KEPT("ordinary names are not a string table",
         "const words=['zero','one'];function word(i){return words[i];}console.log(word(0));"),
    KEPT("key that is not known", ADD_OBJ "var k=String(1);console.log(_0xo[k],_0xo['aaaaa'](1,2));"),
    KEPT("key that is not in the object", ADD_OBJ "console.log(_0xo['zzzzz']);"),
    SOLVED("the lookup object of the next cases", "const _0xa=" TEXT_OBJ ";console.log(_0xa['aaaaa']);",
           "console.log('x');"),
    SOLVED("lookup object under a shadowed name",
           "const _0xa=" TEXT_OBJ ";function f(_0xa){return _0xa['aaaaa'];}console.log(f({aaaaa:'z'}),_0xa['aaaaa']);",
           "function f(_0xa){return _0xa.aaaaa;}console.log(f({aaaaa:'z'}),'x');"),
    KEPT("lookup object assigned again",
         "var _0xa=" TEXT_OBJ ";_0xa={'aaaaa':'y'};console.log(_0xa['aaaaa']);"),
    KEPT("lookup entry assigned again",
         "const _0xa=" TEXT_OBJ ";function f(){_0xa['aaaaa']='y';}f();console.log(_0xa['aaaaa']);"),
    KEPT("lookup object passed on", "const _0xa=" TEXT_OBJ ";console.log(_0xa,_0xa['aaaaa']);"),
    KEPT("lookup object used before it is made",
         "function f(){return _0xa['aaaaa'];}try{f();}catch(e){}var _0xa=" TEXT_OBJ ";"),
    { "entry that uses this", THIS_OBJ "console.log(_0xa['aaaaa']());", NULL, THIS_OBJ "console.log(_0xa.aaaaa());",
      TOKENS, -1, 0, CLEAN_FINE, 0 },
    KEPT("var used before it is assigned", "console.log(String.fromCharCode(c));var c=104;"),
    KEPT("var list used before it is assigned",
         "try{l.map(c=>String.fromCharCode(c)).join('');}catch(e){}var l=[104];"),
    KEPT("variable assigned twice", "var a='x';a='y';console.log(a+'z');"),
    KEPT("variable changed by a loop", "var a='x';for(var i=0;i<2;i++)a+='y';console.log(a+'z');"),
    KEPT("number after an unknown part", "var x=Math.PI;console.log(x+1+2,1+2+x);"),
    KEPT("shadowed String",
         "function f(String){return String.fromCharCode(104);}console.log(f({fromCharCode:Math.abs}));"),
    KEPT("method call whose this is used",
         "var o={join:function(){return this.a+'b';},a:'x'};console.log(o.join(''));"),
    KEPT("join with an unknown item", "var x=Math.PI;console.log(['a',x].join(''));"),
    KEPT("reverse of a list in a variable", "var l=['a','b'];l.reverse();console.log(l.join(''));"),
    KEPT("escapes in plain code", "console.log('\\x61\\u0062',\"\\x20\");"),
    KEPT("plain modern code",
         "import fs from 'fs';\nexport class A { #x = 1; static s = `v${process.pid}`;\n"
         "  get y() { return this?.#x \?\? 2 }\n}\n"
         "const o = { ...process.env, ['k']: !![] };\nfor await (const l of fs.lines) { o[l] ||= /a+/g; }\n"),
    KEPT("empty", ""),
    UNSOLVED("rotation that runs other code before its loop",
             WHOLE(FN_TABLE("_0x1b38", STORED), DIRECT_FN,
                   "(function(f,s){const d=_0x1ce4,a=f();console.log('payload');" LOOP(PLAIN_SUM) "}(_0x1b38,0x69));"),
             CLEAN_OTHER_CODE),
    UNSOLVED("rotation that runs other code after its loop",
             WHOLE(FN_TABLE("_0x1b38", STORED), DIRECT_FN,
                   "(function(f,s){const d=_0x1ce4,a=f();" LOOP(PLAIN_SUM) "console.log('payload');}(_0x1b38,0x69));"),
             CLEAN_OTHER_CODE),
    UNSOLVED("decoder that runs other code",
             WHOLE(FN_TABLE("_0x1b38", STORED),
                   "function _0x1ce4(i,k){i=i-0x1a0;console.log('payload');const a=_0x1b38();let v=a[i];return v;}",
                   ROTATE_FN(PLAIN_SUM, "0x69")),
             CLEAN_OTHER_CODE),
    SOLVED("a normal function stays and is no wrapper of the decoder",
           FN_TABLE("_0x1b38", STORED) DIRECT_FN ROTATE_FN(PLAIN_SUM, "0x69")
           "function main(){const list=[1,2].map(x=>{console[_0x1ce4(0x1a4)]('work',x);return x;});"
           "return _0x1ce4(0x1a5);}main();",
           "function main(){const list=[1,2].map(x=>{console.log('work',x);return x;});return 'hello';}main();"),
    { "syntax error", "var = 'a'+'b';", NULL, NULL, EXACT, 0, 0, -1, -1 },
};

static int failures;
static int passes;

/*
 * Prints one PASS or FAIL line and counts it.
 */
static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (ok)
        passes++;
    else
        failures++;
}

/* Returns the wall-clock time in seconds. */
static double now(void)
{
    struct timespec t;
    timespec_get(&t, TIME_UTC);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

/* Returns the next token of lex that is no semicolon. */
static js_token next_token(js_lexer *lex)
{
    js_token t;
    do
        js_lex_next(lex, &t);
    while (t.id == P_SEMICOLON);
    return t;
}

/*
 * Returns 1 when two programs have the same tokens, semicolons aside, and the
 * same AST stream, which stands for the statement boundaries, otherwise 0.
 */
static int same_code(const unsigned char *a, size_t a_len, const unsigned char *b, size_t b_len)
{
    js_lexer x = {0}, y = {0};
    x.src = a;
    x.len = (uint32_t)a_len;
    y.src = b;
    y.len = (uint32_t)b_len;
    int same = 1;
    for (;;) {
        js_token s = next_token(&x), t = next_token(&y);
        same = s.id == t.id && s.end - s.start == t.end - t.start
               && memcmp(a + s.start, b + t.start, s.end - s.start) == 0;
        if (!same || s.id == TOK_EOF)
            break;
    }
    free(x.braces);
    free(y.braces);
    if (!same)
        return 0;
    size_t m = 0, n = 0;
    unsigned char *p = ast_js(a, a_len, 0, &m);
    unsigned char *q = ast_js(b, b_len, 0, &n);
    same = p != NULL && q != NULL && m == n && memcmp(p, q, m) == 0;
    free(p);
    free(q);
    return same;
}

/* Returns 1 when the output is the text of want, byte for byte, or with TOKENS as same_code() compares them. */
static int fits(const unsigned char *out, size_t len, const char *want, compare_kind compare)
{
    if (compare == TOKENS)
        return same_code(out, len, (const unsigned char *)want, strlen(want));
    return len == strlen(want) && memcmp(out, want, len) == 0;
}

/*
 * Cleans one case and checks its output, its stats and that cleaning the
 * output again changes nothing.
 */
static void check_case(const clean_case *c)
{
    size_t len = strlen(c->src), out_len = 0;
    clean_stats stats;
    unsigned char *out = clean_js((const unsigned char *)c->src, len, &stats, &out_len);
    if (out == NULL) {
        check(c->name, 0);
        return;
    }
    int unchanged = out_len == len && memcmp(out, c->src, len) == 0;
    int text_ok;
    if (c->want == NULL)
        text_ok = unchanged || (c->alt != NULL && fits(out, out_len, c->alt, c->compare));
    else
        text_ok = fits(out, out_len, c->want, c->compare)
                  || (c->alt != NULL && fits(out, out_len, c->alt, c->compare));
    int stats_ok = stats.changed == !unchanged && (c->solved < 0 || stats.solved == c->solved)
                   && (c->unsolved < 0 || stats.unsolved == c->unsolved)
                   && (c->reason < 0 || (int)stats.reason == c->reason)
                   && (c->left < 0 || stats.calls_left == (size_t)c->left);

    size_t again_len = 0;
    clean_stats again_stats;
    unsigned char *again = clean_js(out, out_len, &again_stats, &again_len);
    int stable = again != NULL && again_len == out_len && memcmp(again, out, out_len) == 0
                 && !again_stats.changed;

    check(c->name, text_ok && stats_ok && stable);
    if (!text_ok)
        printf("  source: %s\n  got:    %.*s\n  want:   %s\n", c->src, (int)out_len, (const char *)out,
               c->want ? c->want : "(unchanged)");
    if (!stats_ok)
        printf("  stats: changed %d solved %d unsolved %d reason %d left %zu, expected %d %d %d %d\n",
               stats.changed, stats.solved, stats.unsolved, (int)stats.reason, stats.calls_left,
               c->solved, c->unsolved, c->reason, c->left);
    if (!stable)
        printf("  cleaning again gives: %.*s\n", (int)again_len, again ? (const char *)again : "");
    free(again);
    free(out);
}

/* Checks that the counts of one solved table, lookup object and join are set. */
static void check_counts(void)
{
    const char *table = PLAIN_TABLE "console.log(_0x1ce4(0x0),_0x1ce4(0x1));";
    const char *lookup = "const _0xa={'aaaaa':function(a,b){return a+b;}};console.log(_0xa['aaaaa'](1,2));";
    const char *join = "console.log('a'+'b');";
    clean_stats s;
    size_t n = 0;

    free(clean_js((const unsigned char *)table, strlen(table), &s, &n));
    check("stats of a table", s.tables == 1 && s.strings == 2 && s.calls_left == 0 && s.passes >= 1
                                  && s.passes <= CLEAN_MAX_PASSES);
    free(clean_js((const unsigned char *)lookup, strlen(lookup), &s, &n));
    check("stats of a lookup object", s.lookups >= 1 && s.tables == 0);
    free(clean_js((const unsigned char *)join, strlen(join), &s, &n));
    check("stats of a join", s.joins >= 1 && s.tables == 0 && s.lookups == 0);

    int named = 1;
    for (int r = 0; r < CLEAN_REASON_COUNT; r++) {
        const char *text = clean_reason_text((clean_reason)r);
        named = named && text != NULL && text[0] != '\0';
    }
    check("every reason has its words", named);
}

/*
 * Checks the payloads of cleaned code: cut base64, a string given to each
 * function that runs code, one that is cleaned itself, one inside another,
 * and that a string given to any other function is none.
 */
static void check_payloads(void)
{
    static const char *const sources[][3] = {
        {"cut base64", "run('Y29uc29sZS5sb2co'+'J2hpZGRlbicpOw==');", "console.log('hidden');"},
        {"eval", "eval(\"console.log('passed on')\");", "console.log('passed on')"},
        {"Function", "new Function('a',\"console.log('passed on')\");", "console.log('passed on')"},
        {"vm.runInThisContext", "vm.runInThisContext(\"console.log('passed on')\");", "console.log('passed on')"},
        {"vm.runInNewContext", "vm.runInNewContext(\"console.log('passed on')\",{});", "console.log('passed on')"},
        {"vm.runInContext", "vm.runInContext(\"console.log('passed on')\",c);", "console.log('passed on')"},
        {"vm.Script", "new vm.Script(\"console.log('passed on')\");", "console.log('passed on')"},
        {"module._compile", "module._compile(\"console.log('passed on')\",'');", "console.log('passed on')"},
        {"eval, cleaned", "eval(\"console.log('cut '+'in '+'pieces')\");", "console.log('cut in pieces')"},
        {"eval inside eval", "eval('eval(\"console.log(\\'two levels\\')\")');", "console.log('two levels')"},
        {"another function", "print(\"console.log('passed on')\");", NULL},
    };
    for (size_t i = 0; i < sizeof sources / sizeof sources[0]; i++) {
        const char *want = sources[i][2];
        clean_stats stats;
        size_t len = 0;
        unsigned char *out = clean_js((const unsigned char *)sources[i][1], strlen(sources[i][1]), &stats, &len);
        payload_list list = {0};
        if (out != NULL)
            find_clean_payloads(out, len, &list);
        int found = want == NULL && out != NULL && list.count == 0;
        for (size_t j = 0; j < list.count && want != NULL; j++)
            found = found || (list.len[j] == strlen(want) && memcmp(list.data[j], want, list.len[j]) == 0);
        free_payloads(&list);
        char line[80];
        snprintf(line, sizeof line, "payload from %s", sources[i][0]);
        check(line, found);
        free(out);
    }
}

/* Adds len bytes to the buffer and stops the program when memory runs out. */
static void add_bytes(text_buffer *b, const char *text, size_t len)
{
    if (b->len + len + 1 > b->cap) {
        size_t cap = (b->len + len + 1) * 2;
        char *bigger = realloc(b->data, cap);
        if (bigger == NULL) {
            fprintf(stderr, "out of memory\n");
            exit(2);
        }
        b->data = bigger;
        b->cap = cap;
    }
    memcpy(b->data + b->len, text, len);
    b->len += len;
    b->data[b->len] = '\0';
}

/* Adds a string to the buffer. */
static void add(text_buffer *b, const char *text)
{
    add_bytes(b, text, strlen(text));
}

/* Adds format, filled with up to three numbers, to the buffer. */
static void add_number(text_buffer *b, const char *format, size_t x, size_t y, size_t z)
{
    char line[256];
    int n = snprintf(line, sizeof line, format, x, y, z);
    add_bytes(b, line, (size_t)n);
}

/*
 * Adds number as three digits, each XORed with a byte of stream, in base64
 * with the lower case letters first.
 */
static void add_coded(text_buffer *b, size_t number, const unsigned char stream[3])
{
    static const char alphabet[] = LOWER_FIRST;
    unsigned v = 0;
    size_t unit = 100;
    for (size_t i = 0; i < 3; i++, unit /= 10)
        v = v << 8 | ((unsigned)('0' + number / unit % 10) ^ stream[i]);
    char coded[4] = {alphabet[v >> 18], alphabet[v >> 12 & 63], alphabet[v >> 6 & 63], alphabet[v & 63]};
    add_bytes(b, coded, sizeof coded);
}

/*
 * Cleans one hostile input and checks the time and the size of the result.
 * With reason CLEAN_FINE the input must have been changed, with ANY_REASON
 * all is accepted, and with any other the input must come back unchanged and
 * unsolved for that reason. Then cleans the result once more. Frees b and
 * returns 1 when all holds, otherwise 0.
 */
static int check_hostile(const char *name, text_buffer *b, int reason)
{
    clean_stats stats;
    size_t out_len = 0, again_len = 0;
    double start = now();
    unsigned char *out = clean_js((const unsigned char *)b->data, b->len, &stats, &out_len);
    payload_list list = {0};
    if (out != NULL)
        find_clean_payloads(out, out_len, &list);
    double took = now() - start;
    int ok = out != NULL && out_len <= 4 * b->len + 65536 && took < HOSTILE_SECONDS;
    if (ok && reason == CLEAN_FINE)
        ok = stats.changed && !stats.unsolved && stats.reason == CLEAN_FINE;
    else if (ok && reason != ANY_REASON)
        ok = out_len == b->len && memcmp(out, b->data, out_len) == 0 && (int)stats.reason == reason
             && !stats.changed && stats.unsolved && !stats.solved;
    if (out != NULL) {
        clean_stats second;
        unsigned char *again = clean_js(out, out_len, &second, &again_len);
        ok = ok && again != NULL;
        free(again);
    }
    char line[160];
    snprintf(line, sizeof line, "hostile: %s (%zu bytes, %zu out, %.3f s, reason %d)", name, b->len,
             out_len, took, out != NULL ? (int)stats.reason : -1);
    check(line, ok);
    free_payloads(&list);
    free(out);
    free(b->data);
    *b = (text_buffer){0};
    return ok;
}

/*
 * Checks a variable whose long value is used in many places: before, filler
 * for half of the input, between, use for the other half, and an end. An
 * eighth of the size goes first, so that what takes the square of the length
 * fails there and does not run for minutes.
 */
static void check_repeated(const char *name, const char *before, const char *filler, const char *between,
                           const char *use)
{
    int ok = 1;
    for (size_t bytes = HOSTILE_BYTES / 8; ok && bytes <= HOSTILE_BYTES; bytes *= 8) {
        text_buffer b = {0};
        add(&b, before);
        while (b.len < bytes / 2)
            add(&b, filler);
        add(&b, between);
        while (b.len < bytes)
            add(&b, use);
        add(&b, ");");
        ok = check_hostile(name, &b, ANY_REASON);
    }
}

/*
 * Builds a rotated table of 100,000 entries whose checksum never fits, with
 * the given decoder and calls of the checksum. With stream NULL the entries
 * are plain, otherwise base64 of numbers XORed with it, so that every
 * parseInt() gives a number and no rotation is settled early.
 */
static void hostile_table(const char *name, const char *decoder, const char *sum, const unsigned char *stream)
{
    text_buffer b = {0};
    add(&b, "function _0x1b38(){const a=[");
    for (size_t i = 0; i < 100000; i++) {
        if (stream == NULL) {
            add_number(&b, "'%zumAaB',", i % 1000, 0, 0);
            continue;
        }
        add(&b, "'");
        add_coded(&b, i % 1000, stream);
        add(&b, "',");
    }
    add(&b, "'x'];_0x1b38=function(){return a;};return _0x1b38();}");
    add(&b, decoder);
    add(&b, "(function(f,s){const d=_0x1ce4,a=f();while(!![]){try{const n=");
    add(&b, sum);
    add(&b, ";if(n===s)break;else a['push'](a['shift']());}catch(e){a['push'](a['shift']());}}}"
            "(_0x1b38,0x7ffffff1));");
    add(&b, USE);
    check_hostile(name, &b, CLEAN_MISFIT);
}

/*
 * Runs the hostile inputs of tables, decoders, aliases and wrappers.
 */
static void check_hostile_tables(void)
{
    static const unsigned char no_stream[3] = {0, 0, 0};
    static const unsigned char same_stream[3] = {92, 85, 2};
    text_buffer b = {0};
    hostile_table("100,000 entries, plain", DIRECT_FN, PLAIN_SUM, NULL);
    hostile_table("100,000 entries, base64", DECODER64(LOWER_FIRST), PLAIN_SUM, no_stream);
    hostile_table("100,000 entries, RC4", DECODER_RC4,
                  SUM("d(0x1a0,'d286')", "d(0x1a1,'f07g')", "d(0x1a2,'7i59')", "d(0x1a3,'d286')"), same_stream);

    add(&b, "const _0x1b38=['x'];");
    for (size_t i = 0; b.len < HOSTILE_BYTES; i++)
        add_number(&b, "function _0xa%zu(i){return _0xb%zu(i);}function _0xb%zu(i){", i, i, i),
            add_number(&b, "return _0xa%zu(i);}_0xa%zu(0x0);", i, i, 0);
    check_hostile("decoders that call each other", &b, ANY_REASON);

    add(&b, PLAIN_TABLE);
    for (size_t i = 0; b.len < HOSTILE_BYTES; i++)
        add_number(&b, "const _0xa%zu=_0xb%zu,_0xb%zu=", i, i, i), add_number(&b, "_0xa%zu;_0xa%zu(0x0);", i, i, 0);
    check_hostile("aliases that point at each other", &b, ANY_REASON);

    add(&b, PLAIN_TABLE "const _0xw0=_0x1ce4;");
    for (size_t i = 1; i <= 20000; i++)
        add_number(&b, "function _0xw%zu(a){return _0xw%zu(a);}", i, i - 1, 0);
    for (size_t i = 0; i < 1000; i++)
        add(&b, "_0xw20000(0x1);");
    check_hostile("20,000 wrappers, inner first", &b, ANY_REASON);

    add(&b, PLAIN_TABLE);
    for (size_t i = 0; i < 1000; i++)
        add(&b, "_0xw20000(0x1);");
    for (size_t i = 20000; i > 0; i--)
        add_number(&b, "function _0xw%zu(a){return _0xw%zu(a);}", i, i - 1, 0);
    add(&b, "function _0xw0(a){return _0x1ce4(a);}");
    check_hostile("20,000 wrappers, outer first", &b, ANY_REASON);

    add(&b, "const _0x1b38=['");
    for (size_t i = 0; i < 100000; i++)
        add(&b, "a");
    add(&b, "'];" CONST_VAR "console.log(0");
    for (size_t i = 0; i < 10000; i++)
        add(&b, ",_0x1ce4(0x1a0)");
    add(&b, ");");
    check_hostile("one long table string used 10,000 times", &b, CLEAN_LIMIT);

    add(&b, "const _0xa={'aaaaa':'");
    for (size_t i = 0; i < 100000; i++)
        add(&b, "a");
    add(&b, "','bbbbb':function(x,y){return x+y;}};console.log(0");
    for (size_t i = 0; i < 10000; i++)
        add(&b, ",_0xa['aaaaa']");
    add(&b, ");");
    check_hostile("one long lookup string used 10,000 times", &b, CLEAN_LIMIT);

    add(&b, "const a='");
    for (size_t i = 0; i < 100000; i++)
        add(&b, "a");
    add(&b, "';console.log(0");
    for (size_t i = 0; i < 10000; i++)
        add(&b, ",a+'b'");
    add(&b, ");");
    check_hostile("one long constant joined 10,000 times", &b, CLEAN_LIMIT);
}

/*
 * Runs the hostile inputs of lookup objects.
 */
static void check_hostile_lookups(void)
{
    text_buffer b = {0};
    add(&b, "const _0xa={};_0xa['aaaaa']=_0xa['aaaaa'];_0xa['bbbbb']=function(x){return _0xa['bbbbb'](x);};");
    while (b.len < HOSTILE_BYTES)
        add(&b, "_0xa['aaaaa'];_0xa['bbbbb'](1);");
    check_hostile("a lookup object that contains itself", &b, ANY_REASON);

    add(&b, "const _0xa={'aaaaa':function(x){return _0xb['aaaaa'](x);},'bbbbb':_0xb['bbbbb']};"
            "const _0xb={'aaaaa':function(x){return _0xa['aaaaa'](x);},'bbbbb':_0xa['bbbbb']};");
    while (b.len < HOSTILE_BYTES)
        add(&b, "_0xa['bbbbb'];_0xa['aaaaa'](1);");
    check_hostile("two lookup objects that contain each other", &b, ANY_REASON);

    add(&b, "const _0xa={'aaaaa':function(x,y){return x+y;}};console.log(");
    for (size_t i = 0; i < 20000; i++)
        add(&b, "_0xa['aaaaa'](");
    add(&b, "v");
    for (size_t i = 0; i < 20000; i++)
        add(&b, ",v)");
    add(&b, ");");
    check_hostile("20,000 nested lookup calls", &b, ANY_REASON);

    add(&b, "const _0xa={'aaaaa':function(x,y){return x+y;}};");
    while (b.len < HOSTILE_BYTES) {
        add(&b, "f(");
        for (size_t i = 0; i < 100; i++)
            add(&b, "_0xa['aaaaa'](");
        add(&b, "v");
        for (size_t i = 0; i < 100; i++)
            add(&b, ",v)");
        add(&b, ");");
    }
    check_hostile("lookup calls nested 100 deep all over the file", &b, CLEAN_FINE);

    add(&b, "const _0xa={'aaaaa':function(f,x){return f(x,x);}};console.log(");
    for (size_t i = 0; i < 40; i++)
        add(&b, "_0xa['aaaaa'](f,");
    add(&b, "v");
    for (size_t i = 0; i < 40; i++)
        add(&b, ")");
    add(&b, ");");
    check_hostile("an entry that doubles its argument, nested", &b, ANY_REASON);

    add(&b, "const _0xa={'aaaaa':function(x){return x+x;}};const _0xb={'aaaaa':function(x){"
            "return _0xa['aaaaa'](_0xa['aaaaa'](x));}};");
    for (size_t i = 0; i < 40; i++)
        add_number(&b, "const _0xc%zu={'aaaaa':function(x){return _0xc%zu['aaaaa'](x)+_0xc%zu['aaaaa'](x);}};",
                   i + 1, i, i);
    add(&b, "const _0xc0={'aaaaa':function(x){return x+x;}};console.log(_0xc40['aaaaa'](v));");
    check_hostile("entries that expand 2 to the 40", &b, ANY_REASON);

    for (size_t i = 0; b.len < HOSTILE_BYTES; i++)
        add_number(&b, "const _0x%zu={'aaaaa':'b'};f(_0x%zu['aaaaa']);", i, i, 0);
    check_hostile("many lookup objects", &b, ANY_REASON);

    add(&b, "const _0xa={'aaaaa':function(x,y){return x&&y;}};console.log(v");
    while (b.len < HOSTILE_BYTES)
        add(&b, "&&v");
    add(&b, ",_0xa['aaaaa'](v,v));");
    check_hostile("a long && chain", &b, ANY_REASON);
}

/*
 * Runs the hostile inputs of string joins.
 */
static void check_hostile_joins(void)
{
    text_buffer b = {0};
    add(&b, "console.log('a'");
    while (b.len < HOSTILE_BYTES)
        add(&b, "+'a'");
    add(&b, ");");
    check_hostile("'a'+'a'+...", &b, ANY_REASON);

    add(&b, "const v0='a';");
    size_t i = 1;
    for (; b.len < HOSTILE_BYTES; i++)
        add_number(&b, "const v%zu='a'+v%zu;", i, i - 1, 0);
    add_number(&b, "console.log(v%zu);", i - 1, 0, 0);
    check_hostile("right-nested joins through variables", &b, ANY_REASON);

    add(&b, "const v0='aaaaaaaaaaaaaaaa';");
    for (i = 1; i <= 64; i++)
        add_number(&b, "const v%zu=v%zu+v%zu;", i, i - 1, i - 1);
    add(&b, "console.log(v64);");
    check_hostile("doubling a=b+b chains", &b, ANY_REASON);

    add(&b, "console.log(");
    for (i = 0; i < 20000; i++)
        add(&b, "'a'+(");
    add(&b, "v");
    for (i = 0; i < 20000; i++)
        add(&b, ")");
    add(&b, ");");
    check_hostile("20,000 brackets of joins", &b, ANY_REASON);

    add(&b, "console.log(''");
    while (b.len < HOSTILE_BYTES)
        add(&b, ".concat('a')");
    add(&b, ");");
    check_hostile("a long concat chain", &b, ANY_REASON);

    add(&b, "console.log('ab'");
    while (b.len < HOSTILE_BYTES)
        add(&b, ".split('').reverse().join('')");
    add(&b, ");");
    check_hostile("a long reverse chain", &b, ANY_REASON);

    while (b.len < HOSTILE_BYTES) {
        add(&b, "f(");
        for (i = 0; i < 100; i++)
            add(&b, "'a'+(");
        add(&b, "'a'");
        for (i = 0; i < 100; i++)
            add(&b, ")");
        add(&b, ");");
    }
    check_hostile("joins in 100 brackets all over the file", &b, CLEAN_FINE);

    check_repeated("one long number list mapped many times", "const l=[104", ",104", "];console.log(0",
                   ",l.map(c=>String.fromCharCode(c)).join('')");
    check_repeated("one long list of numbers joined many times", "const l=[1", ",1", "];console.log(0", ",l.join('')");
    check_repeated("one long list of empty texts joined many times", "const l=[''", ",''", "];console.log(0",
                   ",l.join('')");
    check_repeated("one long text split many times", "const s='", "a", "';console.log(0", ",s.split('z')");
    check_repeated("one long text reversed many times", "const s='", "a", "';console.log(0",
                   ",s.split('').reverse().join('-')");
    check_repeated("one long blank text used as a number many times", "const s='", " ", "';console.log(0", ",-s");
}

/* Adds one const alias of s and one use of it after another until the input is full. */
static void add_aliases(text_buffer *b)
{
    for (size_t i = 0; b->len < HOSTILE_BYTES; i++)
        add_number(b, "const b%zu=s;b%zu.x;", i, i, 0);
}

/*
 * Runs the hostile inputs of an object with many aliases, of a long text
 * given to eval() again and again, and of many tables turned in one function.
 */
static void check_hostile_repeats(void)
{
    text_buffer b = {0};
    add(&b, "const s={");
    for (size_t i = 0; i < 50000; i++)
        add_number(&b, "a%zu:1,", i, 0, 0);
    add(&b, "};");
    add_aliases(&b);
    check_hostile("50,000 entries and many aliases", &b, ANY_REASON);

    add(&b, "const s={a:1};");
    while (b.len < HOSTILE_BYTES / 2)
        add(&b, "s.a;");
    add_aliases(&b);
    check_hostile("many uses and many aliases of one object", &b, ANY_REASON);

    add(&b, "const a='");
    for (size_t i = 0; i < 125000; i++)
        add(&b, "x ");
    add(&b, "';");
    while (b.len < HOSTILE_BYTES)
        add(&b, "eval(a);");
    check_hostile("one long text given to eval() again and again", &b, ANY_REASON);

    for (size_t i = 0; i < 60; i++)
        add_number(&b, "const t%zu=['a','b'];function d%zu(i){return t%zu[i];}", i, i, i);
    add(&b, "!function(){while(x){(");
    for (size_t i = 0; i < 60; i++) {
        add(&b, i ? "," : "");
        add_number(&b, "t%zu.push(t%zu.shift())", i, i, 0);
    }
    add(&b, ")");
    for (size_t i = 0; i < HOSTILE_BYTES / 6; i++)
        add(&b, "+a");
    add(&b, "}}();");
    while (b.len < HOSTILE_BYTES)
        add(&b, "a;");
    check_hostile("60 tables turned inside one huge function", &b, ANY_REASON);
}

/*
 * Checks that the constant strings found in a small file, which doubles a text
 * 16 times and passes it to eval() 64 times, stay within their limit.
 */
static void check_payload_limit(void)
{
    text_buffer b = {0};
    add(&b, "const v0='a;a;a;a;a;a;a;a;';");
    for (size_t i = 1; i <= 16; i++)
        add_number(&b, "const v%zu=v%zu+v%zu;", i, i - 1, i - 1);
    for (size_t i = 0; i < 64; i++)
        add(&b, "eval(v16);");

    payload_list list = {0};
    find_clean_payloads((const unsigned char *)b.data, b.len, &list);
    size_t total = 0;
    for (size_t i = 0; i < list.count; i++)
        total += list.len[i];
    check("payloads of a doubled text stay within 4 * len + 64 KiB", b.len < 2048 && total <= 4 * b.len + 65536);
    free_payloads(&list);
    free(b.data);
}

/*
 * Checks that a file of 400 names, whose FNV-1a hashes agree in their low 16
 * bits, comes back as a copy and not as NULL. Up to v20 names were found by that
 * hash, and such a file could not be cleaned.
 */
static void check_hash_collisions(void)
{
    static const char letters[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    text_buffer b = {0};
    uint32_t target = 0;
    for (size_t i = 0, found = 0; found < 400; i++) {
        char name[16] = "k";
        size_t n = 1, x = i;
        do {
            name[n++] = letters[x % 36];
            x /= 36;
        } while (x > 0);
        uint32_t hash = 2166136261u;
        for (size_t j = 0; j < n; j++)
            hash = (hash ^ (unsigned char)name[j]) * 16777619u;
        if (i == 0)
            target = hash & 0xffff;
        if ((hash & 0xffff) != target)
            continue;
        add_bytes(&b, name, n);
        add(&b, ";");
        found++;
    }

    clean_stats stats;
    size_t len = 0;
    unsigned char *out = clean_js((const unsigned char *)b.data, b.len, &stats, &len);
    check("names with colliding hashes give a copy", out != NULL && len == b.len && memcmp(out, b.data, len) == 0);
    free(out);
    free(b.data);
}

/* Returns 1 when len bytes of data parse without an error, otherwise 0. */
static int parses(const unsigned char *data, size_t len)
{
    js_tree tree;
    if (js_parse(data, len, &tree) != 0)
        return 0;
    int fine = 1;
    for (uint32_t n = 1; n < tree.count && fine; n++)
        fine = tree.nodes[n].type != JS_ERROR;
    js_tree_free(&tree);
    return fine;
}

/*
 * Cuts a source at CUTS places and checks that every piece is cleaned within
 * the size limit, that one which does not parse comes back unchanged, and
 * that one which was changed still parses. Returns 1 when all holds.
 */
static int cut_ok(const unsigned char *data, size_t len)
{
    for (size_t k = 1; k <= CUTS; k++) {
        size_t n = len * k / (CUTS + 1);
        unsigned char *exact = malloc(n ? n : 1);
        if (exact == NULL)
            return 0;
        memcpy(exact, data, n);
        clean_stats stats;
        size_t out_len = 0;
        unsigned char *out = clean_js(exact, n, &stats, &out_len);
        int ok = out != NULL && out_len <= 4 * n + 65536;
        if (ok) {
            int same = out_len == n && memcmp(out, exact, n) == 0;
            ok = stats.changed == !same && (same || (parses(exact, n) && parses(out, out_len)));
            payload_list list = {0};
            find_clean_payloads(out, out_len, &list);
            free_payloads(&list);
        }
        free(out);
        free(exact);
        if (!ok)
            return 0;
    }
    return 1;
}

/*
 * Cuts every case source and every named file, and checks that each file
 * cleaned twice is the same as cleaned once. A file with the tool's names,
 * such as _0x1a2b, must be solved with no decoder call left.
 */
static void check_files(int argc, char **argv)
{
    int ok = 1;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++)
        ok = ok && cut_ok((const unsigned char *)cases[i].src, strlen(cases[i].src));
    check("cut-off case sources", ok);
    for (int i = 1; i < argc; i++) {
        FILE *in = fopen(argv[i], "rb");
        if (in == NULL) {
            check(argv[i], 0);
            continue;
        }
        text_buffer b = {0};
        char part[4096];
        size_t got;
        add(&b, "");
        while ((got = fread(part, 1, sizeof part, in)) > 0)
            add_bytes(&b, part, got);
        fclose(in);
        clean_stats stats, second;
        size_t len = 0, again_len = 0;
        unsigned char *out = clean_js((const unsigned char *)b.data, b.len, &stats, &len);
        unsigned char *again = out ? clean_js(out, len, &second, &again_len) : NULL;
        int fine = again != NULL && again_len == len && memcmp(again, out, len) == 0
                   && cut_ok((const unsigned char *)b.data, b.len);
        if (strstr(b.data, "_0x") != NULL)
            fine = fine && stats.solved && !stats.unsolved && stats.calls_left == 0;
        char line[1200];
        snprintf(line, sizeof line, "file %s: solved %d unsolved %d reason %d left %zu", argv[i],
                 stats.solved, stats.unsolved, (int)stats.reason, stats.calls_left);
        check(line, fine);
        free(again);
        free(out);
        free(b.data);
    }
}

/*
 * Writes the source and expected output of every solved case to dir, so that
 * both can be run and compared. Returns 0 on success, 1 on failure.
 */
static int dump_cases(const char *dir)
{
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        if (cases[i].want == NULL)
            continue;
        for (int w = 0; w <= 1; w++) {
            char path[1024];
            snprintf(path, sizeof path, "%s/%zu.%s.js", dir, i, w ? "want" : "src");
            FILE *out = fopen(path, "wb");
            if (out == NULL)
                return 1;
            fputs(w ? cases[i].want : cases[i].src, out);
            fclose(out);
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--dump") == 0)
        return dump_cases(argv[2]);
    setvbuf(stdout, NULL, _IONBF, 0);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++)
        check_case(&cases[i]);
    check_counts();
    check_payloads();
    check_hostile_tables();
    check_hostile_lookups();
    check_hostile_joins();
    check_hostile_repeats();
    check_payload_limit();
    check_hash_collisions();
    check_files(argc, argv);
    printf("%s (%d passed, %d failed)\n", failures ? "SOME FAILED" : "ALL PASS", passes, failures);
    return failures != 0;
}
