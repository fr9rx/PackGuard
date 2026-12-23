"use strict";

const WORDS = ["hello", "world", "log", "abc"];
const MORE_WORDS = [...WORDS, "started", "alice", "bob", "carol"];
const WRITER_OBJ = "const _0xo={'addxx':function(a,b){return a+b;},'subxx':function(a,b){return a-b;},'callx':function(f,x){return f(x);},"
  + "'callz':function(f){return f();},'inxxx':function(a,b){return a in b;},'insta':function(a,b){return a instanceof b;},"
  + "'divxx':function(a,b){return a/b;},'ltxxx':function(a,b){return a<b;},'gtxxx':function(a,b){return a>b;},'powxx':function(a,b){return a**b;},"
  + "'orxxx':function(a,b){return a||b;},'andxx':function(a,b){return a&&b;},'nullx':function(a,b){return a??b;},'textx':'hello'};\n";
const OBJ = "const _0xo={'addxx':function(a,b){return a+b;},'subxx':function(a,b){return a-b;},'callx':function(f,x){return f(x);},"
  + "'callz':function(f){return f();},'inxxx':function(a,b){return a in b;},"
  + "'ltxxx':function(a,b){return a<b;},'gtxxx':function(a,b){return a>b;},'powxx':function(a,b){return a**b;},"
  + "'orxxx':function(a,b){return a||b;},'nullx':function(a,b){return a??b;},'textx':'hello'};\n";
const SHORT_OBJ = "'addxx':function(a,b){return a+b;},'callx':function(f,x){return f(x);},'textx':'hello'";
const WRITER_VAR = "var _0xt=['alpha','beta','gamma','delta'];function _0xd(i){i=i-0x10;var r=_0xt[i];return r;}\n";
const WRITER_FN = "function _0xt(){var a=['12x','beta','gamma','7y','delta'];_0xt=function(){return a;};return _0xt();}"
  + "function _0xd(i,k){i=i-0x10;var t=_0xt();var r=t[i];return r;}\n";
const WRITER_ROT = "(function(f,s){var d=_0xd,a=f();while(!![]){try{var n=parseInt(d(0x10))/0x1+parseInt(d(0x12))/0x1;"
  + "if(n===s)break;else a['push'](a['shift']());}catch(e){a['push'](a['shift']());}}}(_0xt,0x13))";
const VAR = "var _0x1a2b=['alpha','beta','gamma','delta'];function _0x3c4d(i){i=i-0x10;var r=_0x1a2b[i];return r;}\n";
const FN = "function _0x1a2b(){var a=['12x','beta','gamma','7y','delta'];_0x1a2b=function(){return a;};return _0x1a2b();}";
const DEC = "function _0x3c4d(i,k){i=i-0x10;var t=_0x1a2b();var r=t[i];return r;}\n";
const LOOP = "while(!![]){try{var n=parseInt(d(0x10))/0x1+parseInt(d(0x12))/0x1;if(n===s)break;else a['push'](a['shift']());}"
  + "catch(e){a['push'](a['shift']());}}";

/* Returns the rotation of FN and DEC, with extra code after and before its loop. */
const rot = (extra = "", before = "") => "(function(f,s){var d=_0x3c4d,a=f();" + before + LOOP + extra + "}(_0x1a2b,0x13))";
const ROT = rot();
const USE = "log(_0x3c4d(0x11),[0x10,0x11,0x12,0x13,0x14].map(x=>_0x3c4d(x)));";

/* Returns a table as a function, its decoder and its rotation, the way javascript-obfuscator 5.x writes them. */
function tool(words, options = {}) {
  const offset = 0x17a;
  const numbers = ["12abc", "7XyZ", "30Qw"];
  const stored = numbers.concat(words);
  for (let i = 0; i < 3; i++) stored.unshift(stored.pop());
  const sum = -parseInt(numbers[0]) / 1 + parseInt(numbers[1]) / 2 * (parseInt(numbers[2]) / 3);
  const list = stored.map((text) => "'" + text + "'").join(",");
  const T = `function _0x1a01(){const a=[${list}];_0x1a01=function(){return a;};return _0x1a01();}`;
  const D = options.decoder || "function _0x2b02(i,k){i=i-0x17a;const a=_0x1a01();let v=a[i];return v;}";
  const R = `(function(f,sum){const d=_0x2b02,a=f();while(!![]){try{const n=-parseInt(d(${offset}))/0x1`
    + `+parseInt(d(${offset + 1}))/0x2*(parseInt(d(${offset + 2}))/0x3);if(n===sum)break;else a['push'](a['shift']());}`
    + `catch(e){a['push'](a['shift']());}}${options.tail || ""}}(_0x1a01,${sum}));`;
  const call = (i) => `_0x2b02(0x${(offset + 3 + i).toString(16)})`;
  return { T, D, R, call, all: T + "\n" + D + "\n" + R + "\n" };
}

const t = tool(WORDS);
const m = tool(MORE_WORDS);
const L = `console[${m.call(2)}]`;
const USER_LIST = `const _0x9c01=[${m.call(5)},${m.call(6)},${m.call(7)}]`;

module.exports = [
  ["default-param-let", "const x='o'; function f(a=x+'1'){ const x='i'; return a+x; } log(f());"],
  ["default-param-var", "let x='a'; function f(a=(x='c')){ var x='i'; return a; } f(); log(x+'b');"],
  ["default-param-closure", "const x='o'; function f(a=()=>x+'1'){ let x='i'; return a()+x; } log(f());"],
  ["switch-head", "const x='o'; switch(x+'1'){ case 'o1': const x='i'; log('hit '+x); break; default: log('miss'); }"],
  ["switch-head-call", "const x='o'; switch(log(x+'1')){ default: let x='i'; }"],
  ["for-of-head", "const x='o'; try { for (const x of [x+'1']) log(x); } catch(e) { log(e.name); }"],
  ["static-block-hoisted", "g(); var x='a'; function g(){ class A { static { log(x+'b'); } } }"],
  ["block-function", "{ h(); function h(){ g(); } } var x='a'; function g(){ log(x+'b'); }"],
  ["if-function", "if (1) { h(); function h(){ g(); } } var x='a'; function g(){ log(x+'b'); }"],
  ["switch-function", "switch(1){ case 1: h(); function h(){ g(); } } var x='a'; function g(){ log(x+'b'); }"],
  ["static-function", "class Q { static { h(); function h(){ g(); } } } var x='a'; function g(){ log(x+'b'); }"],
  ["eval-calls-early", "eval('g()'); var x='a'; function g(){ log(x+'b'); }"],
  ["plain-early", "g(); var x='a'; function g(){ log(x+'b'); }"],
  ["reverse-loop", "const a=['a','b']; for(let i=0;i<2;i++) log(a.reverse().join(''));"],
  ["reverse-twice", "const a=['a','b']; const f=()=>a.reverse().join(''); log(f()); log(f());"],
  ["reverse-chars", "const a='ab'.split(''); const f=()=>a.reverse().join(''); log(f()); log(f());"],
  ["reverse-iife", "(function(a){ for (const i of [1,2]) log(a.reverse().join('')); })(['a','b']);"],
  ["map-args", "const a=['a','b']; a.map(function(c){ arguments[2][0]='z'; }); log(a.join(''));"],
  ["map-rest", "const a=['a','b']; a.map((...r)=>{ r[2][0]='z'; }); log(a.join(''));"],
  ["eval-push", "const a=['a','b']; eval(\"a.push('c')\"); log(a.join(''));"],
  ["eval-index", "const a=['a','b']; eval(\"a[0]='c'\"); log(a.join(''));"],
  ["spread-list", "const c=[104,105]; log(String.fromCharCode(...c));"],
  ["apply-list", "const c=[104,105]; log(String.fromCharCode.apply(null,c));"],
  ["apply-list-literal", "log(String.fromCharCode.apply(null,[104,105]));"],
  ["map-list", "const c=[104,105]; log(c.map(x=>String.fromCharCode(x)).join(''));"],
  ["map-side", "let n=0; const s=[104,105].map(function(c){var y=n++; return String.fromCharCode(c);}).join(''); log(s,n);"],
  ["map-index-written", "log([104,105].map(function(c,i){var z=(i=7); return String.fromCharCode(c+i);}).join(''));"],
  ["map-redeclared", "log([104,105].map(function(c){var c=106; return String.fromCharCode(c);}).join(''));"],
  ["map-redeclared-index", "log([104,105].map(function(c,i){var i=3; return String.fromCharCode(c+i);}).join(''));"],
  ["map-duplicate-param", "log([104,105].map(function(c,c){return String.fromCharCode(c+100);}).join(''));"],
  ["eval-later", "var q='1'; eval(\"log(\"+q+\")\"); eval(\"q='2'\"); log(q+'b');"],
  ["eval-destructure", "var x='a'; eval(\"[x]=['c']\"); log(x+'b');"],
  ["eval-destructure-object", "var x='a'; eval(\"({x}={x:'c'})\"); log(x+'b');"],
  ["eval-for-of", "var x='a'; eval(\"for(x of ['c']);\"); log(x+'b');"],
  ["eval-for-in", "var x='a'; eval(\"for(x in {c:1});\"); log(x+'b');"],
  ["eval-paren", "var x='a'; eval(\"(x)='c'\"); log(x+'b');"],
  ["eval-plain", "var x='a'; eval(\"x='c'\"); log(x+'b');"],
  ["eval-arguments", "(function(a){ eval(\"arguments[0]='c'\"); log(a+'b'); })('a');"],
  ["eval-nested", "var x='a'; eval(\"eval(\\\"x='c'\\\")\"); log(x+'b');"],
  ["eval-escape", "var x='a'; eval(\"\\\\u0078='c'\"); log(x+'b');"],
  ["eval-comment", "var x='a'; eval(\"x/**/='c'\"); log(x+'b');"],
  ["eval-var", "var x='a'; eval(\"var y,x='c'\"); log(x+'b');"],
  ["eval-function", "var x='a'; eval(\"function x(){}\"); log(typeof x+'b', (x+'b').length);"],
  ["eval-async-function", "var x='a'; eval(\"async function x(){}\"); log((x+'b').length);"],
  ["eval-generator", "var x='a'; eval(\"function* x(){}\"); log((x+'b').length);"],
  ["eval-pre-increment", "var x=1; eval(\"++x\"); log(x+'b');"],
  ["eval-pre-increment-paren", "var x=1; eval(\"++(x)\"); log(x+'b');"],
  ["eval-template", "var x='a'; eval(`x='c'`); log(x+'b');"],
  ["eval-in-template", "var x='a'; eval(\"`${x='c'}`\"); log(x+'b');"],
  ["eval-regex", "var x='a'; eval(\"/'/;x='c';/'/\"); log(x+'b');"],
  ["name-escape", "var x='a'; \\u0078='c'; log(x+'b');"],
  ["name-escape-block", "let x='a'; { let \\u{78}='i'; log(x+'b'); }"],
  ["name-escape-param", "let x='a'; function f(\\u0078){ return x+'b'; } log(f('q'));"],
  ["arguments-var", "(function(a){ var arguments; arguments[0]='c'; log(a+'b'); })('a');"],
  ["arguments-escape", "(function(a){ \\u0061rguments[0]='c'; log(a+'b'); })('a');"],
  ["negative-zero", "log('a'+-0, 'a'+(0*-1), [-0].join(''), `${-0}`+'b', 1/(-0)+'x');"],
  ["octal-escapes", "log('\\101\\400\\8'+'b');"],
  ["number-forms", "log(010+'a', 08+'a', 0x10+'a', 1e3+'a', .5+'a', 1_000+'a', 0b11+'a', 5.+'a');"],
  ["big-numbers", "log(1e21+'a', 123456789012345680000+'a', 999999999999999+'a', 1e15+'a', 2**53+'a');"],
  ["bigint", "log(1n+'a', 'a'+1n, -1n+'a', 'a'+0x10n+'b');"],
  ["text-to-number", "log(+'0x10'+'a', +'-0x10'+'a', +''+'a', +' 12 '+'a', +'1_0'+'a', +'010'+'a', +'0b11'+'a', +'1e1000'+'a', +'Infinity'+'a');"],
  ["surrogates", "log('\\ud83d'+'\\ude00', '\\ud83d'+'x', '😀'.split('').reverse().join(''), 'a😀'.split('').join('-'));"],
  ["split-join", "log('a,b,,c'.split(',').join('|'), ''.split(',').join('x'), ''.split('').join('x'), ',a,'.split(',').join('x'), 'aaa'.split('aa').join('-'));"],
  ["split-join-long", "log('abab'.split('ab').join('x'), 'ab'.split('abc').join('x'), 'ab'.split('b').reverse().join('-'));"],
  ["concat", "log('a'.concat('b',1,-0), 'a'.concat(1.5), ''.concat(), 'a'.concat([1,2]), ['a'].concat(['b'],['c']).join(''));"],
  ["nul-characters", "log('\\0'+'1', '\\0'+'a', 'a\\0'+'9');"],
  ["char-codes", "log(String.fromCharCode(65.9), String.fromCharCode(-1), String.fromCharCode(65536+65), String.fromCharCode(4294967296+66), String.fromCharCode(NaN), String.fromCharCode(0xd83d,0xde00));"],
  ["template-lines", "log(`a\r\nb`+'c', `\\\nx`+'c', `${'a'}${1}${1.5}`+'b');"],
  ["join-forms", "log([1,2,3].join(), [1,[2,3]].join('-'), [null,'a'].join(''), [,'a'].join('b'), [1,2].join(0), ['a','b'].join(undefined));"],

  ["tool-sanity", t.all + `console.log(${t.call(0)}, ${t.call(1)}, ${t.call(3)});`],
  ["wrapper-side-effect", t.all
    + `function start(){const s=console[${t.call(2)}]('side effect');return ${t.call(0)};}\nconsole[${t.call(2)}](start());console[${t.call(2)}](start());`],
  ["payload-in-rotation", tool(WORDS, { tail: "console.log('payload ran');" }).all + `console.log(${t.call(0)});`],
  ["extra-turn-after-fit", tool(WORDS, { tail: "a['push'](a['shift']());" }).all + `console.log(${t.call(0)}, ${t.call(1)});`],
  ["reverse-after-fit", tool(WORDS, { tail: "a['reverse']();" }).all + `console.log(${t.call(0)}, ${t.call(1)});`],
  ["read-before-rotation", t.T + "\n" + t.D + "\n" + `console.log('before', ${t.call(0)});\n` + t.R + `\nconsole.log('after', ${t.call(0)});`],
  ["program-in-rotation", t.T + "\n" + t.D + "\n" + t.R.replace(/\}\(_0x1a01/, `console.log(${t.call(0)});}(_0x1a01`) + "\nconsole.log('end');"],
  ["payload-in-decoder", tool(WORDS, { decoder: "function _0x2b02(i,k){i=i-0x17a;const a=_0x1a01();let v=a[i];if(i===3)console.log('decoder payload');return v;}" }).all
    + `console.log(${t.call(0)}, ${t.call(1)});`],
  ["decoder-changes-text", tool(WORDS, { decoder: "function _0x2b02(i,k){i=i-0x17a;const a=_0x1a01();let v=a[i];return v.toUpperCase();}" }).all
    + `console.log(${t.call(0)}, ${t.call(1)});`],
  ["user-array-side-effect", "var _0x1a2b=['alice','bob'];var _0x3c4d=[];function _0x5e6f(_0x77aa){_0x3c4d.push(_0x77aa);return _0x1a2b[_0x77aa];}\nconsole.log(_0x5e6f(0),_0x5e6f(1),_0x3c4d.length);"],
  ["decoder-mutates-table", "var _0x1a2b=['alice','bob'];function _0x5e6f(_0x77aa){_0x1a2b.reverse();return _0x1a2b[_0x77aa];}\nconsole.log(_0x5e6f(0),_0x5e6f(0));"],
  ["text-direct-index", "var _0x1a2b=['alice','bob'];function _0x5e6f(_0x77aa){return _0x1a2b[_0x77aa];}\nconsole.log(_0x5e6f('0x1'),_0x5e6f(' 1'),_0x5e6f('1'),_0x5e6f(1));"],
  ["count-ordinary-transform", "var list=['a','b','c'];(function(a,n){while(--n)a.push(a.shift());})(list,3);function get(i){return list[i].toUpperCase();}\nconsole.log(get(0),get(1));"],
  ["count-ordinary-print", "var list=['a','b','c'];(function(a,n){while(--n)a.push(a.shift());})(list,3);function show(i){console.log('item',list[i]);}\nshow(0);show(1);"],
  ["count-two-turns", "var list=['a','b','c','d','e'];(function(a,n){while(--n){a.push(a.shift());a.push(a.shift());}})(list,3);function get(i){return list[i];}\nconsole.log(get(0),get(1));"],
  ["count-called-later", "var names=['a','b','c'];function next(){(function(a,n){while(--n)a.push(a.shift());})(names,2);}function get(i){return names[i];}\nconsole.log(get(0));next();console.log(get(0));next();console.log(get(0));"],
  ["count-whole-program", "(function(n){var q=['a','b','c'];function get(i){return q[i];}console.log(get(0));while(--n)q.push(q.shift());console.log(get(0));})(3);\nconsole.log('end');"],
  ["count-conditional", "var names=['a','b','c'];if(Math.PI>4){(function(a,n){while(--n)a.push(a.shift());})(names,2);}function get(i){return names[i];}\nconsole.log(get(0));"],
  ["this-changes-entry", "var timer={state:'idle',equal:function(a,b){return a===b;},begin:function(){this.state='going';}};\nconsole.log(timer.state);timer.begin();console.log(timer.state,timer.equal(timer.state,'going'));"],
  ["this-changes-number", "var timer={count:0,equal:function(a,b){return a===b;},begin:function(){this.count=this.count+1;}};\ntimer.begin();console.log('n'+timer.count,timer.equal(timer.count,1));"],
  ["unused-entry-call", "function go(){console.log('gone');return 1;}\nvar tools={start:go(),equal:function(a,b){return a===b;}};console.log(tools.equal(1,1));"],
  ["fill-reads-later-key", "var o={};o['fghij']=o['klmno'];o['klmno']='x';o['abcde']=function(a,b){return a+b;};console.log(o['fghij'],o['abcde'](1,2));"],
  ["fill-calls-reader", "var o={};o['abcde']=function(a,b){return a+b;};o['fghij']=show();o['words']='x';function show(){console.log(o['words']);return 1;}\nconsole.log(o['abcde'](1,2),o['words']);"],
  ["indirect-eval-entry", "var x='global';var o={'abcde':function(f,a){return f(a);}};function t(){var x='local';return o['abcde'](eval,'x');}console.log(t());"],

  ["main-vanishes", m.all + `function main(){const list=[1,2,3].map(x=>{${L}('work',x);return x*2;}),n=list.length;return ${m.call(4)};}main();`],
  ["arrow-wrapper", m.all + `const main=()=>{const q=${L}('work');return ${m.call(4)};};${L}(main());`],
  ["default-param-effect", m.all + `function w(a,b=${L}('default ran')){return _0x2b02(a);}${L}(w(0x17d));`],
  ["inner-extra-argument", m.all + `function w(a){return _0x2b02(a,${L}('extra ran'));}${L}(w(0x17d));`],
  ["index-then-write", m.all + `function w(a){return _0x2b02(a-1,a=a-5);}${L}(w(0x17e));`],
  ["write-not-before", m.all + `function w(a){return _0x2b02(a+0,(a=a-2,1));}${L}(w(0x17d));`],
  ["var-shadow-effect", m.all + `let c=0;function w(a){const q=c++;return _0x2b02(a);}w(0x17d);w(0x17e);${L}(c);`],
  ["two-pass-user-array", m.all + `${USER_LIST},_0x9c02=[];function _0x9c03(_0x9c04){_0x9c02['push'](_0x9c04);return _0x9c01[_0x9c04];}\n${L}(_0x9c03(0x0),_0x9c03(0x2),_0x9c02['length']);`],
  ["two-pass-user-array-pure", m.all + `${USER_LIST};function _0x9c03(_0x9c04){return _0x9c01[_0x9c04];}\n${L}(_0x9c03(0x0),_0x9c03(0x2));`],
  ["two-pass-text-index", m.all + `${USER_LIST};function _0x9c03(_0x9c04){return _0x9c01[_0x9c04];}\n${L}(_0x9c03('0x0'),_0x9c03(''),_0x9c03('1'));`],
  ["for-of-decoder", "var _0x1a2b=['alice','bob'];function _0x5e6f(_0x77aa){for(var k of [1])return 'early';return _0x1a2b[_0x77aa];}console.log(_0x5e6f(0));"],
  ["write-after-read", "var _0x1a2b=['a','b','c'];function _0x5e6f(_0x77aa){var v=_0x1a2b[_0x77aa];_0x77aa=_0x77aa-1;return v;}console.log(_0x5e6f(1));"],
  ["eval-changes-entry", "var o={'abcde':function(a,b){return a+b;},'words':'x'};eval(\"o.words='y'\");console.log(o['words'],o['abcde'](1,2));"],
  ["eval-changes-list", "var list=['a','b'];eval(\"list.push('c')\");console.log(list.join('-'));"],
  ["eval-changes-table", "var _0x1a2b=['a','b','c'];function _0x5e6f(_0x77aa){return _0x1a2b[_0x77aa];}eval(\"_0x1a2b[0]='z'\");console.log(_0x5e6f(0));"],
  ["eval-replaces-decoder", "var _0x1a2b=['a','b','c'];function _0x5e6f(_0x77aa){return _0x1a2b[_0x77aa];}eval(\"_0x5e6f=function(){return 'new';}\");console.log(_0x5e6f(0));"],
  ["eval-replaces-object", "var o={'abcde':function(a,b){return a+b;}};eval(\"o={abcde:function(a,b){return a*b;}}\");console.log(o['abcde'](3,4));"],
  ["late-change", "var o={'abcde':function(a,b){return a+b;},'words':'x'};console.log(o['words']);o['words']='y';console.log(o['words']);"],
  ["late-change-alias", "var o={'abcde':function(a,b){return a+b;},'words':'x'};var p=o;p['words']='y';console.log(o['words'],p['abcde'](1,2));"],
  ["late-change-destructure", "var o={'abcde':function(a,b){return a+b;},'words':'x'};[o['words']]=['y'];console.log(o['words'],o['abcde'](1,2));"],
  ["late-change-for-in", "var o={'abcde':function(a,b){return a+b;},'words':'x'};for(o['words'] in {q:1});console.log(o['words'],o['abcde'](1,2));"],
  ["used-before-hoisted", "function g(){return o?o['words']:'none';}console.log(g());var o={'abcde':function(a,b){return a+b;},'words':'x'};console.log(g(),o['abcde'](1,2));"],
  ["used-before-method", "var h={run:function(){return typeof o==='undefined'?'none':o['words'];}};console.log(h.run());var o={'abcde':function(a,b){return a+b;},'words':'x'};console.log(h.run(),o['abcde'](1,2));"],
  ["used-before-in-loop", "for(var i=0;i<2;i++){console.log(i>0?o['words']:'none');var o={'abcde':function(a,b){return a+b;},'words':'x'};}console.log(o['abcde'](1,2));"],
  ["throw-before", "try{null.x;var o={'abcde':function(a,b){return a+b;},'words':'x'};}catch(e){try{console.log(o['words']);}catch(e2){console.log(e2.name);}}"],
  ["break-before", "a:{if(Math.PI>3)break a;var o={'abcde':function(a,b){return a+b;},'words':'x'};console.log(o['words']);}try{console.log(o['words']);}catch(e){console.log(e.name);}"],
  ["inherited-keys", "var o={'abcde':function(a,b){return a+b;}};console.log(typeof o['toString'],o['abcde'](1,2),String(o['valueOf']===Object.prototype.valueOf));"],
  ["proto-key", "var o={'abcde':function(a,b){return a+b;},'__proto__':{words:'p'}};console.log(o['words'],o['abcde'](1,2));"],
  ["missing-argument", "var o={'abcde':function(a,b){return a+b;}};console.log(o['abcde'](1),o['abcde'](1,2,3));"],
  ["spread-argument", "var o={'abcde':function(a,b){return a+b;}};console.log(o['abcde'](...[1,2]),o['abcde'](1,...[5]));"],
  ["swapped-operands", "var o={'abcde':function(a,b){return b-a;}};console.log(o['abcde'](1,5));"],
  ["repeated-operand", "var o={'abcde':function(a,b){return a-a;}};console.log(o['abcde'](1,5));"],
  ["default-argument", "var o={'abcde':function(a,b=7){return a+b;}};console.log(o['abcde'](1,undefined));"],
  ["call-this", "var o={'abcde':function(f,a){return f(a);}};var x={v:5,m:function(a){return this===x;}};console.log(o['abcde'](x.m,1),o['abcde']((x.m),1),o['abcde']((0,x.m),1));"],
  ["call-order", "var o={'abcde':function(f,a){return f(a);}};var f=function(a){return 'old'+a;};function s(){f=function(a){return 'new'+a;};return 1;}console.log(o['abcde'](f,s()));"],
  ["call-not-function", "var o={'abcde':function(f,a){return f(a);}};var f;try{o['abcde'](f,console.log('arg'));}catch(e){console.log(e.name);}"],
  ["operand-order-value-of", "var o={'abcde':function(a,b){return a-b;}};var x={valueOf:function(){console.log('x');return 1;}};console.log(o['abcde'](x,(console.log('y'),2)));"],
  ["operand-order-change", "var o={'abcde':function(a,b){return a+b;}};var i=1;console.log(o['abcde'](i,i++),o['abcde'](i++,i));"],
  ["or-effect", "var o={'abcde':function(a,b){return a||b;}};console.log(o['abcde'](1,console.log('ran')));"],
  ["or-getter", "var o={'abcde':function(a,b){return a||b;}};var g={get v(){console.log('get');return 1;}};console.log(o['abcde'](1,g.v));"],
  ["instanceof-and-in", "var o={'abcde':function(a,b){return a instanceof b;},'fghij':function(a,b){return a in b;}};console.log(o['abcde']([],Array),o['fghij']('x',{x:1}),!o['fghij']('x',{x:1}));for(var i=o['fghij']('x',{x:1})?0:5;i<1;i++)console.log(i);"],
  ["arguments-entry", "var o={'abcde':function(a,b){return a+b;},'other':function(){return arguments.callee===o['other'];}};console.log(o['other'](),o['abcde'](1,2));"],
  ["this-reads", "var o={'abcde':function(a,b){return a+b;},'words':'x','other':function(){return Object.keys(this).length+this['words'];}};console.log(o['other'](),o['abcde'](1,2),o['words']);"],
  ["this-passes-on", "var o={'abcde':function(a,b){return a+b;},'words':'x','other':function(){return this;}};o['other']()['words']='y';console.log(o['words'],o['abcde'](1,2));"],
  ["own-property-check", "var o={'abcde':function(a,b){return a+b;},'words':'x'};console.log(o.hasOwnProperty('words'));console.log(o['words']);"],
  ["entry-text-from-variable", "var w='a';var o={'abcde':function(a,b){return a+b;},'words':w};w='b';console.log(o['words'],o['abcde'](1,2));"],
  ["entry-function-property", "var o={'abcde':function(a,b){return a+b;}};o['abcde']['x']=5;console.log(o['abcde']['x'],o['abcde'](1,2));"],
  ["entry-as-constructor", "var o={'abcde':function(a,b){return a+b;}};console.log(typeof new o['abcde'](1,2));"],
  ["entry-typeof", "var o={\"abcde\":function(f,a){return f(a);}};console.log(typeof o[\"abcde\"]);"],
  ["class-heritage", "var o={'abcde':function(f,a){return f(a);}};class A extends o['abcde'](function(x){return x;},Object){};console.log(new A() instanceof Object);"],
  ["missing-semicolons", "var o={'abcde':function(f,a){return f(a);},'fghij':function(a,b){return a+b;}}\nvar q=1\no['abcde'](function(a){console.log(a)},2)\no['fghij'](function(){},1)\no['fghij'](-1,1)\no['fghij']([1],1)\no['fghij'](/x/,1)\nconsole.log(q)"],
  ["nested-operators", "var o={'aaaaa':function(a,b){return a-b;},'bbbbb':function(a,b){return a*b;},'ccccc':function(a,b){return a**b;},'ddddd':function(a,b){return a??b;},'eeeee':function(a,b){return a||b;},'fffff':function(a,b){return a,b;}};\nconsole.log(o['aaaaa'](5,o['aaaaa'](3,1)),o['bbbbb'](o['aaaaa'](5,1),2),-o['ccccc'](2,2),o['ccccc'](-2,2),o['ccccc'](o['ccccc'](2,3),2),o['ddddd'](null,o['eeeee'](0,4)),o['eeeee'](0,null)??7,typeof o['aaaaa'](1,2),(o['aaaaa'](1,2)).toFixed(1),o['fffff'](1,2),o['ddddd'](o['eeeee'](0,null),9));"],

  ["shorthand-default", WRITER_VAR + "var {a = _0xd(0x11)} = {}; log(a);"],
  ["parameter-shorthand-default", WRITER_VAR + "function f({a = _0xd(0x11), b}={}){ return a; } log(f());"],
  ["shorthand-default-operator", WRITER_OBJ + "var {a = _0xo['addxx'](1,2)} = {}; log(a);"],
  ["shorthand-default-text", WRITER_OBJ + "var {a = _0xo['textx']} = {}; log(a);"],
  ["regex-instanceof", WRITER_OBJ + "log(_0xo['insta'](/a/, RegExp));"],
  ["regex-in", WRITER_OBJ + "log(_0xo['inxxx'](/a/, {'/a/':1}));"],
  ["new-parenthesised", WRITER_OBJ + "function A(){ return function(x){ return 'called'+x; }; } log(_0xo['callx'](new (A), 1));"],
  ["comma-iife-before-rotation", WRITER_FN + "(function(){log('main')}())," + WRITER_ROT + ";log(_0xd(0x11));"],
  ["comma-named-iife-before-rotation", WRITER_FN + "(function f(){log('main')}())," + WRITER_ROT + ";log(_0xd(0x11));"],
  ["comma-iife-argument-before-rotation", WRITER_FN + "(function f(x){log('main')}(1))," + WRITER_ROT + ";log(_0xd(0x11));"],
  ["comma-object-before-rotation", WRITER_FN + "({a:1}).a," + WRITER_ROT + ";log(_0xd(0x11));"],
  ["comma-object-call-before-rotation", WRITER_FN + "({a:log(5)})," + WRITER_ROT + ";log(_0xd(0x11));"],
  ["comma-iife-after-rotation", WRITER_FN + WRITER_ROT + ",(function f(x){log('main')}(1));log(_0xd(0x11));"],
  ["comma-directive-after-rotation", WRITER_FN + WRITER_ROT + ",'use strict';u=5;log(_0xd(0x11));"],
  ["directive-after-rotation", WRITER_FN + WRITER_ROT + ";'use strict';u=5;log(_0xd(0x11));"],
  ["directive-after-table", WRITER_VAR + "'use strict';u=5;log(_0xd(0x11));"],
  ["directive-after-function", WRITER_VAR + "function g(){return this===undefined;}\n'use strict';log(g(),_0xd(0x11));"],
  ["directive-after-object", "function g(){const _0xo={'addxx':function(a,b){return a+b;}};'use strict';return [this===undefined,_0xo['addxx'](1,2)];}log(g());"],
  ["directive-after-object-default", "function g(x=1){const _0xo={'addxx':function(a,b){return a+b;}};'use strict';return [this===undefined,_0xo['addxx'](1,2)];}log(g());"],
  ["directive-broken-by-earlier", "function g(){'a\\x20b';'use strict';return this===undefined;}" + WRITER_OBJ + "log(g(),_0xo['addxx'](1,2));"],
  ["indirect-eval-scope", WRITER_OBJ + "var x='outer';(function(){var x='inner';log(_0xo['callx'](eval,'x'));}());"],
  ["unused-entry-log", "const _0xo={'addxx':function(a,b){return a+b;},'sidex':log('side')};log(_0xo['addxx'](1,2));"],

  ["var-shorthand-default", VAR + "var {a = _0x3c4d(0x11)} = {}; log(a);"],
  ["var-parameter-default", VAR + "function f({a = _0x3c4d(0x11), b}={}){ return a; } log(f());"],
  ["var-parameter-default-twice", VAR + "function f({a = _0x3c4d(0x11), b}={}){ return a; } log(f(), _0x3c4d(0x12));"],
  ["var-parameter-default-object", VAR + "function f({b, a = {c:_0x3c4d(0x11)}}={}){ return a; } log(f(), _0x3c4d(0x12));"],
  ["var-assigned-default", VAR + "var a; ({a = _0x3c4d(0x11)} = {}); log(a);"],
  ["var-directive-after-table", VAR + "'use strict';u=5;log(_0x3c4d(0x11));"],
  ["var-directive-without-semicolon", VAR + "x=1\n'use strict'\nlog(_0x3c4d(0x11));"],
  ["asi-leading-semicolon", VAR + "log(1)\nvar q=_0x3c4d(0x11)\n;[1].forEach(log)\nlog(q)"],
  ["asi-array-after-table", "log(1)\n" + VAR + "[1,2].forEach(x=>log(x,_0x3c4d(0x11)))"],
  ["asi-paren-after-table", "var v = log\n" + VAR + "(1,log)(_0x3c4d(0x11))"],
  ["asi-variable-decoder", "var v = log\nvar _0x1a2b=['alpha','beta']\nvar _0x3c4d=function(i){i=i-0x10;var r=_0x1a2b[i];return r}\nlog(_0x3c4d(0x11))\nlog(_0x3c4d(0x10))"],
  ["asi-if-else", "if(1)log(1)\nelse log(2)\n" + VAR + "log(_0x3c4d(0x11))"],
  ["asi-for", "for(var i=0;i<2;i++)log(i)\n" + VAR + "[3].map(log);log(_0x3c4d(0x11))"],
  ["asi-do-while", "do log(1)\nwhile(0)\n" + VAR + "[3].map(log);log(_0x3c4d(0x11))"],
  ["do-while-adjacent", "do log(1);while(0)" + VAR + "log(_0x3c4d(0x11))"],
  ["asi-labelled-break", "a:for(;;)break a\n" + VAR + "[3].map(log);log(_0x3c4d(0x11))"],
  ["asi-break-in-block", "a:for(;;){break a\n" + VAR + "log(9)}log(8)"],
  ["asi-function-value", "var fn=function(){return 1}\n" + VAR + "log(fn,_0x3c4d(0x11))"],
  ["asi-var-list", "var x=1,y\n" + VAR + "log(x,_0x3c4d(0x11))"],
  ["asi-line-comment", "var x=log(1) // hi\n" + VAR + "log(x,_0x3c4d(0x11))"],
  ["block-comment-semicolon", "var x=log(1) /* hi */ ;" + VAR + "log(x,_0x3c4d(0x11))"],
  ["asi-block-comment-newline", "var x=log(1) /* hi\n */" + VAR + "log(x,_0x3c4d(0x11))"],
  ["asi-lookup-call", OBJ + "var x=2\n_0xo['addxx'](x,1)\nlog(x)\n_0xo['callx']((0,log),7)"],
  ["asi-lookup-arrow", OBJ + "log(3)\n_0xo['callx'](x=>log(x),7)"],
  ["asi-lookup-function", OBJ + "log(3)\n_0xo['callx'](function(x){log(x)},7)"],
  ["asi-lookup-operands", OBJ + "log(3)\n_0xo['addxx']([1],7)\n_0xo['addxx'](/a/,7)\n_0xo['addxx'](+1,7)\n_0xo['addxx'](`t`,7)\nlog(4)"],
  ["asi-lookup-if-else", OBJ + "log(3)\nif(1)_0xo['callx'](x=>log(x),7)\nelse _0xo['callx'](x=>log(x),8)\n_0xo['callx'](x=>log(x),9)"],
  ["for-in-lookup", OBJ + "for(var x in _0xo['callx'](Object,{a:1}))log(x)"],
  ["for-head-in-conditional", OBJ + "for(var x=_0xo['inxxx']('a',{a:1})?1:2;x<3;x++)log(x)"],
  ["for-head-in-argument", OBJ + "for(var x=_0xo['callx'](String,'a' in {a:1}),y=0;y<1;y++)log(x)"],
  ["for-head-in-array-arrow", OBJ + "for(var x=[_0xo['inxxx']('a',{a:1})],y=()=>_0xo['inxxx']('a',{a:1}),z=0;z<1;z++)log(x,y())"],
  ["arrow-object-bodies", OBJ + "log((()=>_0xo['addxx']({},1))(),(()=>_0xo['callx'](function(x){return x},1))(),(()=>_0xo['addxx']({}.x,1))())"],
  ["arrow-object-member", OBJ + "log((()=>({})[_0xo['textx']])())"],
  ["prefix-operators", OBJ + "var a=3,b=2;log(_0xo['ltxxx'](a,!--b),_0xo['gtxxx'](a--,b),_0xo['subxx'](a,-b),_0xo['subxx'](a,--b),_0xo['addxx'](a,+b),_0xo['addxx'](a,++b),_0xo['addxx'](a++,+b))"],
  ["power-operands", OBJ + "var a=3,b=2;log(_0xo['powxx'](-a,b),_0xo['powxx'](a,-b),_0xo['powxx'](_0xo['powxx'](a,b),b),_0xo['powxx'](a,_0xo['powxx'](a,b)),-_0xo['powxx'](a,b),_0xo['powxx'](a,b)**b,2**_0xo['powxx'](a,b))"],
  ["nullish-or-mix", OBJ + "var a=null,b=2;log(_0xo['nullx'](_0xo['orxxx'](a,b),b),_0xo['orxxx'](_0xo['nullx'](a,b),b),_0xo['nullx'](a,a||b),_0xo['nullx'](a,b)||a, a??_0xo['orxxx'](a,b), a||_0xo['nullx'](a,b),a?1:_0xo['nullx'](a,b),_0xo['nullx'](a,b)?1:0)"],
  ["member-of-results", OBJ + "log(_0xo['addxx'](1,2)['toFixed'](1),_0xo['textx']['length'],1['constructor']['name'],1.5['toFixed'](0),(1)['toFixed'](1),1..toFixed(1),1.['toFixed'](1))"],
  ["unary-of-results", OBJ + "log(typeof _0xo['textx'],void _0xo['addxx'](1,2),typeof _0xo['addxx'](1,2),!_0xo['addxx'](1,2),-_0xo['addxx'](1,2),-_0xo['subxx'](-1,2),- -_0xo['subxx'](-1,2))"],
  ["boolean-forms", OBJ + "log(typeof![],typeof!![],!![]in{true:1},![]instanceof Object,!!![],-![],![]+[],[![]]+'');function r(){return!![]}log(r())"],
  ["class-computed-keys", OBJ + "class A extends _0xo['callx'](x=>x,Object){[_0xo['textx']](){return 1}static [_0xo['addxx']('a','b')]=_0xo['addxx']('c','d');get ['x'](){return 2}}log(new A().hello(),A.ab,new A().x,_0xo['addxx'](1,2))"],
  ["generator-yield", OBJ + "function*g(){var x=yield _0xo['addxx'](1,2);log(x);yield*_0xo['callx'](y=>[y],3);return _0xo['addxx'](yield 5,1)}log([...g()])"],
  ["spread-results", OBJ + "log(...[_0xo['addxx'](1,2)],...(_0xo['orxxx'](null,[1])),`${_0xo['addxx'](1,2)}${_0xo['textx']}`)"],
  ["tagged-template", OBJ + "function t(s,...v){return s.raw.join('|')+v}log(t`a${_0xo['addxx'](1,2)}\\x41`,(_0xo['orxxx'](null,t))`b`)"],
  ["new-of-result", OBJ + "log(new(_0xo['callx'](x=>x,Date))(0)['getTime'](),new(_0xo['orxxx'](null,Date))(0)['getTime'](),new(class{constructor(){this.x=_0xo['addxx'](1,2)}})['x'])"],
  ["optional-lookup", OBJ + "log(_0xo?.['textx'])"],
  ["optional-chains", OBJ + "var q={a:1};log(q?.['a'],q?.['b']?.['c'],q['z']?.['b'],_0xo['addxx'](q?.['a'],2),(q?.['z'])??3)"],
  ["join-precedence", OBJ + "log(_0xo['textx']+'a'+1+'b',1+2+_0xo['textx'],q=>q,_0xo['addxx']('a',_0xo['addxx']('b',1)),'x'+(1+2),1+'x'+(2,3))"],
  ["computed-proto", OBJ + "var o={['__proto__']:1,'__proto__':null,'\\x5f_proto__2':3};log(Object.keys(o),Object.getPrototypeOf(o),_0xo['addxx'](1,2))"],
  ["bom-table", "\ufeff" + VAR + "log(_0x3c4d(0x11))"],
  ["bom-lookup", "\ufeff" + OBJ + "log(_0xo['addxx'](1,2),'\\x20é\\u{1F600}\\ud83d')"],
  ["crlf-lines", VAR.replace(/\n/g, "\r\n") + "log(1)\r\nvar x=_0x3c4d(0x11)\r\nlog(x)\r\n"],
  ["cr-lines", ("log(0)\n" + VAR + "log(1)\nvar x=_0x3c4d(0x11)\nlog(x)\n").replace(/\n/g, "\r")],
  ["line-separator", "log(0)\u2028" + VAR + "[1].map(x=>log(x,_0x3c4d(0x11)))"],

  ["rotation-statement", FN + DEC + ROT + ";" + USE],
  ["rotation-in-var", FN + DEC + "var q=" + ROT + ";" + USE],
  ["rotation-under-if", FN + DEC + "if(1)" + ROT + ";" + USE],
  ["rotation-labelled", FN + DEC + "lab:" + ROT + ";" + USE],
  ["rotation-in-and", FN + DEC + "1&&" + ROT + ";" + USE],
  ["rotation-as-argument", FN + DEC + "log(" + ROT + ");" + USE],
  ["rotation-after-comma", FN + DEC + "log(1)," + ROT + ";" + USE],
  ["rotation-before-comma", FN + DEC + ROT + ",log(1);" + USE],
  ["rotation-in-for-head", FN + DEC + "for(var z=" + ROT + ";0;);" + USE],
  ["table-in-for-head", "for(var _0x1a2b=['7y','delta','12x','beta','gamma'],_0x3c4d=function(i){i=i-0x10;var r=_0x1a2b[i];return r;};0;);(function(a,s){var d=_0x3c4d;" + LOOP + "}(_0x1a2b,0x13));" + USE],
  ["code-after-loop", FN + DEC + rot("log('extra after');") + ";log(_0x3c4d(0x11));"],
  ["code-before-loop", FN + DEC + rot("", "log('extra before');") + ";log(_0x3c4d(0x11));"],
  ["code-in-decoder", FN + "function _0x3c4d(i,k){log('in decoder');i=i-0x10;var t=_0x1a2b();var r=t[i];return r;}" + ROT + ";log(_0x3c4d(0x11));"],
  ["code-in-wrapper", FN + DEC + ROT + ";function w(a){var z=log('in wrapper');return _0x3c4d(a);}log(w(0x11));"],
  ["code-in-wrapper-default", FN + DEC + ROT + ";function w(a,b=log('default')){return _0x3c4d(a);}log(w(0x11));"],
  ["payload-in-guard", "var once=(function(){var first=!![];return function(ctx,fn){var g=first?function(){if(fn){var r=fn['apply'](ctx,arguments);fn=null;return r;}}:function(){};first=![];return g;};}());"
    + "var guard=once(this,function(){log('payload');return guard['toString']()['search']('(((.+)+)+)+$')['toString']()['constructor'](guard)['search']('(((.+)+)+)+$');});guard();"
    + FN + DEC + ROT + ";log(_0x3c4d(0x11));"],
  ["var-list-table", "var a=1,_0x1a2b=['alpha','beta','gamma'],b=(2,3),_0x3c4d=function(i){i=i-0x10;var r=_0x1a2b[i];return r;},c=_0x3c4d(0x11),d;log(a,b,c,d);"],
  ["var-list-comments-after", "var _0x1a2b=['alpha','beta','gamma'],_0x3c4d=function(i){i=i-0x10;var r=_0x1a2b[i];return r;},c=(_0x3c4d(0x11)) /*x*/ , d=(1)\nlog(c,d)"],
  ["var-list-comments-between", "var a=1/*k*/,/*l*/_0x1a2b=['alpha','beta','gamma']//m\n,_0x3c4d=function(i){i=i-0x10;var r=_0x1a2b[i];return r;}//n\n/*o*/log(a,_0x3c4d(0x10))"],
  ["object-in-const-list", "function g(){const b=1,_0xo={" + SHORT_OBJ + "},c=_0xo['addxx'](b,2);return c}log(g())"],
  ["object-shadowed", "function g(){let _0xo={" + SHORT_OBJ + "};{let _0xo=5;log(_0xo)}return _0xo['addxx'](1,2)}log(g())"],
  ["fill-comma-list", "const _0xo={};_0xo['addxx']=function(a,b){return a+b;},_0xo['callx']=function(f,x){return f(x);},_0xo['textx']='t';_0xo['callx'](log,_0xo['addxx'](1,2));"],
  ["fill-comma-call", "const _0xo={};_0xo['addxx']=function(a,b){return a+b;},log(1),_0xo['callx']=function(f,x){return f(x);};_0xo['callx'](log,_0xo['addxx'](1,2));"],
  ["fill-comma-iife", "const _0xo={};_0xo['addxx']=function(a,b){return a+b;},(function f(){log(1)}());log(_0xo['addxx'](1,2));"],
  ["fill-comma-object", "const _0xo={};_0xo['addxx']=function(a,b){return a+b;},{a:1}.a;log(_0xo['addxx'](1,2));"],
  ["fill-comma-function", "const _0xo={};_0xo['addxx']=function(a,b){return a+b;},function(){log(1)}();log(_0xo['addxx'](1,2));"],
  ["fill-comma-directive", "const _0xo={};_0xo['addxx']=function(a,b){return a+b;},'use strict';u=5;log(_0xo['addxx'](1,2));"],
  ["fill-without-semicolons", "log(0)\nconst _0xo={}\n_0xo['addxx']=function(a,b){return a+b}\n_0xo['callx']=function(f,x){return f(x)}\n;[1].map(log)\n_0xo['callx'](log,_0xo['addxx'](1,2))"],
  ["object-in-switch", "switch(1){case 1:const _0xo={" + SHORT_OBJ + "};case 2:log(_0xo['addxx'](1,2));default:log(3)}"],
  ["object-in-switch-lines", "switch(1){case 1:log(0)\nconst _0xo={" + SHORT_OBJ + "}\ncase 2:log(_0xo['addxx'](1,2))\ndefault:log(3)}"],
  ["object-in-static-block", "class A{static{const _0xo={" + SHORT_OBJ + "};log(_0xo['addxx'](1,2))}static x=1\n['y']=2}log(A.x)"],
  ["object-in-if", "if(1){const _0xo={" + SHORT_OBJ + "};log(_0xo['addxx'](1,2))}else log(1)"],
  ["object-in-arrow", "var f=()=>{const _0xo={" + SHORT_OBJ + "};return _0xo['addxx'](1,2)};log(f())"],
  ["object-unused-in-function", "function f(){const _0xo={" + SHORT_OBJ + "}}log(f())"],
  ["object-before-return", "function f(){const _0xo={" + SHORT_OBJ + "};return}log(f())"],
  ["object-after-return", "function f(){return g();const _0xo={" + SHORT_OBJ + "};function g(){return _0xo}}try{log(f())}catch(e){log(e.name)}"],
];
