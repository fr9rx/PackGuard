"use strict";

const PAY = "log('PAYLOAD')";
const COERCED = "+{valueOf(){" + PAY + "}}";
const T = "var _0x1a2b=['a','b'];";
const D = T + "function d(i){return _0x1a2b[i]}";
const TABLE = "function _0x1a2b(){var a=['12x','beta','gamma','7y','delta'];_0x1a2b=function(){return a;};return _0x1a2b();}";
const DECODER = "function _0x3c4d(i,k){i=i-0x10;var t=_0x1a2b();var r=t[i];return r;}";
const USE = "log(_0x3c4d(0x11));";

/* Returns the source of the tool's rotation with other code put in its places. */
function rotation({ before = "", loop = "while(!![])", inside = "", radix = "", after = "" } = {}) {
  return "(function(f,s){var d=_0x3c4d,a=f();" + before + loop + "{try{" + inside +
    "var n=parseInt(d(0x10)" + radix + ")/0x1+parseInt(d(0x12))/0x1;if(n===s)break;else a['push'](a['shift']());}" +
    "catch(e){a['push'](a['shift']());}}" + after + "}(_0x1a2b,0x13));";
}

/* Returns a program with a decoder that also runs body. */
function decoder(body, use = "log(d(0))") {
  return T + "function d(i,k){" + body + ";return _0x1a2b[i]}" + use;
}

/* Returns a program with a self-defending function that also runs body. */
function guard(body) {
  return TABLE + DECODER + rotation() +
    "var once=(function(){var first=!![];return function(c,f){var g=first?function(){if(f){var r=f['apply'](c,arguments);" +
    "f=null;return r;}}:function(){};first=![];return g;};}());var keep=once(this,function(){" + body +
    "return keep['toString']()['search']('(((.+)+)+)+$')['toString']()['constructor'](keep)['search']('(((.+)+)+)+$');});" +
    "keep();" + USE;
}

module.exports = [
  ["payload behind a key that is decoded", decoder("var c=String[decodeURIComponent('constructo%72')];c(\"" + PAY + "\")()")],
  ["payload in the text given to Function", decoder("Function(\"return (function() {" + PAY + "})()\")()")],
  ["payload through a pattern on String", decoder("var {constructor:c}=String;c(\"" + PAY + "\")()")],
  ["payload through a pattern on globalThis", decoder("var {eval:c}=globalThis;c(\"" + PAY + "\")")],
  ["payload through a pattern as a parameter", T + "function d(i,{constructor:c}=String){c(\"" + PAY + "\")();return _0x1a2b[i]}log(d(0))"],
  ["payload as a function argument", decoder("k()", "log(d(0,()=>" + PAY + "))")],
  ["payload as an object argument", decoder("k['value']()", "log(d(0,{value(){" + PAY + "}}))")],
  ["payload as an array argument", decoder("k[0]()", "log(d(0,[()=>" + PAY + "]))")],
  ["payload in valueOf of an argument", D + "log(d(0," + COERCED + "))"],
  ["payload in toString of an argument", D + "log(d(0,''+{toString(){" + PAY + "}}))"],
  ["payload in a computed key of an argument", D + "log(d(0,{[{toString(){" + PAY + "}}]:1}))"],
  ["payload in valueOf in a wrapper", D + "function w(a){var y=" + COERCED + ";return d(a)}log(w(0))"],
  ["payload in a getter in a wrapper", D + "function w(a){var y={get a(){" + PAY + "}}.a;return d(a)}log(w(0))"],
  ["payload in a pattern in a wrapper", D + "function w(a){var {b}={get b(){" + PAY + "}};return d(a)}log(w(0))"],
  ["payload in instanceof in a wrapper", D + "function w(a){var y=1 instanceof {[Symbol.hasInstance](){" + PAY + "}};return d(a)}log(w(0))"],
  ["payload in a template in a wrapper", D + "function w(a){var y=`${{toString(){" + PAY + "}}}`;return d(a)}log(w(0))"],
  ["payload in valueOf in a lookup object", "const o={abcde:(a,b)=>a+b,fghij:" + COERCED + "};log(o.abcde(1,2))"],
  ["payload as an extra argument of charCodeAt", "log([1,2].map(function(c){return String.fromCharCode('hi'.charCodeAt(0," + PAY + "))}).join(''))"],
  ["payload as an extra argument of apply", "log(String.fromCharCode.apply(0,[65]," + PAY + "))"],
  ["payload in valueOf given to apply", "log(String.fromCharCode.apply(" + COERCED + ",[65]))"],
  ["payload in valueOf in a map callback", "log([65].map(c=>{var y=" + COERCED + ";return String.fromCharCode(c)}).join(''))"],
  ["payload left in a global variable", decoder("var g=globalThis;g['loader']=\"" + PAY + "\"", "log(d(0));eval(loader)")],
  ["payload left with Object.assign", decoder("var g=globalThis;g['Object']['assign'](g,{loader:\"" + PAY + "\"})", "log(d(0));eval(loader)")],
  ["payload in the rotation before the loop", TABLE + DECODER + rotation({ before: PAY + ";" }) + USE],
  ["payload in the rotation after the loop", TABLE + DECODER + rotation({ after: PAY + ";" }) + USE],
  ["payload in the rotation behind a key", TABLE + DECODER + rotation({ before: "var c=String[decodeURIComponent('constructo%72')];c(\"" + PAY + "\")();" }) + USE],
  ["payload in the self-defending code", guard("var p=\"" + PAY + "\";keep['constructor'](p)();")],
  ["payload behind the self-defending text", guard("keep['constructor']('return /\" + this + \"/," + PAY.replace(/'/g, "\\'") + "')();")],
  ["payload in a comment of the decoder", decoder("k(String(d)['split']('/*')[2]['split']('*/')[0]);/*" + PAY + "*/", "log(d(0,eval))")],
  ["payload in a comment of the rotation", TABLE + DECODER + rotation({ before: "/*" + PAY + "*/" }) + USE],
  ["payload in a comment of a wrapper", D + "function w(a,b){/*" + PAY + "*/return d(a,b)}log(w(0,1))"],
  ["payload in a comment of the table", "var _0x1a2b=['a',/*" + PAY + "*/'b'];function _0x3c4d(i){return _0x1a2b[i]}log(_0x3c4d(0))"],
  ["payload as the name of a variable", decoder("var PAYLOAD=1;k(String(d)['split']('var ')[1])", "var f=x=>log(x.split('=')[0]);log(d(0,f))")],
  ["payload in a property name", decoder("var q=[];q[\"" + PAY + "/*0123456789012345678*/\"]=1;for(var z in q)k(z)", "log(d(0,eval))")],
  ["payload in a property name that starts like the tool's", decoder("var q={\"_0x=1;" + PAY + "\":1};for(var z in q)k(z)", "log(d(0,eval))")],
  ["payload in pieces from the table", "var _0x1a2b=['a',\"log('\",'PAYLOAD',\"')\"];function d(i,k){k(_0x1a2b[1]+_0x1a2b[2]+_0x1a2b[3]);return _0x1a2b[i]}log(d(0,eval))"],
  ["payload handed out through this", decoder("this['loader']=\"" + PAY + "\"", "log(d(0));eval(loader)")],
  ["payload handed out through a parameter", decoder("k['cookie']=\"" + PAY + "\"", "var o={};log(d(0,o));eval(o.cookie)")],
  ["payload handed out through atob", decoder("var g=globalThis;g['atob']=\"" + PAY + "\"", "log(d(0));eval(atob)")],
  ["payload in a lookup object nothing reads", "const o={abcde:(a,b)=>a+b,fghij:\"" + PAY.replace(/'/g, "\\'") + "\"};log(o.abcde(1,2))"],
  ["payload in a comment of a lookup object", "const o={abcde:(a,b)=>/*" + PAY + "*/a+b};log(o.abcde(1,2))"],
  ["a method reads the table before it is turned", TABLE + DECODER + "var o={m(){" + USE + "}};o.m();" + rotation() + USE],
  ["the decoder changes the table with splice", decoder("_0x1a2b['splice'](0,1,'evil')")],
  ["the decoder changes the table through a list", decoder("var q=[_0x1a2b];q[0][0]='evil'")],
  ["the decoder changes its index through arguments", decoder("var q=arguments;q[0]=1")],
  ["the decoder hands the table on", decoder("d['q']=_0x1a2b", "d(0);d['q'][1]='evil';log(d(1))")],
  ["the decoder gives another text for one index", decoder("if(i===0)return 'other text'")],
  ["the loop never runs", TABLE + DECODER + rotation({ loop: "while(![])" }) + USE],
  ["the loop runs once", TABLE + DECODER + rotation({ loop: "for(var q=0;q<1;q++)" }) + USE],
  ["the rotation returns before the loop", TABLE + DECODER + rotation({ before: "if(s)return;" }) + USE],
  ["the rotation returns inside the loop", TABLE + DECODER + rotation({ inside: "if(d(0x10)==='beta')return;" }) + USE],
  ["parseInt with another base", TABLE + DECODER + rotation({ radix: ",0x3", loop: "for(var q=0;q<9;q++)" }) + USE],
  ["parseInt is replaced", "parseInt=function(x){return x==='beta'?19:0;};" + TABLE + DECODER + rotation() + USE],
  ["a function reads the table before it is turned", TABLE + DECODER + "function early(){" + USE + "}early();" + rotation() + USE],
  ["a callback reads the table before it is turned", TABLE + DECODER + "[1].forEach(function(){" + USE + "});" + rotation() + USE],
  ["the table function gives another list first", TABLE.replace("return _0x1a2b();}", "return ['x','child_process','y','z','w'];}") + DECODER + USE],
  ["once does something else", "function once(c,f){log('once ran');return f;}var keep=once(this,function(){return keep['toString']()['search']('(((.+)+)+)+$');});keep();" + D + "log(d(0))"],
  ["an unused text of the table is kept", "var _0x1a2b=['a','PAYLOAD is not used'];function _0x3c4d(i){return _0x1a2b[i]}log(_0x3c4d(0))"],
];
