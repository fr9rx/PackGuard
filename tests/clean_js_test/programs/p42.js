const names = ['ant', 'bee', 'cat']
let out = ''

for (const n of names) {
  out += n
}
console.log(out)
;[1, 2, 3].forEach((x) => console.log('x', x))
;(function () {
  console.log('iife')
})()
const f = () => {
  return
  'unreachable'
}
console.log(f())
let a = 1
let b = a
++b
console.log(a, b)
const t = `tmpl`
;`another`.split('').forEach((c) => (out += c))
console.log(t, out)
const g = function () {
  let v = 0
  v++
  return v
}
console.log(g())
let i = 0
while (i < 3) i++
if (i > 2) console.log('gt')
else console.log('le')
do i--
while (i > 0)
console.log(i)
const o = {
  k: 'v'
}
;({ k: out } = o)
console.log(out)
