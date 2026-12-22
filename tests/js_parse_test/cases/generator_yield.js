function* a() { yield; yield 1; yield* b(); const c = yield d; yield
e }