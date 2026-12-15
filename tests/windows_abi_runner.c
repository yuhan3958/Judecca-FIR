#define JUDECCA_RUNTIME_ONLY
#include "../runtime/selfhost_driver.c"

typedef struct { uint64_t rax, rdx; } Result;
extern void selfhost_win_call(Result *, void (*)(void), NativeMemoryContext *, const uint64_t *);
extern void abi_test_entry(void);

int main(void) {
    NativeMemoryContext ctx;
    ctx_init(&ctx);
    const uint64_t args[] = {2, 11, 22, 33};
    Result result;
    selfhost_win_call(&result, abi_test_entry, &ctx, args);
    MemSlot *slot = ctx_resolve(&ctx, result.rax);
    int pass = result.rdx == 66 && slot && slot->len == 2;
    ctx_destroy(&ctx);
    return pass ? 0 : 1;
}
