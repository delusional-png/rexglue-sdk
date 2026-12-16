#if defined(__APPLE__) && !defined(_XOPEN_SOURCE)
// Darwin exposes ucontext only with a feature level set before <ucontext.h>.
#define _XOPEN_SOURCE 700
#endif

#include <rex/platform.h>
#if REX_PLATFORM_LINUX || REX_PLATFORM_MAC

#include <rex/platform/thread.h>

#if defined(__APPLE__)
#pragma clang diagnostic ignored "-Wdeprecated-declarations"  // Darwin deprecates the ucontext API
#endif

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>

#if REX_PLATFORM_ANDROID && defined(__aarch64__)
extern "C" void rex_fiber_switch(void* from, const void* to);

__asm__(
    ".text\n"
    ".globl rex_fiber_switch\n"
    ".hidden rex_fiber_switch\n"
    ".type rex_fiber_switch, %function\n"
    ".p2align 2\n"
    "rex_fiber_switch:\n"
    "  stp x19, x20, [x0, #0x00]\n"
    "  stp x21, x22, [x0, #0x10]\n"
    "  stp x23, x24, [x0, #0x20]\n"
    "  stp x25, x26, [x0, #0x30]\n"
    "  stp x27, x28, [x0, #0x40]\n"
    "  stp x29, x30, [x0, #0x50]\n"
    "  mov x9, sp\n"
    "  str x9, [x0, #0x60]\n"
    "  stp d8, d9, [x0, #0x70]\n"
    "  stp d10, d11, [x0, #0x80]\n"
    "  stp d12, d13, [x0, #0x90]\n"
    "  stp d14, d15, [x0, #0xA0]\n"
    "  ldp x19, x20, [x1, #0x00]\n"
    "  ldp x21, x22, [x1, #0x10]\n"
    "  ldp x23, x24, [x1, #0x20]\n"
    "  ldp x25, x26, [x1, #0x30]\n"
    "  ldp x27, x28, [x1, #0x40]\n"
    "  ldp x29, x30, [x1, #0x50]\n"
    "  ldr x9, [x1, #0x60]\n"
    "  mov sp, x9\n"
    "  ldp d8, d9, [x1, #0x70]\n"
    "  ldp d10, d11, [x1, #0x80]\n"
    "  ldp d12, d13, [x1, #0x90]\n"
    "  ldp d14, d15, [x1, #0xA0]\n"
    "  ret\n"
    ".size rex_fiber_switch, .-rex_fiber_switch\n");
#endif

namespace rex::platform {

namespace {
thread_local Fiber* g_current_fiber = nullptr;
}  // namespace

Fiber* Fiber::GetCurrent() {
  return g_current_fiber;
}

Fiber* Fiber::ConvertCurrentThread() {
  auto f = std::make_unique<Fiber>();
#if !(REX_PLATFORM_ANDROID && defined(__aarch64__))
  if (getcontext(&f->context_) == -1) {
    return nullptr;
  }
#endif
  f->is_thread_fiber_ = true;
  g_current_fiber = f.get();
  return f.release();
}

Fiber* Fiber::Create(size_t stack_size, void (*entry)(void*), void* arg) {
  auto f = std::make_unique<Fiber>();
  f->entry_ = entry;
  f->arg_ = arg;
#if REX_PLATFORM_ANDROID && defined(__aarch64__)
  f->stack_.resize(std::max<size_t>(stack_size, 16));
  uintptr_t top = reinterpret_cast<uintptr_t>(f->stack_.data() + f->stack_.size());
  top &= ~uintptr_t{0xF};
  f->context_.sp = top;
  f->context_.regs[10] = 0;  // x29 (fp)
  f->context_.regs[11] = reinterpret_cast<uint64_t>(&Fiber::Trampoline);  // x30 (lr)
#else
  f->stack_.resize(stack_size);

  if (getcontext(&f->context_) == -1) {
    return nullptr;
  }
  f->context_.uc_stack.ss_sp = f->stack_.data();
  f->context_.uc_stack.ss_size = f->stack_.size();
  f->context_.uc_link = nullptr;
  makecontext(&f->context_, &Fiber::Trampoline, 0);
#endif
  return f.release();
}

/*static*/ void Fiber::Trampoline() {
  Fiber* f = g_current_fiber;
  f->entry_(f->arg_);
#if REX_PLATFORM_ANDROID && defined(__aarch64__)
  std::abort();
#endif
}

void Fiber::SwitchTo(Fiber* target) {
  Fiber* from = g_current_fiber;
  g_current_fiber = target;
#if REX_PLATFORM_ANDROID && defined(__aarch64__)
  static_assert(offsetof(Arm64Context, regs) == 0x00);
  static_assert(offsetof(Arm64Context, sp) == 0x60);
  static_assert(offsetof(Arm64Context, dregs) == 0x70);
  static_assert(sizeof(Arm64Context) == 0xB0);
  rex_fiber_switch(&from->context_, &target->context_);
#else
  swapcontext(&from->context_, &target->context_);
#endif
}

void Fiber::Destroy() {
  if (is_thread_fiber_) {
    if (g_current_fiber == this) {
      g_current_fiber = nullptr;
    }
  } else {
    assert(this != g_current_fiber && "Destroy called on the currently running fiber");
  }
  delete this;
}

}  // namespace rex::platform

#endif  // REX_PLATFORM_LINUX || REX_PLATFORM_MAC
