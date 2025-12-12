# Unified Memory Tracking: UAF Prevention via Intrusive Lists

I've... stumbled onto something massive.

## The Insight

Intrusive lists are used in Linux because they're more performant for memory allocations. But... what if we could make them even better?

Every kernel knows the memory map for the CPU architecture it's going to run on. This is a given—if it doesn't know it, then it will not work.

In other words, the memory map is the source of truth for runtime memory configuration. You detect available RAM, then carve up regions accordingly.

If you add bounds checking based off the source of truth (memory map), that means you have not only a highly performant structure, but it is also memory safe—which eliminates memory bugs like UAF (Use After Free).

## The Key Realization

Here's what I noticed:

**Freed memory's node is ALWAYS linked.**

When you free memory, where does it go? Into a free list. The node that was embedded in your data structure is now embedded in the allocator's free list.

Which means:

```
ALLOCATED MEMORY:     node.is_linked() = false  (unlinked, ready to use)
                            ↓ free()
FREED MEMORY:         node.is_linked() = true   (linked in free list)
                            ↓ alloc()
ALLOCATED MEMORY:     node.is_linked() = false  (unlinked again)
```

A single check—`is_linked()`—now catches UAF. Because if you try to use freed memory, its node is already linked in the free list.

## What This Catches

| Bug Class | Traditional Result | This Approach |
|-----------|-------------------|---------------|
| Use-after-free | Silent corruption | `ALREADY_LINKED` |
| Double-free | Silent corruption | `ALREADY_LINKED` |
| Out-of-bounds | Corruption/crash | `OUT_OF_BOUNDS` |
| Double-insert | Silent corruption | `ALREADY_LINKED` |

No sanitizers. No debug builds. No runtime overhead beyond two comparisons.

## The Implementation

Two structures share the same `Node`:

```c
typedef struct {
    ListAddr next;
    ListAddr prev;
} Node;
```

**FreeList** — The allocator. When memory is freed, its node gets linked here.

**SafeQueue** — Your work queue (or any intrusive list). Before inserting, it checks if the node is already linked.

That's it. The free list and your data structures use the same node. They're mutually exclusive by design—memory is either allocated (node unlinked, can be inserted) or freed (node linked in free list, insert rejected).

## Usage

```c
#include "safe_list.h"

typedef struct {
    Node     node;    // Embed at any offset
    uint32_t id;
    char     data[64];
} MyEntity;

// Set up bounds (your memory region)
Bounds pool_bounds = {
    .start = PTR_TO_ADDR(&pool[0]),
    .end   = PTR_TO_ADDR(&pool[POOL_SIZE])
};

// Initialize
FreeList freelist;
free_list_init(&freelist, pool_bounds);
free_list_init_range(&freelist, NODE_OFFSET(MyEntity, node), sizeof(MyEntity), POOL_SIZE);

SafeQueue work_queue;
safe_queue_init(&work_queue, pool_bounds);

// Allocate
ListAddr addr;
free_list_alloc(&freelist, node_off, &addr);

// Use it
safe_queue_push_back(&work_queue, addr, node_off);  // OK

// Free it
safe_queue_pop_front(&work_queue, node_off, &addr);
free_list_free(&freelist, addr, node_off);

// Try to use it again (UAF)
safe_queue_push_back(&work_queue, addr, node_off);  // ALREADY_LINKED - caught!
```

## Why This Matters

Memory safety in systems programming has always been a tradeoff. You either:

1. Pay the runtime cost (garbage collection, reference counting)
2. Pay the complexity cost (Rust's borrow checker)
3. Accept the bugs (C/C++ status quo)

This is a fourth option: **structural invariants that make bugs impossible.**

The free list isn't just an allocator optimization anymore. It's a safety mechanism. The same pointer that makes allocation O(1) also makes UAF detectable in O(1).

No new abstractions. No language changes. Just a different way of looking at what we already have.

## Building

```bash
gcc -Wall -Wextra -O2 -o test_safe_list test_safe_list.c
./test_safe_list
```

## Files

- `safe_list.h` — Header-only implementation
- `main.c` — Demonstration of UAF/double-free detection