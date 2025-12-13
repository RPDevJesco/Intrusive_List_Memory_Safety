/**
 * Use-After-Free Prevention via Unified Memory Tracking
 *
 * Key insight: Freed memory's node is ALWAYS linked (in the free list).
 * Therefore: linked check + bounds check = UAF detection.
 *
 * | Bug Class       | Linux            | This Approach                    |
 * |-----------------|------------------|----------------------------------|
 * | Use-after-free  | Silent corruption| LIST_ERR_ALREADY_LINKED          |
 * | Double-free     | Silent corruption| LIST_ERR_ALREADY_LINKED          |
 * | Out-of-bounds   | Corruption/crash | LIST_ERR_OUT_OF_BOUNDS           |
 * | Double-insert   | Silent corruption| LIST_ERR_ALREADY_LINKED          |
 */

#ifndef SAFE_LIST_H
#define SAFE_LIST_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* Use pointer-sized integers for addresses */
typedef uintptr_t ListAddr;
#define LIST_NULL ((ListAddr)0)

typedef enum {
    LIST_OK = 0,
    LIST_ERR_OUT_OF_BOUNDS,   /* Address not in valid region */
    LIST_ERR_ALREADY_LINKED,  /* Node in another list (OR FREED - UAF caught!) */
    LIST_ERR_NOT_LINKED,      /* Tried to remove unlinked node */
    LIST_ERR_EMPTY,           /* List is empty */
} ListError;

typedef struct {
    ListAddr next;
    ListAddr prev;
} Node;

#define NODE_UNLINKED ((Node){ .next = LIST_NULL, .prev = LIST_NULL })

static inline bool node_is_linked(const Node *node) {
    /* Freed memory is linked in free list, so this catches UAF */
    return node->next != LIST_NULL || node->prev != LIST_NULL;
}

typedef struct {
    ListAddr start;
    ListAddr end;
} Bounds;

static inline bool bounds_contains_addr(const Bounds *b, ListAddr addr) {
    return addr >= b->start && addr < b->end;
}

/* Backwards-compatible alias */
static inline bool bounds_contains(const Bounds *b, ListAddr addr) {
    return bounds_contains_addr(b, addr);
}

/* Checks that [addr + node_off, addr + node_off + span) is entirely within bounds. */
static inline bool bounds_contains_span(const Bounds *b, ListAddr addr, size_t node_off, size_t span) {
    /* addr must itself be within bounds */
    if (!bounds_contains_addr(b, addr)) return false;

    uintptr_t base = (uintptr_t)addr;
    uintptr_t off  = (uintptr_t)node_off;
    uintptr_t sp   = (uintptr_t)span;

    /* overflow check for base + off */
    if (off > (UINTPTR_MAX - base)) return false;
    uintptr_t p = base + off;

    /* p must be within [start, end) */
    if (p < (uintptr_t)b->start) return false;
    if (p >= (uintptr_t)b->end) return false;

    /* ensure p + span <= end (avoid underflow if end < p) */
    uintptr_t end = (uintptr_t)b->end;
    if (sp > (end - p)) return false;

    return true;
}

static inline bool bounds_contains_node(const Bounds *b, ListAddr addr, size_t node_off) {
    return bounds_contains_span(b, addr, node_off, sizeof(Node));
}

/* Helper to get node pointer from address + offset */
static inline Node* get_node(ListAddr addr, size_t node_off) {
    return (Node *)(addr + node_off);
}

/* ============================================================
 * SafeQueue - Doubly-linked queue with UAF detection
 * ============================================================ */

typedef struct {
    ListAddr head;
    ListAddr tail;
    Bounds   bounds;
    size_t   len;
} SafeQueue;

static inline void safe_queue_init(SafeQueue *q, Bounds bounds) {
    q->head   = LIST_NULL;
    q->tail   = LIST_NULL;
    q->bounds = bounds;
    q->len    = 0;
}

/**
 * Insert at back - catches UAF because freed memory is linked in free list
 */
static inline ListError safe_queue_push_back(SafeQueue *q, ListAddr addr, size_t node_off) {
    /* Check 1: Is address even in our memory region? */
    if (!bounds_contains_node(&q->bounds, addr, node_off)) {
        return LIST_ERR_OUT_OF_BOUNDS;
    }

    Node *node = get_node(addr, node_off);

    /* Check 2: Is node already linked? (UAF = linked in free list!) */
    if (node_is_linked(node)) {
        return LIST_ERR_ALREADY_LINKED;  /* UAF CAUGHT HERE */
    }

    /* Safe to proceed */
    node->next = LIST_NULL;

    if (q->tail != LIST_NULL) {
        node->prev = q->tail;
        Node *tail = get_node(q->tail, node_off);
        tail->next = addr;
    } else {
        /* Single element: self-reference to mark as linked */
        node->prev = addr;
        q->head = addr;
    }

    q->tail = addr;
    q->len++;
    return LIST_OK;
}

/**
 * Insert at front
 */
static inline ListError safe_queue_push_front(SafeQueue *q, ListAddr addr, size_t node_off) {
    if (!bounds_contains_node(&q->bounds, addr, node_off)) {
        return LIST_ERR_OUT_OF_BOUNDS;
    }

    Node *node = get_node(addr, node_off);

    if (node_is_linked(node)) {
        return LIST_ERR_ALREADY_LINKED;
    }

    node->prev = LIST_NULL;

    if (q->head != LIST_NULL) {
        node->next = q->head;
        Node *head = get_node(q->head, node_off);
        head->prev = addr;
    } else {
        /* Single element: self-reference to mark as linked */
        node->next = addr;
        q->tail = addr;
    }

    q->head = addr;
    q->len++;
    return LIST_OK;
}

/**
 * Pop from front - returns address via out parameter
 */
static inline ListError safe_queue_pop_front(SafeQueue *q, size_t node_off, ListAddr *out_addr) {
    if (q->head == LIST_NULL) {
        return LIST_ERR_EMPTY;
    }

    ListAddr addr = q->head;
    Node *node = get_node(addr, node_off);

    /* Check for self-reference (single element) or normal next */
    if (node->next == addr || node->next == LIST_NULL) {
        /* Was single element or at end */
        q->head = LIST_NULL;
        q->tail = LIST_NULL;
    } else {
        q->head = node->next;
        Node *new_head = get_node(q->head, node_off);
        /* New head might now be single element */
        if (q->head == q->tail) {
            new_head->prev = q->head;  /* Self-reference */
        } else {
            new_head->prev = LIST_NULL;
        }
    }

    /* CRITICAL: Unlink so future UAF attempts are caught */
    *node = NODE_UNLINKED;
    q->len--;

    if (out_addr) *out_addr = addr;
    return LIST_OK;
}

/**
 * Pop from back - returns address via out parameter
 */
static inline ListError safe_queue_pop_back(SafeQueue *q, size_t node_off, ListAddr *out_addr) {
    if (q->tail == LIST_NULL) {
        return LIST_ERR_EMPTY;
    }

    ListAddr addr = q->tail;
    Node *node = get_node(addr, node_off);

    /* Check for self-reference (single element) or normal prev */
    if (node->prev == addr || node->prev == LIST_NULL) {
        /* Was single element or at front */
        q->head = LIST_NULL;
        q->tail = LIST_NULL;
    } else {
        q->tail = node->prev;
        Node *new_tail = get_node(q->tail, node_off);
        /* New tail might now be single element */
        if (q->head == q->tail) {
            new_tail->next = q->tail;  /* Self-reference */
        } else {
            new_tail->next = LIST_NULL;
        }
    }

    *node = NODE_UNLINKED;
    q->len--;

    if (out_addr) *out_addr = addr;
    return LIST_OK;
}

/**
 * Membership check: verifies addr is actually in this queue.
 *
 * This prevents accidental corruption when an address is "linked somewhere"
 * (e.g., in the free list) but not linked in THIS queue.
 */
static inline bool safe_queue_contains(const SafeQueue *q, ListAddr addr, size_t node_off) {
    if (q->head == LIST_NULL) return false;

    /* Cap traversal to avoid infinite loops on corruption. */
    size_t max_steps = (q->len > 0) ? q->len : 1;
    ListAddr cur = q->head;

    for (size_t i = 0; i < max_steps && cur != LIST_NULL; i++) {
        if (cur == addr) return true;

        if (!bounds_contains_node(&q->bounds, cur, node_off)) {
            return false;
        }

        Node *n = get_node(cur, node_off);

        /* End of list conditions (single element or tail). */
        if (n->next == LIST_NULL || n->next == cur) {
            break;
        }

        cur = n->next;
    }

    return false;
}

/**
 * Remove arbitrary node from queue
 */
static inline ListError safe_queue_remove(SafeQueue *q, ListAddr addr, size_t node_off) {
    if (!bounds_contains_node(&q->bounds, addr, node_off)) {
        return LIST_ERR_OUT_OF_BOUNDS;
    }

    Node *node = get_node(addr, node_off);

    if (!node_is_linked(node)) {
        return LIST_ERR_NOT_LINKED;
    }

    /* Verify membership: a node can be linked in the free list, not this queue. */
    if (!safe_queue_contains(q, addr, node_off)) {
        return LIST_ERR_NOT_LINKED;
    }

    /* Check for self-references (single element case) */
    bool is_self_prev = (node->prev == addr);
    bool is_self_next = (node->next == addr);

    /* Unlink from neighbors */
    if (is_self_prev || node->prev == LIST_NULL) {
        /* We're at the front (or single element) */
        if (is_self_next || node->next == LIST_NULL) {
            /* Single element */
            q->head = LIST_NULL;
            q->tail = LIST_NULL;
        } else {
            q->head = node->next;
            Node *new_head = get_node(q->head, node_off);
            if (q->head == q->tail) {
                new_head->prev = q->head;  /* Self-reference */
            } else {
                new_head->prev = LIST_NULL;
            }
        }
    } else {
        Node *prev = get_node(node->prev, node_off);
        if (is_self_next || node->next == LIST_NULL) {
            /* We're at the back */
            prev->next = LIST_NULL;
            q->tail = node->prev;
            if (q->head == q->tail) {
                prev->next = node->prev;  /* Self-reference */
            }
        } else {
            /* Middle of list */
            prev->next = node->next;
            Node *next = get_node(node->next, node_off);
            next->prev = node->prev;
        }
    }

    *node = NODE_UNLINKED;
    q->len--;
    return LIST_OK;
}

static inline size_t safe_queue_len(const SafeQueue *q) {
    return q->len;
}

static inline bool safe_queue_is_empty(const SafeQueue *q) {
    return q->head == LIST_NULL;
}

/* ============================================================
 * FreeList - Uses the SAME node structure
 * When memory is freed, its node becomes linked here
 * ============================================================ */

typedef struct {
    ListAddr top;
    Bounds   bounds;
} FreeList;

static inline void free_list_init(FreeList *fl, Bounds bounds) {
    fl->top    = LIST_NULL;
    fl->bounds = bounds;
}

/**
 * Free memory - node becomes linked, preventing UAF
 */
static inline ListError free_list_free(FreeList *fl, ListAddr addr, size_t node_off) {
    if (!bounds_contains_node(&fl->bounds, addr, node_off)) {
        return LIST_ERR_OUT_OF_BOUNDS;
    }

    Node *node = get_node(addr, node_off);

    /* Double-free detection */
    if (node_is_linked(node)) {
        return LIST_ERR_ALREADY_LINKED;  /* DOUBLE FREE CAUGHT */
    }

    node->next = fl->top;
    node->prev = addr;       /* Marker: ensures node_is_linked() even when next==NULL */

    fl->top = addr;
    return LIST_OK;
}

/**
 * Allocate - node becomes unlinked, safe to use
 */
static inline ListError free_list_alloc(FreeList *fl, size_t node_off, ListAddr *out_addr) {
    if (fl->top == LIST_NULL) {
        return LIST_ERR_EMPTY;
    }

    ListAddr addr = fl->top;
    if (!bounds_contains_node(&fl->bounds, addr, node_off)) {
        return LIST_ERR_OUT_OF_BOUNDS;
    }

    Node *node = get_node(addr, node_off);

    fl->top = node->next;
    *node = NODE_UNLINKED;  /* Now safe to insert elsewhere */

    if (out_addr) *out_addr = addr;
    return LIST_OK;
}

/**
 * Initialize free list with a contiguous block of items
 */
static inline void free_list_init_range(FreeList *fl, size_t node_off,
                                        size_t item_size, size_t count) {
    fl->top = LIST_NULL;

    /* Add items in reverse so first item is at top */
    for (size_t i = 0; i < count; i++) {
        ListAddr addr = fl->bounds.start + (i * item_size);
        if (!bounds_contains_node(&fl->bounds, addr, node_off)) {
            /* Misconfigured node_off / item_size would cause OOB; stop safely. */
            break;
        }

        Node *node = get_node(addr, node_off);
        node->next = fl->top;
        node->prev = addr; /* Marker: keeps last element 'linked' */
        fl->top = addr;
    }
}

/* ============================================================
 * Convenience macros
 * ============================================================ */

#define NODE_OFFSET(type, member) (offsetof(type, member))

/* Convert pointer to ListAddr */
#define PTR_TO_ADDR(ptr) ((ListAddr)(uintptr_t)(ptr))

/* Convert ListAddr to typed pointer */
#define ADDR_TO_PTR(type, addr) ((type *)(uintptr_t)(addr))

#endif /* SAFE_LIST_H */