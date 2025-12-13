/**
 * Test program demonstrating UAF/double-free detection
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "safe_list.h"

/* Example: An entity that can be in a queue and uses the allocator */
typedef struct {
    Node     node;      /* Embedded node for both queue AND free list */
    uint32_t id;
    char     name[28];
} Entity;

#define POOL_SIZE 8

static Entity g_pool[POOL_SIZE];

static const char* list_error_str(ListError err) {
    switch (err) {
        case LIST_OK:                return "OK";
        case LIST_ERR_OUT_OF_BOUNDS: return "OUT_OF_BOUNDS";
        case LIST_ERR_ALREADY_LINKED:return "ALREADY_LINKED (UAF/double-free!)";
        case LIST_ERR_NOT_LINKED:    return "NOT_LINKED";
        case LIST_ERR_EMPTY:         return "EMPTY";
        default:                     return "UNKNOWN";
    }
}

static void print_node_state(const char* label, ListAddr addr, size_t node_off) {
    Node *n = get_node(addr, node_off);
    printf("%s addr=%p node{next=%p prev=%p} is_linked=%d\n",
           label, (void*)addr, (void*)n->next, (void*)n->prev, (int)node_is_linked(n));
}


int main(void) {
    printf("=== Safe List UAF Detection Demo ===\n\n");

    /* Set up bounds for our memory pool */
    Bounds pool_bounds = {
        .start = PTR_TO_ADDR(&g_pool[0]),
        .end   = PTR_TO_ADDR(&g_pool[POOL_SIZE])
    };

    size_t node_off = NODE_OFFSET(Entity, node);

    /* Initialize free list with all entities */
    FreeList freelist;
    free_list_init(&freelist, pool_bounds);
    free_list_init_range(&freelist, node_off, sizeof(Entity), POOL_SIZE);

    /* Initialize work queue */
    SafeQueue work_queue;
    safe_queue_init(&work_queue, pool_bounds);

    printf("Pool address range: %p - %p\n", (void*)pool_bounds.start, (void*)pool_bounds.end);
    printf("Node offset in Entity: %zu bytes\n\n", node_off);

    /* --------------------------------------------------------
     * Test 1: Normal allocation and queueing
     * -------------------------------------------------------- */
    printf("--- Test 1: Normal alloc -> queue -> dequeue -> free ---\n");

    ListAddr addr1 = LIST_NULL;
    ListError err = free_list_alloc(&freelist, node_off, &addr1);
    printf("Alloc entity: %s (addr=%p)\n", list_error_str(err), (void*)addr1);

    Entity *e1 = ADDR_TO_PTR(Entity, addr1);
    e1->id = 1;
    strcpy(e1->name, "Entity One");

    err = safe_queue_push_back(&work_queue, addr1, node_off);
    printf("Push to queue: %s\n", list_error_str(err));

    ListAddr popped = LIST_NULL;
    err = safe_queue_pop_front(&work_queue, node_off, &popped);
    printf("Pop from queue: %s (addr=%p)\n", list_error_str(err), (void*)popped);

    err = free_list_free(&freelist, popped, node_off);
    printf("Free entity: %s\n\n", list_error_str(err));

    /* --------------------------------------------------------
     * Test 2: Use-After-Free Detection
     * -------------------------------------------------------- */
    printf("--- Test 2: Use-After-Free Detection ---\n");

    ListAddr addr2 = LIST_NULL;
    err = free_list_alloc(&freelist, node_off, &addr2);
    printf("Alloc entity: %s (addr=%p)\n", list_error_str(err), (void*)addr2);

    Entity *e2 = ADDR_TO_PTR(Entity, addr2);
    e2->id = 2;
    strcpy(e2->name, "Entity Two");

    /* Free it */
    err = free_list_free(&freelist, addr2, node_off);
    printf("Free entity: %s\n", list_error_str(err));

    /* Now try to use it (UAF!) */
    printf("Attempting UAF - pushing freed memory to queue...\n");
    err = safe_queue_push_back(&work_queue, addr2, node_off);
    printf("Result: %s <-- UAF CAUGHT!\n\n", list_error_str(err));

    /* --------------------------------------------------------
     * Test 3: Double-Free Detection
     * -------------------------------------------------------- */
    printf("--- Test 3: Double-Free Detection ---\n");

    ListAddr addr3 = LIST_NULL;
    err = free_list_alloc(&freelist, node_off, &addr3);
    printf("Alloc entity: %s (addr=%p)\n", list_error_str(err), (void*)addr3);

    err = free_list_free(&freelist, addr3, node_off);
    printf("Free entity (1st): %s\n", list_error_str(err));

    printf("Attempting double-free...\n");
    err = free_list_free(&freelist, addr3, node_off);
    printf("Result: %s <-- DOUBLE-FREE CAUGHT!\n\n", list_error_str(err));

    /* --------------------------------------------------------
     * Test 4: Double-Insert Detection
     * -------------------------------------------------------- */
    printf("--- Test 4: Double-Insert Detection ---\n");

    ListAddr addr4 = LIST_NULL;
    err = free_list_alloc(&freelist, node_off, &addr4);
    printf("Alloc entity: %s (addr=%p)\n", list_error_str(err), (void*)addr4);

    err = safe_queue_push_back(&work_queue, addr4, node_off);
    printf("Push to queue (1st): %s\n", list_error_str(err));

    printf("Attempting double-insert...\n");
    err = safe_queue_push_back(&work_queue, addr4, node_off);
    printf("Result: %s <-- DOUBLE-INSERT CAUGHT!\n\n", list_error_str(err));

    /* Clean up */
    safe_queue_pop_front(&work_queue, node_off, NULL);

    /* --------------------------------------------------------
     * Test 5: Out-of-Bounds Detection
     * -------------------------------------------------------- */
    printf("--- Test 5: Out-of-Bounds Detection ---\n");

    ListAddr bad_addr = 0x12345678;
    printf("Attempting to push invalid address %p...\n", (void*)bad_addr);
    err = safe_queue_push_back(&work_queue, bad_addr, node_off);
    printf("Result: %s <-- OUT-OF-BOUNDS CAUGHT!\n\n", list_error_str(err));

    /* --------------------------------------------------------
     * Test 6: State diagram demonstration
     * -------------------------------------------------------- */
    printf("--- Test 6: State Transitions ---\n");
    printf("Showing node.is_linked() through lifecycle:\n\n");

    ListAddr addr5 = LIST_NULL;
    free_list_alloc(&freelist, node_off, &addr5);
    Entity *e5 = ADDR_TO_PTR(Entity, addr5);
    Node *n5 = &e5->node;

    printf("After ALLOC:    is_linked=%d (unlinked, ready to use)\n", node_is_linked(n5));

    safe_queue_push_back(&work_queue, addr5, node_off);
    printf("After ENQUEUE:  is_linked=%d (in work queue)\n", node_is_linked(n5));

    safe_queue_pop_front(&work_queue, node_off, NULL);
    printf("After DEQUEUE:  is_linked=%d (unlinked, can reuse or free)\n", node_is_linked(n5));

    free_list_free(&freelist, addr5, node_off);
    printf("After FREE:     is_linked=%d (in free list - UAF attempts blocked)\n", node_is_linked(n5));

    free_list_alloc(&freelist, node_off, &addr5);
    printf("After RE-ALLOC: is_linked=%d (unlinked again, safe to use)\n\n", node_is_linked(n5));


    /* --------------------------------------------------------
     * Test 6: GAP - Free-list-empty breaks "freed => linked" invariant
     * -------------------------------------------------------- */
    printf("--- Test 6: GAP - Free-list-empty breaks linked marking ---\n");

    {
        FreeList fl;
        free_list_init(&fl, pool_bounds);
        free_list_init_range(&fl, node_off, sizeof(Entity), POOL_SIZE);

        /* Drain the free list completely */
        ListAddr addrs[POOL_SIZE];
        for (size_t i = 0; i < POOL_SIZE; i++) {
            ListError e = free_list_alloc(&fl, node_off, &addrs[i]);
            printf("Drain alloc[%zu]: %s (addr=%p)\n", i, list_error_str(e), (void*)addrs[i]);
        }
        printf("After draining: fl.top=%p (expected NULL)\n", (void*)fl.top);

        /* Now fl.top == NULL, so free_list_free() writes next=NULL and prev=NULL.
           node_is_linked() becomes false even though the node is on the free list. */
        ListAddr victim = addrs[0];

        ListError e1 = free_list_free(&fl, victim, node_off);
        printf("free(victim) with empty freelist: %s\n", list_error_str(e1));
        print_node_state("victim after 1st free:", victim, node_off);

        ListError e2 = free_list_free(&fl, victim, node_off);
        printf("double-free(victim) immediately: %s  <-- BUG if OK\n", list_error_str(e2));
        print_node_state("victim after 2nd free:", victim, node_off);

        /* Consequence: allocator can return the same address twice */
        ListAddr a1 = LIST_NULL, a2 = LIST_NULL;
        ListError ea1 = free_list_alloc(&fl, node_off, &a1);
        ListError ea2 = free_list_alloc(&fl, node_off, &a2);
        printf("alloc #1 after double-free: %s (addr=%p)\n", list_error_str(ea1), (void*)a1);
        printf("alloc #2 after double-free: %s (addr=%p)  <-- BUG if same as #1\n\n", list_error_str(ea2), (void*)a2);
    }

    /* --------------------------------------------------------
     * Test 7: GAP - safe_queue_remove() accepts "linked anywhere"
     * -------------------------------------------------------- */
    printf("--- Test 7: GAP - Removing a freed node corrupts the queue ---\n");

    {
        FreeList fl;
        free_list_init(&fl, pool_bounds);
        free_list_init_range(&fl, node_off, sizeof(Entity), POOL_SIZE);

        SafeQueue q;
        safe_queue_init(&q, pool_bounds);

        ListAddr x = LIST_NULL, y = LIST_NULL;
        free_list_alloc(&fl, node_off, &x);
        free_list_alloc(&fl, node_off, &y);

        safe_queue_push_back(&q, x, node_off);

        printf("Queue before: head=%p tail=%p len=%zu\n", (void*)q.head, (void*)q.tail, q.len);

        /* y is NOT in the queue, but we free it (so it becomes linked in the free list). */
        free_list_free(&fl, y, node_off);
        print_node_state("y after free:", y, node_off);

        /* This should really be NOT_LINKED (not a member of q),
           but safe_queue_remove() only checks node_is_linked(), not list ownership. */
        ListError er = safe_queue_remove(&q, y, node_off);
        printf("safe_queue_remove(y): %s  <-- BUG if OK\n", list_error_str(er));

        printf("Queue after:  head=%p tail=%p len=%zu (expected head=%p tail=%p len=1)\n\n",
               (void*)q.head, (void*)q.tail, q.len, (void*)x, (void*)x);
    }

    /* --------------------------------------------------------
     * Test 8: GAP - addr can be in-bounds while (addr + node_off) is out-of-bounds
     * -------------------------------------------------------- */
    printf("--- Test 8: GAP - In-bounds addr but out-of-bounds node_off ---\n");

    {
        SafeQueue q8;
        safe_queue_init(&q8, pool_bounds);
        ListAddr addr = pool_bounds.start; /* definitely in bounds */
        size_t bad_off = (size_t)(pool_bounds.end - addr) + 16; /* forces addr+bad_off > end */
        ListAddr node_ptr = PTR_TO_ADDR(get_node(addr, bad_off));

        printf("bounds_contains(addr)=%d\n", bounds_contains(&pool_bounds, addr));
        printf("addr=%p, end=%p\n", (void*)addr, (void*)pool_bounds.end);
        printf("bad_off=%zu => get_node(addr,bad_off)=%p\n", bad_off, (void*)node_ptr);

        if (node_ptr >= pool_bounds.end) {
            printf("Result: get_node() points PAST the pool bounds (would be OOB dereference if used in push/remove).\n\n");
        } else {
            printf("Unexpected: computed node pointer still in bounds (adjust bad_off if this happens).\n\n");
        }

        printf("Attempting safe_queue_push_back(addr, bad_off)...\n");
        ListError e = safe_queue_push_back(&q8, addr, bad_off);
        printf("Result: %s (expected OUT_OF_BOUNDS)\n", list_error_str(e));
    }

    printf("=== All tests complete ===\n");

    return 0;
}