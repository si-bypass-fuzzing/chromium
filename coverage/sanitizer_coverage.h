// sanitizer coverage creates a 

#ifndef COVERAGE_SANITIZER_COVERAGE_H_
#define COVERAGE_SANITIZER_COVERAGE_H_

#include <stdint.h>

extern "C" {
 void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop);
 void __sanitizer_cov_trace_pc_guard(uint32_t *guard);
}

static bool coverage_activated = false;
static uint32_t *edges_start = nullptr;
static uint32_t *edges_stop = nullptr;

void activate_coverage();
void init_edges(uint32_t *start, uint32_t *stop);

#endif  // COVERAGE_SANITIZER_COVERAGE_H_