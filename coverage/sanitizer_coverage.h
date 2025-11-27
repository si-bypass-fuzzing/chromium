// sanitizer coverage creates a 

#ifndef COVERAGE_SANITIZER_COVERAGE_H_
#define COVERAGE_SANITIZER_COVERAGE_H_

#include <stdint.h>

extern "C" {
  void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop);
  void __sanitizer_cov_trace_pc_guard(uint32_t *guard);
}

struct shmem_data {
  uint32_t num_edges;
  unsigned char edges[];
};

static bool edges_initialized = false;
static bool coverage_activated = false;
static bool browser_coverage_activated = false;
static uint32_t *edges_start = nullptr;
static uint32_t *edges_stop = nullptr;

void map_shmem(const char* id, shmem_data** shmem);
void activate_coverage_all();
void activate_coverage_browser();
void init_edges(uint32_t *start, uint32_t *stop);

#endif  // COVERAGE_SANITIZER_COVERAGE_H_