#include "coverage/sanitizer_coverage.h"

#include <fcntl.h> /* For O_* constants */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h> /* For mode constants */
#include <unistd.h>

#define SHM_SIZE 0x100000
#define MAX_EDGES ((SHM_SIZE - 4) * 8)

struct shmem_data* cov_all = nullptr;
struct shmem_data* cov_browser = nullptr;

static const bool once = [](){
        activate_coverage_all();
        return true;
    } ();

#define NO_SANITIZE __attribute__((no_sanitize("all")))

NO_SANITIZE void __sanitizer_cov_trace_pc_guard_init(uint32_t* start,
                                                     uint32_t* stop) {
  edges_start = start;
  edges_stop = stop;
  fprintf(stderr, "[COV] __sanitizer_cov_trace_pc_guard_init %ld %p %p\n", stop-start, start, stop);
}

NO_SANITIZE void __sanitizer_cov_trace_pc_guard(uint32_t* guard) {
  if (coverage_activated == true && *guard != 0) {
    uint32_t index = *guard;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
    cov_all->edges[index / 8] |= 1 << (index % 8);
    if (browser_coverage_activated) {
      cov_browser->edges[index / 8] |= 1 << (index % 8);
    }
#pragma clang diagnostic pop
    *guard = 0;
  }
}

NO_SANITIZE void map_shmem(const char* id, shmem_data** shmem) {
    if (!edges_start || !edges_stop) {
    fprintf(stderr,
            "[COV] __sanitizer_cov_trace_pc_guard_init was not called!\n");
    return;
  }

  if (*shmem) {
    fprintf(stderr, "[COV] Multiple initialization of shmem\n");
    _exit(-1);
  }

  const char* shm_key = getenv(id);
  fprintf(stderr, "[COV] shm_key: %s\n", shm_key);
  if (!shm_key) {
    fprintf(stderr, "[COV] No shared memory bitmap available\n");
    return;
  }

  // Create and open shared memory object
  int fd = shm_open(shm_key,  O_RDWR, 0666); //O_CREAT |
  if (fd <= -1) {
    perror("shm_open");
    fprintf(stderr, "[COV] Failed to open shared memory region\n");
    _exit(-1);
  }

  // Set size of shared memory object
  // if (ftruncate(fd, SHM_SIZE) == -1) {
  //     perror("ftruncate");
  //     fprintf(stderr, "[COV] Failed to ftruncate shared memory object\n");
  //     close(fd);
  //     _exit(-1);
  // }

  // Map shared memory object into address space
  *shmem = (shmem_data*) mmap(nullptr, SHM_SIZE, PROT_READ | PROT_WRITE,
                                    MAP_SHARED, fd, 0);
  if (*shmem == MAP_FAILED) {
    perror("mmap");
    fprintf(stderr, "[COV] Failed to mmap shared memory region\n");
    _exit(-1);
  }

  init_edges(edges_start, edges_stop);
  (*shmem)->num_edges = static_cast<uint32_t>(edges_stop - edges_start);

  fprintf(stderr,
          "[COV] edge counters initialized. Shared memory: %s with %u edges\n",
          shm_key, (*shmem)->num_edges);
}

NO_SANITIZE void activate_coverage_browser() {
  map_shmem("COV_BROWSER_SHM_ID", &cov_browser);
  browser_coverage_activated = true;
}

NO_SANITIZE void activate_coverage_all() {
  map_shmem("COV_ALL_SHM_ID", &cov_all);
  coverage_activated = true;
}

NO_SANITIZE void init_edges(uint32_t* start, uint32_t* stop) {
  if (edges_initialized){
    return;
  }
  edges_initialized = true;
  if (!start || !stop) {
    return;
  }

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunsafe-buffer-usage"
  uint32_t N = 0;
  for (uint32_t* x = start; x < stop && N < MAX_EDGES; x++) {
    *x = ++N;
  }
#pragma clang diagnostic pop
}