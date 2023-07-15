#ifndef THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_MUTATION_STORE_H_
#define THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_MUTATION_STORE_H_

#include <memory>
#include <vector>
#include "base/synchronization/lock.h"
#include "third_party/blink/public/common/ipc_fuzzer/mutation.h"

namespace blink {
class MutationStore {
 public:
  MutationStore();
  ~MutationStore();

  void enqueue(Mutation::TARGET target, Mutation::KIND kind, std::string url);
  void enqueue(Mutation mutation);

  std::unique_ptr<Mutation> dequeue_match(const Mutation::TARGET& target);
  std::unique_ptr<Mutation> dequeue();
  std::string to_string();

 private:
  base::Lock lock_;
  std::vector<std::unique_ptr<Mutation>> mutations_;
};

}  // namespace blink

#endif  // THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_MUTATION_STORE_H_
