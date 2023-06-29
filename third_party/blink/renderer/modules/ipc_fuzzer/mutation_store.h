#ifndef THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER_MUTATION_STORE_H_
#define THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER_MUTATION_STORE_H_

#include <memory>
#include "base/synchronization/lock.h"
#include "third_party/blink/renderer/modules/ipc_fuzzer/mutation.h"

namespace blink {
class MutationStore {
 public:
  MutationStore();
  ~MutationStore();

  void enqueue(Mutation::TARGET target, Mutation::KIND kind, WTF::String url);
  void enqueue(Mutation mutation);

  std::unique_ptr<Mutation> dequeue_match(const Mutation::TARGET& target);
  std::unique_ptr<Mutation> dequeue();
  WTF::String to_string();

 private:
  base::Lock lock_;
  WTF::Vector<std::unique_ptr<Mutation>> mutations_;
};

}  // namespace blink

#endif  // THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER_MUTATION_STORE_H_
