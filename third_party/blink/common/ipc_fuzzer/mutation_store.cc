#include "third_party/blink/public/common/ipc_fuzzer/mutation_store.h"
#include "base/logging.h"

namespace blink {
MutationStore::MutationStore() = default;
MutationStore::~MutationStore() = default;

void MutationStore::enqueue(Mutation::TARGET target,
                            Mutation::KIND kind,
                            std::string url) {
  ::GURL parsed_url(url);
  std::unique_ptr<Mutation> mutation =
      std::make_unique<Mutation>(target, kind, std::move(parsed_url));
  DLOG(INFO) << "IPCFuzzer enqueue mutation: " << mutation->to_string();

  lock_.Acquire();
  mutations_.push_back(std::move(mutation));
  lock_.Release();
}

void MutationStore::enqueue(Mutation mutation) {
  DLOG(INFO) << "IPCFuzzer enqueue mutation: " << mutation.to_string();
  lock_.Acquire();
  mutations_.emplace_back(std::make_unique<Mutation>(std::move(mutation)));
  lock_.Release();
}

std::unique_ptr<Mutation> MutationStore::dequeue_match(
    const Mutation::TARGET& target) {
  lock_.Acquire();
  if (mutations_.size() == 0) {
    lock_.Release();
    return nullptr;
  }

  if (mutations_.front()->get_target() == target) {
    std::unique_ptr<Mutation> mutation = std::move(mutations_.front());
    mutations_.erase(mutations_.begin());
    lock_.Release();
    return mutation;
  }
  lock_.Release();
  return nullptr;
}

std::unique_ptr<Mutation> MutationStore::dequeue() {
  lock_.Acquire();
  if (mutations_.size() == 0) {
    lock_.Release();
    return nullptr;
  }

  std::unique_ptr<Mutation> mutation = std::move(mutations_.front());
  mutations_.erase(mutations_.begin());
  lock_.Release();
  return mutation;
}

std::string MutationStore::to_string() {
  std::string result = "[";
  lock_.Acquire();
  for (const auto& m : mutations_) {
    result = result + m->to_string();
    if (&m != &mutations_.back()) {
      result = result + ",";
    }
  }
  lock_.Release();
  result = result + "]";
  return result;
}

}  // namespace blink
