#ifndef THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER_URL_STORE_H_
#define THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER_URL_STORE_H_

#include <memory>
#include "base/synchronization/lock.h"
#include "third_party/blink/renderer/platform/weborigin/kurl.h"
#include "third_party/blink/renderer/platform/wtf/text/string_hash.h"
#include "third_party/blink/renderer/platform/wtf/hash_set.h"

namespace blink {
class UrlStore {
 public:
  UrlStore();
  ~UrlStore();

  void store(const KURL& url);
  WTF::Vector<WTF::String> get();

 private:
  base::Lock lock_;
  WTF::HashSet<WTF::String> urls_;
};

}  // namespace blink

#endif  // THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER_URL_STORE_H_
