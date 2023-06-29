#include "third_party/blink/renderer/modules/ipc_fuzzer/url_store.h"
#include "base/logging.h"

namespace blink {
UrlStore::UrlStore() = default;
UrlStore::~UrlStore() = default;

void UrlStore::store(const KURL& url) {
  if (url.IsNull()) {
    return;
  }

  lock_.Acquire();
  WTF::String s = url.GetString();
  urls_.insert(s);
  lock_.Release();
}

WTF::Vector<WTF::String> UrlStore::get() {
  lock_.Acquire();
  WTF::Vector<WTF::String> result; // urls_
  lock_.Release();
  return result;
}

}  // namespace blink
