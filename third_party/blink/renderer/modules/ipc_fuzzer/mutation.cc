#include "third_party/blink/renderer/modules/ipc_fuzzer/mutation.h"

namespace blink {
WTF::String Mutation::to_string() const {
  WTF::String target_str;
  switch (target_) {
    case Mutation::TARGET::URL:
      target_str = "URL";
      break;
    case Mutation::TARGET::ORIGIN:
      target_str = "ORIGIN";
      break;
    // case Mutation::TARGET::SITE_FOR_COOKIES:
    //   target_str = "SITE_FOR_COOKIES";
    //   break;
    // case Mutation::TARGET::SCHEMEFUL_SITE:
    //   target_str = "SCHEMEFUL_SITE";
    //   break;
    // case Mutation::TARGET::STORAGE_KEY:
    //   target_str = "STORAGE_KEY";
    //   break;
  }

  WTF::String kind_str;
  switch (kind_) {
    case Mutation::KIND::REPLACE_HOST:
      kind_str = "REPLACE_HOST";
      break;
    case Mutation::KIND::REPLACE_WHOLE:
      kind_str = "REPLACE_WHOLE";
      break;
  }

  WTF::String result = WTF::String("{'target':'") + target_str +
                       WTF::String("', 'kind':'") + kind_str +
                       WTF::String("', 'url':'") + url_.GetString() + WTF::String("'}");
  return result;
}

}  // namespace ipc_fuzzer
