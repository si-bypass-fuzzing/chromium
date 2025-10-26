#include "third_party/blink/public/common/ipc_fuzzer/mutation.h"

namespace blink {
std::string Mutation::to_string() const {
  std::string target_str;
  switch (target_) {
    case Mutation::TARGET::URL:
      target_str = "URL";
      break;
    case Mutation::TARGET::ORIGIN:
      target_str = "ORIGIN";
      break;
    case Mutation::TARGET::SITE_FOR_COOKIES:
      target_str = "SITE_FOR_COOKIES";
      break;
    case Mutation::TARGET::SCHEMEFUL_SITE:
      target_str = "SCHEMEFUL_SITE";
      break;
    case Mutation::TARGET::STORAGE_KEY:
      target_str = "STORAGE_KEY";
      break;
  }

  std::string kind_str;
  switch (kind_) {
    case Mutation::KIND::REPLACE_HOST:
      kind_str = "REPLACE_HOST";
      break;
    case Mutation::KIND::REPLACE_WHOLE:
      kind_str = "REPLACE_WHOLE";
      break;
  }

  std::string result = std::string("{'target':'") + target_str +
                       std::string("', 'kind':'") + kind_str +
                       std::string("', 'url':'") + url_.possibly_invalid_spec() +
                       std::string("'}");
  return result;
}

}  // namespace blink
