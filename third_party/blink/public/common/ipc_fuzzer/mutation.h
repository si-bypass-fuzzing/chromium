// COPYRIGHT 2023 Jan Niklas Drescher

#ifndef THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_MUTATION_H_
#define THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_MUTATION_H_

// #include "third_party/blink/renderer/platform/weborigin/::GURL.h"
#include <string>
#include "url/gurl.h"

namespace blink {

class Mutation {
 public:
  enum class TARGET {
    URL,
    ORIGIN,
    SITE_FOR_COOKIES,
    SCHEMEFUL_SITE,
    STORAGE_KEY,
  };

  enum class KIND {
    REPLACE_HOST,
    REPLACE_WHOLE,
  };

  Mutation(TARGET target, KIND kind, ::GURL url)
      : target_(target), kind_(kind), url_(url) {}

  const TARGET& get_target() const { return target_; }
  const KIND& get_kind() const { return kind_; }
  const ::GURL& get_url() const { return url_; }
  std::string to_string() const;

 private:
  TARGET target_;
  KIND kind_;
  ::GURL url_;
};
}  // namespace blink

#endif  // THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_MUTATION_H_
