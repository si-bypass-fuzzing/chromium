// COPYRIGHT 2023 Jan Niklas Drescher

#ifndef THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_RENDER_PROCESS_INDICATOR_H_
#define THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_RENDER_PROCESS_INDICATOR_H_

#include <memory>
#include "base/memory/singleton.h"

namespace base {
template <typename T>
struct DefaultSingletonTraits;
}

namespace blink {
class RenderProcessIndicator {
 public:
  ~RenderProcessIndicator();

  static RenderProcessIndicator* GetInstance();

  RenderProcessIndicator(const RenderProcessIndicator&) = delete;
  RenderProcessIndicator& operator=(const RenderProcessIndicator&) = delete;

  void set_renderer();
  void crash_if_renderer(std::string interface);

 private:
  bool is_renderer = false;
  RenderProcessIndicator();
  friend struct ::base::DefaultSingletonTraits<RenderProcessIndicator>;
};

}  // namespace blink

#endif  // THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_RENDER_PROCESS_INDICATOR_H_
