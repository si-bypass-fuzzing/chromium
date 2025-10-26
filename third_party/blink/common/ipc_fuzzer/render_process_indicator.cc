// COPYRIGHT 2023 Jan Niklas Drescher

#include "third_party/blink/public/common/ipc_fuzzer/render_process_indicator.h"
#include "base/logging.h"

namespace blink {

RenderProcessIndicator* RenderProcessIndicator::GetInstance() {
  return ::base::Singleton<RenderProcessIndicator>::get();
}

RenderProcessIndicator::RenderProcessIndicator() {}

RenderProcessIndicator::~RenderProcessIndicator() = default;

void RenderProcessIndicator::set_renderer() {
  LOG(ERROR) << "SET RENDERER";
  is_renderer = true;
}

void RenderProcessIndicator::crash_if_renderer(std::string interface) {
  DCHECK(!is_renderer);

  if (is_renderer) {
    LOG(ERROR) << "Exploding Handle " << interface;
    _exit(1);
  }
}

}  // namespace blink
