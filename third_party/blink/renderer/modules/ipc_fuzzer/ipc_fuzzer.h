#ifndef THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER_IPC_FUZZER_H_
#define THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER_IPC_FUZZER_H_

#include "third_party/blink/renderer/platform/bindings/script_wrappable.h"
#include "third_party/blink/renderer/modules/modules_export.h"
// #include "third_party/blink/renderer/platform/bindings/script_state.h"
#include "third_party/blink/renderer/core/execution_context/execution_context.h"

// this is a wrapper around IPCFuzzerCore that exposes the JS API

namespace blink {

class IPCFuzzer final: public ScriptWrappable {
  DEFINE_WRAPPERTYPEINFO();

 public:
  static void send_detach(ExecutionContext* context);
  static void mutate_url(const String& new_url);
  static void mutate_url_replace_host(const String& new_host);
  // static void mutate_origin(const String& new_url);
  static void mutate_origin_replace_host(const String& new_host);
  static void mutate_site_for_cookies(const String& new_url);
  static void mutate_site_for_cookies_replace_host(const String& new_host);
  static void mutate_schemeful_site(const String& new_url);
  static void mutate_schemeful_site_replace_host(const String& new_host);
  static void mutate_storage_key(const String& new_url);
  static void mutate_storage_key_replace_host(const String& new_host);
  static String mutations();
  static Vector<String> leak();
  static bool check_isolation(const String& site_url);
  static void deactivate_renderer_checks();
  static void activate_leak_sanitizer();
};
}  // namespace blink
#endif // THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER_IPC_FUZZER_H_
