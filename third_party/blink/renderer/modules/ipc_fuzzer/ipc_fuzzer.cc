#include "third_party/blink/renderer/modules/ipc_fuzzer/ipc_fuzzer.h"
#include "base/logging.h"
#include "third_party/blink/renderer/modules/ipc_fuzzer/ipc_fuzzer_core.h"
// #include "third_party/blink/renderer/core/frame/local_dom_window.h"
// #include "third_party/blink/renderer/core/frame/local_frame.h"
// #include "third_party/blink/renderer/core/frame/local_frame_client.h"
// #include "third_party/blink/public/mojom/frame/frame.mojom-blink.h"

namespace blink {
void IPCFuzzer::send_detach(ExecutionContext* context) {
  // DLOG(INFO) << "detach frame";
  // IPCFuzzerCore::GetInstance()->send_detach();
  // auto* window = DynamicTo<LocalDOMWindow>(context);
  // // window->GetFrame()->GetLocalFrameHostRemote().Detach();
  // window->GetFrame()->GetLocalFrameHostRemote().DidFailLoadWithError(KURL("http://127.0.0.1:8080"), -1);
}
void IPCFuzzer::mutate_url(const String& new_url) {
  IPCFuzzerCore::GetInstance()->enqueue_mutation(
      Mutation::TARGET::URL, Mutation::KIND::REPLACE_WHOLE, new_url);
}

void IPCFuzzer::mutate_url_replace_host(const String& new_host) {
  IPCFuzzerCore::GetInstance()->enqueue_mutation(
      Mutation::TARGET::URL, Mutation::KIND::REPLACE_HOST, new_host);
}
// void IPCFuzzer::mutate_origin(const String& new_url) {
//   IPCFuzzerCore::GetInstance()->enqueue_mutation(
//       Mutation::TARGET::ORIGIN, Mutation::KIND::REPLACE_WHOLE, new_url);
// }
void IPCFuzzer::mutate_origin_replace_host(const String& new_host) {
  IPCFuzzerCore::GetInstance()->enqueue_mutation(
      Mutation::TARGET::ORIGIN, Mutation::KIND::REPLACE_HOST, new_host);
}
void IPCFuzzer::mutate_site_for_cookies(const String& new_url) {
  // IPCFuzzerCore::GetInstance()->enqueue_mutation(
  //     Mutation::TARGET::SITE_FOR_COOKIES, Mutation::KIND::REPLACE_WHOLE,
  //     new_url);
}
void IPCFuzzer::mutate_site_for_cookies_replace_host(const String& new_host) {
  // IPCFuzzerCore::GetInstance()->enqueue_mutation(
  //     Mutation::TARGET::SITE_FOR_COOKIES, Mutation::KIND::REPLACE_HOST,
  //     new_host);
}
void IPCFuzzer::mutate_schemeful_site(const String& new_url) {
  // IPCFuzzerCore::GetInstance()->enqueue_mutation(
  //     Mutation::TARGET::SCHEMEFUL_SITE, Mutation::KIND::REPLACE_WHOLE, new_url);
}
void IPCFuzzer::mutate_schemeful_site_replace_host(const String& new_host) {
  // IPCFuzzerCore::GetInstance()->enqueue_mutation(
  //     Mutation::TARGET::SCHEMEFUL_SITE, Mutation::KIND::REPLACE_HOST, new_host);
}
void IPCFuzzer::mutate_storage_key(const String& new_url) {
  // IPCFuzzerCore::GetInstance()->enqueue_mutation(
  //     Mutation::TARGET::STORAGE_KEY, Mutation::KIND::REPLACE_WHOLE, new_url);
}
void IPCFuzzer::mutate_storage_key_replace_host(const String& new_host) {
  // IPCFuzzerCore::GetInstance()->enqueue_mutation(
  //     Mutation::TARGET::STORAGE_KEY, Mutation::KIND::REPLACE_HOST, new_host);
}
String IPCFuzzer::mutations() {
  return IPCFuzzerCore::GetInstance()->list_mutations();
}

Vector<String> IPCFuzzer::leak() {
  return IPCFuzzerCore::GetInstance()->leak();
}

bool IPCFuzzer::check_isolation(const String& site_url){
  return IPCFuzzerCore::GetInstance()->check_isolation(site_url);
}

void IPCFuzzer::deactivate_renderer_checks(){
  IPCFuzzerCore::GetInstance()->deactivate_renderer_checks();
}

void IPCFuzzer::activate_leak_sanitizer(){
  IPCFuzzerCore::GetInstance()->activate_leak_sanitizer();
}

}  // namespace blink
