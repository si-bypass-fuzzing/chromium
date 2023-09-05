// COPYRIGHT 2023 Jan Niklas Drescher

#ifndef THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER__IPC_FUZZER_CORE_H_
#define THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER__IPC_FUZZER_CORE_H_

#include <memory>
#include "base/memory/singleton.h"
#include "third_party/blink/public/common/ipc_fuzzer/mutation.h"
#include "net/cookies/site_for_cookies.h"
// #include "third_party/blink/renderer/modules/ipc_fuzzer/mutation_store.h"
// #include "third_party/blink/renderer/modules/ipc_fuzzer/url_store.h"
#include "third_party/blink/renderer/platform/network/blink_schemeful_site.h"
#include "third_party/blink/renderer/platform/storage/blink_storage_key.h"
#include "third_party/blink/renderer/platform/weborigin/kurl.h"
#include "third_party/blink/renderer/platform/weborigin/security_origin.h"

#include "third_party/blink/public/mojom/frame/remote_frame.mojom-blink.h"
#include "third_party/blink/public/mojom/fetch/fetch_api_request.mojom-blink.h"
#include "services/network/public/mojom/url_request.mojom-blink.h"

namespace blink {
class BlinkIPCFuzzerCore {
 public:
//   ~BlinkIPCFuzzerCore();

//   BlinkIPCFuzzerCore(const BlinkIPCFuzzerCore&) = delete;
//   BlinkIPCFuzzerCore& operator=(const BlinkIPCFuzzerCore&) = delete;

  // JS bindings
  static void enqueue_mutation(Mutation::TARGET target,
                        Mutation::KIND kind,
                        WTF::String url);

  static void send_detach();

  // fuzzer hooks

  static std::unique_ptr<const KURL> mutate_kurl_hook(const KURL& url);

  //   std::unique_ptr<const ::GURL> mutate_gurl_hook(const GURL& url);

  static ::scoped_refptr<const SecurityOrigin> mutate_security_origin_hook(
      const ::scoped_refptr<const SecurityOrigin>& security_origin);

  static absl::optional<BlinkSchemefulSite> mutate_schemeful_site_hook(
      const absl::optional<BlinkSchemefulSite>& schemeful_site);

  static std::unique_ptr<const ::net::SiteForCookies>
  mutate_site_for_cookies_hook(const ::net::SiteForCookies& site_for_cookies);

  static std::unique_ptr<const BlinkStorageKey> mutate_storage_key_hook(
      const BlinkStorageKey& storage_key);

  //   std::unique_ptr<const ::url::Origin> mutate_origin_hook(
  //       const ::url::Origin& origin);

  static void mutate_open_url_params_ptr_hook(::blink::mojom::blink::OpenURLParamsPtr& ptr);
  static void mutate_fetch_api_request_ptr_hook(::blink::mojom::blink::FetchAPIRequestPtr& ptr);
  static void mutate_fetch_url_request_ptr_hook(::network::mojom::blink::URLRequestPtr& ptr);
  static void mutate_fetch_trusted_request_params_ptr_hook(::network::mojom::blink::TrustedUrlRequestParamsPtr& ptr);

  static std::unique_ptr<const ::network::ResourceRequest> mutate_ressource_request_hook(const ::network::ResourceRequest& request);



 private:
};

}  // namespace blink

#endif  // THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER_IPC_FUZZER_CORE_H_
