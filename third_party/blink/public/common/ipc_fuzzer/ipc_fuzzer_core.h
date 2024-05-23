// COPYRIGHT 2023 Jan Niklas Drescher

#ifndef THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_IPC_FUZZER_CORE_H_
#define THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_IPC_FUZZER_CORE_H_

#include <memory>
#include "base/memory/singleton.h"
#include "third_party/blink/public/common/ipc_fuzzer/mutation.h"
#include "third_party/blink/public/common/ipc_fuzzer/mutation_store.h"
#include "url/gurl.h"
#include "url/origin.h"
// #include "content/common/frame.mojom.h"
#include "content/common/frame.mojom.h"
#include "services/network/public/mojom/url_request.mojom.h"
#include "third_party/blink/public/mojom/fetch/fetch_api_request.mojom.h"
#include "third_party/blink/public/mojom/frame/remote_frame.mojom.h"

// #include "net/cookies/site_for_cookies.h"
// #include "third_party/blink/renderer/modules/ipc_fuzzer/url_store.h"
// #include "third_party/blink/renderer/platform/network/blink_schemeful_site.h"
// #include "third_party/blink/renderer/platform/storage/blink_storage_key.h"
// #include "third_party/blink/renderer/platform/weborigin/kurl.h"
// #include "third_party/blink/renderer/platform/weborigin/security_origin.h"

namespace base {
template <typename T>
struct DefaultSingletonTraits;
}

namespace blink {
    #define MAGIC_LENGTH 32
    extern char magicString[MAGIC_LENGTH+1];

    extern void leak_sanitizer(const char* data, size_t data_len);
    bool containsMagicString(const char* data, size_t data_len);
    char* hexDump(const char* data, size_t len);
    void appendHex(char *&str, int &len, int &cap, unsigned char byte);
    void appendChar(char *&str, int &len, int &cap, char c);

class IPCFuzzerCore {
  friend class BlinkIPCFuzzerCore;

 public:
  ~IPCFuzzerCore();

  static IPCFuzzerCore* GetInstance();

  IPCFuzzerCore(const IPCFuzzerCore&) = delete;
  IPCFuzzerCore& operator=(const IPCFuzzerCore&) = delete;

  // JS bindings
  void enqueue_mutation(Mutation::TARGET target,
                        Mutation::KIND kind,
                        std::string url);
  void send_detach();

  bool check_isolation(const std::string& schemeful_site);

  void deactivate_renderer_checks();
  bool checks_deactivated = false;

  void activate_leak_sanitizer();

  // fuzzer hooks

  //   std::unique_ptr<const KURL> mutate_kurl_hook(const KURL& url);

  std::unique_ptr<const ::GURL> mutate_gurl_hook(const ::GURL& url);

  ::scoped_refptr<const SecurityOrigin> mutate_security_origin_hook(
      const ::scoped_refptr<const SecurityOrigin>& security_origin);

  //   std::optional<BlinkSchemefulSite> mutate_schemeful_site_hook(
  //       const std::optional<BlinkSchemefulSite>& schemeful_site);

  //   std::unique_ptr<const ::net::SiteForCookies>
  //   mutate_site_for_cookies_hook(
  //       const ::net::SiteForCookies& site_for_cookies);

  //   std::unique_ptr<const BlinkStorageKey> mutate_storage_key_hook(
  //       const BlinkStorageKey& storage_key);

  std::unique_ptr<const ::url::Origin> mutate_origin_hook(
      const ::url::Origin& origin);

  void mutate_open_url_params_ptr_hook(::blink::mojom::OpenURLParamsPtr& ptr);
  void mutate_fetch_api_request_ptr_hook(
      ::blink::mojom::FetchAPIRequestPtr& ptr);

  void mutate_trusted_url_request_params_ptr_hook(
      ::network::mojom::TrustedUrlRequestParamsPtr& ptr);
  void mutate_url_request_ptr_hook(::network::mojom::URLRequestPtr& ptr);

  void mutate_create_new_window_params_ptr_hook(
      ::content::mojom::CreateNewWindowParamsPtr& ptr);

  void mutate_did_commit_provisional_load_params_ptr_hook(
      ::content::mojom::DidCommitProvisionalLoadParamsPtr& ptr);

 private:
  IPCFuzzerCore();
  friend struct ::base::DefaultSingletonTraits<IPCFuzzerCore>;

  MutationStore url_mutation_store_;
  MutationStore security_origin_mutation_store_;
  MutationStore schemeful_site_mutation_store_;
  MutationStore site_for_cookies_mutation_store_;
  MutationStore storage_key_mutation_store_;

  base::Lock lock_;
  std::optional<std::string> locked_site_;
};

}  // namespace blink

#endif  // THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_IPC_FUZZER_CORE_H_
