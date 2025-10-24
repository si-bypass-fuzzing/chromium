// COPYRIGHT 2023 Jan Niklas Drescher

#ifndef THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER__IPC_FUZZER_CORE_H_
#define THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER__IPC_FUZZER_CORE_H_

#include <memory>
#include "base/memory/singleton.h"
// #include "net/cookies/site_for_cookies.h"
#include "third_party/blink/renderer/modules/ipc_fuzzer/mutation.h"
#include "third_party/blink/renderer/modules/ipc_fuzzer/mutation_store.h"
#include "third_party/blink/renderer/modules/ipc_fuzzer/url_store.h"
// #include "third_party/blink/renderer/platform/network/blink_schemeful_site.h" doesnt exist
// #include "third_party/blink/renderer/platform/storage/blink_storage_key.h"
#include "third_party/blink/renderer/platform/weborigin/kurl.h"
#include "third_party/blink/renderer/platform/weborigin/security_origin.h"
#include "base/optional.h"
#include "third_party/blink/public/platform/web_url.h"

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
 public:
  ~IPCFuzzerCore();

  static IPCFuzzerCore* GetInstance();

  IPCFuzzerCore(const IPCFuzzerCore&) = delete;
  IPCFuzzerCore& operator=(const IPCFuzzerCore&) = delete;

  // JS bindings
  void enqueue_mutation(Mutation::TARGET target,
                        Mutation::KIND kind,
                        WTF::String url);
  void send_detach();
  WTF::String list_mutations();
  bool check_isolation(const WTF::String& site_url);

  void register_document(const KURL& url);
  WTF::Vector<WTF::String> leak();

  void deactivate_renderer_checks();
  bool checks_deactivated = false;

  void activate_leak_sanitizer();

  // fuzzer hooks

  std::unique_ptr<const KURL> mutate_kurl_hook(const KURL& url);
  std::unique_ptr<const WebURL> mutate_web_url_hook(const WebURL& url);

  std::unique_ptr<const ::GURL> mutate_gurl_hook(const GURL& url);

  ::scoped_refptr<const SecurityOrigin> mutate_security_origin_hook(
      const ::scoped_refptr<const SecurityOrigin>& security_origin);

//   absl::optional<BlinkSchemefulSite> mutate_schemeful_site_hook(
//       const absl::optional<BlinkSchemefulSite>& schemeful_site);

//   std::unique_ptr<const ::net::SiteForCookies> mutate_site_for_cookies_hook(
//       const ::net::SiteForCookies& site_for_cookies);

//   std::unique_ptr<const BlinkStorageKey> mutate_storage_key_hook(
//       const BlinkStorageKey& storage_key);

  std::unique_ptr<const ::url::Origin> mutate_origin_hook(
      const ::url::Origin& origin);

 private:
  IPCFuzzerCore();
  friend struct ::base::DefaultSingletonTraits<IPCFuzzerCore>;

  MutationStore url_mutation_store_;
  MutationStore security_origin_mutation_store_;
//   MutationStore schemeful_site_mutation_store_;
//   MutationStore site_for_cookies_mutation_store_;
//   MutationStore storage_key_mutation_store_;
  UrlStore url_store_;

  base::Lock lock_;
  base::Optional<KURL> locked_site_;
};

}  // namespace blink

#endif  // THIRD_PARTY_BLINK_RENDERER_MODULES_IPC_FUZZER_IPC_FUZZER_CORE_H_
