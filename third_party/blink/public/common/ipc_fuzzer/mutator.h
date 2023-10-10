// COPYRIGHT 2023 Jan Niklas Drescher

#ifndef THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_MUTATOR_H_
#define THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_MUTATOR_H_

#include <memory>
// #include "net/cookies/site_for_cookies.h"
#include "third_party/blink/public/common/ipc_fuzzer/mutation.h"
#include "url/gurl.h"
#include "url/origin.h"

// #include "third_party/blink/renderer/platform/network/blink_schemeful_site.h"
// #include "third_party/blink/renderer/platform/storage/blink_storage_key.h"
// #include "third_party/blink/renderer/platform/weborigin/kurl.h"
// #include "third_party/blink/renderer/platform/weborigin/security_origin.h"

namespace blink {
class Mutator {
 public:
  static std::unique_ptr<GURL> mutate_url(const GURL& url,
                                                const Mutation& mutation);

  static std::unique_ptr<::url::Origin> mutate_origin(const ::url::Origin& origin, const Mutation& mutation);

  // return scoped_refptr because that is used by all Mojo functions
  //   static ::scoped_refptr<const SecurityOrigin> mutate_security_origin(
  //       const ::scoped_refptr<const SecurityOrigin>& security_origin,
  //       const Mutation& mutation);

  //   // return optional because that is used by all Mojo functions
  //   static absl::optional<BlinkSchemefulSite> mutate_schemeful_site(
  //       const absl::optional<BlinkSchemefulSite>& schemeful_site,
  //       const Mutation& mutation);

  //   static std::unique_ptr<const ::net::SiteForCookies>
  //   mutate_site_for_cookies(
  //       const ::net::SiteForCookies& site_for_cookies,
  //       const Mutation& mutation);

  //   static std::unique_ptr<const BlinkStorageKey> mutate_storage_key(
  //       const BlinkStorageKey& storage_key,
  //       const Mutation& mutation);

 private:
  static std::unique_ptr<GURL> url_replace_host(const GURL& url,
                                                const GURL& replacement);

  static std::unique_ptr<GURL> url_replace_inner_host(const GURL& url,
                                                      const GURL& replacement);

  static std::unique_ptr<::url::Origin> origin_replace_host(const ::url::Origin& origin,
                                                    const GURL& replacement);

  //   static absl::optional<BlinkSchemefulSite>
  //   schemeful_site_replace_host(
  //       const absl::optional<BlinkSchemefulSite>& schemeful_site,
  //       const KURL& replacement);

  //   static std::unique_ptr<::net::SiteForCookies>
  //   site_for_cookies_replace_host(
  //       const ::net::SiteForCookies& site_for_cookies,
  //       const KURL& replacement);

  //   static std::unique_ptr<BlinkStorageKey> storage_key_replace_host(
  //       const BlinkStorageKey& storage_key,
  //       const KURL& replacement);

  //   static std::unique_ptr<BlinkStorageKey> create_storage_key(
  //       const KURL& url);
  //   static std::unique_ptr<BlinkStorageKey> create_storage_key(
  //       const KURL& url,
  //       mojom::AncestorChainBit ancestor_chain_bit);

  static bool can_replace_host(const GURL& url);
  static bool can_replace_inner_host(const GURL& url);
  //   static bool can_replace_host(
  //       const ::scoped_refptr<const SecurityOrigin>& security_origin);
  //   static bool can_replace_host(
  //       const absl::optional<BlinkSchemefulSite>& schemeful_site);
  //   static bool can_replace_host(const ::net::SiteForCookies&
  //   site_for_cookies);
};

}  // namespace blink

#endif  // THIRD_PARTY_BLINK_PUBLIC_COMMON_IPC_FUZZER_MUTATOR_H_
