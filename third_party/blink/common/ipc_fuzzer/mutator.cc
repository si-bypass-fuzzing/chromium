// COPYRIGHT 2023 Jan Niklas Drescher

#include "third_party/blink/public/common/ipc_fuzzer/mutator.h"
#include "base/logging.h"
#include "url/gurl.h"
#include "url/url_canon.h"
#include "url/origin.h"


namespace blink {

std::unique_ptr<GURL> Mutator::mutate_url(const GURL& url,
                                                const Mutation& mutation) {
  std::unique_ptr<GURL> mutated = nullptr;
  switch (mutation.get_kind()) {
    case Mutation::KIND::REPLACE_HOST:
      return url_replace_host(url, mutation.get_url());
    case Mutation::KIND::REPLACE_WHOLE:
      return std::make_unique<GURL>(mutation.get_url());
  }
  // if (mutated != nullptr) {
  //   LOG(INFO) << "IPCFuzzer mutated: KURL " << *mutated;
  // }
}

std::unique_ptr<::url::Origin> Mutator::mutate_origin(
    const ::url::Origin& origin,
    const Mutation& mutation) {
  switch (mutation.get_kind()) {
    case Mutation::KIND::REPLACE_HOST:
      return origin_replace_host(origin, mutation.get_url());
    case Mutation::KIND::REPLACE_WHOLE:
      return std::make_unique<::url::Origin>(::url::Origin::Create(mutation.get_url()));
  }
}

std::unique_ptr<::url::Origin> Mutator::origin_replace_host(
    const ::url::Origin& origin,
    const GURL& replacement) {
  if (origin.opaque()) {
    return nullptr;
  }

  std::unique_ptr<const GURL> mutated_url =
      url_replace_host(origin.GetURL(), replacement);
  if (mutated_url != nullptr) {
    return std::make_unique<::url::Origin>(::url::Origin::Create(*mutated_url));
  }
  return nullptr;
}

// return optional because that is used by all Mojo functions
// std::optional<BlinkSchemefulSite> Mutator::mutate_schemeful_site(
//     const std::optional<BlinkSchemefulSite>& schemeful_site,
//     const Mutation& mutation) {
//   std::optional<BlinkSchemefulSite> mutated = std::nullopt;
//   switch (mutation.get_kind()) {
//     case Mutation::KIND::REPLACE_HOST:
//       mutated = schemeful_site_replace_host(schemeful_site,
//       KURL(mutation.get_url())); break;
//     case Mutation::KIND::REPLACE_WHOLE: {
//       auto security_origin = SecurityOrigin::CreateWithReferenceOrigin(
//           KURL(mutation.get_url()), nullptr);
//       mutated = BlinkSchemefulSite(security_origin);
//     } break;
//   }
//   // if (mutated.has_value()) {
//   //   LOG(INFO) << "IPCFuzzer mutated: BlinkSchemefulSite "
//   //              << mutated.value().GetDebugString();
//   // }
//   return mutated;
// }

// std::unique_ptr<const ::net::SiteForCookies>
// Mutator::mutate_site_for_cookies(
//     const ::net::SiteForCookies& site_for_cookies,
//     const Mutation& mutation) {
//   std::unique_ptr<const ::net::SiteForCookies> mutated = nullptr;
//   switch (mutation.get_kind()) {
//     case Mutation::KIND::REPLACE_HOST:
//       mutated =
//           site_for_cookies_replace_host(site_for_cookies,
//           KURL(mutation.get_url()));
//       break;
//     case Mutation::KIND::REPLACE_WHOLE:
//       mutated = std::make_unique<const ::net::SiteForCookies>(
//           ::net::SiteForCookies::FromUrl(GURL(KURL(mutation.get_url()))));
//       break;
//   }
//   // if (mutated != nullptr) {KURL(mutation.get_url())
//   //   LOG(INFO) << "IPCFuzzer mutated: SiteForCookies "
//   //              << mutated->ToDebugString();
//   // }
//   return mutated;
// }

// TODO: implement more different mutations
// std::unique_ptr<const BlinkStorageKey> Mutator::mutate_storage_key(
//     const BlinkStorageKey& storage_key,
//     const Mutation& mutation) {
//   std::unique_ptr<const BlinkStorageKey> mutated = nullptr;
//   switch (mutation.get_kind()) {
//     case Mutation::KIND::REPLACE_HOST:
//       mutated = storage_key_replace_host(storage_key,
//       KURL(mutation.get_url())); break;
//     case Mutation::KIND::REPLACE_WHOLE:
//       if (storage_key.GetTopLevelSite().IsOpaque()) {
//         mutated = create_storage_key(KURL(mutation.get_url()));
//       } else {
//         mutated = create_storage_key(KURL(mutation.get_url()),
//                                      storage_key.GetAncestorChainBit());
//       }
//       break;
//   }
//   // if (mutated != nullptr) {
//   //   LOG(INFO) << "IPCFuzzer mutated: BlinkStorageKey "
//   //              << mutated->ToDebugString();
//   // }
//   return mutated;
// }

// private helper functions

std::unique_ptr<GURL> Mutator::url_replace_host(const GURL& url,
                                                const GURL& replacement) {
  if (!can_replace_host(url)) {
    return url_replace_inner_host(url, replacement);
  }

  ::url::StringViewReplacements<char> url_replacements;
  auto host_str = replacement.host(); // Store host string in a local variable
auto port_str = replacement.port(); // Store port string in a local variable

url_replacements.SetHostStr(host_str.c_str());
url_replacements.SetPortStr(port_str.c_str());

  return std::make_unique<GURL>(url.ReplaceComponents(url_replacements));
}

std::unique_ptr<GURL> Mutator::url_replace_inner_host(const GURL& url,
                                                      const GURL& replacement) {
  if (!can_replace_inner_host(url)) {
    return nullptr;
  }

  std::string protocol;
  if (url.SchemeIsBlob()) {
    protocol = "blob:";
  } else if (url.SchemeIsFileSystem()) {
    protocol = "filesystem:";
  }

  const GURL* inner_url = url.inner_url();

  ::url::StringViewReplacements<char> url_replacements;
 auto host_str = replacement.host(); // Store host string in a local variable
auto port_str = replacement.port(); // Store port string in a local variable

url_replacements.SetHostStr(host_str.c_str());
url_replacements.SetPortStr(port_str.c_str());

  GURL mutated_inner_url = inner_url->ReplaceComponents(url_replacements);

  std::string new_url = protocol + mutated_inner_url.spec();

  return std::make_unique<GURL>(new_url);
}

// ::scoped_refptr<const SecurityOrigin>
// Mutator::security_origin_replace_host(
//     const ::scoped_refptr<const SecurityOrigin>& security_origin,
//     const KURL& replacement) {
//   if (!can_replace_host(security_origin)) {
//     return nullptr;
//   }
//   KURL url(security_origin->ToString());

//   std::unique_ptr<blink::KURL> new_url = url_replace_host(url, replacement);
//   if (new_url == nullptr) {
//     // replacing host failed
//     return nullptr;
//   }

//   return SecurityOrigin::CreateWithReferenceOrigin(*new_url, nullptr);
// }

// std::optional<BlinkSchemefulSite>
// Mutator::schemeful_site_replace_host(
//     const std::optional<BlinkSchemefulSite>& schemeful_site,
//     const KURL& replacement) {
//   if (!can_replace_host(schemeful_site)) {
//     return std::nullopt;
//   }

//   String schemeful_site_str = schemeful_site.value().Serialize();

//   std::unique_ptr<KURL> new_url =
//       url_replace_host(KURL(schemeful_site_str), replacement);
//   if (new_url == nullptr) {
//     return std::nullopt;
//   }

//   auto origin =
//       SecurityOrigin::CreateWithReferenceOrigin(*new_url, nullptr);
//   return BlinkSchemefulSite(origin);
// }

// std::unique_ptr<::net::SiteForCookies>
// Mutator::site_for_cookies_replace_host(
//     const ::net::SiteForCookies& site_for_cookies,
//     const KURL& replacement) {
//   if (!can_replace_host(site_for_cookies)) {
//     return nullptr;
//   }

//   GURL url = site_for_cookies.RepresentativeUrl();
//   std::unique_ptr<KURL> new_url =
//       url_replace_host(KURL(url), replacement);
//   if (new_url == nullptr) {
//     return nullptr;
//   }

//   return std::make_unique<::net::SiteForCookies>(
//       ::net::SiteForCookies::FromUrl(GURL(*new_url)));
// }

// std::unique_ptr<BlinkStorageKey> Mutator::storage_key_replace_host(
//     const BlinkStorageKey& storage_key,
//     const KURL& replacement) {
//   auto security_origin = storage_key.GetSecurityOrigin();
//   ::scoped_refptr<const SecurityOrigin> new_security_origin =
//       security_origin_replace_host(security_origin, replacement);
//   if (new_security_origin == nullptr) {
//     return nullptr;
//   }

//   // if the storage key has a nonce, just replace the host and reuse the
//   // nonce
//   // QUESTION: is this right??
//   auto token = storage_key.GetNonce();
//   if (token.has_value()) {
//     return std::make_unique<BlinkStorageKey>(
//         BlinkStorageKey::CreateWithNonce(new_security_origin,
//                                                   token.value()));
//   }

//   auto schemeful_site = storage_key.GetTopLevelSite();
//   std::optional<BlinkSchemefulSite> new_schemeful_site =
//       schemeful_site_replace_host(schemeful_site, replacement);
//   if (new_schemeful_site.has_value()) {
//     return std::make_unique<BlinkStorageKey>(
//         BlinkStorageKey::Create(new_security_origin,
//                                          new_schemeful_site.value(),
//                                          storage_key.GetAncestorChainBit()));
//   }

//   return std::make_unique<BlinkStorageKey>(
//       BlinkStorageKey::CreateFirstParty(new_security_origin));
// }

// std::unique_ptr<BlinkStorageKey> Mutator::create_storage_key(
//     const KURL& url) {
//   auto security_origin =
//       SecurityOrigin::CreateWithReferenceOrigin(url, nullptr);
//   return std::make_unique<BlinkStorageKey>(
//       BlinkStorageKey::CreateFirstParty(security_origin));
// }

// std::unique_ptr<BlinkStorageKey> Mutator::create_storage_key(
//     const KURL& url,
//     mojom::AncestorChainBit ancestor_chain_bit) {
//   auto security_origin =
//       SecurityOrigin::CreateWithReferenceOrigin(url, nullptr);
//   auto schemeful_site = BlinkSchemefulSite(security_origin);
//   return std::make_unique<BlinkStorageKey>(
//       BlinkStorageKey::Create(security_origin, schemeful_site,
//                                        ancestor_chain_bit));
// }

bool Mutator::can_replace_host(const GURL& url) {
  if (url.is_empty()) {
    // LOG(INFO) << "IPCFuzzer KURL is empty";
    return false;
  }
  if (url.SchemeIsBlob() || url.SchemeIsFileSystem()) {
    return false;
  }
  return true;
}

bool Mutator::can_replace_inner_host(const GURL& url) {
  if (url.SchemeIsBlob() || url.SchemeIsFileSystem()) {
    return true;
  }
  return false;
}

// bool Mutator::can_replace_host(
//     const ::scoped_refptr<const SecurityOrigin>& security_origin) {
//   if (security_origin == nullptr || security_origin->IsOpaque()) {
//     return false;
//   }
//   return true;
// }

// bool Mutator::can_replace_host(
//     const std::optional<BlinkSchemefulSite>& schemeful_site) {
//   if (!schemeful_site.has_value()) {
//     return false;
//   }
//   if (schemeful_site.value().IsOpaque() ||
//       schemeful_site.value().Serialize() == "null") {
//     return false;
//   }
//   return true;
// }

// bool Mutator::can_replace_host(const ::net::SiteForCookies& site_for_cookies)
// {
//   if (site_for_cookies.IsNull()) {
//     return false;
//   }
//   return true;
// }

}  // namespace blink
