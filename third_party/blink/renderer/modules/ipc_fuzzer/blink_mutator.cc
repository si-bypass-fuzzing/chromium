// COPYRIGHT 2023 Jan Niklas Drescher

#include "third_party/blink/renderer/modules/ipc_fuzzer/blink_mutator.h"
#include "base/logging.h"
#include "url/gurl.h"

namespace blink {

std::unique_ptr<const KURL> BlinkMutator::mutate_url(
    const KURL& url,
    const Mutation& mutation) {
  std::unique_ptr<const KURL> mutated = nullptr;
  switch (mutation.get_kind()) {
    case Mutation::KIND::REPLACE_HOST:
      mutated = url_replace_host(url, KURL(mutation.get_url()));
      break;
    case Mutation::KIND::REPLACE_WHOLE:
      mutated = std::make_unique<const KURL>(KURL(mutation.get_url()));
      break;
  }
  // if (mutated != nullptr) {
  //   LOG(INFO) << "IPCFuzzer mutated: KURL " << *mutated;
  // }
  return mutated;
}

// return scoped_refptr because that is used by all Mojo functions
::scoped_refptr<const SecurityOrigin> BlinkMutator::mutate_security_origin(
    const ::scoped_refptr<const SecurityOrigin>& security_origin,
    const Mutation& mutation) {
  ::scoped_refptr<const SecurityOrigin> mutated = nullptr;
  switch (mutation.get_kind()) {
    case Mutation::KIND::REPLACE_HOST:
      mutated =
          security_origin_replace_host(security_origin, KURL(mutation.get_url()));
      break;
    case Mutation::KIND::REPLACE_WHOLE:
      mutated = SecurityOrigin::CreateWithReferenceOrigin(
          KURL(mutation.get_url()), nullptr);
      break;
  }
  // if (mutated != nullptr) {
  //   LOG(INFO) << "IPCFuzzer mutated: SecurityOrigin " << mutated->ToString();
  // }
  return mutated;
}

// return optional because that is used by all Mojo functions
absl::optional<BlinkSchemefulSite> BlinkMutator::mutate_schemeful_site(
    const absl::optional<BlinkSchemefulSite>& schemeful_site,
    const Mutation& mutation) {
  absl::optional<BlinkSchemefulSite> mutated = absl::nullopt;
  switch (mutation.get_kind()) {
    case Mutation::KIND::REPLACE_HOST:
      mutated = schemeful_site_replace_host(schemeful_site, KURL(mutation.get_url()));
      break;
    case Mutation::KIND::REPLACE_WHOLE: {
      auto security_origin = SecurityOrigin::CreateWithReferenceOrigin(
          KURL(mutation.get_url()), nullptr);
      mutated = BlinkSchemefulSite(security_origin);
    } break;
  }
  // if (mutated.has_value()) {
  //   LOG(INFO) << "IPCFuzzer mutated: BlinkSchemefulSite "
  //              << mutated.value().GetDebugString();
  // }
  return mutated;
}

std::unique_ptr<const ::net::SiteForCookies> BlinkMutator::mutate_site_for_cookies(
    const ::net::SiteForCookies& site_for_cookies,
    const Mutation& mutation) {
  std::unique_ptr<const ::net::SiteForCookies> mutated = nullptr;
  switch (mutation.get_kind()) {
    case Mutation::KIND::REPLACE_HOST:
      mutated =
          site_for_cookies_replace_host(site_for_cookies, KURL(mutation.get_url()));
      break;
    case Mutation::KIND::REPLACE_WHOLE:
      mutated = std::make_unique<const ::net::SiteForCookies>(
          ::net::SiteForCookies::FromUrl(GURL(KURL(mutation.get_url()))));
      break;
  }
  // if (mutated != nullptr) {KURL(mutation.get_url())
  //   LOG(INFO) << "IPCFuzzer mutated: SiteForCookies "
  //              << mutated->ToDebugString();
  // }
  return mutated;
}

// TODO: implement more different mutations
std::unique_ptr<const BlinkStorageKey> BlinkMutator::mutate_storage_key(
    const BlinkStorageKey& storage_key,
    const Mutation& mutation) {
  std::unique_ptr<const BlinkStorageKey> mutated = nullptr;
  switch (mutation.get_kind()) {
    case Mutation::KIND::REPLACE_HOST:
      mutated = storage_key_replace_host(storage_key, KURL(mutation.get_url()));
      break;
    case Mutation::KIND::REPLACE_WHOLE:
      if (storage_key.GetTopLevelSite().IsOpaque()) {
        mutated = create_storage_key(KURL(mutation.get_url()));
      } else {
        mutated = create_storage_key(KURL(mutation.get_url()),
                                     storage_key.GetAncestorChainBit());
      }
      break;
  }
  // if (mutated != nullptr) {
  //   LOG(INFO) << "IPCFuzzer mutated: BlinkStorageKey "
  //              << mutated->ToDebugString();
  // }
  return mutated;
}

// private helper functions

std::unique_ptr<KURL> BlinkMutator::url_replace_host(
    const KURL& url,
    const KURL& replacement) {
  if (!can_replace_host(url)) {
    return url_replace_inner_host(url, replacement);
  }

  std::unique_ptr<KURL> new_url = std::make_unique<KURL>(url);
  new_url->SetHost(replacement.Host());
  if (replacement.HasPort()) {
    new_url->SetPort(replacement.Port());
  } else {
    new_url->RemovePort();
  }
  return new_url;
}

std::unique_ptr<KURL> BlinkMutator::url_replace_inner_host(
    const KURL& url,
    const KURL& replacement) {
  if (!can_replace_inner_host(url)) {
    return nullptr;
  }

  WTF::String protocol;
  if (url.ProtocolIs("blob")) {
    protocol = "blob:";
  } else if (url.ProtocolIs("filesystem")) {
    protocol = "filesystem:";
  }

  WTF::String url_str = url.GetString();
  url_str.Replace(protocol, "");

  KURL inner_url(url_str);

  // if (inner_url.IsNull() || inner_url.IsEmpty()) {
  //   LOG(INFO) << "IPCFuzzer mutating inner url failed";
  //   return nullptr;
  // }

  inner_url.SetHost(replacement.Host());
  if (replacement.HasPort()) {
    inner_url.SetPort(replacement.Port());
  } else {
    inner_url.RemovePort();
  }
  std::unique_ptr<KURL> new_url =
      std::make_unique<KURL>(protocol + inner_url.GetString());
  return new_url;
}

::scoped_refptr<const SecurityOrigin>
BlinkMutator::security_origin_replace_host(
    const ::scoped_refptr<const SecurityOrigin>& security_origin,
    const KURL& replacement) {
  if (!can_replace_host(security_origin)) {
    return nullptr;
  }
  KURL url(security_origin->ToString());

  std::unique_ptr<blink::KURL> new_url = url_replace_host(url, replacement);
  if (new_url == nullptr) {
    // replacing host failed
    return nullptr;
  }

  return SecurityOrigin::CreateWithReferenceOrigin(*new_url, nullptr);
}

absl::optional<BlinkSchemefulSite>
BlinkMutator::schemeful_site_replace_host(
    const absl::optional<BlinkSchemefulSite>& schemeful_site,
    const KURL& replacement) {
  if (!can_replace_host(schemeful_site)) {
    return absl::nullopt;
  }

  String schemeful_site_str = schemeful_site.value().Serialize();

  std::unique_ptr<KURL> new_url =
      url_replace_host(KURL(schemeful_site_str), replacement);
  if (new_url == nullptr) {
    return absl::nullopt;
  }

  auto origin =
      SecurityOrigin::CreateWithReferenceOrigin(*new_url, nullptr);
  return BlinkSchemefulSite(origin);
}

std::unique_ptr<::net::SiteForCookies> BlinkMutator::site_for_cookies_replace_host(
    const ::net::SiteForCookies& site_for_cookies,
    const KURL& replacement) {
  if (!can_replace_host(site_for_cookies)) {
    return nullptr;
  }

  GURL url = site_for_cookies.RepresentativeUrl();
  std::unique_ptr<KURL> new_url =
      url_replace_host(KURL(url), replacement);
  if (new_url == nullptr) {
    return nullptr;
  }

  return std::make_unique<::net::SiteForCookies>(
      ::net::SiteForCookies::FromUrl(GURL(*new_url)));
}

std::unique_ptr<BlinkStorageKey> BlinkMutator::storage_key_replace_host(
    const BlinkStorageKey& storage_key,
    const KURL& replacement) {
  auto security_origin = storage_key.GetSecurityOrigin();
  ::scoped_refptr<const SecurityOrigin> new_security_origin =
      security_origin_replace_host(security_origin, replacement);
  if (new_security_origin == nullptr) {
    return nullptr;
  }

  // if the storage key has a nonce, just replace the host and reuse the
  // nonce
  // QUESTION: is this right??
  auto token = storage_key.GetNonce();
  if (token.has_value()) {
    return std::make_unique<BlinkStorageKey>(
        BlinkStorageKey::CreateWithNonce(new_security_origin,
                                                  token.value()));
  }

  auto schemeful_site = storage_key.GetTopLevelSite();
  absl::optional<BlinkSchemefulSite> new_schemeful_site =
      schemeful_site_replace_host(schemeful_site, replacement);
  if (new_schemeful_site.has_value()) {
    return std::make_unique<BlinkStorageKey>(
        BlinkStorageKey::Create(new_security_origin,
                                         new_schemeful_site.value(),
                                         storage_key.GetAncestorChainBit()));
  }

  return std::make_unique<BlinkStorageKey>(
      BlinkStorageKey::CreateFirstParty(new_security_origin));
}

std::unique_ptr<BlinkStorageKey> BlinkMutator::create_storage_key(
    const KURL& url) {
  auto security_origin =
      SecurityOrigin::CreateWithReferenceOrigin(url, nullptr);
  return std::make_unique<BlinkStorageKey>(
      BlinkStorageKey::CreateFirstParty(security_origin));
}

std::unique_ptr<BlinkStorageKey> BlinkMutator::create_storage_key(
    const KURL& url,
    mojom::AncestorChainBit ancestor_chain_bit) {
  auto security_origin =
      SecurityOrigin::CreateWithReferenceOrigin(url, nullptr);
  auto schemeful_site = BlinkSchemefulSite(security_origin);
  return std::make_unique<BlinkStorageKey>(
      BlinkStorageKey::Create(security_origin, schemeful_site,
                                       ancestor_chain_bit));
}

bool BlinkMutator::can_replace_host(const KURL& url) {
  if (url.IsNull()) {
    // LOG(INFO) << "IPCFuzzer KURL is null";
    return false;
  }
  if (url.IsEmpty()) {
    // LOG(INFO) << "IPCFuzzer KURL is empty";
    return false;
  }
  if (!url.CanSetHostOrPort() || url.ProtocolIs("blob") ||
      url.ProtocolIs("filesystem")) {
    return false;
  }
  return true;
}

bool BlinkMutator::can_replace_inner_host(const KURL& url) {
  if (url.ProtocolIs("blob") || url.ProtocolIs("filesystem")) {
    return true;
  }
  return false;
}

bool BlinkMutator::can_replace_host(
    const ::scoped_refptr<const SecurityOrigin>& security_origin) {
  if (security_origin == nullptr || security_origin->IsOpaque()) {
    return false;
  }
  return true;
}

bool BlinkMutator::can_replace_host(
    const absl::optional<BlinkSchemefulSite>& schemeful_site) {
  if (!schemeful_site.has_value()) {
    return false;
  }
  if (schemeful_site.value().IsOpaque() ||
      schemeful_site.value().Serialize() == "null") {
    return false;
  }
  return true;
}

bool BlinkMutator::can_replace_host(const ::net::SiteForCookies& site_for_cookies) {
  if (site_for_cookies.IsNull()) {
    return false;
  }
  return true;
}

}  // namespace ipc_fuzzer
