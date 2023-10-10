// COPYRIGHT 2023 Jan Niklas Drescher

#include "third_party/blink/renderer/modules/ipc_fuzzer/blink_ipc_fuzzer_core.h"
// #include <csignal>
#include <csignal>
#include "base/logging.h"
#include "base/memory/singleton.h"
#include "third_party/blink/renderer/modules/ipc_fuzzer/blink_mutator.h"
#include "url/gurl.h"

// #include "third_party/blink/public/common/navigation/navigation_params.h"
// #include
// "third_party/blink/public/mojom/navigation/navigation_params.mojom-blink.h"
// #include
// "third_party/blink/public/mojom/navigation/navigation_params.mojom.h"
#include "third_party/blink/public/common/ipc_fuzzer/ipc_fuzzer_core.h"

namespace blink {

// BlinkIPCFuzzerCore* BlinkIPCFuzzerCore::GetInstance() {
//   return ::base::Singleton<BlinkIPCFuzzerCore>::get();
// }

// BlinkIPCFuzzerCore::BlinkIPCFuzzerCore() {
//   LOG(INFO) << "RENDERER PROCESS";
//   sigignore(SIGTERM);
// }

// BlinkIPCFuzzerCore::~BlinkIPCFuzzerCore() = default;

// todo ignore kill signals
void BlinkIPCFuzzerCore::send_detach() {
  // LOG(INFO) << "send detach message to browser";
}

// void BlinkIPCFuzzerCore::deactivate_checks() {
//   IPCFuzzerCore::GetInstance()->deactivate_checks();
// }

void BlinkIPCFuzzerCore::enqueue_mutation(Mutation::TARGET target,
                                          Mutation::KIND kind,
                                          WTF::String url) {
  IPCFuzzerCore::GetInstance()->enqueue_mutation(target, kind, url.Utf8());
}

std::unique_ptr<const KURL> BlinkIPCFuzzerCore::mutate_kurl_hook(
    const KURL& url) {
  // LOG(INFO) << "BlinkIPCFuzzerCore intercept value: KURL " << url;
  std::unique_ptr<Mutation> mutation =
      IPCFuzzerCore::GetInstance()->url_mutation_store_.dequeue();

  if (mutation == nullptr) {
    return nullptr;
  }

  return BlinkMutator::mutate_url(url, *mutation);
}

// std::unique_ptr<const GURL> BlinkIPCFuzzerCore::mutate_gurl_hook(const
// ::GURL& url) {
//   // LOG(INFO) << "BlinkIPCFuzzerCore intercept value: GURL " << url;

//   // todo

//   return nullptr;
// }

::scoped_refptr<const SecurityOrigin>
BlinkIPCFuzzerCore::mutate_security_origin_hook(
    const ::scoped_refptr<const SecurityOrigin>& security_origin) {
  // if (security_origin != nullptr) {
  //   LOG(INFO) << "BlinkIPCFuzzerCore intercept value: SecurityOrigin "
  //              << security_origin->ToString();
  // }

  std::unique_ptr<Mutation> mutation =
      IPCFuzzerCore::GetInstance()->security_origin_mutation_store_.dequeue();

  if (mutation == nullptr) {
    return nullptr;
  }

  return BlinkMutator::mutate_security_origin(security_origin, *mutation);
}

absl::optional<BlinkSchemefulSite>
BlinkIPCFuzzerCore::mutate_schemeful_site_hook(
    const absl::optional<BlinkSchemefulSite>& schemeful_site) {
  // if (schemeful_site.has_value()) {
  //   LOG(INFO) << "BlinkIPCFuzzerCore intercept value: BlinkSchemefulSite "
  //              << schemeful_site.value().GetDebugString();
  // }

  // TODO: only dequeue mutation if BlinkIPCFuzzerCore intercept value:ed param
  // has value?
  std::unique_ptr<Mutation> mutation =
      IPCFuzzerCore::GetInstance()->schemeful_site_mutation_store_.dequeue();

  if (mutation == nullptr) {
    return absl::nullopt;
  }

  return BlinkMutator::mutate_schemeful_site(schemeful_site, *mutation);
}

std::unique_ptr<const ::net::SiteForCookies>
BlinkIPCFuzzerCore::mutate_site_for_cookies_hook(
    const ::net::SiteForCookies& site_for_cookies) {
  // LOG(INFO) << "BlinkIPCFuzzerCore intercept value: SiteForCookies "
  //            << site_for_cookies.ToDebugString();

  std::unique_ptr<Mutation> mutation =
      IPCFuzzerCore::GetInstance()->site_for_cookies_mutation_store_.dequeue();

  if (mutation == nullptr) {
    return nullptr;
  }

  return BlinkMutator::mutate_site_for_cookies(site_for_cookies, *mutation);
}

std::unique_ptr<const BlinkStorageKey>
BlinkIPCFuzzerCore::mutate_storage_key_hook(
    const BlinkStorageKey& storage_key) {
  // LOG(INFO) << "BlinkIPCFuzzerCore intercept value: BlinkStorageKey "
  //            << storage_key.ToDebugString();

  std::unique_ptr<Mutation> mutation =
      IPCFuzzerCore::GetInstance()->storage_key_mutation_store_.dequeue();

  if (mutation == nullptr) {
    return nullptr;
  }

  return BlinkMutator::mutate_storage_key(storage_key, *mutation);
}

// TODO don't change if nullptr returned
void BlinkIPCFuzzerCore::mutate_open_url_params_ptr_hook(
    ::blink::mojom::blink::OpenURLParamsPtr& ptr) {
  // LOG(ERROR) << "CONTENT_IPC BlinkIPCFuzzerCore intercepted OpenURLParamsPtr
  // "
  //            << ptr->url;

  std::unique_ptr<Mutation> mutation =
      IPCFuzzerCore::GetInstance()->url_mutation_store_.dequeue();

  if (mutation != nullptr) {
    std::unique_ptr<const KURL> mutated =
        BlinkMutator::mutate_url(ptr->url, *mutation);
    if (mutated != nullptr) {
      ptr->url = *mutated;
    }
  }

  mutation =
      IPCFuzzerCore::GetInstance()->security_origin_mutation_store_.dequeue();

  if (mutation != nullptr) {
    ::scoped_refptr<const SecurityOrigin> mutated =
        BlinkMutator::mutate_security_origin(ptr->initiator_origin, *mutation);
    if (mutated != nullptr) {
      ptr->initiator_origin = mutated;
    }
  }
}

void BlinkIPCFuzzerCore::mutate_fetch_api_request_ptr_hook(
    ::blink::mojom::blink::FetchAPIRequestPtr& ptr) {
  LOG(ERROR) << "CONTENT_IPC BlinkIPCFuzzerCore intercepted FetchAPIRequest "
             << ptr->url;
}

void BlinkIPCFuzzerCore::mutate_fetch_url_request_ptr_hook(
    ::network::mojom::blink::URLRequestPtr& ptr) {
  LOG(ERROR) << "CONTENT_IPC BlinkIPCFuzzerCore intercepted URLRequestPtr "
             << ptr->url;
}

void BlinkIPCFuzzerCore::mutate_fetch_trusted_request_params_ptr_hook(
    ::network::mojom::blink::TrustedUrlRequestParamsPtr& ptr) {
  LOG(ERROR) << "CONTENT_IPC BlinkIPCFuzzerCore intercepted "
                "TrustedUrlRequestParamsPtr";
}

std::unique_ptr<const ::network::ResourceRequest>
BlinkIPCFuzzerCore::mutate_ressource_request_hook(
    const ::network::ResourceRequest& request) {
  LOG(ERROR) << "CONTENT_IPC BlinkIPCFuzzerCore intercepted ResourceRequest";
  return nullptr;
}

// std::unique_ptr<const ::url::Origin> BlinkIPCFuzzerCore::mutate_origin_hook(
//     const ::url::Origin& origin) {
//   // LOG(INFO) << "BlinkIPCFuzzerCore intercept value: Origin " <<
//   // origin.Serialize();

//   // todo

//   return nullptr;
// }

}  // namespace blink
