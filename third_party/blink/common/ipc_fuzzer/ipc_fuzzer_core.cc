// COPYRIGHT 2023 Jan Niklas Drescher

#include "third_party/blink/public/common/ipc_fuzzer/ipc_fuzzer_core.h"
#include "third_party/blink/public/common/ipc_fuzzer/mutator.h"

// #include <csignal>
#include <csignal>
#include "base/logging.h"
#include "base/memory/singleton.h"
// #include "third_party/blink/renderer/modules/ipc_fuzzer/mutator.h"
#include "url/gurl.h"
#include "url/origin.h"
#include "ipc/ipc_message.h"
#include "mojo/public/cpp/bindings/message.h"



// #include "third_party/blink/public/common/navigation/navigation_params.h"
// #include
// "third_party/blink/public/mojom/navigation/navigation_params.mojom-blink.h"
// #include
// "third_party/blink/public/mojom/navigation/navigation_params.mojom.h"

namespace blink {

char magicString[MAGIC_LENGTH+1] = "8bf18cb9455f4a8e8fa93d14ab5ebb5d";

bool containsMagicString(const char *data, size_t data_len){
  // search for utf-8 magic string
  if (data_len < MAGIC_LENGTH) {
    return false;
  }
  for (size_t i = 0; i < data_len - MAGIC_LENGTH; i++) {
    bool found = true;
    for (size_t j = 0; i+j < data_len && j < MAGIC_LENGTH; j++) {
      if (data[i + j] != magicString[j]) {
        found = false;
        break;
      }
    }
    if (found) {
      return true;
    }

    // Check for UTF-16 magic string
    found = true;
    for (size_t j = 0; i + j < data_len && j < MAGIC_LENGTH; j+=2) {
      if (data[i + j] != magicString[j/2]) {
        found = false;
        break;
      }
    }
    if (found) {
      return true;
    }
  }
  return false;
}

// Basic function to append a character to a buffer, expanding it if necessary
void appendChar(char *&str, int &len, int &cap, char c) {
    if (len + 1 >= cap) {
        cap *= 2;  // Double the capacity
        char *newStr = new char[cap];  // Allocate new buffer
        for (int i = 0; i < len; ++i) {
            newStr[i] = str[i];  // Copy old content
        }
        delete[] str;  // Free old buffer
        str = newStr;
    }
    str[len++] = c;  // Append the character
    str[len] = '\0';  // Null-terminate the string
}

// Function to append a hexadecimal representation of a byte to a string
void appendHex(char *&str, int &len, int &cap, unsigned char byte) {
    const char *hexDigits = "0123456789ABCDEF";
    appendChar(str, len, cap, hexDigits[byte >> 4]);
    appendChar(str, len, cap, hexDigits[byte & 0x0F]);
}

// Main hexDump function that returns a dynamically allocated string
char* hexDump(const char* data, size_t len) {
    int capacity = 256;  // Initial capacity of the string
    char *result = new char[capacity];
    int resultLen = 0;
    result[resultLen] = '\0';  // Start with an empty string

    for (size_t i = 0; i < len; ++i) {
        unsigned char byte = data[i];
        if (byte >= 0x20 && byte < 0x7E) {  // Printable ASCII range
            appendChar(result, resultLen, capacity, byte);
        } else {
            appendChar(result, resultLen, capacity, '\\');
            appendChar(result, resultLen, capacity, 'x');
            appendHex(result, resultLen, capacity, byte);
        }
    }

    return result;
}

void leakSanitizer(const char* data, size_t data_len) {
    // {
    //     char* output = hexDump(data, data_len);
    //     LOG(ERROR) << output;
    //     delete[] output;
    // }


  if (data != nullptr && data_len > 0 && containsMagicString(data, data_len)) {
    char* output = hexDump(data, data_len);
    LOG(ERROR) << "[UXSS] leak in IPC message: " << output;
    delete[] output;
  }
}

IPCFuzzerCore* IPCFuzzerCore::GetInstance() {
  return ::base::Singleton<IPCFuzzerCore>::get();
}

IPCFuzzerCore::IPCFuzzerCore()
    : url_mutation_store_(),
      security_origin_mutation_store_(),
      schemeful_site_mutation_store_(),
      site_for_cookies_mutation_store_(),
      storage_key_mutation_store_(),
      lock_(),
      locked_site_(std::nullopt) {
  LOG(INFO) << "RENDERER PROCESS";
  sigignore(SIGTERM);
}

IPCFuzzerCore::~IPCFuzzerCore() = default;

// todo ignore kill signals
void IPCFuzzerCore::send_detach() {
  // LOG(INFO) << "send detach message to browser";
}

// void IPCFuzzerCore::register_document(const KURL& url) {
//   url_store_.store(url);
// }

// WTF::Vector<WTF::String> IPCFuzzerCore::leak() {
//   // WTF::String result;
//   // for (const WTF::String& s : url_store_.get()) {
//   //   result = result + s + "\n";
//   // }
//   // return result;
//   return url_store_.get();
// }

void IPCFuzzerCore::deactivate_renderer_checks() {
  checks_deactivated = true;
}

void IPCFuzzerCore::activate_leak_sanitizer() {
  ::IPC::leakSanitizerCallback = &leakSanitizer;
  ::mojo::leakSanitizerCallback = &leakSanitizer;
}

void IPCFuzzerCore::enqueue_mutation(Mutation::TARGET target,
                                     Mutation::KIND kind,
                                     std::string url) {
  switch (target) {
    case Mutation::TARGET::URL:
      url_mutation_store_.enqueue(target, kind, url);
      break;
    case Mutation::TARGET::ORIGIN:
      security_origin_mutation_store_.enqueue(target, kind, url);
      break;
    case Mutation::TARGET::SITE_FOR_COOKIES:
      site_for_cookies_mutation_store_.enqueue(target, kind, url);
      break;
    case Mutation::TARGET::SCHEMEFUL_SITE:
      schemeful_site_mutation_store_.enqueue(target, kind, url);
      break;
    case Mutation::TARGET::STORAGE_KEY:
      storage_key_mutation_store_.enqueue(target, kind, url);
      break;
  }
}

// WTF::String IPCFuzzerCore::list_mutations() {
//   // return mutation_store_.to_string();
//   // TODO fix for multiple stores
//   return "";
// }

// std::unique_ptr<const KURL> IPCFuzzerCore::mutate_kurl_hook(const KURL& url)
// {
//   // LOG(INFO) << "IPCFuzzerCore intercept value: KURL " << url;
//   std::unique_ptr<Mutation> mutation = url_mutation_store_.dequeue();

//   if (mutation == nullptr) {
//     return nullptr;
//   }

//   return Mutator::mutate_url(url, *mutation);
// }

std::unique_ptr<const ::GURL> IPCFuzzerCore::mutate_gurl_hook(
    const ::GURL& url) {
  // LOG(INFO) << "IPCFuzzerCore intercept value: GURL " << url;

  std::unique_ptr<Mutation> mutation =
      IPCFuzzerCore::GetInstance()->url_mutation_store_.dequeue();

  if (mutation != nullptr) {
    return Mutator::mutate_url(url, *mutation);
  }

  return nullptr;
}

// ::scoped_refptr<const SecurityOrigin>
// IPCFuzzerCore::mutate_security_origin_hook(
//     const ::scoped_refptr<const SecurityOrigin>& security_origin) {
//   // if (security_origin != nullptr) {
//   //   LOG(INFO) << "IPCFuzzerCore intercept value: SecurityOrigin "
//   //              << security_origin->ToString();
//   // }

//   std::unique_ptr<Mutation> mutation =
//       security_origin_mutation_store_.dequeue();

//   if (mutation == nullptr) {
//     return nullptr;
//   }

//   return Mutator::mutate_security_origin(security_origin, *mutation);
// }

// std::optional<BlinkSchemefulSite> IPCFuzzerCore::mutate_schemeful_site_hook(
//     const std::optional<BlinkSchemefulSite>& schemeful_site) {
//   // if (schemeful_site.has_value()) {
//   //   LOG(INFO) << "IPCFuzzerCore intercept value: BlinkSchemefulSite "
//   //              << schemeful_site.value().GetDebugString();
//   // }

//   // TODO: only dequeue mutation if IPCFuzzerCore intercept value:ed param
//   has
//   // value?
//   std::unique_ptr<Mutation> mutation =
//   schemeful_site_mutation_store_.dequeue();

//   if (mutation == nullptr) {
//     return std::nullopt;
//   }

//   return Mutator::mutate_schemeful_site(schemeful_site, *mutation);
// }

// std::unique_ptr<const ::net::SiteForCookies>
// IPCFuzzerCore::mutate_site_for_cookies_hook(
//     const ::net::SiteForCookies& site_for_cookies) {
//   // LOG(INFO) << "IPCFuzzerCore intercept value: SiteForCookies "
//   //            << site_for_cookies.ToDebugString();

//   std::unique_ptr<Mutation> mutation =
//       site_for_cookies_mutation_store_.dequeue();

//   if (mutation == nullptr) {
//     return nullptr;
//   }

//   return Mutator::mutate_site_for_cookies(site_for_cookies, *mutation);
// }

// std::unique_ptr<const BlinkStorageKey>
// IPCFuzzerCore::mutate_storage_key_hook(
//     const BlinkStorageKey& storage_key) {
//   // LOG(INFO) << "IPCFuzzerCore intercept value: BlinkStorageKey "
//   //            << storage_key.ToDebugString();

//   std::unique_ptr<Mutation> mutation = storage_key_mutation_store_.dequeue();

//   if (mutation == nullptr) {
//     return nullptr;
//   }

//   return Mutator::mutate_storage_key(storage_key, *mutation);
// }

std::unique_ptr<const ::url::Origin> IPCFuzzerCore::mutate_origin_hook(
    const ::url::Origin& origin) {
  // LOG(INFO) << "IPCFuzzerCore intercept value: Origin " <<
  // origin.Serialize();

    std::unique_ptr<Mutation> mutation =
      IPCFuzzerCore::GetInstance()->security_origin_mutation_store_.dequeue();

  if (mutation != nullptr) {
    return Mutator::mutate_origin(origin, *mutation);
  }
  return nullptr;
}

void IPCFuzzerCore::mutate_create_new_window_params_ptr_hook(
    ::content::mojom::CreateNewWindowParamsPtr& ptr) {
  // LOG(ERROR) << "CONTENT_IPC IPCFuzzerCore intercepted
  // CreateNewWindowParamsPtr "
  //             << ptr->target_url;
}

void IPCFuzzerCore::mutate_open_url_params_ptr_hook(
    ::blink::mojom::OpenURLParamsPtr& ptr) {
  LOG(ERROR) << "CONTENT_IPC IPCFuzzerCore intercepted OpenURLParamsPtr "
             << ptr->url;

  // ::blink::mojom::OpenURLParamsPtr mutated = ptr.Clone();

  // return std::make_unique<::blink::mojom::OpenURLParamsPtr>(ptr.Clone());
  // return nullptr;
}

void IPCFuzzerCore::mutate_fetch_api_request_ptr_hook(
    ::blink::mojom::FetchAPIRequestPtr& ptr) {
  LOG(ERROR) << "CONTENT_IPC IPCFuzzerCore intercepted FetchAPIRequestPtr "
             << ptr->url;
}

void IPCFuzzerCore::mutate_trusted_url_request_params_ptr_hook(
    ::network::mojom::TrustedUrlRequestParamsPtr& ptr) {
  LOG(ERROR)
      << "CONTENT_IPC IPCFuzzerCore intercepted TrustedUrlRequestParamsPtr";
}
void IPCFuzzerCore::mutate_url_request_ptr_hook(
    ::network::mojom::URLRequestPtr& ptr) {
  LOG(ERROR) << "CONTENT_IPC IPCFuzzerCore intercepted URLRequestPtr "
             << ptr->url;
}

void IPCFuzzerCore::mutate_did_commit_provisional_load_params_ptr_hook(
    ::content::mojom::DidCommitProvisionalLoadParamsPtr& ptr) {
  // LOG(ERROR) << "CONTENT_IPC IPCFuzzerCore intercepted "
  //               "DidCommitProvisionalLoadParamsPtr "
  //            << ptr->url;
  std::unique_ptr<Mutation> mutation =
      IPCFuzzerCore::GetInstance()->url_mutation_store_.dequeue();

  if (mutation != nullptr) {
    std::unique_ptr<GURL> mutated = Mutator::mutate_url(ptr->url, *mutation);
    if (mutated != nullptr) {
      ptr->url = *mutated;
    }
  }

  mutation =
      IPCFuzzerCore::GetInstance()->security_origin_mutation_store_.dequeue();

  if (mutation != nullptr) {
    std::unique_ptr<::url::Origin> mutated = Mutator::mutate_origin(ptr->origin, *mutation);
    if (mutated != nullptr) {
      ptr->origin = *mutated;
    }
  }
}

bool IPCFuzzerCore::check_isolation(const std::string& schemeful_site) {
  lock_.Acquire();
  if (locked_site_.has_value()) {
    if (locked_site_.value() == schemeful_site) {
      LOG(INFO) << "CHECK LOCK " << schemeful_site;
      lock_.Release();
      return false;
    } else {
      LOG(ERROR) << "[blink] [UXSS] " << schemeful_site << " "
                 << locked_site_.value();
      lock_.Release();
      return true;
    }

  } else {
    locked_site_ = schemeful_site;
    lock_.Release();
    LOG(INFO) << "LOCK " << schemeful_site;
    return false;
  }
}

}  // namespace blink
