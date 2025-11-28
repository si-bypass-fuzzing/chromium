// COPYRIGHT 2023 Jan Niklas Drescher

#include "third_party/blink/renderer/modules/ipc_fuzzer/ipc_fuzzer_core.h"
// #include <csignal>
#include <csignal>
#include "base/logging.h"
#include "base/memory/singleton.h"
#include "third_party/blink/renderer/modules/ipc_fuzzer/mutator.h"
#include "url/gurl.h"

#include "mojo/public/cpp/bindings/message.h"
// #include "mojo/public/cpp/base/big_buffer.h"
// #include "mojo/public/cpp/base/big_buffer_mojom_traits.h"
#include "base/memory/shared_memory_mapping.h"
#include "mojo/core/channel.h"
#include "mojo/public/cpp/system/message_pipe.h"
#include "mojo/public/cpp/system/message.h"



// #include "third_party/blink/public/common/navigation/navigation_params.h"
// #include
// "third_party/blink/public/mojom/navigation/navigation_params.mojom-blink.h"
// #include "third_party/blink/public/mojom/navigation/navigation_params.mojom.h"

namespace blink {

  char magicString[MAGIC_LENGTH+1] = "8bf18cb9455f4a8e8fa93d14ab5ebb5d";

bool containsMagicString(const char *data, size_t data_len){
  // search for utf-8 magic string
  if (data_len < MAGIC_LENGTH) {
    return false;
  }
  for (size_t i = 0; i < data_len - MAGIC_LENGTH; i++) {
    bool found = true;
    for (size_t j = 0; j < MAGIC_LENGTH; j++) {
      if (data[i + j] != magicString[j]) {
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

bool containsMagicString16(const char *data, size_t data_len){
  // search for utf-16 magic string
  if (data_len < MAGIC_LENGTH) {
    return false;
  }
  for (size_t i = 0; i < data_len - MAGIC_LENGTH; i++) {
    bool found = true;
    for (size_t j = 0; i + j < data_len; j+=2) {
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
  // char* output = hexDump(data, data_len);
  // LOG(ERROR) << output;
  // delete[] output;

  if (data != nullptr && data_len > 0 && (containsMagicString(data, data_len) || containsMagicString16(data, data_len))) {
    char* output = hexDump(data, data_len);
    LOG(ERROR) << "[UXSS] leak in IPC message: " << output;
    delete[] output;
  }
}

void leakSanitizer2(const char* data, size_t data_len) {
  // char* output = hexDump(data, data_len);
  // LOG(ERROR) << output;
  // delete[] output;

  if (data != nullptr && data_len > 0 && (containsMagicString(data, data_len) || containsMagicString16(data, data_len))) {
    char* output = hexDump(data, data_len);
    LOG(ERROR) << "[UXSS] leak in IPC message: " << output;
    delete[] output;
  }
}

void IPCFuzzerCore::activate_leak_sanitizer() {
    LOG(ERROR) << "Activating leak sanitizer";
  ::mojo::leakSanitizerCallback = &leakSanitizer; // bindings/message.cc
  // ::mojo_base::internal::leakSanitizerCallback = &leakSanitizer2;
  // ::base::leakSanitizerCallback = &leakSanitizer2; // shared_memory_mapping.cc
  // ::mojo::core::leakSanitizerCallback = &leakSanitizer; // channel.cc
  // ::mojo::leakSanitizerCallback2 = &leakSanitizer; // message_pipe.cc
  // ::mojo::leakSanitizerCallback3 = &leakSanitizer; // system/message.cc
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
      url_store_(),
      lock_(),
      locked_site_(::base::nullopt) {
  LOG(INFO) << "RENDERER PROCESS";
  sigignore(SIGTERM);
}

IPCFuzzerCore::~IPCFuzzerCore() = default;

// todo ignore kill signals
void IPCFuzzerCore::send_detach() {
  // DLOG(INFO) << "send detach message to browser";
}

void IPCFuzzerCore::register_document(const KURL& url) {
  url_store_.store(url);
}

WTF::Vector<WTF::String> IPCFuzzerCore::leak() {
  // WTF::String result;
  // for (const WTF::String& s : url_store_.get()) {
  //   result = result + s + "\n";
  // }
  // return result;
  return url_store_.get();
}

void IPCFuzzerCore::deactivate_renderer_checks() {
  LOG(ERROR) << "deadbeef" ;
  checks_deactivated = true;
}

void IPCFuzzerCore::enqueue_mutation(Mutation::TARGET target,
                                     Mutation::KIND kind,
                                     WTF::String url) {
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

WTF::String IPCFuzzerCore::list_mutations() {
  // return mutation_store_.to_string();
  // TODO fix for multiple stores
  return "";
}

std::unique_ptr<const KURL> IPCFuzzerCore::mutate_kurl_hook(const KURL& url) {
  DLOG(INFO) << "IPCFuzzerCore intercept value: KURL " << url;
  std::unique_ptr<Mutation> mutation = url_mutation_store_.dequeue();

  if (mutation == nullptr) {
    return nullptr;
  }

  return Mutator::mutate_url(url, *mutation);
}

std::unique_ptr<const GURL> IPCFuzzerCore::mutate_gurl_hook(const ::GURL& url) {
  DLOG(INFO) << "IPCFuzzerCore intercept value: GURL " << url;

  // todo

  return nullptr;
}

::scoped_refptr<const SecurityOrigin>
IPCFuzzerCore::mutate_security_origin_hook(
    const ::scoped_refptr<const SecurityOrigin>& security_origin) {
  if (security_origin != nullptr) {
    DLOG(INFO) << "IPCFuzzerCore intercept value: SecurityOrigin "
               << security_origin->ToString();
  }

  std::unique_ptr<Mutation> mutation =
      security_origin_mutation_store_.dequeue();

  if (mutation == nullptr) {
    return nullptr;
  }

  return Mutator::mutate_security_origin(security_origin, *mutation);
}

// absl::optional<BlinkSchemefulSite> IPCFuzzerCore::mutate_schemeful_site_hook(
//     const absl::optional<BlinkSchemefulSite>& schemeful_site) {
//   if (schemeful_site.has_value()) {
//     DLOG(INFO) << "IPCFuzzerCore intercept value: BlinkSchemefulSite "
//                << schemeful_site.value().GetDebugString();
//   }

//   // TODO: only dequeue mutation if IPCFuzzerCore intercept value:ed param has
//   // value?
//   std::unique_ptr<Mutation> mutation = schemeful_site_mutation_store_.dequeue();

//   if (mutation == nullptr) {
//     return absl::nullopt;
//   }

//   return Mutator::mutate_schemeful_site(schemeful_site, *mutation);
// }

std::unique_ptr<const ::net::SiteForCookies>
IPCFuzzerCore::mutate_site_for_cookies_hook(
    const ::net::SiteForCookies& site_for_cookies) {
  DLOG(INFO) << "IPCFuzzerCore intercept value: SiteForCookies "
             << site_for_cookies.ToDebugString();

  std::unique_ptr<Mutation> mutation =
      site_for_cookies_mutation_store_.dequeue();

  if (mutation == nullptr) {
    return nullptr;
  }

  return Mutator::mutate_site_for_cookies(site_for_cookies, *mutation);
}

// std::unique_ptr<const BlinkStorageKey> IPCFuzzerCore::mutate_storage_key_hook(
//     const BlinkStorageKey& storage_key) {
//   DLOG(INFO) << "IPCFuzzerCore intercept value: BlinkStorageKey "
//              << storage_key.ToDebugString();

//   std::unique_ptr<Mutation> mutation = storage_key_mutation_store_.dequeue();

//   if (mutation == nullptr) {
//     return nullptr;
//   }

//   return Mutator::mutate_storage_key(storage_key, *mutation);
// }

std::unique_ptr<const ::url::Origin> IPCFuzzerCore::mutate_origin_hook(
    const ::url::Origin& origin) {
  DLOG(INFO) << "IPCFuzzerCore intercept value: Origin " << origin.Serialize();

  // todo

  return nullptr;
}

bool IPCFuzzerCore::check_isolation(const WTF::String& site_url) {
  KURL url(site_url);
  // auto security_origin =
  //     SecurityOrigin::CreateWithReferenceOrigin(url, nullptr);
  // BlinkSchemefulSite schemeful_site(security_origin);

  lock_.Acquire();
  if (locked_site_.has_value()) {
    if (locked_site_.value().Host() == url.Host()) {
      lock_.Release();
      return false;
    } else {
      LOG(INFO) << "[blink] [UXSS] " << url.Host() << " "
                 << locked_site_.value().Host();
      lock_.Release();
      return true;
    }

  } else {
    locked_site_ = url;
    lock_.Release();
    LOG(INFO) << "LOCK " << url.Host();
    return false;
  }
}

}  // namespace blink
