#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

namespace emustream {

struct NetworkAdapterInfo {
    std::string ipv4;
    std::string name;
    std::string label;
    bool is_virtual{ false };
};

class MdnsAdvertiser {
public:
    MdnsAdvertiser() = default;
    ~MdnsAdvertiser();

    bool start(const std::string& host_name, uint16_t http_port, const std::string& bind_ip = "");
    void stop();

    static std::vector<NetworkAdapterInfo> list_ipv4_adapters();
    static std::string detect_local_ipv4(const std::string& preferred_bind_ip = "");
    static bool is_specific_ipv4(const std::string& ip);

private:
    void thread_func();

    std::atomic<bool> m_running{ false };
    std::string m_host_name;
    std::string m_bind_ip;
    uint16_t m_http_port{ 47989 };
    std::thread m_thread;
};

} // namespace emustream
