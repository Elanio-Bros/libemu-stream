#pragma once

#include <atomic>
#include <cstdint>
#include <string>
#include <thread>

namespace emustream {

class MdnsAdvertiser {
public:
    MdnsAdvertiser() = default;
    ~MdnsAdvertiser();

    bool start(const std::string& host_name, uint16_t http_port);
    void stop();

    static std::string detect_local_ipv4();

private:
    void thread_func();

    std::atomic<bool> m_running{ false };
    std::string m_host_name;
    uint16_t m_http_port{ 47989 };
    std::thread m_thread;
};

} // namespace emustream
