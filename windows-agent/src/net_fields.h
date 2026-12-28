// net_fields.h - how a network event's destination is reported (no Windows calls, so it is tested on any machine).
//
// Found by the Windows field audit (28 Dec 2026, host win-test-01):
//   * the destination address of a net_connect was stored in "path" only and never in "daddr", so every detector that groups
//     by destination saw an empty address;
//   * the Kernel-Network provider reports ports in network byte order; they were sent unconverted (port 80 arrived as
//     20480, 5600 as 57365).
#pragma once
#include <cstdint>
#include <string>

namespace ghost_net {

// Network order (big endian) 16-bit value -> host order. Pure arithmetic, same result on every platform.
inline uint16_t port_from_network_order(uint32_t raw) {
    const uint16_t v = static_cast<uint16_t>(raw & 0xFFFFu);
    return static_cast<uint16_t>((v >> 8) | (v << 8));
}

// The destination text for the "daddr" field of a network event, or "" if there is none worth sending.
// `path` is what the collector stored for the event (the address as text, IPv4 or IPv6). Anything with a control character
// or a character that cannot be part of an address is refused rather than passed on.
inline std::string dest_text(const std::string& path) {
    if (path.empty() || path.size() > 55) return "";
    for (unsigned char c : path) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') ||
                        c == '.' || c == ':' || c == '%' || c == '[' || c == ']';
        if (!ok) return "";
    }
    return path;
}

// Which process a network event belongs to. The ETW event header names the process that was running when the kernel logged the
// event, which for many connects is the System process (pid 4) or 0, not the program that made the connection (found by the
// 28 Dec 2026 field audit). The Kernel-Network payload carries the owner in its PID property. Use it when it is a real process id;
// otherwise keep the header's id. 0 and 0xFFFFFFFF mean "not given".
inline uint32_t owner_pid(uint32_t header_pid, uint32_t payload_pid) {
    if (payload_pid == 0 || payload_pid == 0xFFFFFFFFu) return header_pid;
    return payload_pid;
}

}  // namespace ghost_net
