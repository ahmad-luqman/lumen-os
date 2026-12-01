#include <array>
#include <thread>
#include <filesystem>
#include <format>
#include <string>
#include <span>
#include <stdexcept>
int sum(std::span<const int>);
int main() {
    std::string result;
    std::thread worker([&] { result = std::format("answer={}", 42); });
    worker.join();
    if (result != "answer=42" || !std::filesystem::exists("libsum.so")) return 3;
    const std::array<int, 3> xs{10, 12, 20};
    if (sum(xs) != 42) return 1;
    try { sum({}); } catch (const std::runtime_error &) { return 0; }
    return 2;
}
