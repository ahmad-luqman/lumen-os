#include <numeric>
#include <span>
#include <stdexcept>
int sum(std::span<const int> xs) {
    if (xs.empty()) throw std::runtime_error("empty");
    return std::accumulate(xs.begin(), xs.end(), 0);
}
