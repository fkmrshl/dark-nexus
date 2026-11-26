#pragma once

#include <algorithm>
#include <cstddef>
#include <new>
#include <nlohmann/json.hpp>
#include <string>
#include <utility>
#include <vector>

namespace json_guard {

struct Limits {
    std::size_t max_bytes = 1024 * 1024;
    std::size_t max_depth = 32;
    std::size_t max_nodes = 65536;
};

enum class Status {
    Ok,
    TooLarge,
    TooDeep,
    TooManyNodes,
    Malformed,
};

struct ParseResult {
    Status status = Status::Malformed;
    nlohmann::json value;

    bool ok() const { return status == Status::Ok; }
};

namespace detail {

class BoundedDomSax {
public:
    using number_integer_t = nlohmann::json::number_integer_t;
    using number_unsigned_t = nlohmann::json::number_unsigned_t;
    using number_float_t = nlohmann::json::number_float_t;
    using string_t = nlohmann::json::string_t;
    using binary_t = nlohmann::json::binary_t;

    explicit BoundedDomSax(const Limits& limits_in) : limits(limits_in) {
        stack.reserve(std::min<std::size_t>(limits.max_depth, 64));
    }

    bool null() {
        return count_node() && insert_value(nlohmann::json(nullptr)) != nullptr;
    }

    bool boolean(bool val) {
        return count_node() && insert_value(nlohmann::json(val)) != nullptr;
    }

    bool number_integer(number_integer_t val) {
        return count_node() && insert_value(nlohmann::json(val)) != nullptr;
    }

    bool number_unsigned(number_unsigned_t val) {
        return count_node() && insert_value(nlohmann::json(val)) != nullptr;
    }

    bool number_float(number_float_t val, const string_t& /*s*/) {
        return count_node() && insert_value(nlohmann::json(val)) != nullptr;
    }

    bool string(string_t& val) {
        return count_node() && insert_value(nlohmann::json(std::move(val))) != nullptr;
    }

    bool binary(binary_t& val) {
        return count_node() && insert_value(nlohmann::json(std::move(val))) != nullptr;
    }

    bool start_object(std::size_t /*elements*/) {
        if (stack.size() >= limits.max_depth) {
            failure = Status::TooDeep;
            return false;
        }
        if (!count_node()) return false;
        nlohmann::json* slot = insert_value(nlohmann::json::object());
        if (!slot) return false;
        stack.push_back(slot);
        return true;
    }

    bool key(string_t& val) {
        if (stack.empty() || !stack.back()->is_object()) {
            failure = Status::Malformed;
            return false;
        }
        pending_object_slot = &((*stack.back())[val]);
        return true;
    }

    bool end_object() {
        if (stack.empty() || !stack.back()->is_object() || pending_object_slot != nullptr) {
            failure = Status::Malformed;
            return false;
        }
        pending_object_slot = nullptr;
        stack.pop_back();
        return true;
    }

    bool start_array(std::size_t /*elements*/) {
        if (stack.size() >= limits.max_depth) {
            failure = Status::TooDeep;
            return false;
        }
        if (!count_node()) return false;
        nlohmann::json* slot = insert_value(nlohmann::json::array());
        if (!slot) return false;
        stack.push_back(slot);
        return true;
    }

    bool end_array() {
        if (stack.empty() || !stack.back()->is_array()) {
            failure = Status::Malformed;
            return false;
        }
        pending_object_slot = nullptr;
        stack.pop_back();
        return true;
    }

    bool parse_error(std::size_t /*position*/, const std::string& /*last_token*/,
                     const nlohmann::json::exception& /*ex*/) {
        if (failure == Status::Ok) failure = Status::Malformed;
        return false;
    }

    Limits limits;
    nlohmann::json root;
    std::vector<nlohmann::json*> stack;
    nlohmann::json* pending_object_slot = nullptr;
    bool has_root = false;
    std::size_t nodes = 0;
    Status failure = Status::Ok;

private:
    bool count_node() {
        if (nodes >= limits.max_nodes) {
            failure = Status::TooManyNodes;
            return false;
        }
        ++nodes;
        return true;
    }

    nlohmann::json* insert_value(nlohmann::json&& value) {
        if (stack.empty()) {
            if (has_root) {
                failure = Status::Malformed;
                return nullptr;
            }
            root = std::move(value);
            has_root = true;
            return &root;
        }
        if (stack.back()->is_object()) {
            if (!pending_object_slot) {
                failure = Status::Malformed;
                return nullptr;
            }
            *pending_object_slot = std::move(value);
            nlohmann::json* slot = pending_object_slot;
            pending_object_slot = nullptr;
            return slot;
        }
        if (stack.back()->is_array()) {
            stack.back()->push_back(std::move(value));
            return &stack.back()->back();
        }
        failure = Status::Malformed;
        return nullptr;
    }
};

} // namespace detail

inline ParseResult parse_bounded(const std::string& input, Limits limits = {}) {
    ParseResult result;
    if (input.size() > limits.max_bytes) {
        result.status = Status::TooLarge;
        return result;
    }
    detail::BoundedDomSax sax(limits);
    bool parsed_ok = false;
    try {
        parsed_ok = nlohmann::json::sax_parse(input, &sax);
    } catch (const std::bad_alloc&) {
        result.status = Status::TooLarge;
        return result;
    } catch (const nlohmann::json::exception&) {
        result.status = sax.failure != Status::Ok ? sax.failure : Status::Malformed;
        return result;
    }
    if (!parsed_ok || sax.failure != Status::Ok || !sax.has_root || !sax.stack.empty()) {
        result.status = sax.failure != Status::Ok ? sax.failure : Status::Malformed;
        return result;
    }
    result.status = Status::Ok;
    result.value = std::move(sax.root);
    return result;
}

} // namespace json_guard
