#pragma once

#include <string>
#include <string_view>

#include "pl/error.hpp"

namespace pl::detail {

/* What becomes of the new content when it cannot take the place of the old file. */
enum class IfBlocked {
    DropNew, // the caller can make it again
    KeepNew  // it exists nowhere else: leave it beside the old file, and say where
};

/*
 * Writes a new file beside `path` and then exchanges the names, so that a write that fails leaves the old file as it was.
 * A symbolic link goes on pointing to the file, and its permissions stay; another hard link to it keeps the old content.
 * What is not a file, such as a pipe, is written to directly.
 */
VoidResult replace_file(const std::string& path, std::string_view content, IfBlocked if_blocked);

} // namespace pl::detail
