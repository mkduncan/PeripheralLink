#pragma once

/* How much a recording takes: where the two commands that write one stop, and what the reader accepts. */

#include <cstddef>

#include "pl/json.hpp"

namespace pl {

/*
 * `record --proxy` and `terminal --record` keep a recording in memory until the end, and take no more than this. Each
 * message counts a little more than its bytes, so that many small ones have a limit too.
 */
inline constexpr size_t kMaxRecordingBytes = 64u * 1024u * 1024u;
inline constexpr size_t kRecordingMessageCost = 256u;
/* `record --proxy` takes what one read has brought as a whole, and then sees that the recording is full. */
inline constexpr size_t kMaxRecordingPiece = 64u * 1024u;
/* A message grows when credentials are taken out of it: "psk=," becomes "psk=[REDACTED],". */
inline constexpr size_t kMaxRedactionGrowth = 3u;

/* The longest message that a file may hold. Nothing longer is written, because nobody could read it. */
inline constexpr size_t kMaxMessageBytes = 200u * 1024u * 1024u;
/* A message is one line of JSON with two characters for each byte. All else in it has the limit of any other JSON. */
inline constexpr size_t kMaxMessageLine = 2u * kMaxMessageBytes + JsonLimits{}.max_bytes;

/* So many pieces of a reply have their time at most. A piece is a list of two numbers. */
inline constexpr size_t kMaxMessagePieces = 10'000u;

static_assert(3u * kMaxMessagePieces < JsonLimits{}.max_nodes / 2u, "the rest of the line needs its share");
static_assert(kMaxMessageBytes >= kMaxRedactionGrowth * (kMaxRecordingBytes + kMaxRecordingPiece),
              "a full recording of a single message has to be readable");

} // namespace pl
