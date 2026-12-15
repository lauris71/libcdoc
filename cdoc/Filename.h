// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#pragma once

#include "Exports.h"

#include <cstddef>
#include <map>
#include <string>
#include <string_view>

namespace libcdoc {

/**
 * @brief True if @p name is a conformant CDoc2 entry name.
 *
 * Conformance is the §5.3.1 rule set (Filename-handling-proposal.md §3,
 * "non-conformant" class): valid UTF-8 (RFC 3629), non-empty, at most
 * 1000 bytes, no Unicode control characters / U+202E / U+FFFE / U+FFFF,
 * relative (no leading '/' or drive letter), and no empty / "." / ".."
 * path components. Uniqueness is a cross-entry property the caller checks
 * (see deduplicateFilename). A name may be conformant yet suspicious
 * (hasSuspiciousTraits) - the two classes are independent on purpose.
 */
CDOC_EXPORT bool isConformantName(std::string_view name);

/**
 * @brief True if @p name carries suspicious-but-spec-valid traits.
 *
 * The §3 "suspicious" class: symbols `<>:\|?*` and backslash, leading
 * dots (hidden files on Unix), leading space/hyphen, trailing dot/space,
 * reserved device components, or components longer than 255 bytes. These
 * names are legal to store but hazardous to write to disk or pass to other
 * tools: the writer rejects them, readers return them only after
 * repairFilename(). The scan is byte-level and meaningful together with
 * isConformantName().
 */
CDOC_EXPORT bool hasSuspiciousTraits(std::string_view name);

/**
 * @brief Repair @p name into a conformant name free of suspicious traits.
 *
 * Implements the §3 repair rules: ill-formed bytes and forbidden code
 * points become '_', suspicious symbols are removed, component edges are
 * trimmed (leading space/hyphen, trailing dot/space), leading dots become
 * '_' (no hidden files), reserved device components get a '_' prefix,
 * components are capped at 255 bytes and the whole name at 1000. Path
 * shape is preserved but confined: the leading
 * root of absolute names is dropped and "." / ".." components are
 * resolved, so the result is always a clean relative name that can never
 * escape an extraction root. An empty result becomes "unnamed"; callers
 * pipe through deduplicateFilename() for " (N)" indexing. Idempotent.
 */
CDOC_EXPORT std::string repairFilename(std::string_view name);

/**
 * @brief Insert @p name into the seen-set, renaming on clash.
 *
 * Used to guarantee that a sequence of file names (container entries,
 * extraction targets) contains no duplicates. If the (case-folded) name is
 * already present, a " (N)" suffix is inserted before the extension:
 * "a.txt" -> "a (1).txt". The stem is truncated so the result never exceeds
 * 255 bytes, and truncation never splits a UTF-8 codepoint.
 *
 * The dedup key folds ASCII case so that "A.txt" and "a.txt" are considered
 * equal: they collide on case-insensitive filesystems (Windows, default
 * APFS/HFS+). Full Unicode case folding / normalization is deliberately out
 * of scope; use cdoc-tool --no-overwrite to also avoid clobbering existing
 * on-disk files that only differ after normalization.
 *
 * Complexity is amortized O(log n) per call: the map stores the next free
 * suffix for each key, so a container containing a.txt, a (1).txt, ...
 * does not cause quadratic rescans.
 *
 * @param seen map of case-folded dedup key -> next free numeric suffix
 *             (0 = none assigned yet). Updated in place.
 * @param name the candidate name (must be non-empty and pre-sanitized)
 * @return the name actually inserted into the seen-set (the original name,
 *         or a renamed variant)
 */
CDOC_EXPORT std::string deduplicateFilename(std::map<std::string, std::size_t>& seen, const std::string& name);

} // namespace libcdoc
