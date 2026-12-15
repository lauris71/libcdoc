// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

#include "Utils.h"

#include <cstring>

namespace libcdoc {

// Code points forbidden in CDoc2 entry names (Unicode control characters,
// RTL override, noncharacters). Tab and DEL count as control characters.
static bool
isForbiddenCodepoint(char32_t cp)
{
    return cp < 0x20u || (cp >= 0x7Fu && cp <= 0x9Fu)
        || cp == 0x202Eu || cp == 0xFFFEu || cp == 0xFFFFu;
}

// Split on the standard separator only. Backslash is never a separator in
// names - it is a suspicious symbol (removed by repairFilename).
static std::vector<std::string_view>
splitPathComponents(std::string_view name)
{
    std::vector<std::string_view> out;
    size_t start = 0;
    while (start <= name.size()) {
        size_t end = name.find('/', start);
        if (end == std::string_view::npos) {
            out.push_back(name.substr(start));
            break;
        }
        out.push_back(name.substr(start, end - start));
        start = end + 1;
    }
    return out;
}

bool
isConformantName(std::string_view name)
{
    // §5.3.1 + house rules (Filename-handling-proposal.md §3).
    if (name.empty() || name.size() > 1000) return false;
    if (name.front() == '/') return false;                          // absolute
    if (name.size() >= 2 && name[1] == ':' &&
        ((name[0] >= 'A' && name[0] <= 'Z') || (name[0] >= 'a' && name[0] <= 'z')))
        return false;                                               // drive letter
    const uint8_t *p = (const uint8_t *) name.data();
    size_t pos = 0;
    while (pos < name.size()) {
        Utf8Char ch = decodeUtf8Char(p + pos, name.size() - pos);
        if (!ch.valid() || isForbiddenCodepoint(ch.codepoint)) return false;
        pos += ch.length;
    }
    for (std::string_view comp : splitPathComponents(name)) {
        if (comp.empty() || comp == "." || comp == "..") return false;
    }
    return true;
}

bool
hasSuspiciousTraits(std::string_view name)
{
    // Suspicious symbols: `<>:\"|?*` and backslash - the characters
    // Windows reserves in file names (NTFS ADS, shell globs, CLI
    // options; learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file).
    for (unsigned char c : name) {
        if (c < 0x80u && std::memchr("<>:\\|?*\"", c, 8) != nullptr) return true;
    }
    for (std::string_view comp : splitPathComponents(name)) {
        if (comp.empty()) continue;
        if (isReservedDeviceName(comp)) return true;
        if (comp.size() > 255) return true;
        // Leading dots make the file hidden on Unix: extraction must
        // never produce dotfiles like ".bashrc".
        if (comp.front() == '.' || comp.front() == ' ' || comp.front() == '-') return true;
        if (comp.back() == '.' || comp.back() == ' ') return true;
    }
    return false;
}

std::string
repairFilename(std::string_view name)
{
    // Pass 1: codepoint level. Ill-formed bytes and forbidden code points
    // become '_', suspicious symbols are removed; '/' survives as the
    // path separator.
    std::string cleaned;
    cleaned.reserve(name.size());
    const uint8_t *p = (const uint8_t *) name.data();
    size_t pos = 0;
    while (pos < name.size()) {
        Utf8Char ch = decodeUtf8Char(p + pos, name.size() - pos);
        if (!ch.valid()) {
            cleaned += '_';
            pos += 1;
        } else if (isForbiddenCodepoint(ch.codepoint)) {
            cleaned += '_';
            pos += ch.length;
        } else {
            char32_t cp = ch.codepoint;
            bool suspicious_symbol = cp == '<' || cp == '>' || cp == ':' || cp == '"'
                                  || cp == '\\' || cp == '|' || cp == '?' || cp == '*';
            if (!suspicious_symbol)
                cleaned.append(name.data() + pos, ch.length);
            pos += ch.length;
        }
    }

    // Pass 2: shape confinement plus per-component repair. Empty and "."
    // components are dropped; ".." resolves against the previous component
    // (and is dropped at the root), so the result can never escape.
    std::vector<std::string> parts;
    for (std::string_view comp : splitPathComponents(cleaned)) {
        if (comp.empty() || comp == ".") continue;
        if (comp == "..") {
            if (!parts.empty()) parts.pop_back();
            continue;
        }
        // Leading-edge fixups to a fixpoint: trimming whitespace can
        // expose a hyphen run ("- x") and stripping hyphens can expose
        // whitespace or a dot ("- .bashrc"), so the two must alternate
        // until the front is stable - otherwise the hidden-name repair
        // below would miss an exposed dot and the result would not be
        // idempotent. Each pass strictly shrinks the component, so this
        // terminates.
        for (;;) {
            size_t before = comp.size();
            comp = trimFilenameEdges(comp);
            while (!comp.empty() && comp.front() == '-') comp.remove_prefix(1);
            comp = trimFilenameEdges(comp);
            if (comp.size() == before) break;
        }
        if (comp.empty()) continue;
        // Modifications below need owned storage (comp is a view into
        // cleaned); keep it alive for the rest of the iteration.
        std::string scratch;
        // Hidden names: each leading dot becomes '_' so extraction never
        // produces dotfiles (Unix hidden names like ".bashrc").
        if (comp.front() == '.') {
            scratch.assign(comp);
            for (char& c : scratch) {
                if (c != '.') break;
                c = '_';
            }
            comp = scratch;
        }
        // Prefix reserved devices before capping so the prefix can never
        // be truncated away again. (Constructing from comp first keeps the
        // read valid even when comp already aliases scratch.)
        if (isReservedDeviceName(comp)) {
            scratch = std::string("_") + std::string(comp);
            comp = scratch;
        }
        std::string fixed(capFilenameComponent(comp, 255));
        // Capping can land on a trimmed edge again ("...aaa." style).
        std::string_view retrim = trimFilenameEdges(fixed);
        if (retrim.empty()) continue;
        parts.emplace_back(retrim);
    }

    std::string result;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i) result += '/';
        result += parts[i];
    }

    // Whole-name cap (spec: entry names at most 1000 bytes).
    if (result.size() > 1000) {
        result = truncateUtf8(result, 1000);
        while (!result.empty() && (result.back() == '/' || result.back() == '.' || result.back() == ' '))
            result.pop_back();
        // Truncation may expose a reserved device name as the (partial)
        // tail component; drop that component entirely.
        size_t slash = result.find_last_of('/');
        std::string_view last = (slash == std::string::npos) ? std::string_view(result)
                                                             : std::string_view(result).substr(slash + 1);
        if (isReservedDeviceName(last))
            result = (slash == std::string::npos) ? std::string() : result.substr(0, slash);
    }

    return result.empty() ? std::string("unnamed") : result;
}

FilenamePolicy
filenamePolicyFromString(std::string_view value)
{
    if (value == "safe") return FilenamePolicy::Safe;
    if (value == "lenient") return FilenamePolicy::Lenient;
    return FilenamePolicy::Strict;
}

FilenameDecision
applyFilenamePolicy(FilenamePolicy policy, FilenameState& state, std::string_view raw_name)
{
    FilenameDecision d;
    switch (policy) {
    case FilenamePolicy::Lenient:
        // Verbatim pass-through: no validation, no bookkeeping.
        d.name = raw_name;
        return d;
    case FilenamePolicy::Safe:
        d.name = repairFilename(raw_name);
        d.name = deduplicateFilename(state.returned, d.name);
        d.repaired = (d.name != raw_name);
        return d;
    case FilenamePolicy::Strict:
        break;
    }

    // Strict: non-conformant names fail the read and are not returned at
    // all; suspicious-but-conformant names succeed with the returned name
    // repaired. Duplicate raw names are a container violation (fail); a
    // repair that collides with an earlier *returned* name only renames
    // with a " (N)" suffix, because the container itself is conformant.
    if (!isConformantName(raw_name)) {
        d.ok = false;
        d.name.clear();
        return d;
    }
    std::string raw_key = filenameDedupKey(raw_name);
    if (state.raw.contains(raw_key)) {
        d.ok = false;
        d.name.clear();
        return d;
    }
    state.raw.insert(std::move(raw_key));
    d.name = raw_name;
    if (hasSuspiciousTraits(raw_name)) {
        d.name = repairFilename(raw_name);
        d.repaired = true;
    }
    std::string before = d.name;
    d.name = deduplicateFilename(state.returned, d.name);
    d.repaired = d.repaired || (d.name != before);
    return d;
}

std::string
deduplicateFilename(std::map<std::string, size_t>& seen, const std::string& name)
{
    // With ALLOW_PATHNAMES the name may be a relative path. The extension
    // scan and the " (N)" suffix must only ever touch the final component:
    // a dot in a parent directory ("dir.v1/report") is not an extension,
    // and renaming the directory would break the path layout.
    std::string_view parent;
    std::string_view base = name;
    if (size_t slash = name.find_last_of('/'); slash != std::string_view::npos) {
        parent = std::string_view(name).substr(0, slash + 1);  // keep the trailing '/'
        base = std::string_view(name).substr(slash + 1);
    }

    // Extension of the basename: last '.' not at position 0, at most 15
    // chars (the name should be pre-sanitized, but be defensive).
    std::string_view stem = base;
    std::string_view ext;
    if (size_t dot = base.find_last_of('.');
        dot != std::string::npos && dot > 0 && base.size() - dot <= 16) {
        stem = base.substr(0, dot);
        ext = base.substr(dot);
    }

    std::string key = filenameDedupKey(name);
    auto [it, inserted] = seen.emplace(key, 1);
    if (inserted) return name;

    // Clash: append " (N)" before the extension, truncating the basename
    // stem to fit BOTH limits without splitting a UTF-8 codepoint: 255
    // bytes per path component (filesystem) and 1000 bytes for the whole
    // entry name (spec). The parent path is left untouched - but the
    // spec limit is the harder requirement, since the writer rejects
    // over-long entries, so a duplicate name that is already at the limit
    // must not grow past it.
    for (;;) {
        size_t n = it->second++;
        std::string suffix = " (" + std::to_string(n) + ")";
        size_t max_stem = 255 - suffix.size() - ext.size();
        size_t overhead = parent.size() + suffix.size() + ext.size();
        if (overhead < 1000) {
            size_t whole_budget = 1000 - overhead;
            if (whole_budget < max_stem) max_stem = whole_budget;
        } else {
            max_stem = 0;
        }
        std::string_view keep = truncateUtf8(stem, max_stem);
        std::string candidate;
        candidate.reserve(parent.size() + keep.size() + suffix.size() + ext.size());
        candidate.append(parent.data(), parent.size());
        candidate.append(keep.data(), keep.size());
        candidate.append(suffix);
        candidate.append(ext.data(), ext.size());
        // Extreme fallback: the parent path alone leaves no room for any
        // suffix (no legal rename exists in that directory). Cap the whole
        // name like repairFilename() does - this only ever trims the
        // suffix side first, keeping the directory intact.
        if (candidate.size() > 1000) {
            candidate = truncateUtf8(candidate, 1000);
            while (!candidate.empty() &&
                   (candidate.back() == '/' || candidate.back() == '.' || candidate.back() == ' '))
                candidate.pop_back();
        }
        std::string ckey = filenameDedupKey(candidate);
        auto [cit, cinserted] = seen.emplace(ckey, 1);
        if (cinserted) return candidate;
        // The candidate itself exists (e.g. attacker pre-planted "a (1).txt").
        // Try the next number.
    }
}

std::string
uniqueExtractedFilename(std::map<std::string, size_t>& seen, const std::string& name,
                        const std::filesystem::path& base_dir, bool allow_overwrite,
                        const std::vector<std::filesystem::path>& created)
{
    std::string candidate = deduplicateFilename(seen, name);
    for (;;) {
        std::error_code ec;
        std::filesystem::path probe = base_dir / std::filesystem::path(encodeName(candidate));
        // The probe is advisory only - the sinks enforce exclusivity at
        // creation time (std::ios::noreplace). In particular a dangling
        // symlink is invisible here (exists() follows links, so the entry
        // looks absent): such a name reaches the sink and its exclusive,
        // no-follow open fails the extraction instead of following the link.
        if (!std::filesystem::exists(probe, ec) || ec) return candidate;
        // The name collides on this filesystem even after the in-memory
        // dedup - byte-different names fold together (NFC/NFD on APFS,
        // case on NTFS). Files created during this run are never
        // overwritten; pre-existing files only when explicitly allowed.
        bool created_here = false;
        for (const auto& c : created) {
            std::error_code ec2;
            if (std::filesystem::equivalent(probe, c, ec2) && !ec2) {
                created_here = true;
                break;
            }
        }
        if (!created_here && allow_overwrite) return candidate;
        // Retry from the ORIGINAL name, not the colliding candidate: the
        // dedup counter on the original key keeps incrementing, giving
        // "name (2).txt", "name (3).txt", ... instead of stacking
        // suffixes ("name (1) (1).txt").
        candidate = deduplicateFilename(seen, name);
    }
}

} // Namespace libcdoc
